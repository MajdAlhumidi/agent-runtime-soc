from typing import Annotated
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import time
from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, FileResponse, StreamingResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .config import Settings
from .core import Principal, SecurityCore, SocError
from .db import StoreUnavailable
from .ops_log import operational_error
from .schemas import (ActionRequest, AgentCreate, ApprovalRequest, CredentialCreate, PolicyManifest,
                      SessionCreate, SessionStateRequest, ToolCall, Identifier, IncidentStatusRequest,
                      MemoryReadRequest, MemoryWriteRequest, RuntimeObservation, AnalystRequest)
from .actions import ChatRequest
from .gateways.tools import ToolGateway
from .gateways.llm import LLMGateway
from .gateways.memory import MemoryGateway
from .detection import DetectionEngine
from .cases import list_decisions, timeline
from .analyst import summarize
from .integrations.wazuh import export_events
from .security import canonical_json, now
import json


def core_for(request: Request):
    return request.app.state.core


def require_admin(request: Request):
    operator = core_for(request).authenticate_admin(request.headers.get("authorization"))
    request.state.operator = operator
    return operator


def require_agent(request: Request):
    principal = core_for(request).authenticate_agent(request.headers.get("authorization"))
    request.state.principal = principal
    return principal


Admin = Annotated[str, Depends(require_admin)]
Agent = Annotated[Principal, Depends(require_agent)]


class RequestBounds:
    """Bound request bodies without retaining or logging their contents."""
    def __init__(self, app, maximum=262144):
        self.app, self.maximum = app, maximum

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            if len(body) > self.maximum:
                await JSONResponse({"error": {"code": "REQUEST_TOO_LARGE", "decision": "DENY"}}, status_code=413)(scope, receive, send)
                return
            if not message.get("more_body"):
                break
        delivered = False

        async def bounded_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, bounded_receive, send)


def create_app(settings: Settings | None = None):
    settings = settings or Settings.from_env()
    @asynccontextmanager
    async def lifespan(app):
        stop = asyncio.Event()
        async def detector_loop():
            while not stop.is_set():
                try:
                    await asyncio.to_thread(app.state.detector.process_once)
                except (StoreUnavailable, RuntimeError):
                    operational_error("DETECTOR_UNAVAILABLE")
                try:
                    await asyncio.wait_for(stop.wait(), timeout=0.5)
                except TimeoutError:
                    pass
        task = asyncio.create_task(detector_loop())
        try:
            yield
        finally:
            stop.set()
            await task
    app = FastAPI(title="Agent Runtime SOC", version="0.1.0", lifespan=lifespan)
    app.state.core = SecurityCore(settings)
    app.state.settings = settings
    app.state.tool_gateway = ToolGateway(app.state.core)
    app.state.llm_gateway = LLMGateway(app.state.core)
    app.state.memory_gateway = MemoryGateway(app.state.core)
    app.state.detector = DetectionEngine(app.state.core)
    app.add_middleware(RequestBounds)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"])

    @app.middleware("http")
    async def security_headers(request, call_next):
        try:
            response = await call_next(request)
        except Exception:
            operational_error("UNEXPECTED_APPLICATION_ERROR")
            response = JSONResponse({"error":{"code":"INTERNAL_ERROR", "decision":"DENY"}}, status_code=500)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @app.exception_handler(SocError)
    async def soc_error(request, exc):
        if getattr(request.state,"operator",None) and request.method in {"POST","PUT","PATCH","DELETE"}:
            try:
                core = core_for(request)
                with core.db.write() as c:
                    core.events.append(c,event_type="admin.action_rejected",source="security_core",actor_type="operator",reason_code=exc.code)
            except StoreUnavailable:
                return JSONResponse({"error":{"code":"AUDIT_WRITE_FAILED","decision":"DENY"}},status_code=503)
        return JSONResponse({"error": {"code": exc.code, "decision": "DENY"}}, status_code=exc.status)

    @app.exception_handler(StoreUnavailable)
    async def store_error(request, exc):
        code = "STORE_READ_FAILED" if str(exc)=="STORE_READ_FAILED" else "AUDIT_WRITE_FAILED"
        return JSONResponse({"error": {"code": code, "decision": "DENY"}}, status_code=503)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        try:
            core=core_for(request)
            principal=getattr(request.state,"principal",None)
            actor="agent" if principal else "operator" if getattr(request.state,"operator",None) else "unauthenticated"
            with core.db.write() as c:
                core.events.append(c,event_type="request.rejected",source="security_core",actor_type=actor,
                    agent_id=principal.agent_id if principal else None,reason_code="INVALID_REQUEST")
        except StoreUnavailable:
            return JSONResponse({"error": {"code": "AUDIT_WRITE_FAILED", "decision": "DENY"}}, status_code=503)
        return JSONResponse({"error": {"code": "INVALID_REQUEST", "decision": "DENY"}}, status_code=422)

    @app.get("/health")
    def health(request: Request):
        with core_for(request).db.read() as c:
            c.execute("SELECT 1").fetchone()
        return {"status": "ready", "schema_version": 1, "mode": "external_enabled" if settings.enable_external_llm else "offline_fixture",
                "external_analyst":settings.enable_external_analyst}

    @app.post("/admin/agents", status_code=201)
    def register_agent(data: AgentCreate, request: Request, operator: Admin):
        return core_for(request).register(data)

    @app.get("/admin/agents")
    def list_agents(request: Request, operator: Admin):
        with core_for(request).db.read() as c:
            rows = c.execute("SELECT * FROM agents ORDER BY created_at DESC").fetchall()
            observed = {"llm.outcome":"llm_gateway", "tool.outcome":"tool_gateway", "memory.outcome":"memory_adapter", "runtime.observation":"runtime_reported"}
            paths = {}
            for event in c.execute("SELECT DISTINCT agent_id,event_type FROM events WHERE agent_id IS NOT NULL"):
                if event["event_type"] in observed:
                    paths.setdefault(event["agent_id"], set()).add(observed[event["event_type"]])
            return [{**dict(row), "integrations": json.loads(row["integrations"]), "observed_paths": sorted(paths.get(row["agent_id"], set()))} for row in rows]

    @app.post("/admin/agents/{agent_id}/credentials", status_code=201)
    def credentials(agent_id: str, data: CredentialCreate, request: Request, operator: Admin):
        return core_for(request).add_credential(agent_id, data.ttl_seconds)

    @app.post("/admin/credentials/{key_id}/revoke")
    def revoke(key_id: str, request: Request, operator: Admin):
        return core_for(request).revoke(key_id)

    @app.put("/admin/agents/{agent_id}/policy")
    def replace_policy(agent_id: str, data: PolicyManifest, request: Request, operator: Admin):
        return core_for(request).set_policy(agent_id, data)

    @app.post("/admin/sessions", status_code=201)
    def make_session(data: SessionCreate, request: Request, operator: Admin):
        return core_for(request).create_session(data)

    @app.get("/admin/sessions")
    def list_sessions(request: Request, operator: Admin):
        with core_for(request).db.read() as c:
            rows = c.execute("""SELECT s.*,a.name AS agent_name,
                COALESCE((SELECT MAX(risk_score) FROM incidents i WHERE i.session_id=s.session_id AND i.status!='resolved'),0) AS risk_score,
                COALESCE((SELECT MAX(confidence) FROM incidents i WHERE i.session_id=s.session_id AND i.status!='resolved'),0) AS confidence
                FROM sessions s JOIN agents a USING(agent_id) ORDER BY s.created_at DESC LIMIT 500""").fetchall()
            return [{**dict(row),"status":"closed" if row["expires_at"]<=now() else row["status"]} for row in rows]

    @app.post("/admin/sessions/{session_id}/state")
    def session_state(session_id: str, data: SessionStateRequest, request: Request, operator: Admin):
        return core_for(request).change_session(session_id, data.state)

    @app.get("/admin/approvals/pending")
    def pending_approvals(request: Request, operator: Admin):
        with core_for(request).db.read() as c:
            rows = c.execute("""SELECT d.*,a.name AS agent_name,(SELECT approval_id FROM approvals p WHERE p.decision_id=d.decision_id
                AND p.consumed_at IS NULL AND p.expires_at>strftime('%s','now') ORDER BY p.created_at DESC LIMIT 1) AS active_approval_id
                FROM decisions d JOIN agents a USING(agent_id) WHERE d.state='pending' ORDER BY d.created_at DESC LIMIT 200""").fetchall()
            return [{**{k: row[k] for k in ("decision_id","request_id","agent_id","agent_name","session_id","name","target","policy_version","created_at","active_approval_id")},
                     "action_fingerprint": row["fingerprint"], "arguments": json.loads(row["review_json"])} for row in rows]

    @app.post("/admin/decisions/{decision_id}/approve")
    def approve(decision_id: str, data: ApprovalRequest, request: Request, operator: Admin):
        return core_for(request).approve(decision_id, data.action_fingerprint)

    @app.post("/admin/decisions/{decision_id}/reject")
    def reject(decision_id: str, data: ApprovalRequest, request: Request, operator: Admin):
        return core_for(request).reject(decision_id, data.action_fingerprint)

    @app.get("/admin/events")
    def events(request: Request, operator: Admin, after: int = Query(default=0, ge=0),
               limit: int = Query(default=100, ge=1, le=500), latest: bool = True):
        core = core_for(request)
        with core.db.read() as c:
            return core.events.page(c, after=after, limit=limit, latest=latest)

    @app.get("/admin/export.ndjson")
    def export_ndjson(request: Request, operator: Admin, after: int = Query(default=0, ge=0), limit: int = Query(default=500, ge=1, le=5000)):
        core = core_for(request)
        with core.db.read() as c:
            data = export_events(core.events.page(c, after=after, limit=limit))
        return Response(data, media_type="application/x-ndjson", headers={"Content-Disposition":"attachment; filename=agent-soc-events.ndjson"})

    @app.post("/v1/decisions")
    def evaluate(data: ActionRequest, request: Request, principal: Agent):
        return core_for(request).authorize(principal, data).decision

    @app.get("/v1/context/{session_id}")
    def context(session_id: str, request: Request, principal: Agent):
        core = core_for(request)
        with core.db.read() as c:
            row = core._session(c, principal.agent_id, session_id)
            if not row or not core._principal_active(c, principal):
                raise SocError("SESSION_NOT_AVAILABLE", 403)
            return core._context(row)

    @app.get("/v1/tools")
    def discover_tools(session_id: Identifier, request: Request, principal: Agent):
        return core_for(request).tools(principal, session_id)

    @app.post("/v1/tools/call")
    def call_tool(data: ToolCall, request: Request, principal: Agent):
        return request.app.state.tool_gateway.call(principal, data)

    @app.post("/v1/memory/read")
    def memory_read(data: MemoryReadRequest, request: Request, principal: Agent):
        return request.app.state.memory_gateway.access(principal, data)

    @app.post("/v1/memory/write")
    def memory_write(data: MemoryWriteRequest, request: Request, principal: Agent):
        return request.app.state.memory_gateway.access(principal, data, write=True)

    @app.post("/v1/runtime/observe")
    def runtime_observe(data: RuntimeObservation, request: Request, principal: Agent):
        return core_for(request).observe(principal, data)

    @app.post("/v1/chat/completions")
    def chat_completion(data: ChatRequest, request: Request, principal: Agent,
                        session_id: Annotated[Identifier, Header(alias="X-SOC-Session")],
                        request_id: Annotated[Identifier, Header(alias="X-SOC-Request-ID")]):
        result, decision_id = request.app.state.llm_gateway.complete(principal, session_id, request_id, data)
        return JSONResponse(result, headers={"X-SOC-Decision-ID": decision_id})

    @app.get("/admin/demo/catalogue")
    def demo_catalogue(request: Request, operator: Admin):
        with core_for(request).db.read() as c:
            return {"items": [dict(row) for row in c.execute("SELECT * FROM mock_catalog ORDER BY sku")],
                    "executions": [dict(row) for row in c.execute("SELECT name,COUNT(*) AS count FROM mock_tool_runs GROUP BY name")]}

    @app.get("/admin/incidents")
    def incidents(request: Request, operator: Admin):
        return request.app.state.detector.incidents()

    @app.get("/admin/incidents/{incident_id}")
    def incident(incident_id: str, request: Request, operator: Admin):
        return request.app.state.detector.detail(incident_id)

    @app.post("/admin/incidents/{incident_id}/status")
    def incident_status(incident_id: str, data: IncidentStatusRequest, request: Request, operator: Admin):
        return request.app.state.detector.set_status(incident_id, data.status)

    @app.get("/admin/decisions")
    def decisions(request: Request, operator: Admin, limit: int = Query(default=200, ge=1, le=500)):
        return list_decisions(core_for(request), limit)

    @app.get("/admin/decisions/{decision_id}/timeline")
    def decision_timeline(decision_id: str, request: Request, operator: Admin):
        return timeline(core_for(request), decision_id)

    @app.post("/admin/incidents/{incident_id}/summary")
    def analyst_summary(incident_id: str, data: AnalystRequest, request: Request, operator: Admin):
        return summarize(core_for(request), request.app.state.detector, incident_id, external=data.external)

    @app.get("/admin/stream")
    async def event_stream(request: Request, operator: Admin, after: int = Query(default=0, ge=0), once: bool = False):
        core = core_for(request)
        async def stream():
            cursor, deadline = after, time.monotonic()+25
            while time.monotonic() < deadline and not await request.is_disconnected():
                def page():
                    with core.db.read() as c:
                        return core.events.page(c, after=cursor, limit=100)
                try:
                    rows = await asyncio.to_thread(page)
                except StoreUnavailable:
                    yield "event: health\ndata: {\"status\":\"unavailable\"}\n\n"
                    break
                for event in rows:
                    cursor = event["seq"]
                    yield f"id: {cursor}\nevent: security\ndata: {canonical_json(event)}\n\n"
                if once:
                    break
                if not rows:
                    yield ": heartbeat\n\n"
                    await asyncio.sleep(0.6)
        return StreamingResponse(stream(), media_type="text/event-stream", headers={"X-Accel-Buffering":"no", "Cache-Control":"no-store"})

    dist = Path(__file__).resolve().parents[1] / "frontend" / "dist"
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="dashboard_assets")

    @app.get("/", include_in_schema=False)
    def dashboard():
        if not (dist / "index.html").is_file():
            return {"service":"Agent Runtime SOC", "dashboard":"Build frontend with npm run build", "health":"/health"}
        return FileResponse(dist / "index.html", headers={"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"})

    return app
