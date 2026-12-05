from typing import Annotated, Literal
import asyncio
import re
from contextlib import asynccontextmanager
from pathlib import Path
import time
from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, FileResponse, StreamingResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .config import Settings
from .key_provider import KeyProvider
from .credential_broker import CredentialBroker
from .core import Principal, SecurityCore, SocError, session_status
from .db import StoreUnavailable
from .dlp_policy import get_policy as get_dlp_policy, replace_policy as replace_dlp_policy
from .guardrails import inspect_dlp
from .ops_log import operational_error
from .provenance import labels, session_mask
from .schemas import (ActionRequest, AgentCreate, ApprovalRequest, AuditVerification, CredentialCreate, PolicyManifest,
                      DLPPolicyUpdate, DLPPolicyView,
                      CircuitBreakerReleaseRequest, SessionCreate, SessionStateRequest, ToolCall, Identifier, IncidentStatusRequest,
                      MemoryDeleteRequest, MemoryReadRequest, MemoryWriteRequest, RuntimeObservation, RuntimeIngest,
                      ProvenanceReceipt, AnalystRequest, OperatorCreate,
                      PolicyDraftRequest, PolicyFileDraft, PolicyFilePreview, PolicyFilePreviewResult, PolicyRollbackRequest, PolicyReviewRequest, PolicyActivateRequest, ResponsePolicyRequest,
                      ShadowCandidateRequest, ShadowCandidateView)
from .actions import ChatRequest
from .gateways.tools import ToolGateway
from .gateways.llm import LLMGateway
from .gateways.memory import MemoryGateway
from .detection import DetectionEngine
from .cases import list_decisions, timeline
from .analyst import summarize
from .integrations.wazuh import export_events, export_events_csv
from .security import canonical_json, now
from .identity import (OperatorPrincipal, authenticate_operator, operator_active, list_operators, issue_operator, revoke_operator,
                       require_capability, require_session_scope)
from .governance import (policy_history, create_draft, review_draft, activate_draft, mcp_registry_view,
                         mcp_change_details, propose_mcp_pin, review_mcp_pin, publish_mcp_pin)
from .mcp_registry import MCPPinProposal, MCPPublishRequest
from .policy_files import load_policy_file, preview_policy
from .shadow import select_candidate, stop_candidate
from .shadow_report import ShadowGroup, ShadowReport, build_shadow_report, shadow_report_csv
from .response import list_circuit_breakers, release_circuit_breaker, set_response_policy
from .posture import build_posture
from .inventory import LEASE_SIGNAL_REASONS, ingest_signal, list_inventory, record_signal, update_inventory
from .schemas import InventorySignalIntake, InventoryUpdate
import json
from .storage.statements import Statement


def core_for(request: Request):
    return request.app.state.core


def require_admin(request: Request):
    operator = core_for(request).authenticate_admin(request.headers.get("authorization"))
    request.state.operator = operator
    return operator


def require_preview_reader(request: Request):
    # Preview failures also stay read-only, including invalid credentials.
    operator = authenticate_operator(core_for(request), request.headers.get("authorization"), audit_failure=False)
    if "read" not in operator.capabilities:
        raise SocError("OPERATOR_PERMISSION_REQUIRED", 403)
    return operator


def audit_direct_rejection(core, code, operator=None):
    actor = operator if code != "AUTH_REQUIRED" else None
    with core.db.write_store() as c:
        core.events.append(c, event_type="policy.direct_update_rejected", source="governance",
            actor_type="operator" if actor else "unauthenticated", actor_id=actor.operator_id if actor else None,
            reason_code=code, details={"deployment_mode": core.settings.deployment_mode})


def require_agent(request: Request):
    principal = core_for(request).authenticate_agent(request.headers.get("authorization"))
    request.state.principal = principal
    return principal


Admin = Annotated[OperatorPrincipal, Depends(require_admin)]
Agent = Annotated[Principal, Depends(require_agent)]


def capability(*accepted):
    def dependency(operator: Admin):
        if operator.capabilities.isdisjoint(accepted):
            raise SocError("OPERATOR_PERMISSION_REQUIRED", 403)
        return operator
    return dependency


Owner = Annotated[OperatorPrincipal, Depends(capability("manage"))]
Reader = Annotated[OperatorPrincipal, Depends(capability("read"))]
PreviewReader = Annotated[OperatorPrincipal, Depends(require_preview_reader)]
SessionReader = Annotated[OperatorPrincipal, Depends(capability("read", "read_sessions"))]
SessionIssuer = Annotated[OperatorPrincipal, Depends(capability("issue_sessions"))]
Responder = Annotated[OperatorPrincipal, Depends(capability("respond"))]
Reviewer = Annotated[OperatorPrincipal, Depends(capability("review_policy"))]
Analyst = Annotated[OperatorPrincipal, Depends(capability("analyze"))]
Triage = Annotated[OperatorPrincipal, Depends(capability("triage"))]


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
                code, status = "REQUEST_TOO_LARGE", 413
                if scope["method"] == "PUT" and re.fullmatch(r"/admin/agents/[^/]+/policy", scope["path"]):
                    try:
                        await asyncio.to_thread(audit_direct_rejection, scope["app"].state.core, code)
                    except StoreUnavailable:
                        code, status = "AUDIT_WRITE_FAILED", 503
                await JSONResponse({"error": {"code": code, "decision": "DENY"}}, status_code=status)(scope, receive, send)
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


def create_app(settings: Settings | None = None, *, broker: CredentialBroker | None = None, mcp_transport=None,
               key_provider: KeyProvider | None = None):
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
        with app.state.core.db.runtime_connections():
            task = asyncio.create_task(detector_loop())
            try:
                yield
            finally:
                stop.set()
                await task
                app.state.tool_gateway.close()
    app = FastAPI(title="Agent Runtime SOC", version="0.2.0", lifespan=lifespan)
    app.state.core = SecurityCore(settings, broker=broker, key_provider=key_provider)
    app.state.settings = settings
    app.state.tool_gateway = ToolGateway(app.state.core, mcp_transport=mcp_transport)
    app.state.llm_gateway = LLMGateway(app.state.core)
    app.state.memory_gateway = MemoryGateway(app.state.core)
    app.state.detector = DetectionEngine(app.state.core)
    app.add_middleware(RequestBounds)
    allowed_hosts = ["localhost", "127.0.0.1", "testserver"]
    if settings.trusted_gateway_host:
        allowed_hosts.append(settings.trusted_gateway_host)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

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

    def route_name(request):
        return getattr(request.scope.get("route"), "name", None)

    def error_response(code, status):
        return JSONResponse({"error": {"code": code, "decision": "DENY"}}, status_code=status)

    @app.exception_handler(SocError)
    async def soc_error(request, exc):
        if route_name(request) == "policy_file_preview":
            return error_response(exc.code, exc.status)
        operator = getattr(request.state, "operator", None)
        if route_name(request) == "replace_policy":
            try:
                await asyncio.to_thread(audit_direct_rejection, core_for(request), exc.code, operator)
            except StoreUnavailable:
                return error_response("AUDIT_WRITE_FAILED", 503)
            return error_response(exc.code, exc.status)
        if operator and (request.method in {"POST","PUT","PATCH","DELETE"} or exc.code == "OPERATOR_PERMISSION_REQUIRED"):
            try:
                core = core_for(request)
                with core.db.write_store() as c:
                    if (route_name(request) == "make_session" and core.db.agent_inventory
                            and exc.code in LEASE_SIGNAL_REASONS):
                        record_signal(core, c, exc.code, "lease_issuance", operator=operator)
                    core.events.append(c,event_type="admin.action_rejected",source="security_core",
                        actor_type="operator" if exc.code != "AUTH_REQUIRED" else "unauthenticated",
                        actor_id=operator.operator_id if exc.code != "AUTH_REQUIRED" else None,reason_code=exc.code)
            except StoreUnavailable:
                return JSONResponse({"error":{"code":"AUDIT_WRITE_FAILED","decision":"DENY"}},status_code=503)
        return JSONResponse({"error": {"code": exc.code, "decision": "DENY"}}, status_code=exc.status)

    @app.exception_handler(StoreUnavailable)
    async def store_error(request, exc):
        code = "STORE_READ_FAILED" if str(exc)=="STORE_READ_FAILED" else "AUDIT_WRITE_FAILED"
        return JSONResponse({"error": {"code": code, "decision": "DENY"}}, status_code=503)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        if route_name(request) == "policy_file_preview":
            return error_response("INVALID_REQUEST", 422)
        try:
            if route_name(request) == "replace_policy":
                await asyncio.to_thread(audit_direct_rejection, core_for(request), "INVALID_REQUEST",
                                        getattr(request.state, "operator", None))
                return error_response("INVALID_REQUEST", 422)
            core=core_for(request)
            principal=getattr(request.state,"principal",None)
            operator=getattr(request.state,"operator",None)
            actor="agent" if principal else "operator" if operator else "unauthenticated"
            with core.db.write_store() as c:
                core.events.append(c,event_type="request.rejected",source="security_core",actor_type=actor,
                    actor_id=principal.key_id if principal else operator.operator_id if operator else None,
                    agent_id=principal.agent_id if principal else None,reason_code="INVALID_REQUEST")
        except StoreUnavailable:
            return JSONResponse({"error": {"code": "AUDIT_WRITE_FAILED", "decision": "DENY"}}, status_code=503)
        return JSONResponse({"error": {"code": "INVALID_REQUEST", "decision": "DENY"}}, status_code=422)

    @app.get("/health")
    def health(request: Request):
        db = core_for(request).db
        with db.read_store() as c:
            c.probe()
        return {"status": "degraded" if db.integrity_fault.is_set() else "ready", "schema_version": 1, "release":"0.2.0", "mode": "external_enabled" if settings.enable_external_llm else "offline_fixture",
                "external_analyst":settings.enable_external_analyst}

    @app.get("/admin/me")
    def identity(operator: Admin):
        return operator.public()

    @app.get("/admin/operators")
    def operators(request: Request, operator: Owner):
        return list_operators(core_for(request), operator)

    @app.post("/admin/operators", status_code=201)
    def new_operator(data: OperatorCreate, request: Request, operator: Owner):
        return issue_operator(core_for(request), operator, data)

    @app.post("/admin/operators/{operator_id}/revoke")
    def revoke_operator_access(operator_id: str, request: Request, operator: Owner):
        return revoke_operator(core_for(request), operator, operator_id)

    @app.get("/admin/posture")
    def posture(request: Request, operator: Reader):
        return build_posture(core_for(request), operator)

    @app.get("/admin/dlp-policy", response_model=DLPPolicyView)
    def dlp_policy(request: Request, operator: Reader):
        """Read the current version of the tenant's DLP policy."""
        return get_dlp_policy(core_for(request), operator)

    @app.put("/admin/dlp-policy", response_model=DLPPolicyView)
    def publish_dlp_policy(data: DLPPolicyUpdate, request: Request, operator: Owner):
        """Publish a complete replacement using the currently observed version."""
        return replace_dlp_policy(core_for(request), operator, data)

    @app.get("/admin/audit/verify", responses={200: {"model": AuditVerification}})
    def audit_integrity(request: Request, operator: Reader):
        """Verify a read-only snapshot of the local journal.

        An integrity failure returns a failed status in the response and blocks
        protected writes until recovery. No event payloads are returned.
        """
        db = core_for(request).db
        with db.read_store() as c:
            if not operator_active(c, operator):
                raise SocError("AUTH_REQUIRED", 401)
        return db.verify_integrity()

    @app.post("/admin/agents", status_code=201)
    def register_agent(data: AgentCreate, request: Request, operator: Owner):
        return core_for(request).register(data, operator)

    @app.get("/admin/agents")
    def list_agents(request: Request, operator: Reader):
        with core_for(request).db.read_store() as c:
            rows = c.run(Statement.AGENT_INVENTORY).fetchall()
            observed = {"llm.outcome":"llm_gateway", "tool.outcome":"tool_gateway", "memory.outcome":"memory_adapter", "runtime.observation":"runtime_reported"}
            paths = {}
            for event in c.run(Statement.AGENT_OBSERVED_EVENT_TYPES):
                if event["event_type"] in observed:
                    paths.setdefault(event["agent_id"], set()).add(observed[event["event_type"]])
            return [{**dict(row), "integrations": json.loads(row["integrations"]), "observed_paths": sorted(paths.get(row["agent_id"], set()))} for row in rows]

    @app.post("/admin/agents/{agent_id}/credentials", status_code=201)
    def credentials(agent_id: str, data: CredentialCreate, request: Request, operator: Owner):
        return core_for(request).add_credential(agent_id, data.ttl_seconds, operator)

    @app.get("/admin/agents/{agent_id}/credentials")
    def agent_credentials(agent_id: str, request: Request, operator: Owner):
        return core_for(request).list_credentials(agent_id, operator)

    @app.get("/admin/agent-inventory")
    def agent_inventory(request: Request, operator: Reader, after: Identifier | None = None,
                        limit: int = Query(default=50, ge=1, le=100)):
        return list_inventory(core_for(request), operator, after or "", limit)

    @app.patch("/admin/agent-inventory/{agent_id}")
    def update_agent_inventory(agent_id: Identifier, data: InventoryUpdate, request: Request, operator: Owner):
        return update_inventory(core_for(request), operator, agent_id, data)

    @app.post("/admin/agent-inventory/signals", status_code=202)
    def inventory_signal(data: InventorySignalIntake, request: Request, operator: Owner):
        return ingest_signal(core_for(request), operator, data)

    @app.post("/admin/credentials/{key_id}/rotate", status_code=201)
    def rotate(key_id: str, data: CredentialCreate, request: Request, operator: Owner):
        return core_for(request).rotate_credential(key_id, data.ttl_seconds, operator)

    @app.post("/admin/credentials/{key_id}/revoke")
    def revoke(key_id: str, request: Request, operator: Owner):
        return core_for(request).revoke(key_id, operator)

    @app.put("/admin/agents/{agent_id}/policy", summary="Local compatibility policy update")
    def replace_policy(agent_id: Identifier, data: PolicyManifest, request: Request, operator: Owner):
        return core_for(request).set_policy(agent_id, data, operator)

    @app.post("/admin/agents/{agent_id}/policy/{operation}", response_model=PolicyFilePreviewResult,
              response_model_exclude_unset=True)
    def policy_file_preview(agent_id: Identifier, operation: Literal["validate", "diff", "dry-run"],
                            data: PolicyFilePreview, request: Request, operator: PreviewReader):
        """Preview a versioned YAML or JSON file from a read-only snapshot."""
        return preview_policy(core_for(request), operator, agent_id, operation, data)

    @app.get("/admin/agents/{agent_id}/policies")
    def policies(agent_id: str, request: Request, operator: Reader):
        return policy_history(core_for(request), operator, agent_id)

    @app.put("/admin/agents/{agent_id}/shadow", response_model=ShadowCandidateView)
    def choose_shadow_candidate(agent_id: Identifier, data: ShadowCandidateRequest, request: Request, operator: Owner):
        return select_candidate(core_for(request), operator, agent_id, data)

    @app.delete("/admin/agents/{agent_id}/shadow/{change_id}", status_code=204)
    def stop_shadow_candidate(agent_id: Identifier, change_id: Identifier, request: Request, operator: Owner):
        stop_candidate(core_for(request), operator, agent_id, change_id)
        return Response(status_code=204)

    @app.get("/admin/shadow/report", response_model=ShadowReport,
             responses={200: {"content": {"text/csv": {"schema": {"type": "string"}}}}})
    def shadow_report(request: Request, operator: Reader, group_by: ShadowGroup = "policy",
                      agent_id: Identifier | None = None,
                      before: int | None = Query(default=None, ge=1, le=9_223_372_036_854_775_807),
                      limit: int = Query(default=1000, ge=1, le=5000), format: Literal["json", "csv"] = "json"):
        """Aggregate a bounded window of candidate evidence for operators."""
        report = build_shadow_report(core_for(request), operator, group_by=group_by,
                                     agent_id=agent_id, before=before, limit=limit)
        if format == "csv":
            return Response(shadow_report_csv(report), media_type="text/csv",
                            headers={"Content-Disposition": 'attachment; filename="soc-shadow-report.csv"'})
        return report

    @app.post("/admin/agents/{agent_id}/policy-drafts", status_code=201)
    def policy_draft(agent_id: str, data: PolicyDraftRequest, request: Request, operator: Owner):
        return create_draft(core_for(request), operator, agent_id, data)

    @app.post("/admin/agents/{agent_id}/policy-drafts/file", status_code=201)
    def policy_file_draft(agent_id: Identifier, data: PolicyFileDraft, request: Request, operator: Owner):
        """Stage a versioned YAML or JSON policy file for independent review."""
        draft = PolicyDraftRequest(expected_version=data.expected_version, policy=load_policy_file(data))
        return create_draft(core_for(request), operator, agent_id, draft)

    @app.post("/admin/agents/{agent_id}/policy-rollbacks", status_code=201)
    def rollback_draft(agent_id: str, data: PolicyRollbackRequest, request: Request, operator: Owner):
        return create_draft(core_for(request), operator, agent_id, data, rollback=True)

    @app.post("/admin/policy-changes/{change_id}/review")
    def review_policy_change(change_id: str, data: PolicyReviewRequest, request: Request, operator: Reviewer):
        return review_draft(core_for(request), operator, change_id, data)

    @app.post("/admin/policy-changes/{change_id}/activate")
    @app.post("/admin/policy-changes/{change_id}/publish", summary="Publish a reviewed immutable policy")
    def activate_policy_change(change_id: str, data: PolicyActivateRequest, request: Request, operator: Owner):
        return activate_draft(core_for(request), operator, change_id, data)

    @app.get("/admin/mcp/registry", summary="Inspect active MCP pins, quarantine, and proposals")
    def mcp_registry(request: Request, operator: Reader):
        return mcp_registry_view(core_for(request), operator)

    @app.post("/admin/mcp/pin-changes", status_code=201, summary="Propose a versioned MCP descriptor pin")
    def mcp_propose(data: MCPPinProposal, request: Request, operator: Owner):
        return propose_mcp_pin(core_for(request), operator, data)

    @app.get("/admin/mcp/pin-changes/{change_id}", summary="Inspect the exact candidate for MCP pin review")
    def mcp_candidate(change_id: Identifier, request: Request, operator: Reader):
        return mcp_change_details(core_for(request), operator, change_id)

    @app.post("/admin/mcp/pin-changes/{change_id}/review", summary="Review an MCP pin independently")
    def mcp_review(change_id: Identifier, data: PolicyReviewRequest, request: Request, operator: Reviewer):
        return review_mcp_pin(core_for(request), operator, change_id, data)

    @app.post("/admin/mcp/pin-changes/{change_id}/publish", summary="Publish a reviewed MCP pin or quarantine release")
    def mcp_publish(change_id: Identifier, data: MCPPublishRequest, request: Request, operator: Owner):
        return publish_mcp_pin(core_for(request), operator, change_id, data)

    @app.post("/admin/agents/{agent_id}/response-policy")
    def response_policy(agent_id: str, data: ResponsePolicyRequest, request: Request, operator: Owner):
        return set_response_policy(core_for(request), operator, agent_id, data)

    @app.post("/admin/sessions", status_code=201, summary="Issue an agent lease with optional verified end-user delegation")
    def make_session(data: SessionCreate, request: Request, response: Response, operator: SessionIssuer):
        session = core_for(request).create_session(data, operator)
        if session.get("reused"):
            response.status_code = 200
        if "memory_lease_token" in session:
            response.headers["Cache-Control"] = "no-store"
        return session

    @app.get("/admin/sessions")
    def list_sessions(request: Request, operator: SessionReader, agent_id: Identifier | None = None,
                      session_id: Identifier | None = None):
        scoped = operator.role == "session_issuer"
        with core_for(request).db.read_store() as c:
            c.begin_snapshot()
            require_capability(c, operator, "read_sessions" if scoped else "read")
            if agent_id is not None:
                require_session_scope(c, operator, agent_id)
            filters = (agent_id, session_id)
            if scoped:
                rows = c.run(Statement.ISSUER_SESSION_LIST, (*filters, operator.operator_id)).fetchall()
            else:
                rows = c.run(Statement.SESSION_LIST, filters).fetchall()
            captured = now()
            return [{**{key: row[key] for key in row.keys() if key not in {"conversation_digest", "taint_mask"}},
                     "status": session_status(row, captured),
                     **({} if scoped else {"taint": labels(session_mask(row))})} for row in rows]

    @app.post("/admin/sessions/{session_id}/state")
    def session_state(session_id: str, data: SessionStateRequest, request: Request, operator: Responder):
        return core_for(request).change_session(session_id, data.state, operator, data.justification)

    @app.get("/admin/circuit-breakers", summary="List active scoped circuit breakers")
    def circuit_breakers(request: Request, operator: Reader):
        return list_circuit_breakers(core_for(request), operator)

    @app.post("/admin/circuit-breakers/{breaker_id}/release", summary="Release a circuit breaker with an audited justification")
    def circuit_release(breaker_id: Identifier, data: CircuitBreakerReleaseRequest, request: Request,
                        operator: Responder):
        return release_circuit_breaker(core_for(request), operator, breaker_id, data.justification)

    @app.post("/admin/sessions/{session_id}/delegation/revoke", summary="Revoke a conversation's delegation")
    def revoke_delegation(session_id: Identifier, request: Request, operator: Responder):
        return core_for(request).revoke_session_delegation(session_id, operator)

    @app.get("/admin/approvals/pending")
    def pending_approvals(request: Request, operator: Reader):
        core = core_for(request)
        with core.db.read_store() as c:
            rows = c.run(Statement.PENDING_APPROVAL_QUEUE).fetchall()
            return [inspect_dlp(core, {**{k: row[k] for k in ("decision_id","request_id","agent_id","agent_name","session_id","kind","name","target","reason_code","policy_version","dlp_version","created_at","active_approval_id")},
                "action_fingerprint": row["fingerprint"], "arguments": json.loads(row["review_json"]),
                **({"delegated": True} if "delegation_binding" in row.keys() and row["delegation_binding"] is not None else {}),
                "taint": labels(row["taint_mask"])}).value or {} for row in rows]

    @app.post("/admin/decisions/{decision_id}/approve")
    def approve(decision_id: str, data: ApprovalRequest, request: Request, operator: Responder):
        return core_for(request).approve(decision_id, data.action_fingerprint, operator)

    @app.post("/admin/decisions/{decision_id}/reject")
    def reject(decision_id: str, data: ApprovalRequest, request: Request, operator: Responder):
        return core_for(request).reject(decision_id, data.action_fingerprint, operator)

    @app.get("/admin/events")
    def events(request: Request, operator: Reader, after: int = Query(default=0, ge=0),
               limit: int = Query(default=100, ge=1, le=500), latest: bool = True):
        core = core_for(request)
        with core.db.read_store() as c:
            return core.events.page(c, after=after, limit=limit, latest=latest)

    @app.get("/admin/events/{event_id}")
    def event_detail(event_id: str, request: Request, operator: Reader):
        core = core_for(request)
        with core.db.read_store() as c:
            row = c.run(Statement.EVENT_BY_ID, (event_id,)).fetchone()
            if not row:
                raise SocError("EVENT_NOT_FOUND", 404)
            return core.events.view(row)

    @app.get("/admin/export.ndjson")
    def export_ndjson(request: Request, operator: Reader, after: int = Query(default=0, ge=0), limit: int = Query(default=500, ge=1, le=5000)):
        core = core_for(request)
        with core.db.read_store() as c:
            data = export_events(core.events.page(c, after=after, limit=limit))
        return Response(data, media_type="application/x-ndjson", headers={"Content-Disposition":"attachment; filename=agent-soc-events.ndjson"})

    @app.get("/admin/export.csv", summary="Export redacted audit metadata as CSV",
             response_class=Response, responses={200: {"content": {"text/csv": {}}}})
    def export_csv(request: Request, operator: Reader, after: int = Query(default=0, ge=0), limit: int = Query(default=500, ge=1, le=5000)):
        core = core_for(request)
        with core.db.read_store() as c:
            data = export_events_csv(core.events.page(c, after=after, limit=limit))
        return Response(data, media_type="text/csv", headers={"Content-Disposition":"attachment; filename=agent-soc-events.csv"})

    def gateway_result(result):
        if isinstance(result, dict):
            decision = result.get("decision")
            reason = decision.get("reason_code") if isinstance(decision, dict) else result.get("reason_code")
        else:
            reason = result.reason_code
        return error_response(reason, 409) if reason == "SESSION_FROZEN" else result

    @app.post("/v1/decisions")
    def evaluate(data: ActionRequest, request: Request, principal: Agent):
        return gateway_result(request.app.state.tool_gateway.evaluate(principal, data))

    @app.get("/v1/context/{session_id}")
    def context(session_id: str, request: Request, principal: Agent):
        core = core_for(request)
        with core.db.read_store() as c:
            row = core._session(c, principal.agent_id, session_id)
            if not row or not core._principal_active(c, principal):
                raise SocError("SESSION_NOT_AVAILABLE", 403)
            core._session_inventory(c, row)
            return core._context(c, row)

    @app.get("/v1/tools")
    def discover_tools(session_id: Identifier, request: Request, principal: Agent):
        return request.app.state.tool_gateway.discover(principal, session_id)

    @app.post("/v1/tools/call")
    def call_tool(data: ToolCall, request: Request, principal: Agent):
        return gateway_result(request.app.state.tool_gateway.call(principal, data))

    MemoryLease = Annotated[str | None, Header(alias="X-SOC-Memory-Lease", max_length=80)]

    @app.post("/v1/memory/read")
    def memory_read(data: MemoryReadRequest, request: Request, principal: Agent, memory_lease: MemoryLease = None):
        return gateway_result(request.app.state.memory_gateway.access(principal, data, memory_lease=memory_lease))

    @app.post("/v1/memory/write")
    def memory_write(data: MemoryWriteRequest, request: Request, principal: Agent, memory_lease: MemoryLease = None):
        return gateway_result(request.app.state.memory_gateway.access(principal, data, operation="write", memory_lease=memory_lease))

    @app.post("/v1/memory/delete")
    def memory_delete(data: MemoryDeleteRequest, request: Request, principal: Agent, memory_lease: MemoryLease = None):
        return gateway_result(request.app.state.memory_gateway.access(principal, data, operation="delete", memory_lease=memory_lease))

    @app.post("/v1/runtime/observe")
    def runtime_observe(data: RuntimeObservation, request: Request, principal: Agent):
        return core_for(request).observe(principal, data)

    @app.post("/v1/runtime/ingest", response_model=ProvenanceReceipt,
              summary="Record provenance for data supplied through an active agent lease")
    def runtime_ingest(data: RuntimeIngest, request: Request, principal: Agent):
        """Inspect actual content and record server-derived labels without storing or returning the content."""
        return core_for(request).ingest(principal, data)

    @app.post("/v1/chat/completions")
    def chat_completion(data: ChatRequest, request: Request, principal: Agent,
                        session_id: Annotated[Identifier, Header(alias="X-SOC-Session")],
                        request_id: Annotated[Identifier, Header(alias="X-SOC-Request-ID")]):
        result, decision_id = request.app.state.llm_gateway.complete(principal, session_id, request_id, data)
        return JSONResponse(result, headers={"X-SOC-Decision-ID": decision_id})

    @app.get("/admin/demo/catalogue")
    def demo_catalogue(request: Request, operator: Reader):
        core = core_for(request)
        with core.db.read_store() as c:
            return {"items": [inspect_dlp(core, dict(row)).value or {} for row in c.run(Statement.CATALOG_ITEMS)],
                    "executions": [dict(row) for row in c.run(Statement.TOOL_RUN_COUNTS)]}

    @app.get("/admin/incidents")
    def incidents(request: Request, operator: Reader):
        return request.app.state.detector.incidents()

    @app.get("/admin/incidents/{incident_id}")
    def incident(incident_id: str, request: Request, operator: Reader):
        return request.app.state.detector.detail(incident_id)

    @app.post("/admin/incidents/{incident_id}/status")
    def incident_status(incident_id: str, data: IncidentStatusRequest, request: Request, operator: Triage):
        return request.app.state.detector.set_status(incident_id, data.status, operator)

    @app.get("/admin/decisions")
    def decisions(request: Request, operator: Reader, limit: int = Query(default=200, ge=1, le=500)):
        return list_decisions(core_for(request), limit)

    @app.get("/admin/decisions/{decision_id}/timeline")
    def decision_timeline(decision_id: str, request: Request, operator: Reader):
        return timeline(core_for(request), decision_id)

    @app.post("/admin/incidents/{incident_id}/summary")
    def analyst_summary(incident_id: str, data: AnalystRequest, request: Request, operator: Analyst):
        return summarize(core_for(request), request.app.state.detector, incident_id, operator, external=data.external)

    @app.get("/admin/stream")
    async def event_stream(request: Request, operator: Reader, after: int = Query(default=0, ge=0), once: bool = False):
        core = core_for(request)
        async def stream():
            cursor, deadline = after, time.monotonic()+25
            while time.monotonic() < deadline and not await request.is_disconnected():
                def page():
                    with core.db.read_store() as c:
                        c.begin_snapshot()
                        if not operator_active(c, operator):
                            raise SocError("AUTH_REQUIRED", 401)
                        return core.events.page(c, after=cursor, limit=100)
                try:
                    rows = await asyncio.to_thread(page)
                except SocError:
                    yield "event: health\ndata: {\"status\":\"authorization_expired\"}\n\n"
                    break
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
