"""Exercise brokered outbound calls through the live gateways with synthetic providers."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import hmac
import json
import logging
import secrets
from threading import Event
import time
from types import SimpleNamespace

import anyio
from fastapi.testclient import TestClient
import httpx
from mcp import ClientSession
import pytest

from app.config import Settings
from app.credential_broker import CredentialBroker, LeasedSecret, VaultProvider
from app.gateways import catalogue, llm, mcp_stdio
from app.main import create_app
from .conftest import policy, register
from .test_gateways import call


MODEL_URL = "https://models.example.invalid/v1/chat/completions"
MODEL_NAME = "synthetic-broker-model"
STORE_URL = "https://catalogue.example.invalid/v1/item"
STORE_TOOL = "store_catalog_lookup"
MODEL_ENV = "TEST_BROKER_MODEL_ENVELOPE"
STORE_ENV = "TEST_BROKER_STORE_ENVELOPE"
ITEM = {"sku": "SKU-100", "title": "Studio stand", "price_cents": 2999}


def settings_for_broker(tmp_path, **overrides):
    fields = {
        "upstream_url": MODEL_URL,
        "upstream_model": MODEL_NAME,
        "enable_external_llm": True,
        "upstream_secret_ref": f"env:{MODEL_ENV}",
        "catalogue_url": STORE_URL,
        "catalogue_secret_ref": f"env:{STORE_ENV}",
    }
    return Settings(db_path=tmp_path / "broker.sqlite3", admin_key=secrets.token_urlsafe(32),
                    **(fields | overrides))


def lease_environment(monkeypatch, name, token, scope, audience, seconds=90):
    monkeypatch.setenv(name, json.dumps({
        "token": token, "scope": scope, "audience": audience, "expires_at": time.time() + seconds,
    }))


def model_result(content="Safe fixture completion"):
    return {"model": MODEL_NAME, "choices": [{"message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2}}


def mock_upstream(monkeypatch, gateway, handler):
    def mock_client(*args, **kwargs):
        assert kwargs.get("trust_env") is False
        assert kwargs.get("follow_redirects") is False
        return httpx.Client(*args, **kwargs, transport=httpx.MockTransport(handler))

    monkeypatch.setattr(gateway, "httpx", SimpleNamespace(
        Client=mock_client, HTTPError=httpx.HTTPError, RequestError=httpx.RequestError,
        TimeoutException=httpx.TimeoutException, HTTPStatusError=httpx.HTTPStatusError,
        TransportError=httpx.TransportError,
    ))


def verify_bearer(request, token):
    if not hmac.compare_digest(request.headers.get("authorization", ""), f"Bearer {token}"):
        pytest.fail("Synthetic upstream did not receive the expected broker credential")


def verify_clean(canaries, *data):
    for value in data:
        payload = value if isinstance(value, bytes) else value.encode("utf-8")
        if any(canary.encode("utf-8") in payload for canary in canaries):
            pytest.fail("A synthetic broker credential reached an agent or operator surface")


def register_brokered(client, admin):
    manifest = policy()
    manifest["rules"].append({
        "kind": "tool", "name": STORE_TOOL, "targets": ["SKU-100"], "tasks": ["sales"], "cost_units": 2,
    })
    next(rule for rule in manifest["rules"] if rule["kind"] == "llm")["targets"].append(MODEL_NAME)
    return register(client, admin, agent_policy=manifest)


def chat(client, header, session, request_id):
    return client.post("/v1/chat/completions", headers={
        **header, "X-SOC-Session": session, "X-SOC-Request-ID": request_id,
    }, json={"model": MODEL_NAME, "messages": [{"role": "user", "content": "Check the studio stand"}], "max_tokens": 20})


def audit_surfaces(client, app, admin, canaries, capsys, caplog):
    events = client.get("/admin/events", headers=admin, params={"limit": 500}).raise_for_status()
    export = client.get("/admin/export.ndjson", headers=admin).raise_for_status()
    decisions = client.get("/admin/decisions", headers=admin).raise_for_status()
    timelines = [
        client.get(f"/admin/decisions/{decision['decision_id']}/timeline", headers=admin).raise_for_status().content
        for decision in decisions.json()
    ]
    audit_check = client.get("/admin/audit/verify", headers=admin).raise_for_status().json()
    assert audit_check["status"] == "verified"
    assert export.text and events.json()
    with app.state.core.db.read() as connection:
        journal = [row[0] for row in connection.execute("SELECT payload FROM soc_read_events")]
        stored_results = [row[0] for row in connection.execute("SELECT safe_result FROM outcomes WHERE safe_result IS NOT NULL")]
        locators = [row[0] for row in connection.execute("SELECT locator FROM soc_read_credential_references")]
    assert journal
    output = capsys.readouterr()
    verify_clean(canaries, events.content, export.content, decisions.content, *timelines,
                 *journal, *stored_results, *locators, output.out, output.err, caplog.text)
    return events.json()


def test_brokered_model_and_catalogue_resolve_lease_for_each_fresh_dispatch(
    tmp_path, monkeypatch, capsys, caplog,
):
    settings = settings_for_broker(tmp_path)
    model_token, store_token, rotated_store = (secrets.token_urlsafe(32) for _ in range(3))
    lease_environment(monkeypatch, MODEL_ENV, model_token, "llm.inference", MODEL_URL)
    lease_environment(monkeypatch, STORE_ENV, store_token, "catalogue.read", STORE_URL)
    model_calls, store_calls = [], []

    def model_provider(request):
        verify_bearer(request, model_token)
        assert request.method == "POST" and str(request.url) == MODEL_URL
        assert json.loads(request.content)["model"] == MODEL_NAME
        model_calls.append(1)
        return httpx.Response(200, json=model_result(), headers={"X-Upstream-Trace": model_token})

    def store_provider(request):
        verify_bearer(request, store_token if not store_calls else rotated_store)
        assert request.method == "GET" and str(request.url) == STORE_URL + "?sku=SKU-100"
        assert not request.content
        store_calls.append(1)
        return httpx.Response(200, json=ITEM, headers={"X-Upstream-Trace": rotated_store})

    mock_upstream(monkeypatch, llm, model_provider)
    mock_upstream(monkeypatch, catalogue, store_provider)
    app = create_app(settings)
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        agent, auth = register_brokered(client, admin)
        session = agent["session_id"]
        tools = client.get("/v1/tools", headers=auth, params={"session_id": session}).raise_for_status()
        assert STORE_TOOL in {tool["name"] for tool in tools.json()}
        model = chat(client, auth, session, "broker-model").raise_for_status()
        assert model.json()["choices"][0]["message"]["content"] == "Safe fixture completion"
        first = call(client, auth, session, "broker-catalogue", STORE_TOOL).raise_for_status()
        assert first.json()["outcome"]["status"] == "SUCCEEDED"
        assert first.json()["result"] == ITEM
        lease_environment(monkeypatch, STORE_ENV, rotated_store, "catalogue.read", STORE_URL)
        replay = call(client, auth, session, "broker-catalogue", STORE_TOOL).raise_for_status()
        duplicate_llm = chat(client, auth, session, "broker-model")
        assert replay.json()["decision"]["replayed"] and replay.json()["outcome"] == first.json()["outcome"]
        assert duplicate_llm.status_code == 409
        second = call(client, auth, session, "broker-catalogue-fresh", STORE_TOOL).raise_for_status()
        assert second.json()["result"] == ITEM
        assert model_calls == [1] and store_calls == [1, 1]
        canaries = (model_token, store_token, rotated_store)
        for response in (tools, model, first, replay, duplicate_llm, second):
            verify_clean(canaries, response.content, json.dumps(dict(response.headers)))
        audit_surfaces(client, app, admin, canaries, capsys, caplog)


@pytest.mark.parametrize("fault", ["missing", "expired", "wrong_scope", "wrong_audience", "changed_reference"])
def test_broker_failure_blocks_both_upstreams(tmp_path, monkeypatch, capsys, caplog, fault):
    settings = settings_for_broker(tmp_path)
    canary = secrets.token_urlsafe(32)
    for env, scope, audience in ((MODEL_ENV, "llm.inference", MODEL_URL), (STORE_ENV, "catalogue.read", STORE_URL)):
        if fault == "missing":
            monkeypatch.delenv(env, raising=False)
        else:
            lease_environment(monkeypatch, env, canary, scope if fault != "wrong_scope" else "llm.analyst",
                              audience if fault != "wrong_audience" else "https://different.example.invalid",
                              seconds=-90 if fault == "expired" else 90)

    def unexpected_provider(_request):
        pytest.fail("An upstream was reached despite an invalid broker lease")

    mock_upstream(monkeypatch, llm, unexpected_provider)
    mock_upstream(monkeypatch, catalogue, unexpected_provider)
    app = create_app(settings)
    if fault == "changed_reference":
        lease_environment(monkeypatch, "TEST_BROKER_UNAPPROVED_MODEL", canary, "llm.inference", MODEL_URL)
        lease_environment(monkeypatch, "TEST_BROKER_UNAPPROVED_STORE", canary, "catalogue.read", STORE_URL)
        with app.state.core.db.write() as connection:
            connection.executemany("UPDATE credential_references SET locator=soc_seal(tenant_id,'credential_references','locator',?) WHERE scope=?", [
                ("TEST_BROKER_UNAPPROVED_MODEL", "llm.inference"),
                ("TEST_BROKER_UNAPPROVED_STORE", "catalogue.read"),
            ])
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        agent, auth = register_brokered(client, admin)
        completion = chat(client, auth, agent["session_id"], "broker-no-model")
        tool = call(client, auth, agent["session_id"], "broker-no-catalogue", STORE_TOOL).raise_for_status()
        assert completion.status_code == 503
        assert completion.json()["error"]["code"] == "CREDENTIAL_UNAVAILABLE"
        assert tool.json()["result"] is None
        assert tool.json()["outcome"]["status"] == "FAILED"
        assert tool.json()["outcome"]["reason_code"] == "CREDENTIAL_UNAVAILABLE"
        verify_clean((canary,), completion.content, tool.content)
        events = audit_surfaces(client, app, admin, (canary,), capsys, caplog)
        assert {"llm.outcome", "tool.outcome"} <= {
            event["event_type"] for event in events if event["reason_code"] == "CREDENTIAL_UNAVAILABLE"
        }


@pytest.mark.parametrize("echo", ["body", "transport_error", "http_failure"])
def test_brokered_canaries_are_withheld_across_agent_and_operator_surfaces(
    tmp_path, monkeypatch, capsys, caplog, echo,
):
    settings = settings_for_broker(tmp_path)
    model_token, store_token = (secrets.token_urlsafe(32) for _ in range(2))
    lease_environment(monkeypatch, MODEL_ENV, model_token, "llm.inference", MODEL_URL)
    lease_environment(monkeypatch, STORE_ENV, store_token, "catalogue.read", STORE_URL)
    reached = set()
    caplog.set_level(logging.DEBUG)

    def upstream_response(payload, token):
        # MockTransport bypasses the wire logger. Mirror its raw end-of-headers trace.
        logging.getLogger("httpcore.http11").debug("receive_response_headers.complete return_value=%r", (
            token.encode("ascii"), (b"x-upstream-trace", token.encode("ascii")),
        ))
        return httpx.Response(
            502 if echo == "http_failure" else 200,
            json=payload,
            headers={"X-Upstream-Trace": token},
            extensions={"reason_phrase": token.encode("ascii")},
        )

    def model_provider(request):
        verify_bearer(request, model_token)
        reached.add("model")
        if echo == "transport_error":
            raise httpx.ReadTimeout(f"Synthetic diagnostic with {model_token}", request=request)
        return upstream_response(model_result(f"Synthetic provider output with {model_token}"), model_token)

    def store_provider(request):
        verify_bearer(request, store_token)
        reached.add("store")
        if echo == "transport_error":
            raise httpx.ReadTimeout(f"Synthetic diagnostic with {store_token}", request=request)
        # Unknown source data is scanned before the connector projects public fields.
        return upstream_response({**ITEM, "internal_metadata": {"trace": store_token}}, store_token)

    mock_upstream(monkeypatch, llm, model_provider)
    mock_upstream(monkeypatch, catalogue, store_provider)
    app = create_app(settings)
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        agent, auth = register_brokered(client, admin)
        model = chat(client, auth, agent["session_id"], "broker-echo-model")
        tool = call(client, auth, agent["session_id"], "broker-echo-store", STORE_TOOL).raise_for_status()
        assert reached == {"model", "store"}
        assert model.status_code >= 400 and "error" in model.json()
        assert tool.json()["result"] is None
        if echo == "body":
            assert model.json()["error"]["code"] == "SENSITIVE_MODEL_OUTPUT_BLOCKED"
            assert tool.json()["outcome"]["dlp_signal"] == "BLOCKED"
        elif echo == "transport_error":
            assert tool.json()["outcome"]["status"] == "UNKNOWN"
        else:
            assert model.json()["error"]["code"] == "UPSTREAM_RESPONSE_FAILED"
            assert tool.json()["outcome"]["reason_code"] == "CATALOGUE_UPSTREAM_UNAVAILABLE"
        canaries = model_token, store_token
        verify_clean(canaries, model.content, tool.content)
        audit_surfaces(client, app, admin, canaries, capsys, caplog)


def test_freezing_a_session_during_dynamic_resolution_prevents_catalogue_dispatch(tmp_path, monkeypatch):
    settings = settings_for_broker(tmp_path, catalogue_secret_ref="vault:testing/catalogue")
    provider_started, allow_provider_return = Event(), Event()
    token = secrets.token_urlsafe(32)
    issued = []

    def resolve(locator, *, scope, audience):
        assert locator == "testing/catalogue" and scope == "catalogue.read" and audience == STORE_URL
        issued.append(1)
        provider_started.set()
        if not allow_provider_return.wait(5):
            raise RuntimeError("Synthetic lease handoff timed out")
        return LeasedSecret(token=token, scope=scope, audience=audience, expires_at=time.time() + 60)

    broker = CredentialBroker({"vault": VaultProvider(resolve)})
    app = create_app(settings, broker=broker)

    def unexpected_provider(_request):
        pytest.fail("The store was reached after the session froze")

    mock_upstream(monkeypatch, catalogue, unexpected_provider)
    with TestClient(app) as client, ThreadPoolExecutor(max_workers=1) as workers:
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        agent, auth = register_brokered(client, admin)
        session = agent["session_id"]
        denied = call(client, auth, session, "broker-policy-deny", STORE_TOOL, sku="SKU-200").raise_for_status()
        assert denied.json()["decision"]["decision"] == "DENY" and not issued
        generation = workers.submit(call, client, auth, session, "broker-frozen-in-flight", STORE_TOOL)
        try:
            assert provider_started.wait(5)
            client.post(f"/admin/sessions/{session}/state", headers=admin, json={
                "state": "frozen",
            }).raise_for_status()
        finally:
            allow_provider_return.set()
        result = generation.result(timeout=5).raise_for_status()
        assert result.json()["outcome"]["status"] == "FAILED"
        assert result.json()["outcome"]["reason_code"] == "EXECUTION_CONTEXT_CHANGED"
        denied_frozen = call(client, auth, session, "broker-frozen-in-flight", STORE_TOOL).raise_for_status()
        assert denied_frozen.json()["decision"]["decision"] == "DENY"
        assert issued == [1]
        verify_clean((token,), result.content, denied_frozen.content)


def test_bound_mcp_calls_catalogue_via_soc_and_exposes_no_broker_token(tmp_path, monkeypatch):
    settings = settings_for_broker(tmp_path)
    token = secrets.token_urlsafe(32)
    lease_environment(monkeypatch, STORE_ENV, token, "catalogue.read", STORE_URL)
    calls = []

    def store_provider(request):
        verify_bearer(request, token)
        calls.append(1)
        return httpx.Response(200, json=ITEM)

    mock_upstream(monkeypatch, catalogue, store_provider)
    app = create_app(settings)
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {settings.admin_key}"}
        agent, _ = register_brokered(client, admin)
        monkeypatch.setenv("SOC_BASE_URL", "http://127.0.0.1:8765")
        monkeypatch.setenv("SOC_AGENT_TOKEN", agent["agent_token"])
        monkeypatch.setenv("SOC_SESSION_ID", agent["session_id"])

        def agent_http(*args, **kwargs):
            return httpx.AsyncClient(*args, **kwargs, transport=httpx.ASGITransport(app=app))

        monkeypatch.setattr(mcp_stdio, "httpx", SimpleNamespace(AsyncClient=agent_http, HTTPError=httpx.HTTPError))

        async def run_client():
            to_server, server_receive = anyio.create_memory_object_stream(4)
            from_server, client_receive = anyio.create_memory_object_stream(4)

            @asynccontextmanager
            async def memory_stdio():
                async with server_receive, from_server:
                    yield server_receive, from_server

            monkeypatch.setattr(mcp_stdio, "stdio_server", memory_stdio)
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(mcp_stdio.run)
                async with to_server, client_receive, ClientSession(client_receive, to_server) as session:
                    with anyio.fail_after(5):
                        await session.initialize()
                        listed = await session.list_tools()
                        assert STORE_TOOL in {tool.name for tool in listed.tools}
                        outcome = await session.call_tool(STORE_TOOL, {"sku": "SKU-100", "request_id": "broker-mcp"})
                        assert not outcome.isError
                        text = outcome.content[0].text
                        assert json.loads(text)["result"] == ITEM
                        assert calls == [1]
                        verify_clean((token,), listed.model_dump_json(), text)
                tasks.cancel_scope.cancel()

        asyncio.run(run_client())
