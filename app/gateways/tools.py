import time
from ..core import SecurityCore, Principal, SocError
from ..schemas import ActionRequest, ToolCall, ToolOutcome, Identifier
from ..security import canonical_json
from ..actions import STORE_CATALOG_LOOKUP, is_mcp_tool, mcp_route
from ..mcp_registry import MCPObservation, injection_signals, pin_for_tool, quarantine_tool
from ..credential_broker import BrokerUnavailable
from ..delegation import TOOL_SCOPES
from ..dlp import Inspection, action_for
from ..guardrails import inspect_dlp, inspect_for_core
from ..provenance import Source, evidence
from .catalogue import CatalogueError, lookup
from .mcp_upstream import MCPFailure, MCPUpstream
from pydantic import TypeAdapter, ValidationError
from ..storage.statements import Statement


class ToolGateway:
    def __init__(self, core: SecurityCore, *, mcp_transport=None):
        self.core = core
        self.mcp_upstream = MCPUpstream(core.settings, transport=mcp_transport)

    def close(self):
        self.mcp_upstream.close()

    def _probe_mcp(self, principal, action):
        route = mcp_route(action.name)
        if route is None or action.target != route[0]:
            return None, None
        _, tools = self.core.mcp_tools_for_lease(principal, action.session_id, action.name)
        if not tools:
            return None, None
        pin, _ = tools[0]
        try:
            connection = self.mcp_upstream.discover(pin)
        except MCPFailure as exc:
            return MCPObservation(pin, exc.code, quarantine=exc.quarantine), None
        return connection.verify(pin), connection

    def evaluate(self, principal, action):
        if action.kind == "tool" and is_mcp_tool(action.name):
            observation, _ = self._probe_mcp(principal, action)
            return self.core.authorize(principal, action, mcp_observation=observation).decision
        return self.core.authorize(principal, action).decision

    def discover(self, principal, session_id):
        local = self.core.tools(principal, session_id)
        if not self.core.settings.mcp_endpoints:
            return local
        session, tools = self.core.mcp_tools_for_lease(principal, session_id)
        if not tools:
            return local
        by_server = {}
        for pin, _ in tools:
            by_server.setdefault(pin.server_id, []).append(pin)
        verified, drift = {}, []
        deadline = time.monotonic() + min(5.0, self.core.settings.request_timeout)
        for pins in by_server.values():
            if time.monotonic() >= deadline:
                break
            try:
                upstream = self.mcp_upstream.discover(pins[0], deadline=deadline)
                observations = [upstream.verify(pin) for pin in pins]
            except MCPFailure as exc:
                observations = [MCPObservation(pin, exc.code, quarantine=exc.quarantine) for pin in pins]
            verified.update((item.pin.alias, item) for item in observations if item.reason is None)
            drift.extend(item for item in observations if item.quarantine)
        if drift:
            with self.core.db.write_store() as c:
                for item in drift:
                    try:
                        pin = pin_for_tool(c, item.pin.alias)
                    except SocError:
                        continue
                    if pin is not None:
                        quarantine_tool(self.core, c, pin, item, session)
        if verified:
            _, current = self.core.mcp_tools_for_lease(principal, session_id)
            local.extend(pin.definition(requires_approval=approval) for pin, approval in current
                         if pin.alias in verified and verified[pin.alias].matches(pin)
                         and not inspect_for_core(self.core, pin.descriptor.model_dump(mode="json")))
        return local

    def call(self, principal: Principal, data: ToolCall):
        if is_mcp_tool(data.name):
            route = mcp_route(data.name)
            action = ActionRequest(session_id=data.session_id, request_id=data.request_id, kind="tool",
                name=data.name, target=route[0] if route is not None else "invalid", arguments=data.arguments)
            return self._call_mcp(principal, action)
        try:
            target = TypeAdapter(Identifier).validate_python(data.arguments.get("sku"))
        except ValidationError:
            target = "invalid"
        action = ActionRequest(session_id=data.session_id, request_id=data.request_id,
                               kind="tool", name=data.name, target=target, arguments=data.arguments)
        authorized = self.core.authorize(principal, action, claim=True)
        decision = authorized.decision
        response = {"decision": decision.model_dump(mode="json"), "outcome": None, "result": None}
        if not authorized.dispatch:
            if decision.decision == "ALLOW" and decision.decision_id:
                response["outcome"], response["result"] = self.core.read_outcome(principal, decision.decision_id)
            return response
        action, dlp_policy, delegation = authorized.action, authorized.dlp_policy, authorized.delegation
        if action.name == STORE_CATALOG_LOOKUP:
            return self._call_catalogue(principal, action, dlp_policy, decision.decision_id, response,
                                        delegation=delegation)
        execution_scope = {"delegation": delegation} if delegation is not None else {}
        private = (delegation.subject,) if delegation is not None else ()
        start = time.monotonic()
        try:
            with self.core.db.write_store() as c:
                row, active, session = self.core._claimed_row(c, principal, decision.decision_id)
                result = None
                if not active:
                    status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
                else:
                    result = self._perform(c, row, action.arguments, **execution_scope)
                    status, reason = ("SUCCEEDED", "TOOL_COMPLETED") if result is not None else ("FAILED", "ITEM_NOT_FOUND")
                guard = inspect_dlp(self.core, result, extra_secrets=private) if result is not None else None
                result, reason, release, signal = self._protect_result(c, row, result, guard, dlp_policy, reason,
                    blocked_reason="SENSITIVE_TOOL_OUTPUT_BLOCKED")
                outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status,
                    reason_code=reason, duration_ms=int((time.monotonic()-start)*1000),
                    output_bytes=len(canonical_json(result).encode("utf-8")) if result is not None else 0,
                    dlp_signal=signal, release_status=release)
                record = evidence(Source.LOCAL_TOOL, sensitive=bool(guard.counts), entered=release == "permitted") if guard is not None else None
                payload = self.core.finish(c, row, outcome, safe_result=result, record=record, session=session)
            response.update(outcome=payload, result=result)
            response["decision"]["state"] = {"SUCCEEDED":"succeeded", "FAILED":"failed", "UNKNOWN":"unknown"}[status]
            return response
        except TimeoutError:
            # A timeout is not evidence of a successful or failed external action.
            # The local synthetic transaction was rolled back; no automatic redispatch occurs.
            with self.core.db.write_store() as c:
                row, _, session = self.core._claimed_row(c, principal, decision.decision_id)
                outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status="UNKNOWN",
                    reason_code="TOOL_TIMEOUT", duration_ms=int((time.monotonic()-start)*1000))
                response["outcome"] = self.core.finish(c, row, outcome, session=session)
            response["decision"]["state"] = "unknown"
            return response

    def _call_mcp(self, principal, action):
        observation, connection = self._probe_mcp(principal, action)
        authorized = self.core.authorize(principal, action, claim=True, mcp_observation=observation)
        decision = authorized.decision
        response = {"decision": decision.model_dump(mode="json"), "outcome": None, "result": None}
        if not authorized.dispatch:
            if decision.decision == "ALLOW" and decision.decision_id:
                response["outcome"], response["result"] = self.core.read_outcome(principal, decision.decision_id, mcp=True)
            return response

        start = time.monotonic()
        result = guard = None
        signals = []
        status, reason = "FAILED", "MCP_EXECUTION_CONTEXT_CHANGED"
        if connection is not None and self.core.claim_active(principal, decision.decision_id):
            try:
                result, is_error = connection.invoke(authorized.action.arguments)
                status, reason = ("FAILED", "MCP_TOOL_ERROR") if is_error else ("SUCCEEDED", "MCP_TOOL_COMPLETED")
                signals = injection_signals(result)
                guard = inspect_dlp(self.core, result)
            except MCPFailure as exc:
                status = "UNKNOWN"
                reason = "MCP_OUTPUT_TOO_LARGE" if exc.code == "MCP_RESPONSE_TOO_LARGE" else exc.code

        with self.core.db.write_store() as c:
            row, active, session = self.core._claimed_row(c, principal, decision.decision_id)
            result, reason, release, signal = self._protect_result(
                c, row, result, guard, authorized.dlp_policy, reason, blocked_reason="SENSITIVE_TOOL_OUTPUT_BLOCKED",
            )
            if release == "permitted" and not active:
                result, reason, release = None, "MCP_RESULT_CONTEXT_CHANGED", "withheld"
            if result is None and reason in {"MCP_OUTPUT_TOO_LARGE", "MCP_INVALID_OUTPUT", "MCP_INVALID_RESPONSE"}:
                release = "withheld"
            if signals:
                self.core.events.append(c, event_type="mcp.output_signal", source="mcp_registry", actor_type="service",
                    agent_id=row["agent_id"], session_id=row["session_id"], task_id=row["task_id"],
                    decision_id=row["decision_id"], policy_version=row["policy_version"],
                    details={"tool": row["name"], **decision.mcp.model_dump(), "signals": signals})
            record = None if guard is None else evidence(
                Source.EXTERNAL_TOOL, sensitive=bool(guard.counts), entered=release == "permitted",
            )
            outcome = ToolOutcome(decision_id=row["decision_id"], request_id=row["request_id"], status=status,
                reason_code=reason, duration_ms=int((time.monotonic() - start) * 1000),
                output_bytes=len(canonical_json(result).encode("utf-8")) if result is not None else 0,
                dlp_signal=signal, release_status=release)
            response["outcome"] = self.core.finish(c, row, outcome, safe_result=result, record=record, session=session)
        response["decision"]["state"] = {"SUCCEEDED": "succeeded", "FAILED": "failed", "UNKNOWN": "unknown"}[status]
        response["result"] = result
        return response

    def _call_catalogue(self, principal, action, dlp_policy, decision_id, response, *, delegation=None):
        # Resolve the credential only for a committed, still-active claim.
        start = time.monotonic()
        scope = "catalogue.read"
        url = self.core.settings.catalogue_url
        with self.core.db.read_store() as c:
            c.begin_snapshot()
            _, active, _ = self.core._claimed_row(c, principal, decision_id)
            reference = self.core.credential_reference(c, scope) if active else None

        result = None
        input_guard, output_guard = None, None
        status, reason = "FAILED", "EXECUTION_CONTEXT_CHANGED"
        if active:
            try:
                execution_scope = {"delegation": delegation} if delegation is not None else {}
                credential = self.core.broker.resolve(reference, scope=scope, audience=url, **execution_scope)
                if self.core.claim_active(principal, decision_id):
                    sku = action.arguments["sku"]
                    if credential.secret in sku:
                        input_guard = inspect_dlp(self.core, sku, extra_secrets=(credential.secret,))
                        reason = "CATALOGUE_INPUT_BLOCKED"
                    else:
                        result = lookup(url, sku, credential, timeout=self.core.settings.request_timeout)
                        if result is None:
                            reason = "CATALOGUE_NOT_FOUND"
                        else:
                            private = (delegation.subject,) if delegation is not None else ()
                            output_guard = inspect_dlp(self.core, result, extra_secrets=(credential.secret, *private))
                            status, reason = "SUCCEEDED", "CATALOGUE_LOOKUP_COMPLETED"
            except BrokerUnavailable:
                reason = "CREDENTIAL_UNAVAILABLE"
            except CatalogueError as exc:
                status, reason = exc.status, exc.code
                if exc.blocked:
                    output_guard = Inspection(value=None, counts={"configured_credential": 1})

        with self.core.db.write_store() as c:
            row, still_active, session = self.core._claimed_row(c, principal, decision_id)
            record = None
            result, reason, release, signal = self._protect_result(c, row, result, output_guard, dlp_policy, reason,
                blocked_reason="CATALOGUE_OUTPUT_BLOCKED")
            if input_guard is not None:
                signal = "BLOCKED"
                self.core.record_dlp(c, row, input_guard, "block", direction="input", reason=reason)
                record = evidence(Source.TOOL_INPUT, sensitive=True)
            if release == "permitted" and not still_active:
                result = None
                reason, release = "CATALOGUE_RESULT_CONTEXT_CHANGED", "withheld"
            if output_guard is not None:
                record = evidence(Source.EXTERNAL_TOOL, sensitive=bool(output_guard.counts), entered=release == "permitted")
            outcome = ToolOutcome(decision_id=decision_id, request_id=row["request_id"], status=status, reason_code=reason,
                duration_ms=int((time.monotonic()-start)*1000),
                output_bytes=len(canonical_json(result).encode("utf-8")) if result is not None else 0,
                dlp_signal=signal, release_status=release)
            payload = self.core.finish(c, row, outcome, safe_result=result, record=record, session=session)
        response.update(outcome=payload, result=result)
        response["decision"]["state"] = {"SUCCEEDED":"succeeded", "FAILED":"failed", "UNKNOWN":"unknown"}[status]
        return response

    def _protect_result(self, c, row, result, inspection, policy, reason, *, blocked_reason):
        if inspection is None:
            return result, reason, "not_applicable", "NOT_INSPECTED"
        verdict = action_for(inspection, policy.actions)
        if verdict in {"block", "require_approval"}:
            self.core.record_dlp(c, row, inspection, verdict, direction="output", reason=blocked_reason)
            return None, blocked_reason, "withheld", "BLOCKED"
        if verdict == "mask":
            self.core.record_dlp(c, row, inspection, verdict, direction="output", reason=reason)
            return inspection.value, reason, "permitted", "REDACTED"
        return result, reason, "permitted", "NONE_OBSERVED"

    @staticmethod
    def _perform(c, row, args, *, delegation=None):
        if delegation is not None and not delegation.permits(row["name"], TOOL_SCOPES.get(row["name"]), args["sku"]):
            raise SocError("DELEGATED_SCOPE_DENIED", 403)
        item = c.run(Statement.CATALOG_ITEM, (args["sku"],)).fetchone()
        if item is None:
            return None
        if row["name"] == "discount_apply":
            c.run(Statement.SET_CATALOG_DISCOUNT, (args["percentage"], args["sku"]))
        elif row["name"] != "catalog_lookup":
            raise SocError("TOOL_NOT_REGISTERED", 403)
        c.run(Statement.INSERT_TOOL_RUN,
                  (row["decision_id"], row["name"], time.time()))
        item = c.run(Statement.CATALOG_ITEM, (args["sku"],)).fetchone()
        return {"sku": item["sku"], "title": item["title"], "price_cents": item["price_cents"],
                "discount_percentage": item["discount_percentage"], "synthetic": True}
