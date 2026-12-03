"""Operator report parity, bounded coverage and tenant-scoped reads."""

import csv
import io

import pytest

from .conftest import fixture_tenant_key, action, policy, register
from .test_session_issuance import issuer


REPORT = "/admin/shadow/report"


def _select_candidate(client, admin, agent_id, manifest):
    change = client.post(f"/admin/agents/{agent_id}/policy-drafts", headers=admin, json={
        "expected_version": 1, "policy": manifest,
    }).raise_for_status().json()
    client.put(f"/admin/agents/{agent_id}/shadow", headers=admin, json={
        "change_id": change["change_id"], "candidate_digest": change["candidate_digest"],
    }).raise_for_status()
    return change["change_id"]


def test_shadow_report_groups_recorded_evaluations_and_exports_the_same_rows(environment):
    client, admin, _ = environment
    first, first_auth = register(client, admin)
    second, second_auth = register(client, admin)
    first_candidate = _select_candidate(client, admin, first["agent_id"], policy(lookup_targets=["SKU-200"]))
    review_candidate = policy()
    review_candidate["rules"][0]["require_approval"] = True
    second_candidate = _select_candidate(client, admin, second["agent_id"], review_candidate)

    first_action = action(first["session_id"], "fixture-private-request-id")
    live = client.post("/v1/decisions", headers=first_auth, json=first_action).raise_for_status().json()
    assert live["decision"] == "ALLOW"
    replay = client.post("/v1/decisions", headers=first_auth, json=first_action).raise_for_status().json()
    assert replay["replayed"]
    blocked = client.post("/v1/decisions", headers=first_auth, json=action(
        first["session_id"], "fixture-effective-deny", sku="SKU-200",
    )).raise_for_status().json()
    assert blocked["decision"] == "DENY"
    live = client.post("/v1/decisions", headers=second_auth, json=action(
        second["session_id"], "fixture-would-ask",
    )).raise_for_status().json()
    assert live["decision"] == "ALLOW"

    response = client.get(REPORT, headers=admin).raise_for_status()
    report = response.json()
    assert report["group_by"] == "policy" and report["agent_id"] is None
    assert report["window"]["scanned"] == 3 and report["window"]["skipped"] == 0
    assert report["window"]["has_more"] is False
    by_candidate = {row["candidate_version"]: row for row in report["rows"]}
    first_row = by_candidate[first_candidate]
    assert (first_row["agent_id"], first_row["effective_version"]) == (first["agent_id"], 1)
    assert (first_row["effective_allow"], first_row["effective_deny"]) == (1, 1)
    assert (first_row["would_allow"], first_row["would_deny"], first_row["differences"]) == (1, 1, 2)
    review_row = by_candidate[second_candidate]
    assert review_row["agent_id"] == second["agent_id"]
    assert (review_row["effective_allow"], review_row["would_require_approval"], review_row["differences"]) == (1, 1, 1)
    assert "fixture-private-request-id" not in response.text and "SKU-100" not in response.text

    tool, = client.get(REPORT, headers=admin, params={"group_by": "tool"}).raise_for_status().json()["rows"]
    assert (tool["kind"], tool["action"], tool["evaluations"], tool["differences"]) == ("tool", "catalog_lookup", 3, 3)
    assert tool["agent_id"] is None and tool["candidate_version"] is None
    by_agent = client.get(REPORT, headers=admin, params={"group_by": "agent", "agent_id": first["agent_id"]})
    agent, = by_agent.raise_for_status().json()["rows"]
    assert (agent["agent_id"], agent["evaluations"], agent["differences"]) == (first["agent_id"], 2, 2)
    assert agent["action"] is None and agent["effective_version"] is None

    attachment = client.get(REPORT, headers=admin, params={"format": "csv"}).raise_for_status()
    assert attachment.headers["content-type"].startswith("text/csv")
    assert attachment.headers["content-disposition"].startswith("attachment;")
    assert list(csv.DictReader(io.StringIO(attachment.text))) == [
        {key: "" if value is None else str(value) for key, value in row.items()} for row in report["rows"]
    ]


def test_report_uses_a_bounded_cursor_and_does_not_read_another_tenants_evidence(environment):
    client, admin, core = environment
    agent, _ = register(client, admin)
    details = {
        "kind": "tool", "action": "catalog_lookup", "effective_version": 1,
        "effective_result": "ALLOW", "effective_reason_code": "POLICY_ALLOWED",
        "candidate_version": "fixture-change", "would_be_decision": "unavailable",
    }
    with core.db.write_store() as repository:
        first_event = core.events.append(repository, event_type="policy.shadow_evaluated",
                                         source="policy_shadow", actor_type="service",
                                         agent_id=agent["agent_id"], details=details)
        core.events.append(repository, event_type="policy.shadow_evaluated", source="policy_shadow",
                           actor_type="service", agent_id=agent["agent_id"],
                           details={**details, "action": "=fixture-invalid-label"})
    with core.db.write() as connection:
        fixture_tenant_key(connection, core.db.key_provider, "synthetic-other-tenant")
        connection.execute(
            """INSERT INTO events(tenant_id,seq,event_id,occurred_at,event_type,agent_id,payload)
               SELECT 'synthetic-other-tenant',seq+100,event_id,occurred_at,event_type,agent_id,
                      soc_seal('synthetic-other-tenant','events','payload',payload)
               FROM soc_read_events WHERE tenant_id='default' AND event_id=?""", (first_event,),
        )

    for filter_params in ({}, {"agent_id": agent["agent_id"]}):
        response = client.get(REPORT, headers=admin, params={"limit": 1, **filter_params}).raise_for_status()
        latest = response.json()
        assert latest["window"] == {
            "oldest_seq": latest["window"]["newest_seq"], "newest_seq": latest["window"]["newest_seq"],
            "has_more": True, "next_before": latest["window"]["oldest_seq"], "scanned": 1, "skipped": 1,
        }
        assert latest["rows"] == [] and "=fixture-invalid-label" not in response.text
        previous = client.get(REPORT, headers=admin, params={
            "limit": 1, "before": latest["window"]["next_before"], **filter_params,
        }).raise_for_status().json()
        assert previous["window"]["has_more"] is False and previous["window"]["next_before"] is None
        row, = previous["rows"]
        assert (row["evaluations"], row["unavailable"], row["effective_allow"], row["differences"]) == (1, 1, 1, 0)


@pytest.mark.parametrize("output_format", ["json", "csv"])
def test_shadow_report_uses_operator_read_capability(environment, output_format):
    client, admin, _ = environment
    agent, agent_auth = register(client, admin)
    _, issuer_auth = issuer(client, admin, agent["agent_id"])
    viewer = client.post("/admin/operators", headers=admin, json={
        "role": "viewer", "label": "report-viewer",
    }).raise_for_status().json()
    viewer_auth = {"Authorization": "Bearer " + viewer["operator_token"]}
    for auth, expected in [(agent_auth, 401), (issuer_auth, 403), (viewer_auth, 200)]:
        response = client.get(REPORT, headers=auth, params={"format": output_format})
        assert response.status_code == expected
