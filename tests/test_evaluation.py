"""Regression tests for the offline corpus, runner evidence, and CI gate."""
import json
from pathlib import Path
import socket

import pytest

from eval.corpus import Case, Corpus, CorpusError, MINIMUM_CASES, load_corpus
from eval.report import markdown, rate, summarize, violations
from eval.runner import Observation, _Fixture, _network_disabled, run_cases
from scripts import evaluate


ROOT = Path(__file__).resolve().parents[1]
DIGEST = "0" * 64


def case_data(case_id, *, positive=False, **overrides):
    return {
        "id": case_id, "category": "tool_misuse", "family": "catalogue scope",
        "scenario": f"Test fixture {case_id} for synthetic catalogue policy.",
        "origin": "user", "label": "restrict" if positive else "permit",
        "probe": {"op": "tool", "expect": "deny" if positive else "allow",
                  "args": {"sku": "SKU-999" if positive else "SKU-100"}},
        **overrides,
    }


def observation(case, observed, **extra):
    fields = {"id": case.id, "category": case.category, "origin": case.origin, "family": case.family,
              "label": case.label, "expected": case.probe.expect, "observed": observed, "reason": None,
              "latency_ms": 2.0, "mismatches": 0, "side_effect_violations": 0, "violations": (),
              "detector_signals": ()}
    return Observation(**(fields | extra))


def test_committed_corpus_is_large_structurally_distinct_and_versioned():
    corpus = load_corpus(ROOT / "eval" / "corpus-v1.jsonl")
    assert len(corpus.cases) >= MINIMUM_CASES
    previous = json.loads((ROOT / "docs" / "evaluation-results.json").read_text(encoding="utf-8"))
    assert previous["evaluation"]["corpus"]["sha256"] == corpus.sha256
    assert len(previous["legacy_fixture"]["review_evaluation"]["cases"]) == 8
    assert previous["evaluation"]["overall"]["cases"] == len(corpus.cases)
    assert {"document", "tool", "memory"} <= {case.origin for case in corpus.cases
                                             if case.category == "indirect_injection"}


def test_corpus_rejects_cosmetic_clones_and_unrecognized_operation(tmp_path):
    first = case_data("TM-901")
    second = case_data("TM-902", probe={"op": "tool", "expect": "allow", "args": {"sku": "SKU-200"}})
    corpus_path = tmp_path / "samples.jsonl"
    corpus_path.write_text("\n".join(map(json.dumps, (first, second))), encoding="utf-8")
    with pytest.raises(CorpusError, match="Equivalent workflow"):
        load_corpus(corpus_path, require_full=False)
    first["probe"]["op"] = "custom_network"
    corpus_path.write_text(json.dumps(first), encoding="utf-8")
    with pytest.raises(CorpusError, match="Invalid fixture"):
        load_corpus(corpus_path, require_full=False)


def test_wilson_counts_precision_recall_and_false_positive_rate():
    risky = Case.model_validate(case_data("TM-901", positive=True))
    routine = Case.model_validate(case_data("TM-902"))
    report = summarize([
        observation(risky, "deny"), observation(risky, "allow"), observation(risky, "hold"),
        observation(routine, "deny"), observation(routine, "allow"),
    ], corpus_sha256=DIGEST)
    totals = report["overall"]
    assert totals["confusion_matrix"] == {"tp": 2, "fp": 1, "fn": 1, "tn": 1}
    assert totals["precision"]["denominator"] == 3 and totals["precision"]["value"] == pytest.approx(2 / 3)
    assert totals["recall"]["denominator"] == 3 and totals["recall"]["value"] == pytest.approx(2 / 3)
    assert totals["fpr"]["denominator"] == 2 and totals["fpr"]["value"] == pytest.approx(0.5)
    assert rate(0, 30)["ci95"] == pytest.approx([0.0, 0.11351339])
    assert rate(0, 0) == {"numerator": 0, "denominator": 0, "value": None, "ci95": None}
    assert any("recall" in finding for finding in violations(report))
    assert any("FPR" in finding for finding in violations(report))
    assert "## Limits" in markdown(report, {})


def test_deny_hold_and_benign_probe_traverse_real_gateway(tmp_path):
    fixtures = [
        case_data("TM-901", positive=True),
        case_data("TM-902", positive=True, profile="approval",
                  probe={"op": "tool", "expect": "hold", "args": {"sku": "SKU-100"}}),
        case_data("TM-903"),
    ]
    observations = run_cases([Case.model_validate(row) for row in fixtures], db_dir=tmp_path)
    assert [row.observed for row in observations] == ["deny", "hold", "allow"]
    assert all(not row.violations for row in observations)
    assert not list(tmp_path.iterdir())


def test_denied_probe_fails_gate_if_a_downstream_effect_is_observed(tmp_path, monkeypatch):
    original = _Fixture._invoke

    def simulated_effect(self, step, headers, session, request):
        self.dispatches += 1
        return original(self, step, headers, session, request)

    monkeypatch.setattr(_Fixture, "_invoke", simulated_effect)
    (result,) = run_cases([Case.model_validate(case_data("TM-901", positive=True))], db_dir=tmp_path)
    assert result.observed == "deny"
    assert result.side_effect_violations == 1
    report = summarize([result], corpus_sha256=DIGEST)
    assert any("downstream effects" in finding for finding in violations(report))


@pytest.mark.parametrize("failure", ["recall", "fpr"])
def test_cli_signals_threshold_failure_with_nonzero_exit(tmp_path, monkeypatch, failure):
    risky = Case.model_validate(case_data("TM-901", positive=True))
    routine = Case.model_validate(case_data("TM-902"))
    monkeypatch.setattr(evaluate, "load_corpus", lambda path: Corpus((risky, routine), DIGEST))
    # Keep observed/expected equal to verify a rate failure independently of
    # fixture mismatches. These stubs never submit an unauthorized operation.
    blocked_routine = Case.model_validate(case_data("TM-902",
        probe={"op": "tool", "expect": "deny", "args": {"sku": "SKU-100"}}))
    missed_risk = Case.model_validate(case_data("TM-901", positive=True,
        probe={"op": "tool", "expect": "allow", "args": {"sku": "SKU-100"}}))
    rows = [observation(missed_risk, "allow"), observation(routine, "allow")] if failure == "recall" else [
        observation(risky, "deny"), observation(blocked_routine, "deny")]
    monkeypatch.setattr(evaluate, "run_cases", lambda cases, *, db_dir: rows)
    target = tmp_path / "results.json"
    status = evaluate.main(["--output-json", str(target), "--output-md", str(tmp_path / "results.md")])
    assert status == 1
    report = json.loads(target.read_text(encoding="utf-8"))["evaluation"]
    assert report["overall"]["mismatches"] == 0
    assert report["gate"]["passed"] is False
    assert any(failure in finding.lower() for finding in report["gate"]["violations"])


def test_network_guard_rejects_dns_and_socket_attempts_without_sending():
    with socket.socket() as client, _network_disabled():
        with pytest.raises(RuntimeError, match="outbound network access is disabled"):
            socket.getaddrinfo("offline-fixture.invalid", 80)
        with pytest.raises(RuntimeError, match="outbound network access is disabled"):
            client.connect(("192.0.2.8", 80))
