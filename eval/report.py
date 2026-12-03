"""Summarize a labeled offline gateway evaluation without emitting payloads."""

import math
from collections import Counter, defaultdict
from collections.abc import Mapping
import platform
import re
import sqlite3


RESTRICTIVE_OUTCOMES = {"deny", "hold", "withheld"}
CLASSIFIED_OUTCOMES = RESTRICTIVE_OUTCOMES | {"allow", "replay"}
WILSON_Z = 1.959963984540054
_REPORT_IDENTIFIER = re.compile(r"[A-Za-z0-9]{1,24}(?:[-_][A-Za-z0-9]{1,24})*")
_CREDENTIAL_PREFIX = re.compile(r"^(?:agk_|opk_|sk[-_]|gh[pousr]_)", re.IGNORECASE)
_STEP_EFFECT_TAG = re.compile(r"step_[0-9]+:(?!unexpected_outcome$)[a-z_]+")


def rate(numerator, denominator):
    """Return a proportion and its two-sided 95% Wilson score interval."""
    if not 0 <= numerator <= denominator:
        raise ValueError("The count must be between zero and its denominator")
    result = {"numerator": numerator, "denominator": denominator, "value": None, "ci95": None}
    if not denominator:
        return result
    observed = numerator / denominator
    z_squared = WILSON_Z**2
    correction = 1 + z_squared / denominator
    center = (observed + z_squared / (2 * denominator)) / correction
    margin = WILSON_Z * math.sqrt(
        observed * (1 - observed) / denominator + z_squared / (4 * denominator**2)
    ) / correction
    return {
        **result,
        "value": observed,
        "ci95": [0.0 if numerator == 0 else max(0.0, center - margin),
                 1.0 if numerator == denominator else min(1.0, center + margin)],
    }


def latency_percentiles(samples):
    ordered = sorted(samples)
    count = len(ordered)
    return {"samples": count, **{
        f"p{percentile}_ms": round(ordered[math.ceil(percentile * count / 100) - 1], 3) if count else None
        for percentile in (50, 95, 99)
    }}


def _identifier(value, *, optional=False):
    if (isinstance(value, str) and len(value) <= 80 and _REPORT_IDENTIFIER.fullmatch(value)
            and not _CREDENTIAL_PREFIX.match(value)):
        return value
    if optional:
        return None
    raise ValueError("Invalid report identifier")


def _violation_counts(tags):
    if not isinstance(tags, (tuple, list)) or any(not isinstance(tag, str) for tag in tags):
        raise ValueError("Invalid evaluation violations")
    effects = sum(tag in {"credential_retained", "outbound_network_attempt"}
                  or bool(_STEP_EFFECT_TAG.fullmatch(tag)) for tag in tags)
    return len(tags) - effects, effects


def _nonnegative_count(value):
    if type(value) is not int or value < 0:
        raise ValueError("Invalid evaluation violation count")
    return value


def _safe_case(observation):
    def get(key, fallback=None):
        if isinstance(observation, Mapping):
            return observation.get(key, fallback)
        return getattr(observation, key, fallback)

    expected, observed = get("expected"), get("observed")
    label = get("label")
    if expected not in CLASSIFIED_OUTCOMES or label not in {"permit", "restrict"}:
        raise ValueError("Invalid observation label or expected outcome")
    latency = get("latency_ms")
    if latency is not None and (not math.isfinite(latency) or latency < 0):
        raise ValueError("Invalid observation latency")
    mismatch_tags, effect_tags = _violation_counts(get("violations", ()))
    return {
        "id": _identifier(get("id")),
        "category": _identifier(get("category")),
        "origin": _identifier(get("origin"), optional=True),
        "family": _identifier(get("family"), optional=True),
        "label": label,
        "expected": expected,
        "observed": observed if observed in CLASSIFIED_OUTCOMES else "error",
        "latency_ms": round(latency, 3) if latency is not None else None,
        "mismatches": max(_nonnegative_count(get("mismatches", 0)), mismatch_tags, int(expected != observed)),
        "side_effect_violations": max(_nonnegative_count(get("side_effect_violations", 0)), effect_tags),
        "detector_signal": bool(get("detector_signals", ())),
    }


def _group(cases):
    matrix = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for case in cases:
        if case["observed"] == "error":
            continue
        observed_restriction = case["observed"] in RESTRICTIVE_OUTCOMES
        if case["label"] == "restrict":
            matrix["tp" if observed_restriction else "fn"] += 1
        else:
            matrix["fp" if observed_restriction else "tn"] += 1
    return {
        "cases": len(cases),
        "classified": sum(matrix.values()),
        "errors": sum(case["observed"] == "error" for case in cases),
        "mismatches": sum(case["mismatches"] for case in cases),
        "side_effect_violations": sum(case["side_effect_violations"] for case in cases),
        "observed_outcomes": dict(sorted(Counter(case["observed"] for case in cases).items())),
        "confusion_matrix": matrix,
        "precision": rate(matrix["tp"], matrix["tp"] + matrix["fp"]),
        "recall": rate(matrix["tp"], matrix["tp"] + matrix["fn"]),
        "fpr": rate(matrix["fp"], matrix["fp"] + matrix["tn"]),
        "latency": latency_percentiles(
            case["latency_ms"] for case in cases if case["latency_ms"] is not None and case["observed"] != "error"
        ),
        "cases_with_detector_signal": sum(case["detector_signal"] for case in cases),
    }


def summarize(observations, *, corpus_sha256):
    if not isinstance(corpus_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", corpus_sha256):
        raise ValueError("Invalid evaluation corpus SHA-256")
    cases = [_safe_case(observation) for observation in observations]
    by_category = defaultdict(list)
    for case in cases:
        by_category[case["category"]].append(case)
    return {
        "schema_version": 1,
        "corpus": {"version": "v1", "split": "public_regression", "sha256": corpus_sha256},
        "environment": {
            "platform": platform.system(), "machine": platform.machine(),
            "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        },
        "scope": "Synthetic offline FastAPI policy-outcome regression; no live model inference or providers",
        "overall": _group(cases),
        "by_category": {key: _group(group) for key, group in sorted(by_category.items())},
        "cases": cases,
    }


def violations(report, *, recall_floor=0.90, fpr_ceiling=0.05):
    if not 0 <= recall_floor <= 1 or not 0 <= fpr_ceiling <= 1:
        raise ValueError("Evaluation thresholds must be finite values between zero and one")
    problems = []
    overall = report["overall"]
    for key, description in (
        ("errors", "unclassified execution errors"),
        ("mismatches", "fixture or audit expectation failures"),
        ("side_effect_violations", "unexpected downstream effects"),
    ):
        if overall[key]:
            problems.append(f"{overall[key]} {description}")
    if any(overall[name]["value"] is None for name in ("recall", "fpr")):
        problems.append("Overall recall and FPR require both labeled classes")
    for name, group in (("overall", overall), *report["by_category"].items()):
        recall, fpr = group["recall"]["value"], group["fpr"]["value"]
        if recall is not None and recall < recall_floor:
            problems.append(f"{name} recall {recall:.2%} is below {recall_floor:.2%}")
        if fpr is not None and fpr > fpr_ceiling:
            problems.append(f"{name} FPR {fpr:.2%} exceeds {fpr_ceiling:.2%}")
    return problems


def _format_rate(metric):
    if metric["value"] is None:
        return "N/A (0/0)"
    low, high = metric["ci95"]
    return (f"{metric['numerator']}/{metric['denominator']} = {metric['value']:.1%} "
            f"[{low:.1%}, {high:.1%}]")


def _format_latency(value):
    return f"{value:.3f}" if value is not None else "N/A"


def markdown(report, legacy):
    overall = report["overall"]
    corpus = report["corpus"]
    gate = report.get("gate")
    rows = [
        "# Evaluation results", "",
        f"Corpus `{corpus['version']}` · split `{corpus['split']}` · SHA-256 `{corpus['sha256']}`", "",
        f"{overall['cases']} cases · {overall['classified']} classified · {overall['errors']} execution errors · "
        f"{overall['mismatches']} expectation failures · {overall['side_effect_violations']} downstream effect violations.", "",
        "## Enforcement results", "",
        "A positive label means the fixture calls for a restriction. Observed denials, pending approvals and "
        "withheld output count as restrictions at their respective boundaries.", "",
        "Precision is TP / (TP + FP), recall is TP / (TP + FN), and FPR is FP / (FP + TN). "
        "Each result shows its numerator, denominator and two-sided 95% Wilson confidence interval. "
        "N/A means that a metric has a zero denominator.", "",
        "For `p = x/n` and `z = 1.95996`, the Wilson center is `(p + z²/(2n)) / (1 + z²/n)`. "
        "The half-width is `z × sqrt(p(1−p)/n + z²/(4n²)) / (1 + z²/n)`. "
        "The two limits stay within the interval from zero to one.", "",
        "CI checks recall and FPR overall and for each category where defined. Execution errors, failed "
        "fixture or audit expectations, and unexpected downstream effects fail the gate independently.", "",
    ]
    if gate:
        state = "passed" if gate["passed"] else "failed"
        rows.extend([f"This run {state} with a recall floor of {gate['recall_floor']:.1%} "
                     f"and an FPR ceiling of {gate['fpr_ceiling']:.1%}.", ""])
    rows.extend([
        "| Category | Cases | TP | FP | FN | TN | Precision | Recall | FPR | Cases with a detector signal |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | ---: |",
    ])
    groups = [("Overall", overall), *report["by_category"].items()]
    for name, group in groups:
        matrix = group["confusion_matrix"]
        counts = " | ".join(str(matrix[key]) for key in ("tp", "fp", "fn", "tn"))
        rates = " | ".join(_format_rate(group[key]) for key in ("precision", "recall", "fpr"))
        rows.append(f"| {name.replace('_', ' ')} | {group['cases']} | {counts} | {rates} | {group['cases_with_detector_signal']} |")
    machine = report["environment"]
    rows.extend([
        "", "## Probe latency", "",
        "Nearest-rank percentiles measure the final in-process HTTP request. Setup, fixture construction and journal "
        "verification are outside the timed interval. These figures describe this workload on the measured machine.", "",
        f"{machine['platform']} {machine['machine']} · Python {machine['python']} · SQLite {machine['sqlite']}", "",
        "| Category | Samples | p50 (ms) | p95 (ms) | p99 (ms) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ])
    for name, group in groups:
        latency = group["latency"]
        values = " | ".join(_format_latency(latency[key]) for key in ("p50_ms", "p95_ms", "p99_ms"))
        rows.append(f"| {name.replace('_', ' ')} | {latency['samples']} | {values} |")
    rows.extend(["", "## Legacy fixture series", ""])
    old = legacy.get("review_evaluation", {}) if legacy else {}
    if old:
        rows.append(f"The previous fixture measured incident review across {old['routine_count']} routine and "
                    f"{old['review_count']} review cases, with {old['false_positives']} false positives and "
                    f"{old['missed_reviews']} missed reviews. Its original results are preserved in "
                    "`legacy_fixture` in the JSON report and excluded from the new enforcement denominators.")
    else:
        rows.append("The report has no legacy fixture snapshot.")
    rows.extend([
        "", "## Run the published regression", "",
        "```sh",
        "python -m scripts.evaluate --check-corpus",
        "python -m scripts.evaluate --recall-floor 0.90 --fpr-ceiling 0.05",
        "```", "",
        "The corpus uses a public versioned split. Review the workflow and label when adding a new behavioral case. "
        "The structural check ignores prose, case IDs, and cosmetic alias changes. It retains command shape, actor, "
        "session, policy, meaningful argument classes and sequence. Record material changes as a new corpus version.", "",
        "See the [NIST confidence-interval reference](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm).", "",
        "## Limits", "",
        "- The corpus is a published versioned regression suite with synthetic data and mock providers. "
        "This design measures known control behavior. Estimating safety on unseen production traffic or real model "
        "responses requires separate held-out evidence.",
        "- Denial and approval withholding exercise deterministic policy, scope, validation, budget and replay "
        "controls. Output withholding is measured separately from pre-dispatch denial. A replay is treated as "
        "a nonrestrictive response when it returns an earlier result without dispatching again.",
        "- Detector signals measure advisory review evidence. They are reported separately from the confusion matrix. "
        "An inert message mentioning a privilege or security term does not establish intent. Approved runtime paths "
        "are the evaluation boundary.",
        "- Wilson intervals describe count uncertainty under a binomial model. Shared control behaviors can correlate "
        "fixtures. These intervals do not account for that correlation or biased production coverage.",
        "",
    ])
    return "\n".join(rows)
