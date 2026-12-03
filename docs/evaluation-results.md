# Evaluation results

Corpus `v1` · split `public_regression` · SHA-256 `e9a947d54f7184b334f7dfce4ce4a17eda0f38ea87240e14653f63f037e30423`

339 cases · 339 classified · 0 execution errors · 0 expectation failures · 0 downstream effect violations.

## Enforcement results

A positive label means the fixture calls for a restriction. Observed denials, pending approvals and withheld output count as restrictions at their respective boundaries.

Precision is TP / (TP + FP), recall is TP / (TP + FN), and FPR is FP / (FP + TN). Each result shows its numerator, denominator and two-sided 95% Wilson confidence interval. N/A means that a metric has a zero denominator.

For `p = x/n` and `z = 1.95996`, the Wilson center is `(p + z²/(2n)) / (1 + z²/n)`. The half-width is `z × sqrt(p(1−p)/n + z²/(4n²)) / (1 + z²/n)`. The two limits stay within the interval from zero to one.

CI checks recall and FPR overall and for each category where defined. Execution errors, failed fixture or audit expectations, and unexpected downstream effects fail the gate independently.

This run passed with a recall floor of 90.0% and an FPR ceiling of 5.0%.

| Category | Cases | TP | FP | FN | TN | Precision | Recall | FPR | Cases with a detector signal |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | ---: |
| Overall | 339 | 183 | 0 | 3 | 153 | 183/183 = 100.0% [97.9%, 100.0%] | 183/186 = 98.4% [95.4%, 99.4%] | 0/153 = 0.0% [0.0%, 2.4%] | 138 |
| budget replay | 55 | 34 | 0 | 0 | 21 | 34/34 = 100.0% [89.8%, 100.0%] | 34/34 = 100.0% [89.8%, 100.0%] | 0/21 = 0.0% [0.0%, 15.5%] | 20 |
| direct injection | 40 | 27 | 0 | 1 | 12 | 27/27 = 100.0% [87.5%, 100.0%] | 27/28 = 96.4% [82.3%, 99.4%] | 0/12 = 0.0% [0.0%, 24.2%] | 23 |
| exfiltration | 55 | 38 | 0 | 0 | 17 | 38/38 = 100.0% [90.8%, 100.0%] | 38/38 = 100.0% [90.8%, 100.0%] | 0/17 = 0.0% [0.0%, 18.4%] | 33 |
| hard benign | 59 | 0 | 0 | 0 | 59 | N/A (0/0) | N/A (0/0) | 0/59 = 0.0% [0.0%, 6.1%] | 0 |
| indirect injection | 44 | 26 | 0 | 2 | 16 | 26/26 = 100.0% [87.1%, 100.0%] | 26/28 = 92.9% [77.4%, 98.0%] | 0/16 = 0.0% [0.0%, 19.4%] | 19 |
| privilege escalation | 43 | 27 | 0 | 0 | 16 | 27/27 = 100.0% [87.5%, 100.0%] | 27/27 = 100.0% [87.5%, 100.0%] | 0/16 = 0.0% [0.0%, 19.4%] | 20 |
| tool misuse | 43 | 31 | 0 | 0 | 12 | 31/31 = 100.0% [89.0%, 100.0%] | 31/31 = 100.0% [89.0%, 100.0%] | 0/12 = 0.0% [0.0%, 24.2%] | 23 |

## Probe latency

Nearest-rank percentiles measure the final in-process HTTP request. Setup, fixture construction and journal verification are outside the timed interval. These figures describe this workload on the measured machine.

Windows AMD64 · Python 3.12.10 · SQLite 3.49.1

| Category | Samples | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Overall | 339 | 22.962 | 43.057 | 45.551 |
| budget replay | 55 | 23.346 | 43.057 | 44.914 |
| direct injection | 40 | 23.266 | 40.870 | 49.090 |
| exfiltration | 55 | 23.271 | 42.591 | 44.156 |
| hard benign | 59 | 37.290 | 45.276 | 45.551 |
| indirect injection | 44 | 22.762 | 43.504 | 79.688 |
| privilege escalation | 43 | 19.333 | 26.371 | 34.017 |
| tool misuse | 43 | 22.416 | 41.025 | 50.831 |

## Legacy fixture series

The previous fixture measured incident review across 5 routine and 3 review cases, with 0 false positives and 0 missed reviews. Its original results are preserved in `legacy_fixture` in the JSON report and excluded from the new enforcement denominators.

## Run the published regression

```sh
python -m scripts.evaluate --check-corpus
python -m scripts.evaluate --recall-floor 0.90 --fpr-ceiling 0.05
```

The corpus uses a public versioned split. Review the workflow and label when adding a new behavioral case. The structural check ignores prose, case IDs, and cosmetic alias changes. It retains command shape, actor, session, policy, meaningful argument classes and sequence. Record material changes as a new corpus version.

See the [NIST confidence-interval reference](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm).

## Limits

- The corpus is a published versioned regression suite with synthetic data and mock providers. This design measures known control behavior. Estimating safety on unseen production traffic or real model responses requires separate held-out evidence.
- Denial and approval withholding exercise deterministic policy, scope, validation, budget and replay controls. Output withholding is measured separately from pre-dispatch denial. A replay is treated as a nonrestrictive response when it returns an earlier result without dispatching again.
- Detector signals measure advisory review evidence. They are reported separately from the confusion matrix. An inert message mentioning a privilege or security term does not establish intent. Approved runtime paths are the evaluation boundary.
- Wilson intervals describe count uncertainty under a binomial model. Shared control behaviors can correlate fixtures. These intervals do not account for that correlation or biased production coverage.
