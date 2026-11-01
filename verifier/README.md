# Network verifier

Verify saved scanner v1 runs against their preserved policy intent. The verifier
uses Python's standard library and the existing permutation engine configuration
loader. It does not start Mininet, send traffic, or apply mutations.

From the repository root:

```bash
python3 -m verifier.experiment /tmp/scanner-run \
  --intent "config/small network" \
  --mutation-id optional-mutation-id \
  -o /tmp/verification
```

The input directory contains the scanner's `plan.json`, `inventory.json`, and
`segmentation.json`. Keep the plan and `--intent` configuration from the original
baseline when scanning mutated configurations. The baseline hash and policy must
match if `--intent` is provided. Without it, the saved plan supplies expectations;
the report records that no independent baseline was checked. A mutation ID labels
the run; it does not establish which mutation actually ran or caused a mismatch.

The output directory must be new or empty. It receives `report.json` (records,
metrics, errors, and limitations), `metrics.json`, and `results.csv`. Earlier
experiments are never overwritten. Input files remain unchanged.

Exit codes are 0 for a complete run without mismatches, 1 for a complete run with
policy mismatches, and 2 for invalid input, missing/error evidence, no scored
scope, or inconclusive probes. Incomplete runs can still contain violations;
always inspect both metrics and errors. Valid partial runs still produce reports.

## Classification

| Expectation | Observation | Local TCP control | Verdict |
| --- | --- | --- | --- |
| Allow | Connected | Either | `expected_reachability` |
| Deny | Connected | Either | `unexpected_reachability` |
| Allow | Timeout/refused/network unreachable | Connected | `unexpected_unreachability` |
| Deny | Timeout/refused/network unreachable | Connected | `consistent_with_deny` |
| Either | Failed connection | No successful control | `inconclusive` |
| Either | Probe error or missing probe | Either | `inconclusive` |
| Either | Failed connection with resource/measurement-interference evidence | Either | `inconclusive` |

The first and fourth verdicts count as agreement with intent. Unexpected
reachability is a security violation; unexpected unreachability is an
availability violation. A failed connection does not identify its cause. Local
controls precede segmentation and do not guarantee continuous service health.
V2 resource warnings in `metrics.json`, pressure-marked `failure.json`, and
per-observation flags keep failures inconclusive even if a scan stops before
writing final worker annotations. Successful connections retain their verdicts.

The comparison follows the scanner's scope: NEW IPv4 TCP connections from
dedicated observer IPs. Named-host exceptions do not match those IPs and are not
tested. VLAN rules use first-match ordering, protocol and destination ports,
followed by the inter-VLAN default. Policies without enforcement opt-in allow
traffic. Same-VLAN traffic, router INPUT, UDP, ICMP, IPv6, and established
connection rules are outside the scored scope.

Declared TCP services and successful local discoveries define the target set.
Router gateways and observer IPs are excluded from discovered targets. Every
cross-VLAN source/target/port combination has a result, including missing probes.
Invalid worker identities, cross-VLAN inventory controls, duplicate observations,
and observations outside the plan/discovered scope are rejected. A run with a
single selected VLAN has no cross-VLAN scope and cannot return success.

Metrics report observed and evaluated coverage separately. Agreement and violation
rates exclude inconclusive probes. Unexpected-reachability rates divide by
evaluated deny probes; unexpected-unreachability rates divide by evaluated allow
probes. All rates are fractions from 0 to 1; undefined rates are JSON `null`.
Precision/recall and mutation detection rates require independent fault labels
and are not inferred from probe agreement.

## Python API

```python
from verifier.experiment import run_experiment

report = run_experiment("/tmp/scanner-run", intent_directory="config/small network")
report.write("/tmp/verification")
print(report.metrics)
```

`compare.compare()` accepts parsed plan, inventory, and segmentation values.
`classify.classify()` handles a single expectation/observation pair.
`metrics.calculate_metrics()` summarizes typed `results.ProbeResult` objects.

## Tests

```bash
python3 -B -m unittest discover -s verifier/tests -p 'test_*.py' -v
```

Tests use saved observations and real repository policies. They do not verify
live packet forwarding or exercise Mininet.
