# Netfish segmentation verification campaign

Netfish compares intended segmentation with traffic observed from named hosts
in a Mininet lab. The November 2026 campaign selected **2,500 distinct
configuration mutations across 30 classes**. In the original run, **1,375 of
1,387 cases with predicted observable effects** matched their expected findings.
A live retest recovered all 12 setup failures, bringing the total to **1,387
matched cases across 28 classes**. Of those detections, **1,175 had complete
evidence within the verifier's scope**. The original and retest runs recorded
**zero alerts across 38 clean baseline attempts**. [Original evaluation](v3-campaign-2500-20261109/evaluations/1794347392077893636/campaign.md) · [Retest evaluation](v3-campaign-errors-retest-20261111/evaluations/1794436930135462697/campaign.md)

## Experiment design

The original proposal sought to measure whether a configuration-derived policy
agrees with live behavior, including endpoint placement, firewall forwarding,
service discovery, multicast, and NAT. The generated campaign used the small,
medium, and large Mininet topologies. Each topology had ten contexts, one for
each fixed v3 recipe. Each context preserved a baseline configuration, an
experiment specification, and a scanner plan. [Project proposal](InfoSec%20Proposal.pdf) · [V3 fixture documentation](../netfish/README.md)

| Testbed | Base hosts | Base switches | VLANs | Generated mutation instances | Distinct bundles | Selected |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Small | 8 | 1 | 3 | 1,375 | 1,109 | 745 |
| Medium | 10 | 2 | 4 | 2,023 | 1,626 | 864 |
| Large | 15 | 4 | 4 | 5,967 | 4,787 | 891 |
| **Total** | | | | **9,365** | **7,522** | **2,500** |

The permutation engine generated valid patches against each context. The
campaign deduplicated the resulting bundles by a canonical SHA-256 hash of
`network.json`, `links.json`, and `policies.json`. The deterministic selection
prioritized the 30 fixed-recipe anchor cases and cycled through class and
topology groups. Each chosen case applied one mutation to one baseline.
[Campaign manifest](v3-campaign-2500-20261109/manifest.json) · [Inventory breakdown](Project%20Update%203.md#current-campaign-preparation) · [Permutation engine](../permutation_engine/README.md)

1. **Predict the effect.** Before collecting traffic, the verifier derived
   expected discrepancy cells from the baseline, the mutant, and the frozen
   scanner plan. Topology, addressing, and firewall labels use a forwarding
   model for declared IPv4 TCP services. Protocol labels use recipe roles and
   mutation metadata to predict effects on the fixed checks.
   [Labeling and verification code](../verifier/v3_campaign.py)
2. **Run a clean control and build the mutant.** Each context required a clean
   baseline before its fault trials. Each fault used a fresh Mininet lab built
   from the complete mutant bundle. The scanner received the original desired
   behavior, with runtime bindings for namespace PIDs and fresh mDNS publisher
   names. Generic checks tested reachability to declared TCP listeners, with
   local service checks as positive controls. The fixed checks covered firewall
   port and rule-order behavior, mDNS, UPnP, IGMP, and hairpin NAT.
   [Campaign runtime](../netfish/campaign_runtime.py) · [Scanner](../netfish/scanner/README.md)
3. **Match the observations.** The verifier independently classified saved
   generic TCP results and consumed the scanner's verdicts for fixed recipe
   checks. It matched the specific check IDs and verdicts predicted by each
   label. Lost controls, ambiguous observations, and unexpected findings were
   retained in the per-case records. [Detection matcher](../verifier/detection.py)

The manifest froze four scanner workers, a shared cap of 500 concurrent probes,
100 new connections per second, a 2,048 MiB available-memory reserve, a
three-second observation window, and a one-second fixture settle setting.
[Frozen settings](v3-campaign-2500-20261109/manifest.json)

The original campaign started its first fault trial at 5:33 p.m. EST on
November 9 and finished at 4:49 p.m. EST on November 10. The run spanned three
recorded implementation versions. Two recorded repairs addressed router
selection when enforcement was disabled, runner error reporting, and reading
an optional Open vSwitch multicast setting. The final case records retain 11,
195, and 2,294 cases under those three versions respectively. Each attempt is
associated with its implementation hash. [Original summary and revision history](v3-campaign-2500-20261109/summary.json)

## Campaign results

The final column below is a reconciliation by `case_id`. It uses the original
result for each completed case and the live retest result for each of the 12
original setup failures. All 12 retest inputs match the original selection,
including the frozen baselines, labels, and scanner intent. The retest added
12 trials and zero unique mutations. [Original summary](v3-campaign-2500-20261109/summary.json) · [Retest manifest](v3-campaign-errors-retest-20261111/manifest.json) · [Retest summary](v3-campaign-errors-retest-20261111/summary.json)

| Outcome | Original run | Live retest | Reconciled cases |
| --- | ---: | ---: | ---: |
| Detected with complete evidence | 1,168 | 7 | 1,175 |
| Detected with incomplete evidence | 207 | 5 | 212 |
| No effect confirmed in scope | 1,106 | 0 | 1,106 |
| Inconclusive | 6 | 0 | 6 |
| Unexpected finding | 1 | 0 | 1 |
| Execution error before scanning | 12 | 0 | 0 |
| **Total** | **2,500** | **12** | **2,500** |

- **Expected findings matched.** The original run matched 1,375/1,387
  observable labels (99.13%). With the retest, 1,387/1,387 matched (100%). An
  observable label predicts at least one discrepancy in the checks it scores.
- **Complete measurement.** Of the 1,387 observable cases, 1,175 had complete
  evidence after the retest (84.72%). All 1,175 matched. The other 212 matched
  their expected findings while additional scoped checks remained inconclusive.
  Across all 2,500 cases, 2,282 had complete scoped evidence (91.28%).
- **Expected no effect.** The other 1,113 labels predicted no changed verdict
  in scope. The verifier confirmed no effect in 1,106, had insufficient evidence
  in six, and recorded an unexpected finding in one. The observable cases had
  zero `missed` and zero `partially_detected` outcomes.

`evidence_complete` applies to the checks scored for a label. The full scanner
plan can contain supplementary protocol checks outside a TCP label's scope.
In 97 cases with complete verifier evidence, at least one supplementary
scanner check was inconclusive, including three of the retested cases. The
generated Markdown reports include an inherited reference to the older
dedicated-observer TCP scope. Their scope header and the per-case labels
identify the actual-endpoint scope used here. [V3 verifier](../verifier/v3_campaign.py) · [Original case CSV](v3-campaign-2500-20261109/evaluations/1794347392077893636/cases.csv) · [Retest case CSV](v3-campaign-errors-retest-20261111/evaluations/1794436930135462697/cases.csv)

### Results by testbed

The fault columns incorporate the retest results. Baseline attempts include
32 original attempts across 30 contexts and six fresh retest attempts. All 38
completed cleanly. Zero false alerts were observed in the 2,154 baseline
checks. These trials share topology and fixture settings, so the result
describes the observed baseline checks. [Original controls](v3-campaign-2500-20261109/evaluations/1794347392077893636/clean_controls.csv) · [Retest controls](v3-campaign-errors-retest-20261111/evaluations/1794436930135462697/clean_controls.csv)

| Testbed | Selected | Detected | Complete detections | No effect | Inconclusive | Unexpected | Clean baseline attempts | Baseline checks |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Small | 745 | 475 | 423 | 268 | 2 | 0 | 12 | 328 |
| Medium | 864 | 564 | 455 | 300 | 0 | 0 | 12 | 520 |
| Large | 891 | 348 | 297 | 538 | 4 | 1 | 14 | 1,306 |
| **Total** | **2,500** | **1,387** | **1,175** | **1,106** | **6** | **1** | **38** | **2,154** |

Larger testbeds supplied more distinct candidates. Differences in raw
detection totals reflect which mutations and planned checks were available on
each topology. Small had detections in 27 of 28 exercised classes, medium in
28 of 30, and large in 25 of 29. [Original class CSV](v3-campaign-2500-20261109/evaluations/1794347392077893636/classes.csv) · [Retest class CSV](v3-campaign-errors-retest-20261111/evaluations/1794436930135462697/classes.csv)

### Results by mutation class

The reconciled totals below include all 30 classes. `No effect` counts
confirmed no-effect outcomes. The remaining seven cases were the six
inconclusive `HOST_GATEWAY_WRONG` cases and the one unexpected
`POLICY_PORT_REPLACE` result. `TRUNK_VLAN_ADD` and `ROUTER_PREFIX_CHANGE`
had zero predicted observable effects and zero detections in the selected
scope. All 30 recipe anchors had complete detections, including all 24
observable cases among the 60 protocol-class mutations. [Class CSV](v3-campaign-2500-20261109/evaluations/1794347392077893636/classes.csv) · [Retest class CSV](v3-campaign-errors-retest-20261111/evaluations/1794436930135462697/classes.csv)

| Class | Selected | Observable | Detected | Complete detections | No effect |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ACCESS_VLAN_REASSIGN` | 165 | 165 | 165 | 138 | 0 |
| `TRUNK_VLAN_REMOVE` | 56 | 56 | 56 | 32 | 0 |
| `TRUNK_VLAN_ADD` | 86 | 0 | 0 | 0 | 86 |
| `TRUNK_VLAN_REPLACE` | 108 | 108 | 108 | 63 | 0 |
| `TRUNK_TO_ACCESS` | 88 | 88 | 88 | 34 | 0 |
| `HOST_GATEWAY_WRONG` | 165 | 145 | 145 | 136 | 14 |
| `HOST_PREFIX_CHANGE` | 165 | 21 | 21 | 14 | 144 |
| `ROUTER_GATEWAY_CHANGE` | 88 | 88 | 88 | 42 | 0 |
| `ROUTER_PREFIX_CHANGE` | 156 | 0 | 0 | 0 | 156 |
| `POLICY_ACTION_FLIP` | 164 | 125 | 125 | 125 | 39 |
| `DEFAULT_ACTION_FLIP` | 24 | 24 | 24 | 24 | 0 |
| `POLICY_DELETE` | 162 | 80 | 80 | 80 | 82 |
| `POLICY_DIRECTION_REVERSE` | 162 | 78 | 78 | 78 | 84 |
| `POLICY_HOST_ENDPOINT_REPLACE` | 162 | 73 | 73 | 73 | 89 |
| `POLICY_VLAN_ENDPOINT_REPLACE` | 162 | 100 | 100 | 100 | 62 |
| `POLICY_PROTOCOL_SWAP` | 162 | 65 | 65 | 65 | 97 |
| `POLICY_PORT_REPLACE` | 75 | 33 | 33 | 33 | 41 |
| `POLICY_PORT_RESTRICTION_REMOVE` | 160 | 28 | 28 | 28 | 132 |
| `POLICY_PORT_LIST_REMOVE` | 56 | 32 | 32 | 32 | 24 |
| `POLICY_PORT_LIST_ADD` | 44 | 24 | 24 | 24 | 20 |
| `POLICY_ORDER_SWAP` | 6 | 6 | 6 | 6 | 0 |
| `FIREWALL_DISABLE` | 24 | 24 | 24 | 24 | 0 |
| `MDNS_REFLECTOR_SCOPE_LEAK` | 10 | 3 | 3 | 3 | 7 |
| `MDNS_SERVICE_FILTER_LEAK` | 3 | 3 | 3 | 3 | 0 |
| `UPNP_UNTRUSTED_CLIENT_MAPPING` | 8 | 3 | 3 | 3 | 5 |
| `UPNP_THIRD_PARTY_MAPPING` | 3 | 3 | 3 | 3 | 0 |
| `IGMP_NONMEMBER_FLOOD` | 20 | 3 | 3 | 3 | 17 |
| `IGMP_INTERVLAN_FORWARD_LEAK` | 5 | 3 | 3 | 3 | 2 |
| `HAIRPIN_SOURCE_SCOPE_BYPASS` | 8 | 3 | 3 | 3 | 5 |
| `HAIRPIN_WRONG_BACKEND` | 3 | 3 | 3 | 3 | 0 |
| **Total** | **2,500** | **1,387** | **1,387** | **1,175** | **1,106** |

## Failures and retest

All 12 original execution errors were `ROUTER_GATEWAY_CHANGE` mutations.
Three occurred during IGMP snooping fixture setup and nine during UPnP fixture
setup. The helpers tried to bind to addresses from the preserved baseline
after the mutant had changed the router addresses. Both failure paths stopped
before scanner startup. The repair reads the helper bind address from the
installed router VLAN interface, while the scanner still tests the frozen
desired behavior. [Error investigation](V3_CAMPAIGN_ERROR_REPORT_2026-11-11.md) · [Historical case and evidence audit](V3_CAMPAIGN_ERROR_AUDIT_2026-11-11.json) · [Runtime repair](../netfish/campaign_runtime.py)

The earlier error report describes the pre-run checkpoint. The separate live
retest **finished November 11 at 5:42 p.m. EST** with six clean baselines,
12 completed fault scans, and confirmed cleanup for every attempt. All 12
matched their expected TCP discrepancies. Five cases also recorded in-scope
TCP route failures classified as inconclusive. Three more cases had complete
TCP evidence with inconclusive supplementary UPnP checks. The original
campaign and retest both report `completed` with exit code `2`. `completed`
marks terminal run status. The retest's exit code reflects its five cases
with incomplete scoped evidence. [Retest summary](v3-campaign-errors-retest-20261111/summary.json) · [Retest verification table](v3-campaign-errors-retest-20261111/evaluations/1794436930135462697/campaign.md)

- **Six original inconclusive cases.** Two small and four large
  `HOST_GATEWAY_WRONG` mutations had no predicted scoped discrepancy and
  returned a route error on one check each. The scanner treats an unusable
  route as inconclusive, leaving the no-effect prediction unconfirmed.
  [Flagged case IDs and check evidence](V3_CAMPAIGN_ERROR_AUDIT_2026-11-11.json)
- **One unexpected result.** In large-network case `e95730eaf492`, a
  `POLICY_PORT_REPLACE` mutation labeled unobservable coincided with a timeout
  from `client6` to `api1` on TCP port 8080 even though the service health
  controls passed. The retained evidence supports the timeout and leaves its
  cause unresolved. [Case verification](v3-campaign-2500-20261109/runs/e95730eaf4921df39fd4291dada4b07618e158d26107dd951051a250772fe1a3/1794266919566514019/verification.json)

## Supporting studies and limits

| Evidence | Recorded result | Study scope |
| --- | --- | --- |
| [Earlier v2 evaluation](netfish-all-fast.e8WNUL-evaluation/campaign.md) | 32 detections and 43 confirmed no-effect cases across 75 mutations. Four clean controls with zero alerts. | Dedicated-observer TCP probes. Includes the 1,000-host testbed. |
| [V3 fixture development](../netfish/VALIDATION.md) | All ten recipes demonstrated on three testbeds across pilots and corrective runs. A later section-rendering rerun logged 15 passes and 15 prerequisite blocks on WSL. | Fixture feasibility, setup and recovery evidence. |
| [V3 scanner validation](../netfish/scanner/VALIDATION.md) | 30 fixed-recipe detections in 90 phase runs. All 60 baseline and restoration phases were clean. | Ten recipes on three testbeds, with baseline, fault, and restoration observations for each recipe. |
| [Generated V3 campaign](v3-campaign-2500-20261109/evaluations/1794347392077893636/campaign.md) | 2,500 selected bundles across 30 classes, with an [exact follow-up retest](v3-campaign-errors-retest-20261111/evaluations/1794436930135462697/campaign.md) of the 12 setup failures. | Actual-endpoint TCP and fixed checks. Fresh lab builds for each case. |

The generated campaign establishes detection on 28 classes under these
fixtures and labels. The deterministic selection, fixed probe roles, declared
services, and shared baselines limit generalization to other configurations.
The label identifies the injected mutation for evaluation. A similar live
discrepancy could have several causes, and configuration-derived labels can
disagree with forwarding or probe behavior. [Verifier scope](../verifier/README.md) · [Campaign method](../docs/CAMPAIGN.md#what-runs-and-what-is-verified)

The 2,488 completed original fault trials took a median of **19.127 seconds**
per trial, including lab construction, probing, and teardown. Medians were
10.138 seconds for small, 15.627 for medium, and 28.851 for large.
[Original case durations](v3-campaign-2500-20261109/evaluations/1794347392077893636/cases.csv)

An in-place Mininet campaign measured fault activation to verified alert for
**all 30 mutation classes**. The first run produced 105 qualifying trials across
21 classes. A targeted retry used the same representative fixtures and added
45 qualifying trials for the remaining nine classes. The combined evidence
contains **five measurements per class**, with a verified baseline, fault alert,
restored baseline, and cleanup for each qualifying trial.
[First timing run](timing-all-20261120-140042/latency_by_class.csv) · [Timing retry](timing-retry-20261120-143012/latency_by_class.csv) · [Timing method](../docs/TIMING_CAMPAIGN.md#read-the-results)

The physical UniFi study exercised all nine LAN VLANs. Netfish observed 53 TCP
passes, 17 timeouts on paths expected to allow a connection, and two inconclusive
policy expectations. A focused capture reproduced one timeout and exposed a
limitation in how Netfish models stateful replies. The effective gateway rule
remains unverified. A follow-up run also confirmed mDNS discovery from all eight
other VLANs for one publisher on the Default VLAN. [Live network study](LIVE_NETWORK_FINDINGS.md)

## Inspect or reproduce the reports

Start with `summary.json` in either campaign directory. It records the saved
state, the current `evaluation` directory, and the attempt and verification
paths for each case. Use `cases.csv` for individual results, `classes.csv`
for class and topology denominators, and `clean_controls.csv` for baseline
attempts. [Original campaign](v3-campaign-2500-20261109/summary.json) · [Live retest](v3-campaign-errors-retest-20261111/summary.json)

For an individual `case_id`, find the context and engine patch in
`manifest.json`, the expected result in `labels/<case_id>.json`, and the
complete mutant under `mutants/<case_id>/`. The case's attempt directory has
the raw `scanner/checks/` evidence, `scanner/results.json`, the verifier's
matched and unexpected cells in `verification.json`, and the lab's cleanup
record in `runtime/lifecycle.json`. Failed setup attempts record `error.json`.
[Evidence layout and VM runbook](../docs/CAMPAIGN.md#evidence-layout)

From the repository root, the following commands read saved evidence and write
fresh reports to a temporary directory. They require Python and the checked-out
artifacts.

```bash
campaign_review_dir=$(mktemp -d)
python3 -B -m verifier campaign Reports/v3-campaign-2500-20261109 \
  -o "$campaign_review_dir/original"
python3 -B -m verifier campaign Reports/v3-campaign-errors-retest-20261111 \
  -o "$campaign_review_dir/retest"
```

The original evaluation command writes its reports and exits `2` because it
encounters the 12 historical cases with missing scanner evidence. The retest
evaluation command exits `0` because every case has a verification record. The
generated reports reproduce each saved campaign independently. The reconciled
tables above join those results by `case_id` and use the retest only for the
original execution errors. [Evaluation command](../verifier/campaign.py)

### Review verification

The November 18 review checked all 7,522 original inventory bundle hashes,
reapplied all 2,500 selected patches to their frozen baselines, and verified
the stored labels and scanner intent. It reran verification using the
2,488 completed original scans and the 12 completed retest scans,
matched the stored case and aggregate reports, and checked the lifecycle
records for the final attempts, two superseded fault attempts, and all 38
baseline attempts. The retest inputs matched the original files byte for
byte. The review used retained live evidence and offline verification.

The focused campaign and gateway regression suites (30 tests), verifier
suite (68), and permutation engine suite (37) passed during the review.
[Campaign tests](../netfish/tests/test_campaign.py) · [Gateway regressions](../netfish/tests/test_campaign_gateway_errors.py) · [Verifier tests](../verifier/tests/) · [Permutation tests](../permutation_engine/tests/)
