# Netfish: Midsemester Status and Next Steps

**Project:** Differential Verification of Network Segmentation Policy  
**Team:** Elliott Simpson, Ian Stanton, and Dillon Brigode  
**Course:** CSE 5472 — Information Security Projects  
**Prepared:** October 26, 2026  
**Evidence basis:** Retained batch completed October 26, 2026, 7:02:18 p.m. EDT / 23:02:18 UTC

This document maps the remaining proposal requirements to implementation work,
existing files, proposed additions, and acceptance checks. It is a planning
document: the proposed modules and capabilities below have not been implemented
by creating this document.

Implementation extensions belong under `batch config/`. Preserve the v1
permutation engine and v1 verifier unchanged. Existing v1 files referenced below
are design references and reusable components, not edit targets. Proposed
filenames are suggestions and do not imply those files currently exist.

## Current position and scope

The [proposal](<InfoSec Proposal.pdf>) calls for a command line artifact with
configuration parsing, active probing, differencing, and a written report. Its
final evaluation has two axes:

1. Thirty realistic Layer 2–4 fault classes across three standardized Mininet
   testbeds, measuring detection rate, time-to-detect, and false positives on
   clean baselines.
2. Runs on team members' home-lab networks, with at least one genuine discrepancy
   found and validated on a live network.

The original small, medium, and large configurations are the three core
testbeds. The super-large configuration is additional scalability evidence.
An exhaustive super-large mutation campaign is not required by the proposal.
The team's 3,000–4,000-run target is an experiment-budget goal; it is separate
from the proposal's requirement for 30 distinct fault classes.

### Demonstrated capabilities

- The v2 runner preserves original intent, generates mutations, creates a fresh
  Mininet network for each case, collects observations, tears down the network,
  and runs verification against the preserved intent.
- Distributed observers support all four configured topologies.
- VLAN workers run concurrently within one testbed. Testbed cases remain
  sequential. Eight workers were used in the retained optimized batch.
- Switch-port configuration is batched, progress is displayed, and lifecycle
  checkpoints record memory and build/cleanup stages.
- Memory guards and bounded shell joins reduce resource and teardown problems.
- The last recorded v2 automated verification passed 56 tests. Those tests
  include simulated scanner evidence and owned-process cancellation tests;
  live packet-forwarding evidence comes from the saved Mininet runs.

### Core testbeds and mutation generation

| Configuration | Endpoint hosts | Observer VLANs | Scored TCP checks per case | Applicable existing classes | Validated generated mutations |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small | 8 | 3 | 6 | 18 | 128 |
| Medium | 10 | 4 | 12 | 20 | 192 |
| Large | 15 | 4 | 18 | 19 | 581 |
| **Total / union** | — | — | — | **20 distinct classes** | **901 mutations** |

The engine registers 22 classes. `POLICY_PORT_REPLACE` and `POLICY_ORDER_SWAP`
currently have no generated instances on these three baseline configurations.
The checks above cover declared cross-VLAN TCP services, not every possible
host/port pair. Generation validates configuration compatibility; it does not
establish that every mutation has an observable effect in the current scan scope.

### Saved live evidence

The retained [optimized all-configuration summary](netfish-all-fast.e8WNUL/summary.json)
and [CSV](netfish-all-fast.e8WNUL/summary.csv) record a completed run across all four
configurations, from 6:05:10 p.m. to 7:02:18 p.m. EDT on October 26, 2026. Total
elapsed time was 3,428.001 seconds, approximately 57 minutes 8 seconds. The root
suite and all four configuration summaries report `completed` with exit code 0.
All 79 case lifecycle files record `stopped` without cleanup errors.

The [super-large child summary](netfish-all-fast.e8WNUL/super-large-network/summary.json)
and [CSV](netfish-all-fast.e8WNUL/super-large-network/summary.csv) include these
1,000-host, 50-observer baseline and default-policy mutation cases:

| Case | Elapsed time, including setup and teardown | Evaluated checks | Violations | Missing / inconclusive | Final cleanup stage |
| --- | ---: | ---: | ---: | --- | --- |
| Clean baseline | 172.086 s | 490 | 0 | 0 / 0 | `stopped`, no errors |
| Default action changed from deny to allow | 134.631 s | 490 | 380 | 0 / 0 | `stopped`, no errors |

Baseline segmentation took 41.383 seconds; segmentation in the default-policy
mutation case took 3.249 seconds. These are phase durations, not time-to-detect.
The preserved logs and lifecycle records are the resource and runtime evidence
for this retained run.

The completed batch contains these case outcomes:

| Configuration | Clean baselines | Mutation cases marked `detected` | `no_mismatch_observed` mutation cases | Total completed cases |
| --- | ---: | ---: | ---: | ---: |
| Small | 1 | 8 | 10 | 19 |
| Medium | 1 | 9 | 11 | 21 |
| Large | 1 | 8 | 11 | 20 |
| Super-large | 1 | 7 | 11 | 19 |
| **Total** | **4** | **32** | **43** | **79** |

This batch selected one instance per applicable class for each configuration.
It was not an exhaustive 901-mutation campaign on the original three testbeds.
The retained folder includes its intent snapshots, manifests, raw observations,
per-case verification reports, and lifecycle records. Earlier experiment folders
and standalone console logs are not needed to follow the evidence links here.

`detected` currently means complete evidence contains a policy mismatch. It is
not yet a general assertion that the mismatch matches an independently labeled
fault. `no_mismatch_observed` is not automatically a false negative: dedicated
observer identities do not exercise many host-specific changes. Ground-truth
matching is part of the remaining work.

One default-policy mutation yielding 380 discrepancy cells is **one injected
fault instance detected**, not 380 distinct mutation experiments.

### Requirement-to-work mapping

| Requirement | Current position | Remaining workstream |
| --- | --- | --- |
| End-to-end CLI on Mininet | Working for the supported JSON/TCP scope | Preserve and extend it |
| Thirty exercised fault classes | 22 registered; 20 represented on the base fixtures | Steps 1–3 |
| mDNS, UPnP, IGMP, hairpin NAT | No complete implementation in the inspected pipeline | Steps 2–3 |
| Detection rate and clean-baseline false positives | Per-case mismatch/coverage counts exist; general independent fault labels and campaign aggregation are missing | Step 4 |
| Time-to-detect | Whole-case duration exists; fault-activation-to-alert timing is missing | Step 4 |
| Real prosumer configuration parser | Current input is the Netfish lab JSON format | Step 5 |
| Home-lab evaluation and genuine finding | No verified home-lab finding recorded in the inspected artifacts | Steps 5 and 7 |
| Written final report and reproducible artifact | Existing progress/runbook documents and raw reports | Steps 6–7 |

Automatic root-cause attribution is a stretch goal in the proposal. Reliable
detection, honest measurement, and validated evidence take priority.

## 1. Complete coverage of the existing classes

### Files to inspect

| Existing file | What to inspect |
| --- | --- |
| [permutation_engine/rules.py](../permutation_engine/rules.py) | `policy_port_replace`, `policy_order_swap`, their applicability conditions, and the existing registry |
| [permutation_engine/model.py](../permutation_engine/model.py) | Host/VLAN membership and declared service-port discovery |
| [planning_v2.py](<../batch config/planning_v2.py>) | Dedicated observer placement, source identities, target selection, and frozen baseline scope |
| [lab_v2.py](<../batch config/lab_v2.py>) | Access to original Mininet nodes and worker namespaces |
| [scanner_v2.py](<../batch config/scanner_v2.py>) | Source-job construction and collection |
| [Small policies](<../config/small network/policies.json>), [medium policies](<../config/medium network/policies.json>), [large policies](<../config/large network/policies.json>) | Existing rule forms and opportunities for explicit fixtures |
| [test_scanner_v2.py](<../batch config/tests/test_scanner_v2.py>) | Current planning, lifecycle, and simulated full-scope integration coverage |

### Implementation thinking

Create versioned fixture copies under a proposed `batch config/fixtures/`
directory instead of rewriting the baselines used by earlier reports. Retain
their `network.json`, `links.json`, and `policies.json` structure where possible.
Each changed fixture gets a new baseline hash and regenerated mutation manifest.

For `POLICY_PORT_REPLACE`, provide a single-port policy and a different declared
service port at the same destination host or VLAN. The test must assert the
specific reachability changes caused by replacing the policy port.

For `POLICY_ORDER_SWAP`, provide opposite-action rules with the same scope and
overlapping protocol/port matches. Their first-match order must change the
expected result. A syntactic reorder with no behavioral effect is insufficient.

Add a source mode that executes probes inside actual endpoint namespaces for
host-specific rules, addressing faults, and device-placement faults. Keep
expected identity and VLAN membership tied to the original intent. Measuring a
misplaced host must not silently redefine its intended VLAN to the mutated one.
Expectation evaluation for host rules also needs the v2 verifier work in Step 3.

### Completion criteria

- Both previously absent classes produce valid, relevant mutations.
- Each fixture has a clean baseline and an independently specified expected
  mismatch set for its controlled fault.
- A host-specific policy test uses the actual source endpoint identity.
- A gateway or placement test measures behavior from the affected endpoint.
- The report identifies supported, inapplicable, and unobservable cases distinctly.

## 2. Implement the eight additional classes as live faults

### Files to inspect

| Existing file | What to inspect |
| --- | --- |
| [permutation_engine/engine.py](../permutation_engine/engine.py) | Baseline preservation, accepted mutations, validation, and deterministic generation |
| [permutation_engine/mutation.py](../permutation_engine/mutation.py) | Stable identifiers, patch metadata, and baseline hashes |
| [lab_v2.py](<../batch config/lab_v2.py>) | Testbed setup, service lifecycle, and owned-resource cleanup |
| [run_batch.py](<../batch config/run_batch.py>) | Preparation, case execution, partial results, and suite stopping conditions |
| [network_policy.py](../examples/mutation-setup-test/network_policy.py) | Existing IPv4 forwarding policy compiler and its current limits |

### Proposed additions

- `batch config/mutations_v2.py`: additional case generation and a v2 registry
  that reuses the existing engine without editing it.
- `batch config/faults_v2.py`: fault preparation, injection, activation checks,
  and cleanup hooks.
- `batch config/protocol_lab_v2.py`: protocol services and runtime test fixtures.
- `batch config/coverage_plan_v2.json`: the class definitions and applicability
  matrix agreed by the team.

The proposal names protocol families, not eight specific new fault definitions.
Choose eight distinct failures before claiming the 30-class scope is complete.
Two definitions per family could organize the work, but different names must
represent different mechanisms or meaningful configuration errors.

Each class specification should identify its class ID, prerequisites, target
objects, original intended behavior, injected action, activation evidence,
expected observable effect, health controls, detection deadline, and cleanup.
Runtime-only faults should use a v2 manifest or sidecar; compatibility with the
old JSON validator must not be presented as validation of a new runtime feature.

### Protocol-specific experiment requirements

| Family | Required experiment |
| --- | --- |
| mDNS | Advertise a uniquely named service, query from a defined source VLAN, and detect a response across a prohibited boundary. Unique per-trial service names help avoid cached evidence. |
| UPnP | Run a mapping-capable gateway, create or modify a mapping, confirm its runtime state, and probe the mapped service from an explicitly prohibited source. Mapping API success alone is insufficient. |
| IGMP / multicast | Run a known sender, intended receiver, and excluded receiver. Record group membership and actual packet delivery. Keep membership/flooding properties distinct from inter-VLAN forwarding properties. |
| Hairpin NAT | Probe an internal service through its externally mapped address and verify the intended source-to-destination policy. Define the forbidden path or incorrect translation precisely; hairpinning itself is legitimate behavior. |

mDNS is designed for local-link operation; see [RFC 6762](https://www.rfc-editor.org/info/rfc6762/).
UPnP mapping creation/removal is defined in the [WANIPConnection specification](https://upnp.org/specs/gw/UPnP-gw-WANIPConnection-v1-Service.pdf).
OVS exposes multicast snooping and flooding controls in its [database schema documentation](https://www.openvswitch.org/support/dist-docs/ovs-vswitchd.conf.db.5.html).
Hairpin translation behavior is described in [RFC 4787, section 6](https://www.rfc-editor.org/info/rfc4787/).

### Completion criteria

For every new class, demonstrate a clean baseline, confirmed activation, a
matching observed discrepancy, saved evidence, and successful cleanup. Begin
with one live instance per class before expanding candidate counts or repetitions.
Verify actual protocol/network behavior, rather than manufacturing a discrepancy
by altering the expected-result file.

## 3. Extend the v2 probes and verifier

### Files to inspect

| Existing file | What to inspect |
| --- | --- |
| [scanner_v2.py](<../batch config/scanner_v2.py>) | Inventory-before-segmentation ordering and evidence collection |
| [execution_v2.py](<../batch config/execution_v2.py>) | Bounded concurrency, cancellation, subprocess ownership, and ordered result saving |
| [scanner_1.0/probes.py](../scanner_1.0/probes.py) | Existing job validation, TCP probing, outcomes, and timestamps; read-only reference |
| [scanner_1.0/reporting.py](../scanner_1.0/reporting.py) | Service controls and comparison scope; read-only reference |
| [verifier/compare.py](../verifier/compare.py), [classify.py](../verifier/classify.py), [results.py](../verifier/results.py) | Current validation, TCP classification, and evidence/result schema; read-only references |

### Proposed additions and behavior

Add `batch config/probes_v2.py`, `batch config/observations_v2.py`, and
`batch config/verifier_v2.py`. Reuse established TCP behavior where possible,
while defining explicit representations for protocol-specific observations.

Records should identify the trial, source endpoint and VLAN, destination,
protocol, relevant service/group/mapping, expected policy decision, health
controls, outcome, timestamps, and collection errors. NAT tests may need a
backend witness identifying the endpoint that actually received traffic.
Protocols without transport ports must not be forced into a TCP-port schema.

Evaluate host-specific expectations when actual endpoint identities are used.
Keep intended policy separate from runtime observations and preserve the original
baseline throughout the experiment.

A missing response can mean isolation, a failed sender/service, a membership
problem, or failed collection. Use protocol-appropriate positive controls to
distinguish those cases. Unsupported and incomplete evidence should remain
explicit instead of being counted as successful isolation.

Preserve the current process and lifecycle protections: bounded worker counts,
one testbed at a time, cancellation before teardown, memory checks, and saved
partial evidence.

### Completion criteria

- The v2 verifier scores every protocol claimed by the class registry.
- Saved evidence can be verified offline without rerunning the network.
- Host-specific policy expectations are evaluated using endpoint identities.
- Tests cover positive, negative, unavailable-service, and incomplete-evidence cases.
- Live experiments establish forwarding behavior; mocked evidence alone is not
  used to claim protocol support.

## 4. Implement ground truth and evaluation metrics

### Files to inspect

| Existing file | What to inspect |
| --- | --- |
| [run_batch.py](<../batch config/run_batch.py>) | `prepare`, `run_case`, `save_summary`, the smoke assertion, and when verification currently runs |
| [verifier/metrics.py](../verifier/metrics.py) | Agreement/coverage metrics and the explicit distinction from detector recall |
| [runtime_v2.py](<../batch config/runtime_v2.py>) | Resource snapshots and lifecycle timestamps |
| [verifier/experiment.py](../verifier/experiment.py) | Offline verification and artifact loading; read-only reference |

### Proposed additions

Add `batch config/labels_v2.py` for expected fault effects and
`batch config/evaluation_v2.py` for campaign aggregation. Proposed evidence files
include `injection.json` and `timing.json` within each case directory.

**Expected-effect labels:** Record which discrepancy or property the injected
fault should produce. Match observations to those labels. An unrelated policy
mismatch must not count as detecting the injected fault. The labels need an
independent basis; they must not simply repeat the detector's verdict.

**Detection rate:** A primary end-to-end rate can count matching detections over
confirmed activated trials with an expected observable fault. Show inconclusive
trials within that accounting rather than silently removing them. Record failed
injection, setup failure, unsupported scope, and genuinely inapplicable cases
separately. Publish denominators with every rate.

**False positives:** Repeat independently clean controls. Report false alerts
per clean run and, where useful, per evaluated probe. Label the denominator so
probe-level and case-level rates cannot be confused. Zero violations in one
baseline run is an observation, not a universal zero-false-positive claim.

**Time-to-detect:** Record fault activation and the first matching verified alert.
The current runner verifies after the scanner exits; genuine alert timing needs
verification during probing or another explicit detection event. Prefer a ready
testbed with an explicit injection hook, then measure activation-to-alert using
one controller clock. Retain worker timestamps as evidence. State the timing
definition for faults activated during startup.

Whole-case `elapsed_seconds` includes setup and teardown and must retain that
meaning. Record build, probe, detection, and teardown timing separately. Report
sample counts, timing distributions, and undetected trials reaching the deadline.

### Completion criteria

Produce a per-class/per-testbed table containing attempted cases, activated
faults, matching detections, misses, inconclusive results, setup/injection
failures, detection timing, and clean-control results. Every summary row must
trace back to a manifest entry and saved evidence.

## 5. Add a real configuration importer and live backend

### Files to inspect

| Existing file | What to inspect |
| --- | --- |
| [permutation_engine/model.py](../permutation_engine/model.py) | Existing normalized lab configuration and semantic model; read-only reference |
| [planning_v2.py](<../batch config/planning_v2.py>) | Current dependence on a complete Mininet-style topology |
| [scanner_v2.py](<../batch config/scanner_v2.py>) | Coordination and collection boundaries |
| [execution_v2.py](<../batch config/execution_v2.py>) | Worker-launch interface that a live adapter could implement |
| [Proposal](<InfoSec Proposal.pdf>) | Real prosumer parser, active probing, and home-lab evaluation commitments |

### Proposed additions and scope

Choose one platform the team can actually export and evaluate, such as pfSense
or UniFi. A documented firewall/VLAN subset is sufficient to start; supporting
every feature on several platforms is not necessary for the first live study.

Proposed modules are `batch config/import_config_v2.py`,
`batch config/intent_v2.py`, a platform-specific file under
`batch config/parsers/`, and `batch config/live_backend_v2.py`.

The importer should preserve supported interface/zone assignments, source and
destination objects, protocols, ports, rule ordering, and default decisions.
Handle relevant translation semantics explicitly where those are in scope.
Report unsupported constructs instead of silently turning them into permissive
expectations. Check representative imported decisions against the original export.

The live backend should execute workers on existing hosts in the relevant VLANs
and collect results without constructing a Mininet network. A deployment
manifest can identify probe hosts, interfaces, addresses, VLANs, and scoped
targets. Keep this deployment inventory separate from imported intent where the
export does not describe physical topology or probe placement.

Do not require a real network to pretend it has a complete synthetic Mininet
topology. Share an intent/evidence model between backends while allowing their
deployment mechanisms to differ. Dynamic mapping or forwarding state collected
at runtime is evidence, not a reason to overwrite the original intended policy.

### Completion criteria

Import one real configuration export, manually validate representative expected
decisions, collect observations from existing hosts, and produce a discrepancy
report without invoking the Mininet builder.

## 6. Define and execute the final campaign

### Files to inspect

- [run_batch.py](<../batch config/run_batch.py>) for suite selection and case isolation.
- [Batch README](<../batch config/README.md>) for current commands and limitations.
- [V2 test files](<../batch config/tests/>) for the current regression coverage.
- The saved [all-configuration summary](netfish-all-fast.e8WNUL/summary.json) and
  [super-large child summary](netfish-all-fast.e8WNUL/super-large-network/summary.json) as examples
  of the existing artifact structure.

### Experiment plan

Create a proposed `batch config/evaluation_plan.json` that records the selected
fixtures, class applicability, mutation IDs, repetitions, clean controls,
concurrency, timeouts, trial ordering, and selection seed where sampling is used.

Every claimed class needs valid, observable instances across the three-testbed
campaign. A class can be inapplicable to a particular testbed, but the matrix must
make that visible. Do not count a registered class as evaluated solely because
its generator or unit test exists.

Separate these quantities in manifests and reports:

- **Class:** a distinct fault mechanism or configuration-error family.
- **Unique mutation:** a distinct fault instance applied to a particular baseline.
- **Repeated trial:** another execution of the same mutation for variability.
- **Probe/check:** an individual observation within a trial.

If all 30 classes apply to all three fixtures, 40 trials per class/configuration
would yield 3,600 mutation runs. Forty clean-control trials per configuration
would add 120, for 3,720 total runs. This is a possible allocation, not a
confirmed count of unique mutations. Adjust it after applicability and runtime
pilots are known.

For comparison, the current 901 mutations repeated four times would produce
3,604 mutation runs plus 12 baseline runs if executed as four complete sweeps.
That would still cover the current applicable classes, not the additional eight.
Fixture changes and new generators will change those counts.

The existing engine selects in deterministic order. A v2 sampler should record
its seed and method when choosing representative locations or instances rather
than always taking the first candidates. Benchmark new protocol trials before
scheduling thousands of them; current TCP timings do not establish their cost.

Keep one fresh testbed per case and use the existing cleanup and stopping rules.
The super-large testbed can remain a bounded scale experiment. There is no need
to enumerate or execute its roughly 138,000 raw candidates for this campaign.

### Completion criteria

The manifest accounts for every planned trial, result, failure, and exclusion.
Record configuration hashes, source version or archive hash, environment
versions, and execution settings. Reports show class coverage and case counts
without conflating repetitions or discrepancy cells with unique mutations.

## 7. Complete the home-lab study and final artifact

### Files to inspect

- [Proposal](<InfoSec Proposal.pdf>) for the final success criteria.
- [Repository README](../README.md) and [batch README](<../batch config/README.md>)
  for CLI documentation.
- [Scanner verification runbook](SCANNER_VERIFICATION.md) for the existing
  baseline/fault demonstration.
- [Project Update 2](<Project Update 2.md>) and [October 4 progress update](PROJECT_UPDATE_2026-10-04.md)
  for historical status and earlier open problems.

### Home-lab evidence

Run the supported importer and live backend on a team member's network. For a
genuine discrepancy, preserve the imported intent, deployed scope, raw
observations, reported discrepancy, and manual validation. Explain what the
configuration promised, what the network did, and how the team confirmed the
finding. If corrected, retain a follow-up observation when feasible.

A deliberately injected lab fault belongs in the mutation evaluation. It does
not substitute for the proposal's genuine live-network finding. If a live run
finds no discrepancy, report that result accurately and continue the study;
do not manufacture a finding or claim success from an inconclusive observation.

### Proposed reporting additions

- `batch config/report_v2.py`: generate tables and figures from saved labeled results.
- `Reports/FINAL_REPORT.md`: methods, evaluation results, limitations, and reproduction instructions.
- `Reports/LIVE_NETWORK_FINDINGS.md`: the live study and validated discrepancies.

The report should explain the intended and observed models, the 30-class
taxonomy, testbed applicability, unique/repeated trial counts, detection rate,
false positives, timing distributions, setup failures, and incomplete evidence.
Use the retained super-large batch results as the additional scalability evidence.

Document the supported native configuration subset and protocol scope. Keep
automatic attribution claims proportional to the evidence; manually validated
causes can be reported without claiming a general attribution engine exists.
Prepare shareable configuration examples and evidence with credentials and
unnecessary personal details removed.

Older progress documents describe problems that have since been resolved, such
as the original single-switch observation restriction. Use current evidence for
the final report and retain the older documents as historical snapshots.

### Completion criteria

Another teammate can reproduce a representative clean baseline and injected
fault using the documented CLI, trace reported measurements to saved artifacts,
and inspect at least one manually validated genuine home-lab discrepancy.

## Recommended implementation order and team handoff

| Checkpoint | Deliverable | Dependencies |
| --- | --- | --- |
| A | Missing existing-class fixtures and an actual-endpoint policy test | Step 1 and host-aware expectations from Step 3 |
| B | One new protocol class working end to end, with activation evidence, a matching alert, timing, and cleanup | A small vertical slice of Steps 2–4 |
| C | All 30 class definitions finalized and supported by live observable fixtures | Expand the pattern validated in B |
| D | One real configuration importer and live probe deployment | Step 5; can proceed alongside protocol work |
| E | Pilot timings, labels, clean controls, and finalized campaign manifest | Steps 4 and 6 |
| F | Completed campaign, genuine home-lab finding, and reproducible written report | Steps 6–7 and the live adapter |

Suggested workstreams are fault fixtures/runtime injection, probes/verification,
and native parsing/live deployment/evaluation reporting. Assign owners as a team;
these are work boundaries rather than changes to existing ownership.

The immediate integration milestone should be **one new protocol fault with a
clean baseline, confirmed activation, correct detection, measured alert latency,
and successful teardown**. Validate that path before scaling to thousands of
trials. Preserve the currently working TCP path as a regression control.

## Current reproduction commands and evidence handling

These commands exercise capabilities that already exist. They do not implement
the proposed protocol, parser, or evaluation modules. Run one Mininet experiment
at a time and wait for an active run to finish before starting another.

Run the existing v2 automated checks:

```bash
cd /home/dev/info-sec-netfish
python3 -B -m unittest discover -s "batch config/tests" -p 'test_*.py' -v
```

Run one instance per applicable existing class on the original three testbeds:

```bash
NETFISH_STANDARD="$(mktemp -d "$PWD/Reports/netfish-standard.XXXXXX")"
sudo /usr/bin/python3 -u -B "batch config/run_batch.py" batch standard \
  --max-per-rule 1 --workers 8 --min-free-mib 6144 \
  -o "$NETFISH_STANDARD"
```

Run the bounded full-topology scale demonstration:

```bash
NETFISH_SCALE="$(mktemp -d "$PWD/Reports/netfish-super-smoke.XXXXXX")"
sudo /usr/bin/python3 -u -B "batch config/run_batch.py" smoke \
  "config/super large network" \
  --workers 8 --max-live-hosts 1000 --min-free-mib 6144 \
  -o "$NETFISH_SCALE"
```

The host limit is a workload budget, not a RAM allocation. The memory flag is an
available-RAM safety threshold, not a 6 GiB usage cap or reservation. Resource
guards reduce risk; abrupt process kills and VM resets can still interrupt cleanup.

Store experiment artifacts under `Reports/` so they survive a reboot. Preserve:

```text
intent/                         original configuration snapshot
plan.json                       observation scope and baseline identity
mutations.json                  selected mutations and exact changes
summary.json / summary.csv      case outcomes, settings, and elapsed time
cases/<case>/scanner.log        scanner diagnostics
cases/<case>/scan/              raw observations and lifecycle evidence
cases/<case>/verification/      discrepancy records and current metrics
```

Check the root and per-configuration summaries together. A completed batch with
exit code 0 can include `no_mismatch_observed` cases; it does not establish that
every fault was detected. Inspect `lifecycle.json` for `stopped` and cleanup errors
when assessing teardown. Keep completed and partial evidence, and use the
independent labels from Step 4 for final detection claims.
