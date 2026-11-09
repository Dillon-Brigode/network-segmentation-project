# Network verifier

Verify saved scanner runs against their preserved policy intent, label what
each injected mutation should have changed, and aggregate a campaign into
detection tables. The verifier uses Python's standard library and the existing
permutation engine configuration loader. It does not start Mininet, send
traffic, or apply mutations to live networks.

```bash
python3 -m verifier experiment RUN_DIR --intent "config/small network" -o OUT
python3 -m verifier label BATCH_DIR -o labels.json
python3 -m verifier diff BASELINE/report.json CASE/report.json
python3 -m verifier campaign BATCH_DIR -o EVALUATION_DIR
python3 -m verifier import-unifi EXPORT_DIR --deployment deployment.json -o BUNDLE_DIR
```

`python3 -m verifier.experiment ...` remains available for the first command.

## Verify one scanner run

From the repository root:

```bash
python3 -m verifier experiment /tmp/scanner-run \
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

### Classification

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
Precision/recall and mutation detection rates require independent fault labels;
the label and campaign commands below supply them for the TCP observer scope.

## Expected-effect labels

A verification report says whether the network agreed with intent. It cannot
say whether a mismatch is the injected fault, or whether a clean report means
the fault was missed or simply invisible to dedicated observers. Labels answer
that from configuration alone:

```bash
python3 -m verifier label Reports/netfish-all-fast.e8WNUL/small-network -o /tmp/small-labels.json
```

The batch directory supplies the preserved `intent/`, the frozen `plan.json`,
and `mutations.json`. For each mutation the label applies the patch to a copy
of the baseline and predicts every planned cross-VLAN cell with a forwarding
model (`verifier/topology.py`) for both the baseline and the mutated
configuration. Cells whose predicted verdict changes are the expected effect.
The model never reads observations or verifier output, so a match between a
label and a live run is independent evidence rather than a tautology.

The model's assumptions are recorded in every label under `basis`:

- OVS access ports carry one untagged VLAN and drop tagged frames; trunk ports
  carry only their allowed VLANs tagged and drop untagged frames; a switch port
  without a `switch_port` entry trunks every tagged VLAN.
- Router VLAN subinterfaces send and receive tagged frames; the router holds
  only connected routes and forwards by longest prefix match.
- A host answers ARP for its own address, replies directly to peers inside its
  configured prefix, and otherwise uses its default gateway, which must be the
  router address on the host's actual VLAN segment.
- Hosts do not forward; a gateway that is another host or an unused address
  loses traffic. Only the SYN direction is policy-checked.

Each label has an `observability`:

| Observability | Meaning |
| --- | --- |
| `observable` | At least one planned cell is predicted to become a violation; `expected_violations` lists the cells and verdicts |
| `control_loss_only` | No violation, but a target's local service control is predicted to fail; the verifier reports those cells inconclusive |
| `unobservable` | No planned cell changes; the mutation may still affect named-host, same-VLAN, UDP, ICMP, or unscanned traffic |
| `unsupported` | Protocol-service rules (mDNS, UPnP, IGMP, NAT) are outside this scope; use v3 evidence |
| `error` | The patch does not apply, hashes disagree, or the baseline model disagrees with the plan; the label is not usable |

Every predicted failure carries reasons naming the broken element, for example
`the router's VLAN 10 attachment on s1 is trunk 20,30, which does not carry
tagged VLAN 10`. Unobservable instances are common: with `--max-per-rule 1`
the engine's first instance of a host-rule class is a named-host rule that
dedicated observers never match, while later instances of the same class (a
VLAN rule, or a wrong gateway on a serviced host) are observable. Labeling the
full manifest before a campaign shows which instances are worth running.

On the retained October 26, 2026 batch, the labels for all 75 mutation cases
across the four configurations predict exactly the violation cells the live
scanner recorded, and every `no_mismatch_observed` case is labeled
unobservable. All 901 generated mutations on the three core configurations
label without model errors. These are agreement checks against saved evidence,
not proof that the model is right for configurations it has not seen.

## Detection outcomes

`verifier.detection.match_detection(label, report)` compares the expected cells
with the records of a saved `report.json`:

| Outcome | Condition |
| --- | --- |
| `detected` | Every expected violation cell has the same verdict in the report and no other violation is present |
| `detected_with_unexpected` | Every expected cell matched, but the report also has violations outside the label |
| `partially_detected` | Some expected cells matched; others were passes or inconclusive |
| `missed` | No expected cell matched and at least one was observed as a pass |
| `inconclusive` | No expected cell matched and all of them were inconclusive or missing; or an unobservable case with incomplete evidence |
| `control_loss_confirmed` / `control_loss_not_observed` | For `control_loss_only` labels, whether the predicted control loss appeared |
| `no_effect_confirmed` | Unobservable label, complete evidence, no violations (a true negative for this scope) |
| `unexpected_findings` | Violations where the label predicts none; investigate both the label and the run |
| `evidence_missing`, `unsupported`, `label_error` | No report, out-of-scope rule, or unusable label |

A violation on an unrelated cell never counts as detecting the injected fault.

## Campaign evaluation

```bash
python3 -m verifier campaign Reports/netfish-all-fast.e8WNUL -o /tmp/evaluation
```

The input is a v2 batch directory, the root of a `standard`/`all` suite, or a
v3 fixture suite. Saved summaries record absolute paths from the lab VM; the
evaluator resolves evidence by its conventional relative location first. The
output directory must be new or empty and receives `campaign.json`,
`cases.csv` (one row per case), `classes.csv` (one row per class and
configuration plus an all-configurations row), `clean_controls.csv`, and
`campaign.md` with the tables below.

For v2 batches every mutation is labeled from the preserved intent, every case
report is matched, and the clean baseline becomes a clean control. Class rows
report attempted, observable, observable with complete evidence, detected,
partially detected, missed, inconclusive, unexpected findings, control-loss
only, unobservable, evidence missing, and the detection rate with its
denominator (`detected / observable with complete evidence`; `classes.csv` also
has `detected / observable attempted`). Classes the manifest did not generate
appear with zero attempts. Clean controls report runs, clean runs, false
alerts, evaluated probes, and the probe-level false-alert rate. One baseline per
batch is an observation of zero false alerts in that run, not a general rate.

For v3 suites the fault-phase scanner results supply detection evidence (a
violation tagged with the injected class), baseline and restored phases are
clean controls, and fixture assertions are reported only as `fixture_status`.
Cases without scanner results are `fixture_only`.

Evaluations of the retained evidence are saved in
[`Reports/netfish-all-fast.e8WNUL-evaluation/`](../Reports/netfish-all-fast.e8WNUL-evaluation/campaign.md)
and [`Reports/v3-scanner-standard-001-evaluation/`](../Reports/v3-scanner-standard-001-evaluation/campaign.md).
Elapsed seconds in these tables include setup and teardown and are not
time-to-detect; alert latency needs a verification step during probing.

## Report differences

```bash
python3 -m verifier diff cases/baseline/verification/report.json \
  cases/trunk-to-access-476c72ce9bb8/verification/report.json
```

Lists cells whose outcome, local control, or verdict changed between two
reports of the same plan, cells present in only one report, and verdict
transition counts. Exit code 1 means differences exist, 0 none, 2 invalid
input. This describes what the scanner observed differently; attributing the
change to a mutation needs the label.

## Import a UniFi configuration

```bash
python3 -m verifier import-unifi examples/unifi-sample-export/classic \
  --deployment examples/unifi-sample-export/deployment.json -o /tmp/unifi-site
```

The importer maps a directory of saved UniFi Network API responses (networks,
devices, port profiles, clients, firewall rules or zone-based policies) to a
Netfish bundle that every other tool accepts: `network.json`, `links.json`,
and `policies.json`, plus an `import_report.json`. The
[sample export](../examples/unifi-sample-export/README.md) documents the file
layout, how to collect a real export with a read-only account, and the
deployment manifest that supplies the TCP services to verify and optional
client selection and node names.

What is mapped:

- Routed `corporate` and `guest` networks with an IPv4 subnet become VLANs
  (the untagged default network becomes VLAN 1); WAN, VLAN-only, and VPN
  networks are skipped and listed.
- The single gateway becomes the router, with an internal switch standing in
  for its LAN ports; UniFi switches become switches; access points become
  switches whose wireless clients attach as access ports in their VLAN.
  Uplinks come from each device's `uplink` record or LLDP neighbours.
- Port profiles decide tagging: native-only profiles are access ports; `All`
  and customized profiles are trunks (allowed lists include the native VLAN;
  customized profiles honour tagged lists, `block_all`, and excluded
  networks); disabled profiles drop the port and its clients.
- Clients with an IPv4 address inside a modeled network and a modeled switch
  port or access point become hosts. Clients behind an unmanaged switch,
  without an address, or on a disabled port are skipped with a reason.
- Classic firewall: enabled `LAN_IN` and `GUEST_IN` rules in `rule_index`
  order, with network, address, and address-group endpoints, port lists,
  ranges, and port groups, `tcp_udp` expansion, and the implicit final accept.
  Guest networks and networks with isolation enabled receive deny rules toward
  every other VLAN at the predefined position (index 3000). `*_LOCAL`, `WAN_*`,
  IPv6, disabled, and non-NEW-state rules are out of scope and listed.
- Zone-based firewall: enabled policies in `index` order, including predefined
  ones, with zone, network, and IP matching targets and specific or
  port-group destination ports; traffic matching no policy is blocked.
  Policies touching External, Gateway, or VPN zones without modeled networks
  are out of scope.

Host-scoped rules (an address or address group on one side and a network on
the other) expand to host pairs among modeled clients. Because Netfish
evaluates host rules before VLAN rules, an import is refused when a UniFi host
rule is ordered after an overlapping VLAN rule with the opposite action, since
that order cannot be expressed. The same holds for egress rulesets
(`LAN_OUT`, `GUEST_OUT`), source ports, MAC and IPsec matching, negated
matches, schedules, application, region, and web targets, and port ranges
above 1024 ports: they are reported as unsupported and the bundle is not
written unless `--allow-partial` is given. Exit codes are 0 for a complete
import, 1 for a partial import written with `--allow-partial`, and 2 when the
bundle was refused or the export is unusable.

The report records every mapped object with its UniFi origin, every skipped
construct with a reason and severity, the modeling assumptions, and a
`decisions` table: the expected action for each declared TCP service from an
observer in every other VLAN and from every modeled client. Validate those
decisions against the controller before relying on the import. The field
mapping follows the UniFi Network API data model and has been exercised only
on the synthetic sample exports; a real export may use field variants that
need adjustment. The scanners' observer addresses are chosen from the top of
each subnet, which a real network must have free.

## Python API

```python
from verifier.experiment import run_experiment
from verifier.labels import label_mutation, load_batch_inputs
from verifier.detection import match_detection
from verifier.campaign import evaluate, write_campaign
from verifier.unifi import import_unifi

report = run_experiment("/tmp/scanner-run", intent_directory="config/small network")
report.write("/tmp/verification")

baseline, plan, manifest = load_batch_inputs("Reports/netfish-all-fast.e8WNUL/small-network")
label = label_mutation(baseline, plan, manifest.mutations[0])
detection = match_detection(label, report.to_dict())

evaluation = evaluate("Reports/netfish-all-fast.e8WNUL")
write_campaign(evaluation, "/tmp/evaluation")

bundle, import_report = import_unifi("examples/unifi-sample-export/classic",
                                     {"services": {"NAS": [{"protocol": "tcp", "port": 8000}]}})
```

`compare.compare()` accepts parsed plan, inventory, and segmentation values.
`classify.classify()` handles a single expectation/observation pair.
`metrics.calculate_metrics()` summarizes typed `results.ProbeResult` objects.
`policy.decide()` evaluates host and VLAN rules for actual endpoint identities.
`topology.ForwardingModel` predicts cross-VLAN and local-control paths.
`diff.diff_reports()` differences two report dictionaries.
`unifi.import_unifi()` maps a UniFi export to a bundle and an import report.

## Tests

```bash
python3 -B -m unittest discover -s verifier/tests -p 'test_*.py' -v
```

Tests use saved observations, real repository policies, hand-built topology
scenarios, a synthetic batch produced by the v2 runner with a simulated
scanner, the synthetic UniFi sample exports, and the retained live batches when
present. They do not verify live packet forwarding, exercise Mininet, or talk
to a UniFi controller.
