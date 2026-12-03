# Netfish Project Update 3

Names: Elliott Simpson, Dillon Brigode, Ian Stanton  
Date: November 9, 2026 · CSE 5472

[GIT](https://github.com/Dillon-Brigode/network-segmentation-project.git)

## MILESTONES

- **Completed:** Expanded the engine from 22 to **30 mutation classes** and implemented scanner v3, protocol fixtures, and offline verification.
- **Validated:** Ten policy/protocol recipes across small, medium, and large Mininet networks: **30 detected fault cases**, with clean baseline and restored phases.
- **In progress:** A **2,500-configuration campaign**, selected from **7,522 distinct pregenerated mutants**, now connects mutation generation, scanner v3, and verification.

## ACCOMPLISHED

- **Elliott Simpson:** Built scanner v3 with actual endpoint identities, service-health controls, protocol probes, saved evidence, and a portable Python bundle with namespace/SSH transports.
- **Ian Stanton:** Added eight mDNS, UPnP, IGMP, and hairpin NAT classes. All ten v3 recipes now apply engine-generated patches and render the resulting configuration into real daemon or forwarding settings.
- **Dillon Brigode:** Added expected-effect labels, matching of specific discrepancy cells, and per-class campaign tables. Implemented UniFi/pfSense importers and a UniFi export collector, with explicit unsupported-feature reporting.
- **Team integration:** Preserved original intent through fresh mutant lab builds; added background execution, progress checkpoints, cleanup checks, and recovery that retains completed results.

## OPEN PROBLEMS

- The full campaign is unfinished. A registered class or generated configuration does not establish an observable, detected fault; final rates must account for inconclusive and unobservable cases.
- Fault-activation-to-alert timing remains unmeasured. Native parsers have synthetic-export coverage; real UniFi compatibility and a genuine home-lab finding remain unvalidated.

## ACTION ITEMS

- Finish the campaign and publish detection, coverage, failures, and clean-control results by class and testbed; add alert-latency measurements.
- Import a real UniFi export, check representative policy decisions against the device, deploy probes in its VLANs, and manually validate findings.
- Consolidate the final report and reproduction artifact. Appendix A maps completed work to the midsemester next steps.

<div style="page-break-before: always; break-before: page;"></div>

# Appendix

This appendix supports the one-page update above. Shell commands run from the
repository root. Python excerpts use the surrounding implementation's imports
and local variables; omissions are identified where relevant. Generating a
configuration, validating a fixture, and detecting a fault in a live run are
reported separately.

## A. Progress against the midsemester next steps

The reference is [Midsemester Status and Next Steps](MIDSEMESTER_NEXT_STEPS.md),
prepared October 26. Its proposed filenames were design suggestions; the team
implemented the newer probe/runtime work under `netfish/` and the verification and
parsing work under `verifier/` and `parsers/`.

| Midsemester workstream | Status in Update 3 | Completed work and remaining acceptance checks |
| --- | --- | --- |
| **1. Complete existing-class coverage** | **Fixture and endpoint implementation completed; broad evaluation in progress** | Port replacement and policy-order fixtures now produce meaningful faults. Scanner v3 uses actual named endpoints, addressing the observer-identity limitation. The current campaign exercises placement, gateway, and policy mutations; applicability and unobservable cases remain explicit. This does not yet establish detection of every class. |
| **2. Add eight live protocol classes** | **Implemented; fixed-recipe live evidence available** | Two classes each cover mDNS, UPnP, multicast/IGMP, and hairpin NAT. The retained fixed-recipe run demonstrates actual protocol behavior; the November 8 refactor generates faults through the engine and compares rendered settings with that retained evidence. Arbitrary instances still need campaign results. |
| **3. Extend probes and verification** | **Implemented for the documented scope** | Actual endpoint namespaces, protocol probes, positive controls, saved evidence, portable deployment, and offline verification exist. Generic service checks cover declared IPv4 TCP services; protocol probes have explicit scopes. Physical SSH deployment remains to be validated. |
| **4. Add ground truth and evaluation metrics** | **Partially completed** | Configuration-derived expected effects, matching of specific discrepancy cells, detection tables, coverage accounting, and clean-control results exist. Fault-activation-to-alert timing and stronger repeated-control estimates remain outstanding. |
| **5. Add a native importer and live backend** | **Implementation completed; real-device acceptance pending** | UniFi classic/zone-based and pfSense importers, a UniFi collector, and scanner namespace/SSH transports exist. Representative imported decisions and forwarding behavior have not yet been checked against a real device. |
| **6. Define and execute the final campaign** | **Preparation completed; execution in progress** | The manifest freezes 2,500 distinct cases across all 30 classes, their baselines, settings, patches, and expected effects. All 7,522 distinct generated bundles are saved. Final measured class/testbed results are pending. |
| **7. Complete the home-lab study and final artifact** | **Pending** | CLI/runbook and evidence organization are available. The real UniFi study, a manually validated genuine discrepancy, and the final evaluation report remain to be completed. |

The earlier 3,000–4,000-run example was an experiment-budget suggestion, not a
requirement for that many unique configurations. The current target is **2,500
distinct mutated configurations**, with no repeated trial counted as additional
uniqueness. The proposal's separate **30-class** requirement remains visible in
the coverage tables.

## B. Contributions and source history

| Team member | Relevant pushes | Main contribution |
| --- | --- | --- |
| Elliott Simpson (`Jur1nforest`) | [`543fbac`](https://github.com/Dillon-Brigode/network-segmentation-project/commit/543fbac), November 1 | v3 runtime/fixtures, the portable scanner, endpoint transports, protocol checks, and retained live scanner evidence. |
| Ian Stanton (`i-stanton`) | [`4fbd50e`](https://github.com/Dillon-Brigode/network-segmentation-project/commit/4fbd50e), November 8 | Eight engine protocol classes, protocol-service schema/validation, engine-backed fixture mutations, configuration renderers, and comparison tests against retained settings. |
| Dillon Brigode | [`21eac90`](https://github.com/Dillon-Brigode/network-segmentation-project/commit/21eac90), [`c01883e`](https://github.com/Dillon-Brigode/network-segmentation-project/commit/c01883e), [`7ab322e`](https://github.com/Dillon-Brigode/network-segmentation-project/commit/7ab322e), November 9 | Expected-effect labeling, detection matching, report aggregation, UniFi/pfSense parsing, export collection, and importer tests. |

The larger generated campaign, actual-endpoint verification adapter, and recent
runtime-recovery repair are **current working-tree integration changes**. They
combine these contributions but are not attributed to the pushed commits above.

### Eight added protocol classes

| Family | Class IDs | Observed property |
| --- | --- | --- |
| mDNS | `MDNS_REFLECTOR_SCOPE_LEAK`, `MDNS_SERVICE_FILTER_LEAK` | Discovery outside the intended VLAN scope or service-type allowlist. |
| UPnP | `UPNP_UNTRUSTED_CLIENT_MAPPING`, `UPNP_THIRD_PARTY_MAPPING` | An unauthorized client creates a mapping, or a client maps another host. |
| IGMP/multicast | `IGMP_NONMEMBER_FLOOD`, `IGMP_INTERVLAN_FORWARD_LEAK` | Trial multicast reaches a nonmember port or an excluded VLAN. |
| Hairpin NAT | `HAIRPIN_SOURCE_SCOPE_BYPASS`, `HAIRPIN_WRONG_BACKEND` | An excluded source reaches a reflected service, or reflection reaches the wrong backend. |

These join the existing 22 topology, addressing, and firewall classes. Protocol
classes require the corresponding `protocol_services` baseline settings;
registering a class does not make it applicable to every configuration.

## C. Evidence and the meaning of the counts

### Retained experiments

| Evidence set | Recorded result | Interpretation |
| --- | --- | --- |
| [Fixed-recipe scanner validation](../netfish/scanner/VALIDATION.md) | 30/30 fault cases detected: ten recipes on each of three networks; 90 scanner phase runs. | Baseline → fault → restored phases had the expected outcomes. This is ten distinct recipes, not 30 distinct fault classes. |
| [Fixed-recipe campaign evaluation](v3-scanner-standard-001-evaluation/campaign.md) | 30 detected fault cases; 60 clean baseline/restored runs with zero false alerts. | Zero alerts in these retained controls is an observation within this fixture scope. |
| [Earlier TCP campaign evaluation](netfish-all-fast.e8WNUL-evaluation/campaign.md) | 32 matching detections and 43 confirmed no-effect cases among 75 mutations; four clean controls with zero false alerts. | Dedicated-observer TCP scope differs from the current actual-endpoint campaign. No-effect cases are not detections or automatic misses. |

The retained fixed-recipe scanner run contains 315 individual checks: 105
baseline passes, 69 fault-phase passes and 36 expected discrepancy checks, and
105 restored passes. Those **36 discrepancy checks represent 30 injected fault
cases**, because some cases affect two checks.

### Current campaign preparation

Enumeration applies all applicable engine rules to the existing v3 fixture
baselines. Different recipes can share an identical baseline or produce an
identical final bundle. Deduplication hashes the complete `network.json`,
`links.json`, and `policies.json` bundle.

| Original topology | Generated mutation instances across its v3 fixtures | Distinct final configurations | Selected for this campaign |
| --- | ---: | ---: | ---: |
| Small | 1,375 | 1,109 | 745 |
| Medium | 2,023 | 1,626 | 864 |
| Large | 5,967 | 4,787 | 891 |
| **Total** | **9,365** | **7,522** | **2,500** |

The existing topology nodes, links, VLAN assignments, and addresses are retained
in the fixture baselines; protocol settings and the required policy/service
fixtures supply the additional mutation space. No enlarged testbed was added.
Each selected fault changes one preserved baseline through one engine mutation.

The deterministic selection covers all **30 classes**, prioritizes the **30
original recipe anchors**, and then distributes candidates by class and
topology. Labels predict 1,387 selected cases with an observable effect and
1,113 with no change in the planned scope. These are **predictions**, not
measured detection rates. Neither an unobservable instance nor a large number
of checks establishes successful detection of its class.

Execution is underway. An observed snapshot on **November 9 at 6:08:50 p.m.
EST** recorded 25 completed fault trials: 19 `detected`, five
`no_effect_confirmed`, and one `inconclusive`, with 2,475 trials unfinished.
This snapshot is preliminary; it is not the final campaign result. The
[summary](v3-campaign-2500-20261109/summary.json) continues to change, while
attempts, raw observations, and version records remain saved.

### Relevant automated checks

| Suite | Passing tests in the recent development runs |
| --- | ---: |
| Scanner v3 | 33 |
| v3 fixture, protocol-helper, and campaign tests | 50 |
| Verifier | 68 |
| **Total across these suites** | **151** |

These checks include real local protocol/socket operations and simulated
campaign observations. They do not substitute for the ongoing Mininet
campaign or real UniFi forwarding validation. The native-parser tests use
synthetic exports; they do not establish live vendor compatibility.

## D. Important implementation examples

### Code 1: Generate a protocol fault as a configuration patch

Selected lines from `mdns_reflector_scope_leak()`; discovery and applicability
guards appear immediately before this excerpt:

```python
yield MutationDraft(
    "MDNS_REFLECTOR_SCOPE_LEAK",
    "mdns",
    f"extend mdns reflection on {ref.router} to vlan {vlan}",
    [_replace("network.json", f"{ref.path}/vlans", old, old + [vlan])],
    {"router": ref.router, "added_vlan": vlan, "original_vlans": old},
)
```

The engine discovers the reflector and routed VLANs from the baseline rather
than assuming example-specific VLAN numbers. The patch retains its original
value as a precondition and records the affected VLAN for fixture selection
and expected-effect labeling. The engine validates the applied configuration
before accepting a candidate.

Source: [protocol mutation rules](../permutation_engine/rules.py),
[engine validation](../permutation_engine/engine.py).

### Code 2: Apply the selected engine mutation and render its actual settings

Adjacent lines from `make_fixture()` after candidate selection and validation:

```python
native_mutation = candidates[0].to_dict()
mutant = engine.apply(candidates[0])
```

The runtime chooses the appropriate saved configuration for each phase:

```python
def bundle(self, stage):
    """The configuration for a stage: the engine mutant during the fault, else the fixture."""
    return ConfigBundle.load(self.folder / ("mutant" if stage == "fault" else "fixture"))
```

For mDNS, the renderer reads the configuration rather than manufacturing a
fault from a flag:

```python
interfaces, filters = mdns_reflector_settings(bundle)
self.start_avahi("server", folder, [self.roles["server"]["interface"]])
self.start_avahi("router", folder, interfaces, reflector=True, filters=filters)
```

Equivalent renderers configure MiniUPnPd, multicast forwarding/snooping, and
kernel NAT. The desired baseline policy remains separate from the engine's
mutated runtime configuration.

Sources: [fixture construction](../netfish/fixtures.py),
[scenario execution](../netfish/scenarios.py), [renderers](../netfish/templates.py).

### Code 3: Probe from the actual endpoint namespaces

Selected lines from `scan_scenario()`; the UPnP WAN binding and resource-setting
updates are omitted here:

```python
transports = {role: {"kind": "pid", "pid": runtime.nodes[item["name"]].pid}
              for role, item in scenario.roles.items()}
plan = fixture_plan(scenario.spec, transports, scenario.nonce, scenario.window)
output = scenario.folder / scenario.stage / "scanner"
result = asyncio.run(run(plan, output, shared_budget=runtime.budget))
```

Each source runs inside its actual host namespace, so named-host exceptions
and misplaced-device behavior can be exercised. The frozen desired plan gains
namespace PIDs and fresh publisher names; it does not receive a changed
allow/deny expectation for the fault phase. The portable scanner also supports
namespace names, local endpoints, and SSH transports without building a lab.

Sources: [scanner fixture bridge](../netfish/scanner/fixture.py),
[endpoint transports](../netfish/scanner/transport.py),
[actual-endpoint intent importer](../netfish/scanner/importer.py).

### Code 4: Keep service failure distinct from a path violation

Selected branches from scanner v3's `evaluate()`; identity and route-specific
handling are omitted:

```python
if not expected and actual:
    return "violation", "Restricted service is reachable"

if actual != expected:
    if controls_ok and check["controls"]:
        return "violation", "Expected service is unreachable while health controls pass"
    return "inconclusive", "Expected service is unavailable; path and service failure cannot be separated"
```

A successful forbidden connection is evidence of a violation. A failed allowed
connection requires healthy positive controls before the scanner attributes
the discrepancy to reachability. Missing controls or collection errors remain
inconclusive instead of being treated as successful isolation.

Source: [scanner collection and classification](../netfish/scanner/engine.py).

### Code 5: Match the expected discrepancy, not any unrelated finding

Selected lines from `match_detection()`:

```python
expected = {cell_key(cell): cell["verdict"] for cell in data["expected_violations"]}
observed = {key: row["verdict"] for key, row in records.items()
            if row["verdict"] in VIOLATION_VERDICTS}
for key, verdict in sorted(expected.items()):
    row = records.get(key)
    if row is not None and row["verdict"] == verdict:
        result.matched_cells.append(_cell(row, verdict=verdict))
```

The rest of the function records missed, inconclusive, and unexpected cells
separately. An unrelated discrepancy does not automatically count as detecting
the injected fault. The current campaign adapter predicts TCP effects with the
forwarding model and independently reclassifies raw TCP evidence. Protocol
labels use configuration metadata and fixed probe roles; protocol interpretation
comes from scanner v3, consistent with the earlier v3 evaluator.

Sources: [expected-effect labels](../verifier/labels.py),
[detection matching](../verifier/detection.py),
[actual-endpoint campaign adapter](../verifier/v3_campaign.py).

### Code 6: Refuse unsupported imports rather than inventing intent

Selected lines from the native-parser CLI:

```python
partial = bool(report.unsupported)
if partial and not args.allow_partial:
    report.warnings.append("bundle not written: unsupported constructs would change the modeled policy; "
                           "review them or pass --allow-partial")
    write_import(None, report, args.output)
    for item in report.unsupported:
        print(f"unsupported: {item}", file=sys.stderr)
    print(f"Report: {args.output / 'import_report.json'}")
    return 2
```

Supported exports become the shared Netfish bundle plus an import report and
decision table. Unsupported constructs that could change modeled policy block
the bundle by default. The operator can review partial imports explicitly;
there is no silent conversion of an unknown rule into permissive intent.

A reproducible import using the repository's **synthetic** UniFi sample is:

```bash
python3 -B -m parsers import examples/unifi-sample-export/zone-based \
  --deployment examples/unifi-sample-export/deployment.json \
  -o /tmp/netfish-update3-unifi
```

The output directory must be new or empty. This sample demonstrates the parser
interface, not a completed real-device study. The live acceptance check is to
compare representative decision-table rows with the actual device before using
the imported intent for the UniFi study.

Sources: [parser CLI](../parsers/cli.py), [supported formats and limits](../parsers/README.md),
[UniFi export sample and collection](../examples/unifi-sample-export/README.md).

### Code 7: Connect the generated mutant, scanner, and verifier

Selected lines from the current campaign runner:

```python
result = executor(context, mutant, output / relative, manifest["settings"], fault=True)
verification = verify(expected, read(context / "scanner-intent.json"), output / relative / "scanner")
write_json(output / relative / "verification.json", verification)
```

The executor builds a fresh network from the full mutant, including topology
and addressing changes, and starts the required services. The scanner uses
unmutated desired intent. The verifier compares saved observations with the
configuration-derived label and retains matching, missing, and extra effects.
This integration is working-tree code, separate from the earlier pushed
component implementations.

Sources: [campaign runner](../netfish/campaign.py),
[fresh-lab execution](../netfish/campaign_runtime.py),
[verification adapter](../verifier/v3_campaign.py).

## E. Reproduction and evidence needed for the final report

Preparation starts no network and uses a new directory:

```bash
python3 -B -m netfish.campaign prepare \
  -o Reports/update3-new-campaign --count 2500
```

The existing background campaign can be monitored without starting another lab:

```bash
python3 -B -m netfish.campaign status \
  -o Reports/v3-campaign-2500-20261109
```

Once a campaign is stopped, the runbook's `start` command resumes it without
repeating completed fault trials. Attempts are retained, incomplete cleanup
blocks further labs, and reviewed runtime repairs record source revisions.
The repair discovered by `FIREWALL_DISABLE` decoupled router identity from
firewall enforcement; the earlier 11 completed trials were preserved.

Saved evidence can be evaluated offline while collection continues:

```bash
python3 -B -m verifier campaign Reports/v3-campaign-2500-20261109 \
  -o /tmp/netfish-update3-evaluation
```

The evaluation output directory must be new or empty. Important artifacts are:

| Artifact | Why it matters |
| --- | --- |
| `manifest.json` | Selected classes/cases, settings, exact patches, baseline identities, and inventory. |
| `baselines/`, `mutants/`, `labels/` | Reproducible intent, distinct runtime configurations, and independent expected effects. |
| `runs/<case>/<attempt>/scanner/` | Bound intent, incremental checks, raw observations, and scanner summary. |
| `verification.json` | Expected/matched/missed/inconclusive/unexpected effects for that attempt. |
| `runtime/lifecycle.json`, `commands.json`, `resources.json` | Setup, installed commands, resource use, and cleanup evidence. |
| `revisions/`, per-attempt implementation hashes | Source provenance across the reviewed runtime repair. |
| Evaluation JSON/CSV/Markdown | Per-class/per-testbed denominators, clean controls, and outcomes traceable to attempts. |

The final report still needs the completed dataset, fault-to-alert measurements,
and a genuine UniFi/home-lab study. Whole-case duration includes setup and
teardown and must not be labeled time-to-detect. Native-export decisions and a
real finding require manual device validation; an injected Mininet fault does
not substitute for that finding.

Further operating details: [VM campaign runbook](../docs/CAMPAIGN.md).
