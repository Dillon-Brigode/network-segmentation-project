# V3 development validation

November 1, 2026.

All ten fault recipes now have passing live Mininet evidence on small, medium,
and large: **30 configuration/recipe pairs and 90 passing phases**, each with
successful owned cleanup. This combines the retained pilots and corrective
reruns across their recorded implementation versions.

The checked [evidence index](live_validation.json) links every selected case to
its phase results, implementation/experiment hashes, and cleanup record. It also
lists earlier unsuccessful attempts, whose raw artifacts remain unchanged.

| Configuration | Passing recipes | Passing phases | Clean teardown records |
| --- | ---: | ---: | ---: |
| Small | 10 | 30 | 10 |
| Medium | 10 | 30 | 10 |
| Large | 10 | 30 | 10 |

These are ten distinct recipes exercised on three configurations, not thirty
new mutation classes or a measured detector success rate.

Validated in this workspace:

- All ten recipes prepare against each of the small, medium, and large base
  configurations: 30 distinct experiment specifications.
- Original configuration bytes, node addressing, and topology are preserved.
- Every fixture's fault is a permutation-engine mutation (`mutant/`,
  `native_mutation.json`). The 24 protocol fixtures carry a single
  `protocol_services` section, and each stage renders its daemon
  configuration from its own bundle.
- `test_golden.py` matches every stage's rendered rules and daemon files
  against the retained `Reports/v3-scanner-standard-001` run. The only
  intended difference is the order of the two UPnP allow lines, which doesn't
  change the result.
- Partial live re-run of the section-driven rendering:
  `Reports/v3-section-standard-001`, completed 2026-11-09 on a WSL Ubuntu 26.04
  host with `--scan` and the reference run's probe settings.
  - Status `incomplete`: 15 cases passed and 15 were blocked.
  - Passed: `POLICY_PORT_REPLACE`, `POLICY_ORDER_SWAP`, `IGMP_NONMEMBER_FLOOD`,
    `HAIRPIN_SOURCE_SCOPE_BYPASS` and `HAIRPIN_WRONG_BACKEND`, each on small,
    medium and large. Every check in every stage passed, the scanner ran in each
    stage, and every lab ended in the `stopped` lifecycle state.
  - The command logs show the engine mutant driving each fault, and the restored
    stage reinstating the fixture: the restricted subnet's extra DNAT rule, the
    DNAT target switched to the alternate backend, and the nonmember port's
    snooping flood set `false` → `true` → `false`.
  - Blocked because the host lacked `avahi-daemon`, `miniupnpd` and
    `igmpproxy`: both mDNS recipes, both UPnP recipes, and
    `IGMP_INTERVLAN_FORWARD_LEAK`, on all three configurations. These 15 cases,
    including the UPnP case with reordered allow lines, still need a live run
    on the lab VM (Ubuntu 22.04, MiniUPnPd 2.2.3).
- Local endpoint tests use real sockets for identity/nonce exchanges, connection
  refusal/timeouts/cancellation, mDNS response collection, SSDP request/response,
  multicast receive/sender behavior, and HTTP/SOAP parsing.
- Persistent helpers are reused across probes; test teardown releases their
  descriptors and global leases. Nonmember packet decoding and capture setup
  failure cleanup are covered.
- Missing prerequisites are recorded as `blocked`, with exit 2 and no lab build.
- Passing assertions cannot override a cleanup failure or failed restoration.

The current v3 suite has 27 automated tests. These include test doubles for
SOAP gateway responses and lifecycle fault injection. They do not substitute
for a running IGD, real VLAN namespace forwarding, or an OVS multicast test.

The initial development environment lacked MiniUPnPd, igmpproxy and privileged
OVS access. Its first `run standard` preflight correctly recorded all 30 cases
as blocked. The VM has since been configured by the user; its privileged
`doctor standard` reports all prerequisites ready. This agent session still
cannot authenticate noninteractive sudo, so privileged live commands are run
from the user's VM terminal.

## Confirmed first live result

The retained [first-live summary](../Reports/v3-first-live/summary.json) records
`POLICY_PORT_REPLACE` passing on the small configuration on November 1, 2026.
All three phases passed: the client initially reached 47080 and could not reach
47443; the injected fault reversed those outcomes; restoration returned them to
baseline. The local service/identity controls passed throughout. The saved
[lifecycle](../Reports/v3-first-live/small/POLICY_PORT_REPLACE/runtime/lifecycle.json)
records `stopped` with no cleanup errors. These artifacts were inspected, not
inferred solely from the terminal's pass count.

## Small-network pilot

The retained [small pilot summary](../Reports/v3-small-pilot/summary.json) records
six passing cases: both native firewall classes, both mDNS classes, and both
IGMP/multicast classes. Their baseline, fault and restored phases all passed.
All ten cases finished with `stopped` lifecycle records and no cleanup errors.

Four cases stopped with setup errors before completing their baseline checks:

- Both UPnP cases: the installed MiniUPnPd 2.2.3 rejected the newer
  `ext_allow_private_ipv4` configuration option.
- Both hairpin cases: leaf DNAT rules specified a destination port without an
  explicit TCP protocol selector.

The harness now generates options accepted by the installed MiniUPnPd parser,
uses a synthetic public-range WAN address on the isolated link, and explicitly
uses legacy iptables tables for that daemon's libiptc backend. It does not change
system-wide iptables alternatives. The DNAT rules now match TCP and the external
port explicitly. Regression tests cover parsing baseline/fault configurations
for all three configs, per-runtime table selection, and baseline/fault/restored
DNAT selectors, source scopes and backend destinations.

## Corrected four-case live rerun

The retained [corrected rerun summary](../Reports/v3-small-fixes/summary.json)
records both UPnP and both hairpin cases passing. All twelve phase results
(baseline, fault, restored for each case) passed, and all four lifecycle records
ended in `stopped` without cleanup errors. Phase checks and lifecycle files were
inspected directly. Together with the six passing pilot cases, this establishes
one successful small-network demonstration for every recipe. The original
error evidence is preserved separately.

These results demonstrate fixed recipe behavior, not campaign detection rates,
integrated scanner/verifier support, or physical-device equivalence. The pilot
and corrective rerun used their separately recorded implementation hashes.

## Medium and large live results

The [large summary](../Reports/v3-large/summary.json) records all ten recipes
passing. The [medium summary](../Reports/v3-medium/summary.json) records nine
passing recipes and one failed fault-phase assertion in `POLICY_PORT_REPLACE`.
All twenty cases ended in `stopped` with no cleanup errors. The passing phase
assertions and lifecycle files were inspected directly.

The medium port mutation successfully opened administration, but the original
VLAN 10-to-20 `any` allow also kept the application port reachable after its
narrow host allow moved. The saved runtime rules and backend witness confirm
that behavior. This exposed a fixture assumption about the base policy.

The fixture now includes an explicit application-port deny below its narrow
allow, alongside the existing administrative-port deny. Those two scoped test
ports are controlled independently of permissive original VLAN rules. Original
base files and permissions for other ports are preserved. The test assertions
remain strict: application access must be lost and administration must become
reachable in the fault phase.

A regression test evaluates the existing compiler's ordered output for all
three configs with a broad VLAN allow, checking baseline/fault/restored
decisions and preservation of an unrelated port. Medium's original failed
evidence is retained.

The [medium corrective summary](../Reports/v3-medium-port-fix/summary.json)
now records `POLICY_PORT_REPLACE` passing baseline, fault and restoration.
All saved assertions passed, and cleanup ended in `stopped` with no errors.
This completes live demonstration coverage for all 30 configuration/recipe
pairs. No additional live reruns are needed for this setup/testing milestone.

Retain activation, raw observations, restored checks and a `stopped` lifecycle
record before claiming a class works end to end. Avahi filtering support,
MiniUPnPd's iptables backend, IGMP/kernel multicast behavior, and OVS snooping
table semantics are particularly important live compatibility checks.


## Independent scanner v3 live validation

The later [scanner validation](scanner/VALIDATION.md) records the completed
`Reports/v3-scanner-standard-001` run with `--scan`: all ten recipes on all three
core configurations have expected scanner exits 0/1/0, passing fixture controls,
and clean teardown. That is 30 detected fault cases, 60 clean baseline/restored
scanner phases, and no inconclusive checks across 315 scanner observations.
The [separate scanner evidence index](scanner/live_validation.json) preserves
phase/raw-check/lifecycle references and hashes. The original fixture-only
index above remains unchanged. This does not establish physical-lab operation
or a general 30-class mutation-generation/verifier campaign.
