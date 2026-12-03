# V3 campaign: 12 execution errors, causes, repair, and retest

Reviewed November 11, 2026. Source: [2,500-case campaign](v3-campaign-2500-20261109/summary.json), completed November 10 at 4:49 p.m. America/New_York.

The 12 execution errors share a fixture binding defect: gateway mutations removed
router addresses that helper services still tried to use. The repair now selects
helper bind addresses from the installed configuration. All 12 historical cases
pass regression tests. A separate live retest is prepared, but has **not run**:
Mininet requires root, and `sudo -n` reports that a password is required in this
session.

## Campaign findings

| Saved result | Cases |
| --- | ---: |
| Detected injected discrepancy | 1,375 |
| No effect confirmed in the probe scope | 1,106 |
| Inconclusive | 6 |
| Unexpected finding | 1 |
| Execution error, scanner never started | 12 |
| Total | 2,500 |

The campaign's `completed` status means all cases reached a terminal status.
Its saved exit code is 2, reflecting errors or incomplete evidence. A scanner
`violation` can be the expected detection of an injected fault.

The read-only audit checked the immutable manifest, all 30 baseline contexts,
all 2,500 selected mutant and label hashes, and replayed each selected engine
mutation to confirm the resulting case identity. It also checked the saved
intent and completion/cleanup state of all 2,488 completed scans. All 32
historical baseline attempts have clean results and confirmed cleanup.
Each of the 12 failed attempts has `stage: stopped` and an empty cleanup error
list, with no scanner result file. No frozen-input mismatch was found.

Full case IDs, original tracebacks, daemon error messages, and source evidence
hashes are in the [machine-readable audit](V3_CAMPAIGN_ERROR_AUDIT_2026-11-11.json).
The original manifest hash is
`c1728774539fa187de2537638406f572c9d6826c1aec331c1439fd8eac16afb4`.

## How the errors happened

The experiment specification records the original roles, gateway addresses,
and desired scanner checks. The campaign correctly builds a fresh lab from
each complete mutant. `ROUTER_GATEWAY_CHANGE` replaces one router VLAN address
ending in `.1` with an address ending in `.2`, while hosts retain their original
default routes. This deliberately breaks routing for the scanner to observe.

Two service setup paths incorrectly reused the original gateway metadata as
local socket binding configuration:

1. **Three IGMP snooping cases:** `Scenario.prepare()` started the router's
   multicast querier using the original client VLAN gateway as its source.
   That address no longer existed in the router namespace. The fixture agent
   raised `OSError: [Errno 99] Cannot assign requested address`, wrapped as
   `SetupError`, before the scanner started.
2. **Nine UPnP cases:** `Scenario.configure()` wrote original role gateways as
   MiniUPnPd `listening_ip` values. When any listened VLAN gateway changed,
   MiniUPnPd could not join/send SSDP on the removed address. Every affected
   log records multicast socket errors followed by
   `Failed to open sockets for sending SSDP notify messages. EXITING`.
   The scenario then raised `SetupError: upnp daemon exited`.

The missing lease-file message in the UPnP logs precedes normal startup;
the fatal failure is the socket configuration for the removed address.
The affected lifecycle records show successful cleanup and adequate available
memory, supporting the address-binding diagnosis.

| Case ID prefix | Network | Scenario | VLAN | Removed address → installed address |
| --- | --- | --- | ---: | --- |
| `0263de100155` | large | IGMP_NONMEMBER_FLOOD | 10 | 192.168.10.1 → 192.168.10.2 |
| `850d76846036` | large | UPNP_UNTRUSTED_CLIENT_MAPPING | 20 | 192.168.20.1 → 192.168.20.2 |
| `a1e463e6c3a6` | large | UPNP_UNTRUSTED_CLIENT_MAPPING | 40 | 192.168.40.1 → 192.168.40.2 |
| `b9f57427bd39` | large | UPNP_UNTRUSTED_CLIENT_MAPPING | 10 | 192.168.10.1 → 192.168.10.2 |
| `86fde6b69497` | medium | IGMP_NONMEMBER_FLOOD | 10 | 192.168.1.1 → 192.168.1.2 |
| `6305256d7d15` | medium | UPNP_UNTRUSTED_CLIENT_MAPPING | 40 | 192.168.4.1 → 192.168.4.2 |
| `bbe451eede98` | medium | UPNP_UNTRUSTED_CLIENT_MAPPING | 10 | 192.168.1.1 → 192.168.1.2 |
| `e2dbf60e321c` | medium | UPNP_UNTRUSTED_CLIENT_MAPPING | 20 | 192.168.2.1 → 192.168.2.2 |
| `e9706e1c307f` | small | IGMP_NONMEMBER_FLOOD | 10 | 192.168.1.1 → 192.168.1.2 |
| `2a92e349dba0` | small | UPNP_UNTRUSTED_CLIENT_MAPPING | 10 | 192.168.1.1 → 192.168.1.2 |
| `6481aa3b2575` | small | UPNP_UNTRUSTED_CLIENT_MAPPING | 30 | 192.168.3.1 → 192.168.3.2 |
| `75f98000f1b5` | small | UPNP_UNTRUSTED_CLIENT_MAPPING | 20 | 192.168.2.1 → 192.168.2.2 |

The existing fixed-recipe and golden tests preserve gateway addresses, so these
bindings remained valid there. Existing campaign execution tests simulate scans
and bypass real scenario setup. Neither path exercised service setup after a
generated gateway mutation. The new regression suite covers that gap.

## Repair

[Scenario helpers](../netfish/scenarios.py) now obtain their local gateway address
through `helper_gateway()`. The [campaign implementation](../netfish/campaign_runtime.py)
resolves that address from the active bundle using the router and the role's
router VLAN interface. A missing interface produces an explicit setup error.
The fixed baseline/fault/recovery runner retains its original binding behavior
because its lab is built from the baseline.

This changes the IGMP querier source and the UPnP daemon's local listeners.
The mutated router address remains installed, hosts retain their original
routes, and the scanner retains its frozen desired gateway addresses and
checks. No old-address alias is added. Original mutations, labels, observations,
and summary files are preserved.

## Regression tests and validation

Run the focused regression suite from the repository root:

```bash
python3 -B -m unittest netfish.tests.test_campaign_gateway_errors -v
```

The [test module](../netfish/tests/test_campaign_gateway_errors.py) uses a
[12-case historical fixture](../netfish/tests/fixtures/campaign_gateway_errors.json).
It recreates each mutation with the real engine, verifies the exact original
case and label hashes, and runs real scenario preparation/configuration against
a runtime that rejects nonlocal binds. Each case first reproduces the failure
with the old binding behavior, then verifies the repaired setup. It also checks
that the mutant and desired intent remain intact. Additional checks cover all
six clean baseline contexts and a missing installed interface.

The separate retest preparation tests verify error-only selection, identical
copied input files, source preservation, a fresh clean control, and rejection
of changed labels or unconfirmed cleanup.

| Suite | Result |
| --- | --- |
| V3 fixtures, runtime, campaign, gateway regressions, golden evidence, wire | 68 passed |
| V3 scanner | 33 passed |
| Verifier | 68 passed |
| Permutation engine | 37 passed |
| Total | **206 passed** |

The V3 and scanner suites ran with local sockets enabled outside the restricted
sandbox. These tests do not establish live Mininet forwarding or live daemon
behavior after the repair.

## Prepared live retest

The new [retest campaign](v3-campaign-errors-retest-20261111/manifest.json)
contains exactly the 12 original error cases and six baseline contexts. The
`prepare-retest` command copies the original frozen configurations, labels,
intent, and settings, records source manifest/summary hashes and attempt paths,
and requires fresh baseline scans under the repaired implementation.
The original 2,500-case campaign has not been adopted or resumed.

Run the already-prepared retest from an interactive VM terminal:

```bash
cd /home/dev/info-sec-netfish
sudo /usr/bin/python3 -u -B -m netfish.campaign run \
  -o Reports/v3-campaign-errors-retest-20261111
```

Check progress and the final evaluation path:

```bash
python3 -B -m netfish.campaign status \
  -o Reports/v3-campaign-errors-retest-20261111
```

The initial retest status is `prepared`, with 12 pending cases and no live
attempts. Live execution is pending because this session cannot provide the
sudo password. It is ready for the command above; no `adopt-code` step or
second preparation is needed.

For a future independent copy, use a new output directory:

```bash
python3 -B -m netfish.campaign prepare-retest \
  --source Reports/v3-campaign-2500-20261109 \
  -o Reports/my-v3-error-retest
```

Setup acceptance requires six clean baselines, 12 completed fault scans,
zero setup errors, and confirmed cleanup for every attempt. Review detection
outcomes and `evidence_complete` separately: deliberate gateway faults may
make protocol checks inconclusive even after their daemons can start.
Exit code 2 can therefore still indicate incomplete measurement evidence.

## Other findings retained for follow-up

The saved campaign includes six completed `HOST_GATEWAY_WRONG` cases with
inconclusive observations: four large-network cases and two small-network cases.
Their scanner evidence reports `Source has no usable route to the destination`.
They are separate from the 12 setup exceptions and remain inconclusive.
Full case IDs and check IDs are in the audit JSON.

Case `e95730eaf492` (`large-hairpin_source_scope_bypass`, `POLICY_PORT_REPLACE`)
has one unexpected timeout on `tcp.client6-api1-tcp-8080`, while service health
controls passed. The frozen label predicted no observable effect. Saved evidence
establishes the timeout but does not establish its cause; a live repeat is needed
before assigning a scanner, model, or environment defect.

Across all completed cases, 213 have incomplete evidence: 207 are marked
`detected` because their expected violation cells matched despite other
inconclusive checks, and six have an `inconclusive` outcome. Those 207 detections
should not be presented as complete measurements. These existing findings have
not been relabeled or folded into the 12-error retest.
