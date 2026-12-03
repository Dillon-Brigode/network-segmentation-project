# Scanner v3 — resumable work checkpoint

**Current status: implementation and live Mininet scanner validation complete.**
Updated November 1, 2026, 2:10 p.m. EST. Work is uncommitted.
No GitHub push was made. Preserve all earlier working-tree changes and Reports.

## What was authorized and delivered

The user requested a separate scanner v3 for the newly demonstrated faults,
transferable to a real lab, with documentation sufficient to resume after the
session budget expires. Implemented under **`netfish/scanner/`**, without replacing
the mutation engine, old scanners or old verifier.

- Thirty-class registry: the existing 22 identifiers plus eight protocol classes.
- Probes for all ten v3 recipes: TCP policy port/order, mDNS reflector scope and
  service filter, UPnP untrusted/third-party mapping, multicast nonmember and
  inter-VLAN scope, hairpin source scope and backend identity.
- Actual endpoint sources through persistent local, named-network-namespace,
  namespace-PID, and SSH helpers. A scanner does not build/configure the lab.
- Standard-library Python 3.10+ bundle, runnable without this repository or
  Mininet. Remote helpers must match the controller version and code hash.
- Explicit frozen JSON intent, health controls, nonce-matched identities,
  `pass`/`violation`/`inconclusive` outcomes, class-coverage summaries, incremental
  per-check evidence, code/intent hashes and cancellation cleanup.
- Shared async concurrency/rate budget, bounded workers/processes/responses,
  memory reserve and owned multicast/UPnP cleanup. The fixture bridge shares the
  existing runtime's actual `ProbeBudget`.
- Netfish JSON importer evaluates named-host rules before VLAN rules using
  actual host identities. It generates declared TCP service checks; UDP echo
  requires explicit opt-in. It does not execute service commands.
- Optional **`v3 run ... --scan`** validates independent scanner outputs in each
  fixture phase. Both fixture assertions and scanner outcomes must agree with
  baseline **0**, fault **1**, restored **0**. A failed scanner baseline stops
  injection. `v3 doctor ... --scan` also checks `nsenter`.

A class tag describes candidate behavioral coverage, **not root-cause diagnosis
or proof every mutation is observable**. This is not yet a validated 30-class
mutation-generation/scanning/verifier campaign.

## Start here

- [Scanner runbook](../netfish/scanner/README.md)
- [Editable seven-endpoint lab template](../netfish/scanner/examples/lab-intent.json)
- [Ready-to-copy portable bundle](../netfish/dist/netfish-scanner-v3.pyz)
- [Build hashes](../netfish/dist/BUILD.json)
- [Local validation record](../Reports/v3-scanner-local-20261101/validation-final.json)
- [Live scanner validation](../netfish/scanner/VALIDATION.md)
- [Audited live evidence index](../netfish/scanner/live_validation.json)
- [Completed scanner suite](../Reports/v3-scanner-standard-001/summary.json)

The portable bundle is about 89 KiB. Its SHA-256 is recorded in `dist/BUILD.json`;
rebuild it after changing any scanner Python source. The CLI refuses to overwrite
an existing bundle/output. Use a new filename, or replace only your own generated
build artifact deliberately after rebuilding.

## Validation completed

**207 automated tests pass on Python 3.10.12:**

| Suite | Tests |
| --- | ---: |
| New scanner v3 | 33 |
| Existing v3 fixtures | 27 |
| Scanner 1.0 | 27 |
| Batch v2 | 70 |
| Permutation engine | 6 |
| Verifier | 35 |
| Configuration/policy compiler examples | 9 |

All v3 Python files parse on Python 3.10, the lab template validates, the bundle
runs outside the repository with its own helper subprocess, and `git diff
--check` passes. Logs are retained in `Reports/v3-scanner-local-20261101/`.
`validation.json` records the initial 206-test pass; `validation-final.json`
records the final 33-test scanner suite plus the unchanged 174 other tests.

Tests exercise real local TCP/UDP, mDNS, multicast reception and HTTP/SOAP,
backend/nonce mismatches, refused connections, output preservation, paced/shared
admission, memory failure, cancellation, portable exit codes, remote fingerprint
rejection, all 30 generated fixture plans, and UPnP ownership/cleanup doubles.

The restricted sandbox initially denied socket creation. Those socket-related
test errors were resolved by running the tests with approved local socket access.
Tests do not use sudo, build Mininet, change firewall rules, or establish vendor
NAT/physical forwarding behavior.

## Live scanner validation completed — no repeat needed

The user ran `v3 run standard --scan` successfully. The saved suite at
`Reports/v3-scanner-standard-001` completed November 1, 2026, at 1:57:38 p.m. EST.
Direct inspection of all phase results, raw checks and lifecycle records confirms:

- Small **10/10**, medium **10/10**, large **10/10** fault cases detected.
- **90 phase runs** have expected scanner exits 0 baseline / 1 fault / 0 restored.
- **315 checks**: 105 baseline passes, 69 fault passes plus 36 expected violation
  checks, and 105 restored passes. No inconclusive or missing observations.
- All positive controls passed; all 30 labs stopped without cleanup errors.
- UPnP removal is confirmed, multicast controls/membership agree with intent,
  and no pending mappings, resource errors or held permits remain in saved records.
- Scanner/controller/helper hashes match the distributed bundle. Desired intent
  stays fixed except for fresh mDNS publisher instance bindings.

The machine-readable scanner evidence index is `scanner/live_validation.json`.
The detailed audit is `scanner/VALIDATION.md`. Preserve this completed run and
all original fixture-only evidence. No additional reruns are needed for this
scanner fixture milestone. For a later intentional rerun, choose a fresh
output directory such as `Reports/v3-scanner-standard-002`.

## Remaining work after this milestone

Physical-lab SSH/device validation remains unperformed. The run demonstrates
these ten recipes on three configs, not all thirty registry classes. The other
20 legacy classes, full mutation-generation/verifier integration, independent
campaign metrics and fault-to-alert latency need separate work and evidence.
Do not turn the 36 discrepancy checks into a claim of 36 injected faults.

For a physical lab, customize `scanner/examples/lab-intent.json`, copy the same
bundle to managed Linux endpoints, prepare SSH and any cooperative witnesses,
then run `python3 -B netfish-scanner-v3.pyz scan <intent> -o <fresh-directory>`.
The runbook contains transport and witness commands. Generic TCP needs no custom
witness; backend identity and UDP nonce checks do. Explicit protocol health and
scope controls must reflect the actual lab. The scanner bundle includes no vendor parser; the repository's
`verifier import-unifi` command maps a UniFi export to Netfish JSON first.

## Important implementation choices and compatibility

- The scanner receives desired intent; it never receives an expected fault-phase
  outcome. Fixture truth is used only by the outer harness to validate its exit.
  Fresh mDNS publisher names are runtime freshness bindings, not allow/deny changes.
- Fixture UPnP probes reuse **48080/48081**, matching the existing MiniUPnPd ACL,
  after the harness confirms its own mappings were deleted. A test checks this
  range. The standalone example has distinct dedicated ports; edit lab ACLs and
  intent together as appropriate before scanning.
- UPnP checks require explicit `allow_temporary_mapping: true`, verify an unused
  slot, request a 60-second lease, persist nonce ownership before Add, inspect
  actual forwarding, delete only matching nonce/IP/port mappings, and confirm
  API absence and closed forwarding. Unknown/preexisting ownership is never
  deleted. Helpers also attempt owned cleanup on EOF. Abrupt host/SSH loss can
  leave a pending lease; inspect `pending_mapping` evidence.
- Three persistent multicast sockets hold permits for the whole trial. The
  sender is capped at 25 packets/s. Raw nonmember observation uses socket-scoped
  ALLMULTI so a physical NIC can deliver frames without an IGMP join; closing
  the socket releases the filter. Actual interface membership is checked before
  and after the trial. Raw capture needs endpoint privileges. The scanner does
  not configure snooping, queriers, routes or IGMP versions.
- Socket/resource/collection failures are inconclusive, never passing isolation.
  Direct forbidden reachability remains a violation even if a control fails.
- Summary snapshots are throttled; full per-check evidence is written separately
  to keep controller memory bounded. Interruption preserves evidence; repeat in a
  fresh directory. In-flight probes and old namespace PIDs cannot be resumed.
- Code under `netfish/scanner/` imports no topology-building modules. The protocol
  helper and wire parser began as isolated copies of the validated v3 fixture
  helpers and were extended here without changing `netfish/endpoint.py`/`wire.py`.

## Files changed during this scanner task

New: `netfish/scanner/`, `netfish/dist/`, this checkpoint and local validation reports.
Updated: `netfish/cli.py` (optional bridge/preflight), `netfish/README.md`,
`netfish/VALIDATION.md`, repository `README.md`. Scanner validation docs and the
evidence index were added after the successful live run. All other preexisting modified/untracked scanner v2, verifier,
budget and Reports files were preserved. Original configs and retained live
fixture reports were not edited. No AGENTS.md was found in this repository or
its ancestors. No sub-agents were used.

## Resume verification commands

```bash
python3 -B -m unittest discover -s netfish/scanner/tests -p 'test_*.py' -v
python3 -B -m unittest discover -s netfish/tests -p 'test_*.py' -v
python3 -B netfish/dist/netfish-scanner-v3.pyz validate netfish/scanner/examples/lab-intent.json
git status --short
```

Read this checkpoint and `scanner/README.md`. Both implementation and the
Mininet scanner fixture milestone are complete; continue from the remaining
physical-lab/campaign work rather than rebuilding or rerunning this milestone. Mutation generation,
legacy verifier integration and detection-rate/latency campaign work remain
separate from this delivered scanner milestone.
