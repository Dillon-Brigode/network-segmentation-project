# netfish: main package

This is the project's main package (formerly the `v3/` folder). Run it with
`python3 -m netfish`; the scanner, campaign, and inventory modules also run
directly, for example `python3 -m netfish.campaign status -o Reports/v3-campaign`.

| Module | Purpose |
| --- | --- |
| `cli.py`, `catalog.py`, `scenarios.py` | The ten fixed protocol-fixture recipes (`list`, `doctor`, `plan`, `run`) |
| `fixtures.py`, `templates.py` | Fixture copies of the base topologies and the daemon configs rendered from them |
| `runtime.py`, `endpoint.py`, `namespace_daemon.py`, `compat.py` | Mininet lab lifecycle, fixture agents, and reuse of the v1/v2 helpers |
| `campaign.py`, `campaign_runtime.py`, `inventory.py` | The pregenerated mutation → scan → verify campaign ([runbook](../docs/CAMPAIGN.md)) |
| `timing_campaign.py`, `timing_fixtures.py`, `timing_matrix.py` | Fault-to-alert latency measurements ([guide](../docs/TIMING_CAMPAIGN.md)) |
| `unifi_lab.py`, `unifi_protocols.py` | Live checks on a physical UniFi network ([guide](../docs/UNIFI_LAB.md)) |
| `wire.py` | Small DNS and multicast decoders used by fixture witnesses |
| [`scanner/`](scanner/README.md) | Standalone scanner v3; `dist/` holds the validated prebuilt bundle |

## V3 protocol fixture experiments

This is an implementation attempt at the ten remaining fault demonstrations:
the two existing classes needing fixtures and eight proposed protocol classes.
It builds the **small, medium and large** base topologies and exercises real
runtime components. The super-large configuration is excluded.

The existing scanner, mutation engine and verifier are not replaced or edited.
V3 is a setup-and-test harness with fixed assertions, not an integrated scanner
or a general detector. A passing fault phase means the injected behavior was
observed; it does not mean the network is secure or that the existing verifier
supports that protocol.

## What is implemented

| Fixed recipe | Baseline | Injected change and expected observation |
| --- | --- | --- |
| `POLICY_PORT_REPLACE` | Actual client endpoint can reach application 47080 but not administration 47443 | Existing engine replaces the allow port; application is blocked and administration becomes reachable |
| `POLICY_ORDER_SWAP` | Specific administration deny precedes broad TCP allow | Existing engine swaps those rules; administration becomes reachable |
| `MDNS_REFLECTOR_SCOPE_LEAK` | Avahi reflects between the client and server VLANs | Include the restricted VLAN; it discovers the uniquely named services |
| `MDNS_SERVICE_FILTER_LEAK` | Avahi permits `_ipp._tcp` reflection, excludes `_ssh._tcp` | Remove the service allowlist; the restricted service type becomes discoverable |
| `UPNP_UNTRUSTED_CLIENT_MAPPING` | MiniUPnPd permits trusted clients' own mappings and rejects the restricted client | Broaden mapping permissions; the restricted client's service becomes reachable from the isolated WAN host |
| `UPNP_THIRD_PARTY_MAPPING` | MiniUPnPd's secure mode rejects a mapping to a different host | Disable ownership enforcement; the other host becomes reachable through the mapping |
| `IGMP_NONMEMBER_FLOOD` | OVS snooping delivers a known group to its member, excludes a nonmember port | Force flooding on the nonmember port; its ingress frame witness sees trial traffic |
| `IGMP_INTERVLAN_FORWARD_LEAK` | igmpproxy forwards to the intended VLAN and ignores the restricted VLAN | Make the restricted interface downstream; its joined receiver gets the stream |
| `HAIRPIN_SOURCE_SCOPE_BYPASS` | Reflection's source scope permits the trusted subnet only | Also admit the restricted subnet; it reaches the backend through the external address while its direct path remains blocked |
| `HAIRPIN_WRONG_BACKEND` | External-address reflection reaches backend `server` | Change the destination translation; backend `alternate` receives and identifies the connection |

Each case builds one lab and uses it for **baseline → fault → restored**.
Different cases use fresh labs. Original nodes, links, VLANs, IP addresses,
and original JSON files are retained. The native firewall fixtures prepend
explicit host rules and declare the two test services in their own copies.
The port-replacement fixture includes deny fallbacks for both test ports below
its narrow allow. Broader original VLAN allows remain effective for other ports
but cannot hide the expected loss of access when that allow is moved.
Every other family adds a single `protocol_services` section to its
`fixture/network.json` describing the baseline daemon behavior (mDNS
reflector, UPnP permissions, IGMP snooping or proxy, or NAT reflection), and
the NAT fixtures declare the application service on both backends. The fault
in `mutant/` is the matching permutation-engine rule applied to that fixture,
selected by its metadata (for example, the added VLAN is the restricted VLAN).
Each stage renders its daemon configuration, NAT rules, or OVS settings from
its own bundle: `mutant/` for the fault stage and `fixture/` for baseline and
restored. The templates do not branch on the recipe or stage. Original application service
commands are not executed; dedicated nonce/identity listeners establish service
health and backend identity. These listeners do not implement full printers,
SSH servers, or other application protocols advertised by the discovery tests.

All ten fixtures call the existing `PermutationEngine` and save its actual
mutation. Protocol settings are rendered into the daemons and kernel rules;
passing the JSON validator alone does not establish their live behavior.
`intent.json` freezes desired behavior. `expected_fault.json` identifies the
fault being demonstrated. Fault-phase test assertions intentionally check for
the expected deviation without changing the frozen desired intent.

## Inventory without starting networks

For a pregenerated, resumable mutation/scanner/verifier campaign, use the
[VM campaign runbook](../docs/CAMPAIGN.md). It uses the same fixture baselines and can
queue a 2,500-case sample or every distinct generated configuration.

```bash
python3 -B -m netfish.inventory -o Reports/v3-mutation-inventory.json
```

This enumerates all applicable engine rules on each existing fixture baseline
and deduplicates the resulting network/links/policy bundles by content hash.
It distinguishes the broader mutation space from the fixed runner's ten
selected recipes on three configurations. Inventory counts do not establish
execution support or detection coverage for arbitrary mutations.

## Prepare without root

Run these commands from the repository root with Python 3.10 or newer:

```bash
python3 -B -m netfish list
python3 -B -m netfish doctor standard
python3 -B -m netfish plan standard -o /tmp/netfish-v3-plan
```

`plan` prepares all 30 cases without starting a network. `doctor` reads available
tools, root access, and OVS availability. Exit 2 means prerequisites are missing.
Daemon configuration capabilities, multicast forwarding, and OVS snooping
behavior still need the runtime setup and positive-control checks.

Use `small`, `medium`, or `large` to select one topology. Repeat `--fault ID`
to select recipes. Existing output directories must be empty.

## Run on the Linux Mininet VM

Use the system Python with Mininet installed, a running Open vSwitch service,
and full root privileges for network/mount namespaces and raw packet witnesses.
This is intended for the lab VM, including private Avahi mounts; restricted
containers may lack the required capabilities even with UID 0.

Dependencies are Mininet, iproute2, iptables/iptables-save, OVS, Avahi, util-linux
(`unshare` and `mount`), MiniUPnPd, and igmpproxy. The UPnP recipes currently use
the **iptables backend of MiniUPnPd**; on Ubuntu 22.04 the corresponding package
is `miniupnpd-iptables`. A MiniUPnPd build using another firewall backend requires
an adapter and has not been validated. Installation and system service startup
are manual; the harness does not change the host's service configuration.
UPnP cases explicitly use `iptables-legacy` and `iptables-legacy-save`, including
their base rules, so the daemon's libiptc operations see the same tables. Other
cases keep the normal `iptables` command. System alternatives are not changed.

Start with one native firewall fixture:

```bash
sudo /usr/bin/python3 -B -m netfish doctor small --fault POLICY_PORT_REPLACE
sudo /usr/bin/python3 -B -m netfish run small \
  --fault POLICY_PORT_REPLACE -o Reports/v3-small-port
```

Then try one protocol recipe, for example:

```bash
sudo /usr/bin/python3 -B -m netfish run small \
  --fault MDNS_REFLECTOR_SCOPE_LEAK -o Reports/v3-small-mdns
```

Run all ten on all three core configurations:

```bash
sudo /usr/bin/python3 -B -m netfish run standard \
  --max-concurrent-probes 500 --max-new-connections-per-second 100 \
  --min-free-mib 2048 --window-seconds 3 --settle-seconds 1 \
  -o Reports/v3-standard
```

Choose a new output directory for each run. Protocol readiness and packet
delivery are experimental, so pilot a single case before scheduling the full
suite. The window controls discovery/stream observation duration, not a full
case deadline. mDNS service startup gets at least two seconds to settle.

## Realism and resource boundaries

- Firewall tests originate from the actual named endpoint namespace and use
  the existing policy compiler and generated mutations.
- Avahi supplies actual multicast DNS/DNS-SD behavior. Each phase uses new
  service instance/host names. Its foreground daemons run with private `/run`
  and service-directory mounts and D-Bus disabled; host Avahi is not reconfigured.
- UPnP tests perform SSDP discovery, retrieve the IGD description, send SOAP
  actions, inspect mapping state, test actual WAN-to-backend connectivity, delete
  mappings, and confirm both API removal and loss of connectivity. The WAN is a
  dedicated `11.0.0.0/30` namespace link with no physical/Internet uplink or
  default route. These synthetic public-range values are confined to the owned
  lab: MiniUPnPd 2.2.3 rejects private/documentation ranges as external addresses
  and does not understand newer private-WAN configuration options.
- Multicast uses a fixed 25 packet/s UDP stream with a trial nonce. Kernel group
  membership, OVS tables/port settings, and receiver counts are retained. The
  excluded L2 witness captures ingress frames without joining the group. A
  joined restricted receiver is used for the separate inter-VLAN test. IGMPv2
  is selected only inside the owned receiver namespaces for igmpproxy compatibility.
- Hairpin tests install real DNAT/SNAT and scoped forwarding rules and require
  nonce-matched backend identity. The source-scope fixture models a reflection
  rule with an associated DNAT accept; it does not claim that DNAT defeats an
  independently enforced forwarding deny.
- Fixed recipe phases and cases run in sequence because their state transitions
  are dependent. Each endpoint has one persistent asyncio helper reused across
  observations; no process or thread is launched per network probe. Foreground
  network operations share the existing `ProbeBudget`. Fixture services and the
  few persistent multicast sockets are separate, fixed-size setup resources;
  they do not each allocate a scanning concurrency budget. No production scan
  scheduling has been changed.
- Captures retain at most 64 stream samples while counting all matching packets.
  Discovery records and helper responses are bounded. Existing v2 memory guards,
  signal handling, owned process joins, and Mininet cleanup helpers are reused.
  Neither kernel resource limits nor global Mininet cleanup are changed/run.

An absent response is checked alongside protocol-specific positive controls.
Socket/resource/collection failures produce an error, never a passing isolation
assertion. A failed baseline prevents injection. Failure of a fault assertion or
recovery assertion prevents a case from passing. Cleanup failures override
otherwise passing checks and stop subsequent cases when the lab may remain owned.
Some devices intentionally flood nonmember multicast; that recipe asserts an
explicit fixture delivery policy, not a universal IGMP security requirement.

## Evidence and exit codes

```text
summary.json / preflight.json
<small|medium|large>/<FAULT>/
  original/                    untouched base-config snapshot
  fixture/                     versioned baseline fixture
  mutant/ native_mutation.json  permutation-engine fault mutation of the fixture
  experiment.json              roles, config hashes, full experiment hash
  intent.json                  desired behavior, unchanged through all phases
  expected_fault.json          independently selected fault mechanism
  baseline/ fault/ restored/
    activation.json            installed rules/state and controller timestamp
    observations.json          incrementally saved test assertions and raw evidence
    checks.json                completed phase results
    *.conf / *-services/        daemon configuration when relevant
  runtime/
    *.log                      foreground daemon, agent, and backend-witness logs
    commands.json              runtime commands and their results
    resources.json             shared probe-budget/resource snapshot
    lifecycle.json             build/cleanup checkpoint
  result.json
```

Exit codes: **0** all requested fixtures passed; **1** a complete fixture had a
baseline/fault/recovery assertion failure; **2** blocked prerequisites, setup or
collection errors, or incomplete work; **130** interruption. Missing dependencies
produce `blocked`, not a skipped success. A `completed` suite can contain failed
assertions; inspect counts and the exit code. Timestamps describe fixture checks
and activation, not integrated scanner alert latency or time-to-detect.

## Tests and current validation

```bash
python3 -B -m unittest discover -s netfish/tests -p 'test_*.py' -v
```

The tests validate all 30 generated fixtures, engine-generated faults, input/output
protection, result accounting, DNS/packet parsing, real local TCP/UDP/SSDP/SOAP
wire operations, agent reuse, and cancellation/resource cleanup. The local SOAP
test peer is a test double; it does not establish real UPnP NAT behavior.

`test_golden.py` rebuilds all 30 cases and compares what every stage would
install (firewall rules, avahi/MiniUPnPd/igmpproxy files, NAT rules, OVS flood
settings) with the retained `Reports/v3-scanner-standard-001` live run, made by
the earlier recipe-flag templates. It normalizes per-trial values and one
intended difference: the engine places the restricted UPnP allow line ahead of
the client's, which does not change first-match results for disjoint subnets.
It is skipped if that evidence directory is absent. It checks the rendered
configuration, not daemon behavior; that still needs a run on the lab VM.

See [VALIDATION.md](VALIDATION.md) for what has actually been exercised. Full
Mininet forwarding and daemon fault/recovery trials require the privileged VM.
Retained VM evidence now covers all ten recipes on all three core configurations,
with baseline/fault/restored checks and clean teardown for all 30 pairs. The
[evidence index](live_validation.json) identifies the selected pilot/corrective
runs and their implementation versions; it is not a detector-rate evaluation.
OVS/Linux behavior is a useful software reference, while vendor firmware and
physical switching behavior still require later home-lab comparisons.

## Independent scanner v3

The separate [portable scanner](scanner/README.md) now implements explicit-intent
TCP/UDP, mDNS, UPnP, multicast and hairpin observations. It can use local,
namespace or SSH endpoints and build a standalone Python zipapp. The fixture
runner's optional `--scan` flag checks scanner baseline/fault/restored behavior
without changing historical evidence. [Live scanner validation](scanner/VALIDATION.md)
now records all 30 configuration/recipe pairs with expected scanner findings,
clean baseline/restored phases and successful teardown. Physical-lab validation
remains pending. The [generated-mutation campaign](../docs/CAMPAIGN.md) connects the
engine, this scanner, and the verifier for broader VM evaluation. Live execution
is underway; its results are recorded separately from the fixed recipes. The
runbook includes background launch, safe stop/resume, and error recovery.
Development checkpoints and resume instructions are in
[SCANNER_HANDOFF.md](../docs/SCANNER_HANDOFF.md).
