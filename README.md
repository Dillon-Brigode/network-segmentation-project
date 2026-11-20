# Network segmentation lab

Build Mininet networks from JSON, run traffic between Linux hosts, and explore
how topology and policy changes affect reachability.

The [Netfish campaign review](Reports/README.md) documents the 2,500-case v3
evaluation, the completed 12-case live retest, and how to reproduce the
reports from saved evidence.

The [UniFi quickstart](v3/UNIFI_LAB.md) covers VM networking, read-only
controller access, VLAN discovery, and a one-command run on a physical network.

The [Mininet timing campaign](v3/TIMING_CAMPAIGN.md) measures fault-to-alert
latency for representative fixtures across all 30 mutation classes.

## Examples

| Example | Topology | Policy behavior |
| --- | --- | --- |
| [Small mutation test](examples/mutation-setup-test/README.md) | Three endpoint hosts, two switches, one router | Routed subnets without firewall enforcement |
| [Small office](config/small%20network/README.md) | 8 endpoint hosts, one switch, one router | One VLAN trunk carrying three VLANs, stateful IPv4 rules |
| [Medium network](config/medium%20network/README.md) | 10 endpoint hosts, two switches, one router | Four VLANs over two multi-VLAN trunks, stateful IPv4 rules |
| [Large network](config/large%20network/README.md) | 15 endpoint hosts, four switches, one router | Four VLANs with stateful IPv4 inter-VLAN rules |
| [Super large network](config/super%20large%20network/README.md) | 1,000 endpoint hosts across 10 sites, 61 switches, one router | 50 VLANs with stateful IPv4 inter-VLAN rules |

All examples use `examples/mutation-setup-test/build_network.py`. The builder
reads `network.json`, `links.json`, and optional `policies.json` from the current
working directory. Start it from the configuration directory you want to use.

## Requirements and startup

Use a Linux environment with Python 3, Mininet (importable by the Python used
with sudo), Open vSwitch, iproute2, and ping. The medium and large examples also
require iptables and kernel support for VLANs and connection tracking. HTTP probes
use curl; the small example's optional port scan uses Nmap.

From the repository root, choose one example:

```bash
cd examples/mutation-setup-test
sudo python3 build_network.py
```

Or, from the repository root, pick a configuration directory:

```bash
cd "config/medium network"
sudo python3 ../../examples/mutation-setup-test/build_network.py
```

```bash
cd "config/large network"
sudo python3 ../../examples/mutation-setup-test/build_network.py
```

Follow the corresponding guide for probes and service startup. Services are
started manually; `role` and `services` metadata are not executed by the builder.

The [1,000-host guide](config/super%20large%20network/README.md) covers full-lab
startup, smaller generated sizes, and bounded scanner runs. The current scanner
limits each plan to 32 VLANs and 256 targets; select subsets for the larger lab.

## Configuration and policy

- `network.json`: nodes, IP addresses, and default gateways.
- `links.json`: connections, optional port numbers, access/trunk VLAN settings,
  and router VLAN subinterfaces.
- `policies.json`: host rules and optional VLAN rules. Setting
  `inter_vlan_default_action` opts into firewall enforcement.

Enforcement currently supports one router and IPv4 traffic forwarded between
its configured VLAN interfaces. Established/related traffic is accepted;
new traffic checks host rules, then VLAN rules, then the default action.
Same-VLAN traffic and traffic addressed to the router itself are outside these
forwarding rules. The large-network guide documents the schema and expected
allowed/blocked paths. Restart the network after changing configuration.

## Tests

From the repository root:

```bash
python3 -B -m unittest discover -s examples/mutation-setup-test -p 'test_*.py' -v
python3 -B -m unittest discover -s parsers/tests -t . -p 'test_*.py' -v
```

These tests check policy compilation, precedence, state handling, validation,
and opt-in behavior without requiring Mininet or root. They do not start a
network or verify live packet forwarding. Use the example guides for live tests;
the medium and large networks intentionally block some pings.

For an end-to-end scanner check against the original proposal, follow the
[baseline and injected-fault runbook](Reports/SCANNER_VERIFICATION.md). It includes
all four unit-test suites, live scanner/verifier commands, and exact expected
results for the small lab.

## Shutdown

Stop services using the process handles shown in each example, then enter
`exit` at the Mininet CLI. The builder calls `net.stop()` on CLI exit and on
errors during startup/configuration inside its cleanup block.

After a crash, run `sudo mn -c` from the normal shell if resources remain.
This cleanup affects Mininet resources system-wide, so do not use it while
another Mininet experiment needs to remain running.

## Permutation engine

The repository now includes a configuration permutation engine in
[`permutation_engine/`](permutation_engine/README.md). It discovers topology,
VLAN, addressing, service, and firewall objects from any valid configuration and
generates validated mutation patches without modifying the baseline files.
It has 30 rule classes: 22 topology, addressing and firewall rules, and 8
protocol-service rules (mDNS, UPnP, IGMP and NAT reflection) that act on an
optional `protocol_services` section of `network.json`. The repository configs
have no such section; the [v3 fixtures](v3/README.md) add one, and every v3
fault is an engine mutation rendered into real daemon configuration.

Generate a manifest from the repository root with:

```bash
python3 -m permutation_engine generate \
  "config/medium network" \
  -o /tmp/medium-mutations.json
```

See the permutation engine README for rule definitions, patch format, validation,
and application commands. Keep the intended policy separate from the mutated
configuration when the mutations are later executed and compared against
observed reachability.

## Verifier

The [`verifier/`](verifier/README.md) package compares saved scanner plans,
local service controls, and cross-VLAN TCP observations against preserved intent.
It reports policy mismatches, missing probes, and coverage in JSON and CSV:

```bash
python3 -m verifier experiment /tmp/scanner-run \
  --intent "config/small network" -o /tmp/verification
```

The same package derives an expected-effect label for every engine mutation
from configuration alone, matches saved case reports against those labels, and
aggregates a batch or suite into per-class detection tables with clean-control
false alerts:

```bash
python3 -m verifier label Reports/netfish-all-fast.e8WNUL/small-network -o /tmp/labels.json
python3 -m verifier campaign Reports/netfish-all-fast.e8WNUL -o /tmp/evaluation
```

Labels classify each mutation as observable, control-loss only, or unobservable
in the dedicated-observer TCP scope, so a clean case is reported as a confirmed
no-effect rather than a miss when nothing scanned could change. The retained
October 26 batch evaluates to 32 detected and 43 confirmed no-effect cases with
zero clean-control false alerts
([evaluation](Reports/netfish-all-fast.e8WNUL-evaluation/campaign.md)); the v3
scanner suite evaluates to 30 of 30 detected
([evaluation](Reports/v3-scanner-standard-001-evaluation/campaign.md)).

## Configuration parsers

The [`parsers/`](parsers/README.md) package maps a real platform's export to
the same JSON bundle: a saved UniFi Network export (classic or zone-based
firewall) or a pfSense `config.xml` backup (interface, interface-group, and
floating rules, plus the UPnP, IGMP proxy, Avahi, and NAT reflection settings
behind the protocol-service rules). The platform is detected from the files:

```bash
python3 -m parsers import examples/pfsense-sample-export \
  --deployment examples/pfsense-sample-export/deployment.json -o /tmp/pfsense-site
```

Every skipped or unsupported construct is reported, unsupported ones block the
bundle unless `--allow-partial` is given, and a decision table lists the
expected action per declared service to check against the device. The
[UniFi](examples/unifi-sample-export/README.md) and
[pfSense](examples/pfsense-sample-export/README.md) samples show the expected
files and how to collect them. Both samples are synthetic; neither mapping has
been validated against a live device yet.

The [v2 batch scanner](batch%20config/README.md) overlaps async TCP probes across
VLANs with one shared concurrency budget and independent connection-rate limit.
It records lightweight resource metrics and keeps resource-related failures
inconclusive. See the [local performance comparison](Reports/RESOURCE_SCANNING_BENCHMARK.md)
for measurements and the remaining VM/equipment validation.

The separate [scanner v3](v3/scanner/README.md) adds explicit-intent protocol
checks for the v3 fixtures, actual endpoint and SSH transports, a portable
Python zipapp, and optional `v3 run --scan` validation. Its
[checkpoint](v3/SCANNER_HANDOFF.md) records implementation and test status;
[live scanner validation](v3/scanner/VALIDATION.md) now covers all ten v3 recipes
on small, medium and large. Physical-lab validation remains pending.

The [generated v3 campaign](v3/CAMPAIGN.md) pregenerates distinct mutations from
those existing fixture baselines, runs the scanner's endpoint TCP matrix and
protocol checks, and evaluates the saved evidence with the verifier. It supports
an unattended 2,500-case selection across all 30 classes, progress reports,
preserved attempts, and resume after interruption. Live VM execution is underway;
the runbook covers launch, safe stop/resume, logs, error recovery, and audited
runtime repairs. Use campaign status for current progress and outcome coverage.
