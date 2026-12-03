# Netfish scanner v3

Scanner v3 scans **existing Linux endpoints** against explicit desired intent.
It does not build networks, change VLAN/firewall/NAT/daemon configuration, or read
an injected-fault label to decide whether traffic should be allowed. It is a
separate standard-library Python **3.10+** package; Mininet and the original
scanner, mutation engine, and verifier are not runtime dependencies.

Implemented behavioral probes cover all ten v3 recipes: both native policy
recipes, mDNS scope and service filtering, UPnP requester/target authorization,
multicast nonmember and cross-VLAN delivery, and hairpin source/backend scope.
The registry includes the original 22 classes and eight protocol additions.
Ordinary TCP/UDP service checks can expose effects of the original classes.
Class tags describe candidate coverage; they **do not diagnose a cause or prove
that every mutation is observable**. Unconfigured classes remain explicitly
`not_configured` in results.

## Run without constructing a topology

```bash
python3 -B -m netfish.scanner classes
python3 -B -m netfish.scanner validate netfish/scanner/examples/lab-intent.json
python3 -B -m netfish.scanner scan my-lab-intent.json -o Reports/my-lab-scan-001
```

`validate` sends no traffic. Every scan needs a new or empty output directory.
The [example intent](examples/lab-intent.json) has checks for all ten recipes and
is a **template**: edit addresses, SSH accounts, interfaces, DNS-SD instance
names, mapping ports and the desired policy before using it. Its documentation
addresses do not describe an existing or validated physical lab. It assumes
cooperative witnesses and already configured discovery, routing, multicast and
NAT services. The scanner never installs those services or injects faults.

A check has a unique `id`, `kind`, boolean `expect`, and optional `classes` and
`controls` (IDs of positive checks). Controls form an acyclic dependency graph.
All non-multicast negative checks require controls. Failed controls make absent
traffic inconclusive. Directly observed forbidden traffic remains a violation.
An allowed path failing while destination health passes is a violation; a dead
service without a health control is inconclusive. An unreachable route cannot
count as a passing negative isolation test.

TCP defaults to an ordinary connection check, suitable for HTTP/printer/other
existing TCP services. Adding `identity` uses the nonce/JSON witness protocol.
A TCP connection still proves reachability if its application fails that identity
exchange. Backend checks require a fresh nonce and the exact declared identity.
UDP needs a cooperative nonce identity witness or explicit `echo: true`; arbitrary
UDP protocols need their own future adapters. No unrestricted CIDR discovery,
credential probing, IPv6, ICMP scanner, or vendor configuration parser is included.

## Transfer to a physical lab

Build a single-file bundle and copy it to the controller and each managed Linux
endpoint. Only Python 3.10+ is needed there:

```bash
python3 -B -m netfish.scanner bundle -o /tmp/netfish-scanner-v3.pyz
scp /tmp/netfish-scanner-v3.pyz netfish@LAB_HOST:/opt/netfish/netfish-scanner-v3.pyz
python3 -B /tmp/netfish-scanner-v3.pyz validate my-lab-intent.json
python3 -B /tmp/netfish-scanner-v3.pyz scan my-lab-intent.json -o ./scan-001
```

Create the destination directory and configure SSH access in the lab beforehand.
SSH uses system host-key checking, batch authentication and bounded keepalives;
it does not disable verification, accept passwords from the intent, or upload
files automatically. The controller starts one helper per used endpoint over
stdin/stdout and reuses it. Each helper must match the controller version and
implementation hash; mismatches stop that endpoint. There is no listening
scanner control service.
SSH management connectivity should remain available when segmentation is broken.
The controller itself need not have data-plane access to each VLAN.

Endpoint transports are:

```json
{"kind": "local"}
{"kind": "netns", "name": "client-ns"}
{"kind": "pid", "pid": 12345}
{"kind": "ssh", "host": "netfish@192.168.10.10", "port": 22,
 "python": "python3", "bundle": "/opt/netfish/netfish-scanner-v3.pyz"}
```

`ip` is the intended source address inside that endpoint; `interface` names its
actual NIC when needed. Namespace transports require the corresponding host
privileges and `ip` or `nsenter`. Multicast nonmember capture requires Linux raw
packet privileges **on the excluded endpoint**. Other socket probes normally
run without root. Remote accounts must already have whatever capability their
selected checks need. No kernel limits or system alternatives are changed.

For an isolated lab, start cooperative witnesses explicitly on the corresponding
hosts (use the actual bind IP and identity). Stop them with Ctrl-C when done:

```bash
python3 -B /opt/netfish/netfish-scanner-v3.pyz serve \
  --ip 192.168.20.10 --ports 47080 47443 --identity server
python3 -B /opt/netfish/netfish-scanner-v3.pyz serve \
  --ip 192.168.30.10 --ports 47003 --identity sensor --protocol udp
```

Hairpin identity checks must target those witnesses; an arbitrary web service
cannot reveal the custom identity. mDNS checks query exact expected DNS-SD
instances already advertised by the lab and use separate publisher/allowed-path
controls. Record collection is bounded; malformed/truncated absence is
inconclusive. Multicast checks temporarily join the member and (for cross-VLAN
checks) excluded receivers, start one fresh-nonce stream at at most 25 packets/s,
and close all owned sockets. Nonmember capture does not join the trial group and
checks interface membership before and after observation. Its socket-scoped
ALLMULTI receive filter lets a physical NIC deliver nonmember frames to the
witness; closing the socket releases that filter without sending an IGMP join. The lab must already
have its intended snooping, querier, multicast routes and IGMP compatibility;
use `warmup` to accommodate its join/learning time. The scanner does not change
IGMP versions or inspect vendor switch tables.

UPnP checks are **active mapping transactions** and require
`allow_temporary_mapping: true` in each check. Use dedicated unused external
ports and a WAN-side witness on an owned lab link. The scanner checks absence
before Add, requests a 60-second lease, records the nonce, queries mapping state,
tests external forwarding, deletes only a matching nonce/IP/port mapping, and
confirms both API absence and closed forwarding. An occupied/unverifiable port
is inconclusive and is not replaced. Cleanup errors override a clean scan.
The helper also attempts owned cleanup on controller EOF; abrupt host/SSH failure
can leave a lease pending, so inspect retained `pending_mapping` evidence. There
is no automatic retry with a permanent lease for devices that reject leases.
The IGD HTTP description/control URLs must stay within `gateway_addresses`;
HTTP Content-Length, chunked and connection-close bodies are bounded. Vendor
control-URL, authorization and daemon differences require real device testing.

## Import existing Netfish intent

Create an inventory JSON mapping **every original host name** to its actual
transport (for example, `{"laptop1":{"kind":"pid","pid":12345}, ...}`).
Freeze the original config, not the mutated runtime config:

```bash
python3 -B -m netfish.scanner import-config 'networks/small' \
  --endpoints endpoints.json -o frozen-intent.json
```

This creates health checks and an actual-host declared-TCP-service matrix.
Named-host rules precede VLAN rules; rule order, ports, protocols, same-VLAN
bypass and firewall opt-in follow Netfish semantics. `--udp-echo` explicitly
asserts declared UDP services echo nonce payloads. Otherwise UDP services are
listed as omitted. Service commands in the config are never executed. Imported
class tags are candidate coverage, not mutation-specific proof. Undeclared ports
and protocol-specific intent require explicit additional checks. This importer
reads Netfish JSON. For a UniFi site, `python3 -m verifier import-unifi` (see the
[verifier README](../../verifier/README.md)) produces that JSON from a saved
controller export, so the same importer applies to it.

## Validate against the existing fixtures

The original fixture harness is unchanged unless `--scan` is supplied. Start
with one case and a fresh output directory, then all three core configurations:

```bash
sudo /usr/bin/python3 -B -m netfish doctor standard --scan
sudo /usr/bin/python3 -B -m netfish run small --fault POLICY_PORT_REPLACE \
  --scan -o Reports/v3-scanner-small-port-001
sudo /usr/bin/python3 -B -m netfish run standard --scan \
  -o Reports/v3-scanner-standard-002
```

The fixture bridge binds actual endpoint network namespace PIDs and desired
baseline expectations in every phase. It never supplies fault expectations to
the scanner. Fresh publisher instance names are runtime freshness bindings; the
allow/deny and backend expectations do not change. The harness alone validates
scanner exits **0 baseline → 1 fault → 0 restored**. Scanner outputs are stored
under each phase's `scanner/` directory. The original fixture assertions and
scanner-validation outcomes are both required for the case to pass with `--scan`.
The bridge shares the existing runtime's probe budget. Cases remain sequential.
Historical evidence and implementation hashes are not rewritten.

The retained [live validation](VALIDATION.md) now confirms all ten recipes on
small, medium and large: **30/30 injected fault cases detected, 60 clean
baseline/restored phases, and 30 clean teardowns**, with no inconclusive checks.
Raw scanner evidence is indexed in [live_validation.json](live_validation.json).
The completed run is `Reports/v3-scanner-standard-001`; use a fresh directory
for any later run. No repeat is needed for this milestone. Mutation-generation
integration, the legacy verifier, a general 30-class campaign and physical-lab
validation remain separate work.

## Evidence, limits and tests

`intent.json` freezes the normalized plan. `checks/<id>.json` records incremental
observations and pending mapping ownership. `results.json` is saved initially,
periodically as checks finish, and after cleanup; it includes UTC timestamps, controller
monotonic times, intent/code hashes, counts, observation summaries with raw-evidence links, all 30 class-coverage entries and
resource/cleanup status. `endpoint-*.log` preserves helper stderr. After an
interruption use a **fresh output directory** to repeat a scan; completed evidence
is retained, but in-flight probes/namespace PIDs are not automatically resumed.
These are observation times, not measured fault-activation-to-detection latency.

Exit codes: **0** all checks agree with intent; **1** completed scan with
violations; **2** inconclusive/incomplete/cleanup errors; **130** interrupted.
Read counts even when exit 2: proven violations can coexist with inconclusive
checks. A pass is bounded by the declared scope, controls and observation window.

Defaults are four check workers, 32 socket permits, 25 new operations per second,
and 128 MiB minimum available controller memory. Limits are 16 workers, 64
endpoints, 10,000 checks, 500 concurrent permits, bounded responses/records and
observation windows. All protocol network operations share one controller budget;
three persistent multicast sockets hold permits until closed. A multicast sender
is one persistent socket, with its separate packet rate capped at 25/s. Check
execution on each endpoint is serialized; different endpoints can run in parallel.
Emergency helper cleanup after controller loss is bounded best-effort recovery
without controller admission. SIGINT/SIGTERM unwind owned processes and sockets.
No process is started per individual network probe and no global cleanup runs.

```bash
python3 -B -m unittest discover -s netfish/scanner/tests -p 'test_*.py' -v
python3 -B -m unittest discover -s netfish/tests -p 'test_*.py' -v
```

Tests include actual local TCP/UDP/HTTP/SOAP exchanges, portable execution outside
the repository, intent import, all 30 fixture scopes, resource pacing, cancellation,
result classification and owned mapping cleanup. SOAP state-machine doubles do
not establish actual router NAT behavior. See [the work checkpoint](../../docs/SCANNER_HANDOFF.md)
for exact validation and remaining work.
