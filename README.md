# Netfish: network segmentation verification

Netfish checks whether a network's segmentation behaves the way its
configuration says it should. It turns a firewall/VLAN configuration into
intended reachability, injects realistic misconfigurations, probes the network
from real hosts, and reports where observed traffic disagrees with intent.

**Results:** the November 2026 campaign ran 2,500 distinct mutations across 30
classes on Mininet testbeds with zero alerts on clean baselines. See the
[campaign review](Reports/README.md) and the [final evaluation](Reports/FINAL_EVALUATION.md).

## How the pieces fit together

```
 real device export         lab topology                 injected faults
 (UniFi / pfSense)          (networks/*)                 (permutation_engine)
        │                        │                              │
        └── parsers ──► network.json / links.json / policies.json ◄──┘
                                 │
                     netfish  (build lab, render fault, scan endpoints)
                                 │
                     verifier (compare observations with intent, label, score)
```

## Repository layout

| Path | What it is |
| --- | --- |
| [`netfish/`](netfish/README.md) | **Main package.** Protocol fixtures, Mininet runtime, campaign and timing runners, UniFi lab runner. Run with `python3 -m netfish`. |
| [`netfish/scanner/`](netfish/scanner/README.md) | Standalone v3 scanner for existing Linux endpoints; builds into a single-file `.pyz` (prebuilt copy in `netfish/dist/`). |
| [`permutation_engine/`](permutation_engine/README.md) | Generates validated configuration mutations (30 rule classes). |
| [`verifier/`](verifier/README.md) | Compares saved scans with intent, labels expected effects, aggregates campaigns. |
| [`parsers/`](parsers/README.md) | Converts UniFi and pfSense exports into the Netfish JSON bundle. |
| [`networks/`](networks/) | Lab topologies: [`small`](networks/small/README.md), [`medium`](networks/medium/README.md), [`large`](networks/large/README.md), [`super-large`](networks/super-large/README.md). |
| [`scanner_v1/`](scanner_v1/) | Original Mininet scanner. Still used as a library by v2 and `netfish`. |
| [`scanner_v2/`](scanner_v2/README.md) | Async batch scanner and batch runner (mutation → scan → verify). |
| [`examples/`](examples/) | Mininet network builder (`mutation-setup-test/build_network.py`), sample UniFi/pfSense exports, super-large generator. |
| [`docs/`](docs/) | Runbooks and guides (index below). |
| [`Reports/`](Reports/README.md) | Proposal, project updates, and saved evidence from every campaign. |

## Requirements

Linux with Python 3.10+, Mininet (importable by the Python used with sudo),
Open vSwitch, iproute2, and ping. The medium and large labs also need iptables
and kernel support for VLANs and connection tracking. HTTP probes use curl; the
small lab's optional port scan uses Nmap. The parsers, permutation engine,
verifier, and all unit tests run without Mininet or root.

## Quick start

All commands run from the repository root.

**Start a lab.** The builder reads `network.json`, `links.json`, and optional
`policies.json` from the current directory:

```bash
cd networks/medium
sudo python3 ../../examples/mutation-setup-test/build_network.py
```

Enter `exit` at the Mininet CLI to stop it. After a crash, `sudo mn -c` cleans
up Mininet resources system-wide (don't use it while another experiment runs).

**Generate mutations** of any configuration:

```bash
python3 -m permutation_engine generate networks/medium -o /tmp/medium-mutations.json
```

**Run the Netfish fixtures** (prepare without root, then run on the VM):

```bash
python3 -B -m netfish list
python3 -B -m netfish doctor standard
python3 -B -m netfish plan standard -o /tmp/netfish-plan
```

**Verify** a saved scanner run against intent, or score a whole batch:

```bash
python3 -m verifier experiment /tmp/scanner-run --intent networks/small -o /tmp/verification
python3 -m verifier campaign Reports/netfish-all-fast.e8WNUL -o /tmp/evaluation
```

The retained October 26 batch evaluates to 32 detected and 43 confirmed
no-effect cases with zero clean-control false alerts
([evaluation](Reports/netfish-all-fast.e8WNUL-evaluation/campaign.md)); the v3
scanner suite evaluates to 30 of 30 detected
([evaluation](Reports/v3-scanner-standard-001-evaluation/campaign.md)).

**Import a real device's configuration:**

```bash
python3 -m parsers import examples/pfsense-sample-export \
  --deployment examples/pfsense-sample-export/deployment.json -o /tmp/pfsense-site
```

## Configuration format

Every tool reads the same three files:

- `network.json`: nodes, IP addresses, default gateways, and optional `protocol_services`.
- `links.json`: connections, port numbers, access/trunk VLANs, router VLAN subinterfaces.
- `policies.json`: host rules and optional VLAN rules. Setting
  `inter_vlan_default_action` opts into firewall enforcement.

Enforcement supports one router and IPv4 traffic forwarded between its VLAN
interfaces. Established/related traffic is accepted; new traffic checks host
rules, then VLAN rules, then the default action. The
[large network guide](networks/large/README.md) documents the schema and the
expected allowed and blocked paths. Restart the network after changing configuration.

## Tests

None of the suites need Mininet or root:

```bash
python3 -B -m unittest discover -s netfish/tests -p 'test_*.py'
python3 -B -m unittest discover -s netfish/scanner/tests -p 'test_*.py'
python3 -B -m unittest discover -s permutation_engine/tests -p 'test_*.py'
python3 -B -m unittest discover -s verifier/tests -p 'test_*.py'
python3 -B -m unittest discover -s parsers/tests -t . -p 'test_*.py'
python3 -B -m unittest discover -s scanner_v1/tests -p 'test_*.py'
python3 -B -m unittest discover -s scanner_v2/tests -p 'test_*.py'
python3 -B -m unittest discover -s examples/mutation-setup-test -p 'test_*.py'
```

For an end-to-end scanner check, follow the
[baseline and injected-fault runbook](Reports/SCANNER_VERIFICATION.md).

## Documentation

| Guide | Use it to |
| --- | --- |
| [Campaign runbook](docs/CAMPAIGN.md) | Start, monitor, stop, resume, and recover the 2,500-case VM campaign |
| [Timing campaign](docs/TIMING_CAMPAIGN.md) | Measure fault-to-alert latency across all 30 mutation classes |
| [UniFi lab](docs/UNIFI_LAB.md) | Run collection, import, and scanning against a physical UniFi network |
| [Scanner v3 checkpoint](docs/SCANNER_HANDOFF.md) | Implementation and validation status of the standalone scanner |
| [Cloud batches](docs/CLOUD_BATCH.md) | Run v2 batches on GitHub-hosted VMs |
| [Fixture validation](netfish/VALIDATION.md) | Live Mininet evidence for the ten fixture recipes |
| [Scanner validation](netfish/scanner/VALIDATION.md) | Live scanner evidence on small, medium, and large |
| [Super-large lab](networks/super-large/README.md) | 1,000-host startup and bounded scanner runs |
