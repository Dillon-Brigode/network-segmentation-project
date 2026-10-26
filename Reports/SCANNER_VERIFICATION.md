# Verify the scanner against the original lab proposal

The [proposal](InfoSec%20Proposal.pdf) calls for comparing configuration-derived
intent with measured reachability, then detecting an injected fault. The smallest
live demonstration is a clean small-network run followed by one permissive
firewall mutation, both compared against the same preserved baseline.

Run the following commands in one Bash terminal on the Linux Mininet machine.
Python 3, Mininet, Open vSwitch, iproute2, iptables, and mnexec must be installed;
OVS must be running, and the lab commands require working sudo. The scanner
creates its own network, starts TCP listeners, probes it, and tears it down.
Run these experiments sequentially, without starting `build_network.py`
separately. `--no-arp` avoids the optional Scapy dependency; local TCP service
controls still run. No subnet discovery is needed for this fixed test.

First check the software:

```bash
cd /home/dev/info-sec-netfish
python3 -B -m unittest discover -s examples/mutation-setup-test -p 'test_*.py' -v
python3 -B -m unittest discover -s permutation_engine/tests -p 'test_*.py' -v
python3 -B -m unittest discover -s scanner_1.0/tests -p 'test_*.py' -v
python3 -B -m unittest discover -s verifier/tests -p 'test_*.py' -v
```

There are currently 74 tests across those four commands. They check policy,
mutation, planning, probing, lifecycle, and comparison logic. One scanner test
opens a real loopback socket; these tests do not verify live VLAN forwarding.

Create a unique experiment directory and preserve the baseline configuration:

```bash
NETFISH_RUN="$(mktemp -d /tmp/netfish-verify.XXXXXX)"
cp -a "config/small network" "$NETFISH_RUN/intent"
printf 'Experiment directory: %s\n' "$NETFISH_RUN"

python3 -B scanner_1.0/scanner.py plan "$NETFISH_RUN/intent" \
  -o "$NETFISH_RUN/baseline-plan.json"
```

The plan should have three workers (`scan10`, `scan20`, `scan30`) on switch
`s1`, eight seed hosts, and TCP ports 8000, 8081, and 9100. Each worker has a
separate network namespace and its own VLAN address. The plan is configuration
data, not evidence that packets can pass.

Measure the unmodified baseline and independently verify the saved observations:

```bash
sudo /usr/bin/python3 -B scanner_1.0/scanner.py lab "$NETFISH_RUN/intent" \
  --intent "$NETFISH_RUN/intent" --mode both --no-arp \
  -o "$NETFISH_RUN/baseline-scan"

python3 -B -m verifier.experiment "$NETFISH_RUN/baseline-scan" \
  --intent "$NETFISH_RUN/intent" \
  -o "$NETFISH_RUN/baseline-verification"
NETFISH_BASELINE_STATUS=$?
printf 'Baseline verifier exit code: %s (expected 0)\n' "$NETFISH_BASELINE_STATUS"
```

The scanner starts three TCP accept listeners for the declared TCP services.
They test connection establishment, not HTTP, printer behavior, or UDP. Local
inventory must connect successfully to those listeners before blocked remote
connections can be scored conclusively.

The six scored cross-VLAN checks should be:

| Source | Destination | TCP port | Baseline observation | Baseline verdict |
| --- | --- | --- | --- | --- |
| scan10 / Staff | nas1 / 192.168.2.10 | 8000 | Connected | expected_reachability |
| scan10 / Staff | printer1 / 192.168.2.11 | 9100 | Connected | expected_reachability |
| scan10 / Staff | camera1 / 192.168.3.10 | 8081 | Connected | expected_reachability |
| scan20 / Services | camera1 / 192.168.3.10 | 8081 | Failed connection | consistent_with_deny |
| scan30 / IoT/guest | nas1 / 192.168.2.10 | 8000 | Failed connection | consistent_with_deny |
| scan30 / IoT/guest | printer1 / 192.168.2.11 | 9100 | Connected | expected_reachability |

An allowed path failing is an `unexpected_unreachability` violation. Expect
`total=6`, `passed=6`,
`violations=0`, `inconclusive=0`, `missing=0`, and both coverage metrics equal to
1.0. No services are declared in Staff, so this does not measure connections
toward Staff or every possible host/port pair. A TCP timeout alone does not
identify a firewall as its cause.

Next generate exactly one mutation: change the runtime inter-VLAN default from
`deny` to `allow`. Apply it to a separate copy:

```bash
python3 -B -m permutation_engine generate "$NETFISH_RUN/intent" \
  --rule DEFAULT_ACTION_FLIP --max-per-rule 1 \
  -o "$NETFISH_RUN/mutations.json"

NETFISH_MUTATION_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["mutations"][0]["id"])' "$NETFISH_RUN/mutations.json")"

python3 -B -m permutation_engine apply "$NETFISH_RUN/intent" \
  "$NETFISH_RUN/mutations.json" "$NETFISH_MUTATION_ID" \
  -o "$NETFISH_RUN/mutant-config"

sudo /usr/bin/python3 -B scanner_1.0/scanner.py lab "$NETFISH_RUN/mutant-config" \
  --intent "$NETFISH_RUN/intent" --mode both --no-arp \
  -o "$NETFISH_RUN/mutant-scan"

python3 -B -m verifier.experiment "$NETFISH_RUN/mutant-scan" \
  --intent "$NETFISH_RUN/intent" --mutation-id "$NETFISH_MUTATION_ID" \
  -o "$NETFISH_RUN/mutant-verification"
NETFISH_MUTANT_STATUS=$?
printf 'Mutant verifier exit code: %s (expected 1)\n' "$NETFISH_MUTANT_STATUS"
```

Keep `--intent` pointed at the preserved original for both scanner and verifier.
Using the mutant as intent would redefine the injected leak as expected behavior.
The mutant should have four `expected_reachability` results and exactly two
`unexpected_reachability` results: scan20 to camera1:8081 and scan30 to nas1:8000.
Expect six evaluated checks, two security violations, and no inconclusive or
missing evidence. The camera1-to-nas1 named-host exception does not apply to
the dedicated scan30 address.

Check both reports mechanically:

```bash
python3 - "$NETFISH_RUN" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
reports = {}
for name, violations in (("baseline", 0), ("mutant", 2)):
    report = json.loads((root / f"{name}-verification/report.json").read_text())
    metrics = report["metrics"]
    assert not report["errors"], report["errors"]
    for key, expected in {
        "total": 6, "observed": 6, "evaluated": 6,
        "missing": 0, "inconclusive": 0,
        "violations": violations, "security_violations": violations,
        "availability_violations": 0, "passed": 6 - violations,
        "observation_coverage": 1.0, "evaluation_coverage": 1.0,
    }.items():
        assert metrics[key] == expected, (name, key, metrics[key], expected)
    reports[name] = report

assert reports["baseline"]["baseline_hash"] == reports["mutant"]["baseline_hash"]
detected = {
    (r["source_vlan"], r["destination"], r["port"])
    for r in reports["mutant"]["records"]
    if r["verdict"] == "unexpected_reachability"
}
assert detected == {(20, "192.168.3.10", 8081), (30, "192.168.2.10", 8000)}, detected
print("PASS: clean baseline and both injected leaks verified against frozen intent")
PY
```

Each scan directory saves `plan.json`, `service_health.json`, `inventory.json`,
`segmentation.json`, `report.json`, and listener logs. Each verification directory
saves `report.json`, `metrics.json`, and `results.csv`. Retain the intent copy,
mutation manifest, and `mutant-config/mutation.json` with them. Use a new experiment
directory for a repeat; scanner/verifier outputs must be new or empty.

The verifier exits 0 for complete agreement, 1 for complete evidence containing
violations, and 2 for invalid/incomplete/inconclusive evidence. The scanner's exit
code alone does not indicate agreement with policy: it can exit 0 with violations.
Inspect errors and coverage as well as mismatch counts. If a scan fails, inspect
`failure.json` and listener logs. After a crash, `sudo mn -c` is a system-wide
Mininet cleanup; use it only when no other Mininet experiment needs to remain.

This demonstrates the proposal's end-to-end milestone for IPv4 TCP VLAN rules.
It does not complete the proposed evaluation. Remaining coverage includes native
UniFi/pfSense parsing, named-host exceptions, UDP/ICMP/IPv6, mDNS reflection,
UPnP pinholes, IGMP leakage, hairpin NAT, runtime or physical faults beyond the
current schema, and a live home-lab run. The mutation engine currently defines
22 rule classes; generating many instances does not meet the proposal's target
of 30 classes. Full medium/large plans currently fail because the scanner needs
one switch with L2 access to every selected VLAN; distributed observation needs
additional support before claiming full coverage of all three testbeds.

For the final evaluation, inject one independently labeled fault per fresh
baseline, run a clean control, and record detection, inconclusive outcomes,
coverage, and elapsed time for each supported class and topology. Compute
detection rate over valid, independently labeled in-scope fault runs and
false-positive rate over clean controls. Report unsupported, ineffective, and
inconclusive cases separately. Probe `duration_ms` is a connection attempt duration; measuring
time-to-detect requires recording when the fault was injected and when the first
relevant discrepancy was observed. Add separate protocol probes and runtime
injectors for the proposal's config-blind failure modes before claiming those
are verified.
