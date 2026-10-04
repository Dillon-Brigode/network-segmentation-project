# Appendix — New Scanner and Mutation Examples

Companion to the October 4, 2026 project update. These examples cover new work and differ from the snippets in `STATUS_ONE_PAGER.txt`. Run shell commands from the repository root. Python excerpts below illustrate existing implementation and require their surrounding function context.

## A. Generate a scanner plan without starting a network

```bash
python3 -B scanner_1.0/scanner.py plan \
  "config/small network" \
  -o /tmp/netfish-scan-plan.json
```

The current small configuration produces a plan with three VLAN workers and eight seed hosts. The plan records dedicated observer addresses, target services, the original policy, and a baseline hash. Seed metadata is kept distinct from measured observations. This command was verified while preparing the update.

Source: [scanner.py](scanner_1.0/scanner.py), [planning.py](scanner_1.0/planning.py).

## B. Perform a TCP check from a specific source address

Excerpt from `tcp_probe()`:

```python
source_ip = str(ipaddress.ip_interface(source["address"]).ip)
with socket.create_connection(
    (target["ip"], port),
    timeout=timeout,
    source_address=(source_ip, 0),
):
    record["outcome"] = "connected"
```

The worker runs inside its own VLAN network namespace. The normal Linux TCP stack handles the connection; source binding alone is not a substitute for namespace and routing isolation. The surrounding function separately records refusals, timeouts, network-unreachable errors, probe errors, and elapsed time.

Source: [probes.py](scanner_1.0/probes.py).

## C. Interpret observations using policy and local service health

Excerpt from `build_report()`, where `expected` comes from the preserved baseline policy and `local_ok` means the inventory probe connected to the same service:

```python
if outcome == "connected":
    verdict = (
        "unexpected_reachability"
        if expected == "deny"
        else "expected_reachability"
    )
elif not local_ok or outcome == "probe_error":
    verdict = "inconclusive"
elif expected == "allow":
    verdict = "unexpected_unreachability"
else:
    verdict = "consistent_with_deny"
```

“Consistent with deny” describes the measurement; it does not prove that the firewall caused the failure. Local service checks occur before segmentation, so continuous health monitoring remains a limitation.

Source: [reporting.py](scanner_1.0/reporting.py).

## D. Generate one fault and retain the original intent

Generate a manifest containing a single default-action mutation, then print its ID:

```bash
python3 -B -m permutation_engine generate \
  "config/small network" \
  --rule DEFAULT_ACTION_FLIP \
  --max-per-rule 1 \
  -o /tmp/netfish-default-flip.json

python3 -c 'import json; print(json.load(open("/tmp/netfish-default-flip.json"))["mutations"][0]["id"])'
```

Substitute that ID for `<mutation-id>` to materialize a separate configuration:

```bash
python3 -B -m permutation_engine apply \
  "config/small network" \
  /tmp/netfish-default-flip.json \
  <mutation-id> \
  -o /tmp/netfish-mutant
```

The following are **planned live validation commands, not completed experiment results**. They require a Linux environment with Mininet, Open vSwitch, iproute2, iptables, and Scapy for ARP discovery. Each results directory must be new or empty.

```bash
# Baseline run: inventory, then segmentation.
sudo python3 -B scanner_1.0/scanner.py lab \
  "config/small network" \
  --mode both \
  -o /tmp/netfish-baseline-results

# Mutant run: compare against the original baseline's policy.
sudo python3 -B scanner_1.0/scanner.py lab \
  /tmp/netfish-mutant \
  --intent "config/small network" \
  --mode both \
  -o /tmp/netfish-mutant-results
```

The lab starts TCP accept/close stand-ins for declared TCP services; it does not verify HTTP or other application semantics. Results include `plan.json`, `service_health.json`, `inventory.json`, `segmentation.json`, and `report.json`. A failed run may produce `failure.json`. Mutation cases retain baseline expectations through `--intent`; a repeated batch runner is still a next step.

Source: [permutation engine CLI](permutation_engine/cli.py), [scanner CLI](scanner_1.0/scanner.py), [lab integration](scanner_1.0/lab.py).

## Verification performed for this update

- Scanner suite: **27 tests passed**, including real loopback TCP and mocked ARP/lab lifecycle checks.
- Permutation-engine suite: **six tests passed**.
- Existing policy-compiler suite: **three tests passed**.
- Small-network plan generation: **three VLAN workers and eight seed hosts**.
- Full generation counts rechecked: **128 small, 192 medium, 581 large**, across **22 defined rule families**.
- No live Mininet topology, VLAN discovery sweep, or mutation detection-rate experiment was executed for this update.
