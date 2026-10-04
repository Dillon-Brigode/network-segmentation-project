# Netfish Project Update 2

Names: Elliott Simpson, Dillon Brigode, Ian Stanton

[GIT](https://github.com/Dillon-Brigode/network-segmentation-project.git)

## MILESTONES

- Three testbeds and a 22-family mutation engine implemented. ✅
- Scanner and reporting drafted; live validation pending.

## ACCOMPLISHED

- Added ARP discovery and TCP probes from isolated VLAN workers.
- Preserved baseline intent and added JSON discrepancy reports.

## OPEN PROBLEMS

- Full-trunk coverage and host-specific policy checks remain open.
- Guidance: prioritize fewer validated faults or all 30 proposed classes?

## ACTION ITEMS

- Validate the small live testbed, routing paths, services, and cleanup.
- Run baseline/mutant comparisons; measure detection and false positives.

---

# Appendix

## NETWORK PLANT UML DIAGRAMS

The PDF retains the network-diagram page from Project Update 1. Diagram sources:

- [Large network](config/large%20network/network.puml)
- [Medium network](config/medium%20network/network.puml)
- [Small network](config/small%20network/network.puml)

## TESTBENCH

The new scanner has four parts:

1. `planning.py` selects VLAN workers and preserves baseline policy.
2. `lab.py` creates the observer and starts TCP test listeners.
3. `probes.py` collects local ARP and TCP observations.
4. `reporting.py` compares observations with expected reachability.

All shell commands below run from the repository root. Python excerpts require their surrounding function context.

### Code 1: Creates a scan plan without starting Mininet

```bash
python3 -B scanner_1.0/scanner.py plan \
  "config/small network" \
  -o /tmp/netfish-scan-plan.json
```

Explanation: the plan contains three VLAN workers and eight seed hosts for the small network. It records observer addresses, candidate services, and original policy. Seed information is not a measured discovery result.

### Code 2: Generates one controlled firewall mutation

```bash
python3 -B -m permutation_engine generate \
  "config/small network" \
  --rule DEFAULT_ACTION_FLIP \
  --max-per-rule 1 \
  -o /tmp/netfish-default-flip.json
```

Explanation: this creates a reproducible mutation patch that changes the inter-VLAN default action. The baseline files remain unchanged; generation does not execute the experiment.

### Code 3: Discovers responding neighbors within one VLAN

Excerpt from `discover_arp()` in `probes.py`:

```python
request = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
    op=1, hwsrc=mac, psrc=source_ip, pdst=candidates)
answered, _ = srp(
    request, iface=source["interface"],
    timeout=job["timeout"], inter=job["interval"],
    retry=0, verbose=False)
```

Explanation: Scapy sends bounded ARP requests through the worker's VLAN interface. Replies provide IP/MAC evidence. Linux applies the interface's VLAN tagging; a missing ARP reply does not remove a seeded TCP target.

### Code 4: Tests TCP reachability from a specific source

Excerpt from `tcp_probe()` in `probes.py`:

```python
source_ip = str(ipaddress.ip_interface(source["address"]).ip)
with socket.create_connection(
    (target["ip"], port), timeout=timeout,
    source_address=(source_ip, 0),
):
    record["outcome"] = "connected"
```

Explanation: the worker uses the normal TCP stack from its isolated namespace. The surrounding code records refusals, timeouts, unreachable destinations, errors, and duration separately. Binding a source address alone does not guarantee the intended route.

### Code 5: Starts a worker inside its Mininet namespace

Excerpt from `run_worker()` in `scanner.py`:

```python
process = host.popen(
    [sys.executable, "-B", str(HERE / "probes.py")],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
```

Explanation: each worker receives a JSON job inside its source VLAN's network namespace. Its separate routing table directs cross-VLAN traffic through that VLAN's gateway. The coordinator collects JSON output and stops a worker if its deadline is exceeded.

### Code 6: Compares a result with preserved intent

Excerpt from `build_report()` in `reporting.py`:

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

Explanation: `expected` comes from baseline policy; `local_ok` means inventory successfully connected to that service. A failed probe is inconclusive without that local evidence. A result consistent with denial does not establish the firewall as the cause.

### Code 7: Runs the baseline and a separately prepared mutant

These are planned live validation commands, not completed experiment results. `/tmp/netfish-mutant` must first contain a mutation applied by the permutation engine. Use new or empty results directories.

```bash
sudo python3 -B scanner_1.0/scanner.py lab \
  "config/small network" \
  --mode both \
  -o /tmp/netfish-baseline-results

sudo python3 -B scanner_1.0/scanner.py lab \
  /tmp/netfish-mutant \
  --intent "config/small network" \
  --mode both \
  -o /tmp/netfish-mutant-results
```

Explanation: inventory runs before segmentation to establish local service health. `--intent` retains the original policy while the lab uses the mutated configuration. The lab's listeners test TCP connections rather than HTTP or other application behavior.

### Code 8: Runs the new scanner tests

```bash
python3 -B -m unittest discover \
  -s scanner_1.0/tests -p 'test_*.py' -v
```

Explanation: 27 scanner tests pass. Together with six permutation-engine tests and three existing policy tests, the verified total is 36. Coverage includes real loopback TCP and mocked ARP/lab lifecycle tests. Live VLAN forwarding and mutation detection rates still require evaluation.
