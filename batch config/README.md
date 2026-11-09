# Batch runner v2

This directory provides a v2 planner, distributed Mininet scanner, and batch
runner. It reuses v1 job validation, planning helpers, and evidence format with
async TCP workers, the permutation engine, and the verifier. The v1 scanner
source remains available unchanged. Start with `smoke` on one known
fault, then use `batch` for more mutations. Commands below run from the
repository root on the Linux Mininet machine.

All four checked-in configurations are supported at their full configured
observation scope:

| Configuration | Hosts | VLAN workers | Scored TCP checks per case | Default-flip violations |
| --- | --- | --- | --- | --- |
| Small | 8 | 3 | 6 | 2 |
| Medium | 10 | 4 | 12 | 6 |
| Large | 15 | 4 | 18 | 10 |
| Super large | 1,000 | 50 | 490 | 380 |

The checks cover declared TCP services from every other VLAN, not every possible
host/port pair. Each VLAN worker connects to an existing switch in that VLAN
through a separate access port. Workers do not forward traffic, and no links
between switches are added. This removes the original scanner's requirement
for one switch carrying every VLAN. Large probe lists are split into jobs with
at most 256 targets and 4,096 attempts, retaining one combined result per worker
for the verifier.

VLAN probes run concurrently: `--workers 4` is the default; select 1 through
16 workers. `--workers 8` is an option for the larger VM. Each worker overlaps
TCP socket waits with asyncio, without shortening the 0.75-second timeout or dropping checks.
Only one network is built at a time. All inventory workers finish before any
segmentation worker starts, preserving the local-service health control.
Evidence writes stay ordered and atomic, and partial results save after each
completed worker. Interruptions cancel and join active probes before lab teardown.
Concurrency does not target a CPU percentage; an I/O-bound scan can still show
low CPU usage. Higher concurrency can affect measurements, so compare clean
baselines and retain the recorded `probe_settings` / `scan/execution.json`.

The v2 scanner has one shared budget for **all VLANs, inventory, segmentation,
job chunks, and retries**. Its defaults are `--max-concurrent-probes 500`,
`--max-new-connections-per-second 100`, and `--retries 0`. These are independent
of the number of VLAN workers: 50 VLANs do not each get 500 sockets. Admissions
are paced without accumulated burst credit. One pending admission per worker
and tasks created only after grants keep the scheduler bounded. The existing
`--interval .05` additionally spaces starts within a VLAN; it no longer waits
for the previous connection to finish. Set `--interval 0` to use just the global
rate limit. Retries (0..10) apply to timeouts and unreachable networks, each with
a fresh global permit and full timeout; refusals and local probe errors are not retried.

The proposed starting benchmark settings are selectable without changing the
existing timeout default:

```bash
sudo /usr/bin/python3 -B "batch config/run_batch.py" smoke "config/small network" \
  --workers 4 --max-concurrent-probes 500 --max-new-connections-per-second 100 \
  --timeout 2 --interval 0 --retries 0 -o /tmp/netfish-resource-smoke
```

Use a fresh output directory. These settings require validation on the intended
Linux VM and equipment; they are not a capacity guarantee for a 1 GB gateway.
No system-wide kernel limits are adjusted. There is still one bounded thread
per active VLAN and one probe process per job chunk, never per connection.
All namespace hosts and interfaces are created once per case and reused across
its probes/chunks/phases. Each mutation keeps a fresh lab so changed topology,
services, and policy cannot contaminate the next case.

`scan/metrics.json` is refreshed about once per second and at phase completion.
It contains current/peak active probes, attempt completions per second, outcome
counts, timeout/error rates, cancelled attempts, process RSS and FD counts,
sampled peaks for the coordinator and active probe processes, and available RAM.
The process values exclude Mininet node shells and service processes; available
system memory and the existing memory guard cover pressure outside the scanner.
Short-lived peaks may fall between samples. Completion counts include retries;
saved observations contain one final result per source/target/port.

Local socket exhaustion (including FD, buffer, memory, and source-port/address
errors) produces `probe_error` evidence and a potential measurement-interference
warning. Failed observations in a pressured run are inconclusive in both scan
and verifier reports, including saved partial runs. Successful forbidden
connections remain scored. Timeouts alone cannot distinguish deny rules from
gateway pressure. For a controlled comparison, run `scanner_v2.py lab` again
with `--reference-metrics /path/to/lower-load/scan/metrics.json`. The reference
must have the same runtime configuration, scope, timeout, interval, and retries.
With at least 20 completed attempts in each scan, a rise of at least 10 percentage
points and 2× in timeout or probe-error rate at higher limits/worker count flags
possible interference. Compare completed runs; a reference from another mutation
is rejected. Check gateway telemetry separately and repeat at lower limits.

The local [resource benchmark report](../Reports/RESOURCE_SCANNING_BENCHMARK.md)
records the original measurements, comparison commands, observed tradeoffs,
and the remaining live VM/equipment validation.

The main batch terminal now prints progress while the scanner log remains in
the case directory, for example:

```text
  [progress] building nodes 250/1062 (23%) | 12s | RAM available 13.8 GiB
  [progress] installing policy 1000/2474 (40%) | 18s | RAM available 13.5 GiB
  [progress] segmentation 32/50 (64%) VLAN workers; 8 active | 30s | RAM available 13.4 GiB
```

Counts describe the current stage, not the entire experiment. RAM is sampled at
the latest checkpoint. Progress refreshes during long steps; it is not an ETA.
Switch port settings are applied in OVS transactions of at most 64 ports,
reducing repeated process launches and switch reconfiguration waits while
preserving each port's access/trunk settings. Router VLAN interfaces retain the
v1 builder's handling. Node/link creation and policy installation remain sequential. V2 also checks
available memory during inventory and segmentation.

For class-report work, separate mutation coverage from the optional scale test.
`standard` selects small, medium, and large; `all` retains all four. The original
proposal calls for three testbeds. A 1,000-host scale demonstration can run one
clean baseline and one known injected fault instead of every mutation:

```bash
NETFISH_STANDARD="$(mktemp -d "$PWD/Reports/netfish-standard.XXXXXX")"
sudo /usr/bin/python3 -u -B "batch config/run_batch.py" batch standard \
  --max-per-rule 1 --workers 8 --min-free-mib 6144 \
  -o "$NETFISH_STANDARD"

NETFISH_SUPER="$(mktemp -d "$PWD/Reports/netfish-super-smoke.XXXXXX")"
sudo /usr/bin/python3 -u -B "batch config/run_batch.py" smoke "config/super large network" \
  --workers 8 --max-live-hosts 1000 --min-free-mib 6144 \
  -o "$NETFISH_SUPER"
```

Reuse already completed reports rather than rerunning them for these commands.
This is one accepted instance per applicable class on the first three configs,
plus two full-scale cases. It does not establish exhaustive permutation coverage,
support for additional protocols, or performance for all mutations at 1,000 hosts.
Use `batch all --max-per-rule 1 --workers 8 --max-live-hosts 1000` when you want
every applicable class represented on all four complete topologies.

Test all four configurations in sequence with one command:

```bash
cd /home/dev/info-sec-netfish
NETFISH_FOUR="$(mktemp -d /tmp/netfish-four-smoke.XXXXXX)"
sudo /usr/bin/python3 -B "batch config/run_batch.py" smoke all -o "$NETFISH_FOUR"
```

This starts eight fresh networks: a baseline and mutant for each configuration.
The super-large runs build all 1,000 hosts and 50 observers. Resource capacity
and live forwarding at that size must be verified on the Mininet machine.
The existing smaller lab generator can be used for an initial capacity check.
The root summary links the four configuration results; each child directory
contains its own intent snapshot, manifest, summary, and case evidence.

Live builds now default to at most 256 endpoint hosts following a confirmed
guest out-of-memory failure during the 1,000-host experiment. The default `all`
command runs the first three configs and rejects the super-large build before
creation. To include all 1,000 hosts after verifying guest capacity, add
`--max-live-hosts 1000` to a live command. This is a workload budget, not a
prediction that the VM has sufficient memory. Dry runs still prepare all four.

V2 checks available guest RAM during construction and probing and stops the owned lab below
the default 2,048 MiB reserve (`--min-free-mib`). The last build/cleanup stage,
available RAM, and configured limits are saved in each scan's `lifecycle.json`.
Checks reduce the risk of exhausting RAM; kernel OOM kills and VM resets can
still prevent cleanup. Probe chunking and `--vlans` do not reduce live host count.

First test a 100-host version with the same 10 sites and 50 VLANs. Store the
evidence under the project so a reboot does not remove temporary run data:

```bash
NETFISH_SCALE="$(mktemp -d "$PWD/Reports/netfish-scale.XXXXXX")"
python3 -B examples/generate_super_large_network.py \
  --sites 10 --hosts-per-zone 2 --output "$NETFISH_SCALE/config"
sudo /usr/bin/python3 -B "batch config/run_batch.py" smoke \
  "$NETFISH_SCALE/config" -o "$NETFISH_SCALE/run"
```

Before increasing to 1,000 hosts, check `free -h` inside the guest and monitor
host RAM and disk activity. Raising a VM's configured maximum RAM does not
establish how much RAM the guest currently sees; check its assigned/startup RAM
and any dynamic-memory settings. A busy host disk alone cannot distinguish
host paging, VM I/O, and logging activity.

For a bounded batch across all four configurations:

```bash
NETFISH_FOUR_BATCH="$(mktemp -d /tmp/netfish-four-batch.XXXXXX)"
sudo /usr/bin/python3 -B "batch config/run_batch.py" batch all \
  --rule DEFAULT_ACTION_FLIP --rule FIREWALL_DISABLE --max-per-rule 1 \
  --max-live-hosts 1000 \
  -o "$NETFISH_FOUR_BATCH"
```

Omit `--rule` to include all applicable firewall, layer-2 and layer-3 rule
classes; keep `--max-per-rule 1` for an initial bounded run. The eight
protocol-service rules (mDNS, UPnP, IGMP, NAT reflection) are never generated
here, even if a configuration declares `protocol_services`, and naming one with
`--rule` is an error: they change daemons this runner does not start, so use
`python3 -m v3` for them. These additional classes can yield inconclusive or
no-mismatch outcomes under the current TCP-only scope. `all` can also be used
with `--dry-run` to prepare all four without starting networks.

Test one known fault:

```bash
cd /home/dev/info-sec-netfish
NETFISH_SMOKE="$(mktemp -d /tmp/netfish-smoke.XXXXXX)"
sudo /usr/bin/python3 -B "batch config/run_batch.py" smoke "config/small network" \
  -o "$NETFISH_SMOKE"
```

This single command:

1. Saves an untouched intent snapshot and generates a default-policy mutation.
2. Builds and scans the baseline, then runs the v1 verifier against its evidence.
3. Stops if the baseline has mismatches, errors, or inconclusive evidence.
4. Builds a fresh network with the mutated default policy, scans it, and verifies
   its evidence against the same original intent.
5. Checks that the observed violations exactly match the known injected fault.

The small baseline has six scored TCP checks: four allowed and two denied.
Changing the runtime default from `deny` to `allow` should produce exactly two
security violations: VLAN 20 to camera1:8081 and VLAN 30 to nas1:8000. Expect:

```text
Running baseline ...
  clean: 0 mismatches
Running default-action-flip-<id> ...
  detected: 2 mismatches
PASS: clean baseline and the expected injected policy mismatch(es) verified
```

Once that passes, try a bounded batch with four mutations plus its clean baseline:

```bash
NETFISH_BATCH="$(mktemp -d /tmp/netfish-batch.XXXXXX)"
sudo /usr/bin/python3 -B "batch config/run_batch.py" batch "config/small network" \
  --rule DEFAULT_ACTION_FLIP \
  --rule FIREWALL_DISABLE \
  --rule POLICY_PORT_LIST_REMOVE \
  --max-per-rule 3 \
  -o "$NETFISH_BATCH"
```

Expand to all applicable mutations:

```bash
NETFISH_ALL="$(mktemp -d /tmp/netfish-all.XXXXXX)"
sudo /usr/bin/python3 -B "batch config/run_batch.py" batch "config/small network" \
  -o "$NETFISH_ALL"
```

`--max-per-rule N` bounds accepted mutations from each selected rule. `--limit N`
bounds total mutation cases per configuration and also bounds generation effort.
For configurations with over 256 runtime hosts, an otherwise unbounded batch
defaults to one accepted mutation per applicable rule. The console and saved
`generation` fields record this limit; use an explicit larger bound to expand.
The super-large config exposes 138,172 raw candidates across 18 applicable rule
classes; that raw count is not a count of fully validated or detected mutations.
Full exhaustive batches can require substantial storage and runtime.
Selection uses deterministic engine order, not random sampling.
Each case starts from the original baseline, runs in sequence,
and tears down through the scanner's existing Mininet lifecycle. The baseline is
rerun once at the start of each batch. An individual mutant with incomplete
evidence is recorded and later cases still run. Ctrl-C stops the batch, allows
the current scanner's cleanup to unwind, and saves partial results. SIGTERM and
terminal hangup also unwind cleanup. The runner allows 120 seconds for graceful
cleanup and joins owned node-shell handles after `net.stop()`. V2 disables
Mininet's unbounded shell waits for its own nodes, signals retained shells
together, and uses shared termination/kill deadlines. Signals first received
during teardown are deferred until cleanup finishes. A scanner killed
by a signal, a failed cleanup, or a memory-reserve abort stops the remaining
batch/configuration suite. Global `mn -c` is never run automatically.

Preparation can be checked without root or a running OVS service:

```bash
NETFISH_PLAN="$(mktemp -d /tmp/netfish-batch-plan.XXXXXX)"
python3 -B "batch config/run_batch.py" smoke "config/small network" \
  --dry-run -o "$NETFISH_PLAN"
```

Dry runs generate configs and plans only; they do not establish live correctness.
Use a different output directory for a live run. Existing experiments are never
overwritten. The output layout is:

```text
intent/                         preserved original configuration
plan.json                       baseline scan scope
mutations.json                  selected mutation manifest
summary.json                    statuses, metrics, errors, smoke assertion
summary.csv                     one row per baseline/mutation case
cases/baseline/scanner.log
cases/baseline/scan/             v1 scanner observations
cases/baseline/verification/     v1 verifier JSON, metrics, CSV
cases/<mutation-id>/config/      fresh mutated configuration and mutation.json
cases/<mutation-id>/scanner.log
cases/<mutation-id>/scan/
cases/<mutation-id>/verification/
```

Inspect the summary and any failed case's scanner log, `scan/failure.json`, and
verification report. A batch status of `detected` means complete evidence contains
a policy mismatch. `no_mismatch_observed` means the run was complete but no scoped
mismatch was found; it is not automatically a missed fault. For example, changing
a named-host exception may not affect dedicated observer IPs. `inconclusive`,
`scan_error`, and `verification_error` are not successful fault detections.
Partial reports can contain real mismatches as well as incomplete evidence.

Runner exit codes are 0 for a passing smoke test or a batch with a clean baseline
and complete cases, 1 for a baseline mismatch or failed smoke expectation, 2 for
invalid input/errors/incomplete evidence, and 130 for interruption. A completed
batch may include `no_mismatch_observed` cases; it does not claim that every
mutation was detected. No detection rate is calculated without independently
specified expected observable effects. Mutation IDs, rule classes, metadata, and exact
patches are already preserved by the engine. Per-case elapsed time includes
setup and teardown and is not time-to-detect.

Inspect `scan/lifecycle.json` to distinguish `building_nodes`, `building_links`,
`installing_policy`, `inventory`, `segmentation`, `stopping`, `stopping_shells`,
`stopped`, and `cleanup_failed`.
An abruptly terminated process can leave an earlier stage in that file; only a
completed cleanup records `stopped`. If SSH drops or an OOM kill occurs, inspect
the surviving run artifacts and `journalctl` before starting another live lab.

Live runs need Mininet, Open vSwitch, iproute2, iptables, mnexec, and root. The
runner uses TCP-only probes and the scanner's own declared-service listeners;
do not start `build_network.py` separately. Run one experiment at a time. The
runner never invokes global `mn -c`; after a crash, use that cleanup manually
only when no other Mininet experiment needs to remain running.

V2 still measures IPv4 TCP from dedicated observer addresses and does not cover
named-host exceptions. Unsupported protocols and runtime fault classes are
unchanged. `--vlans` still selects a smaller observation scope, but the complete
runtime topology is built. `--observer-switch` explicitly forces one switch
and requires that it genuinely reach each selected VLAN; normally let v2 choose
an existing switch separately for each VLAN. To inspect a full plan directly:

```bash
python3 -B "batch config/scanner_v2.py" plan "config/super large network" \
  -o /tmp/netfish-super-plan.json
```

Test the runner itself without Mininet:

```bash
python3 -B -m unittest discover -s "batch config/tests" -p 'test_*.py' -v
```

These tests use simulated scanner evidence with the real v1 mutation engine and
verifier. Use the live smoke command above to verify actual packet forwarding.
