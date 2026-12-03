# VM campaign runbook: start, stop, resume, and recover

This connects the November 8 mutation-engine changes, scanner v3, and the
November 9 verifier. It keeps the existing small, medium, and large topologies.
Each v3 fixture adds its existing policy or protocol-service baseline settings;
every fault is one engine mutation of that preserved baseline.

This runbook operates the **Mininet campaign on the Linux VM**. For physical
network probes, use the separate [standalone scanner guide](../netfish/scanner/README.md).

Quick links: [start/resume](#start-or-resume), [monitor](#monitor-progress-and-read-logs),
[safe stop](#stop-safely), [error recovery](#what-to-do-when-a-run-has-an-error),
[retry errors](#retry-errors), [code repairs](#record-a-reviewed-code-repair),
[results](#what-runs-and-what-is-verified).

## Set up each terminal

```bash
cd /home/dev/info-sec-netfish
NETFISH_CAMPAIGN="Reports/v3-campaign-2500-20261109"
```

Commands using `$NETFISH_CAMPAIGN` below assume this block has been run in the
current VM terminal. Use `/usr/bin/python3` for privileged execution so the
runner uses the Python with Mininet installed.

## Prepared campaign

The prepared campaign is in `Reports/v3-campaign-2500-20261109/`:

- 9,365 valid generated mutation instances across the existing v3 fixtures.
- 7,522 distinct final network/links/policy bundles, all written to disk.
- 2,500 queued distinct configurations covering all 30 engine classes.
- Selection uses deterministic round robin by class and topology, prioritizing
  the 30 original live-validated recipe mutations.
- A configuration-only label describes each selected mutation's expected
  effect in the planned probe scope, independently of scanner observations.

Preparation, automated checks, and live VM trials have run. The full campaign
is in progress; use status for current counters. Retained fixed-recipe evidence
and the broader generated-campaign results are separate datasets.

## Start or resume

First check whether a runner is already active:

```bash
python3 -B -m netfish.campaign status -o "$NETFISH_CAMPAIGN"
```

If `runner_alive` is `true`, monitor that process instead of starting another.
For a stopped campaign with confirmed cleanup, launch or resume in the background:

```bash
sudo /usr/bin/python3 -B -m netfish.campaign start -o "$NETFISH_CAMPAIGN"
```

To process up to one eligible fault attempt in the foreground instead:

```bash
sudo /usr/bin/python3 -u -B -m netfish.campaign run \
  -o Reports/v3-campaign-2500-20261109 --max-cases 1
```

This builds and scans a required clean baseline before injecting that context's first
fault. If the baseline has a violation, inconclusive check, or cleanup failure,
the campaign stops before running its mutations. Inspect `preflight.json`,
the terminal output, and the latest evaluation when a command exits nonzero.

After the bounded invocation finishes, the `start` command resumes the rest:

```bash
sudo /usr/bin/python3 -B -m netfish.campaign start \
  -o Reports/v3-campaign-2500-20261109
```

`start` detaches a process with its own session, redirects input/output, and
returns its PID and log path. Closing the terminal does not stop it. The VM must
stay running. The completed pilot is retained and skipped. Only one campaign
may use this VM at a time; do not run another Mininet experiment alongside it.
There is no need to enable passwordless sudo when launching this way.

`run` and `start` use the same checkpoints. Do not use both at the same time.
`--max-cases` limits new fault attempts, not the number of checks, and does not
select a particular case ID. Baseline work can occur before that fault attempt.

## Monitor progress and read logs

```bash
python3 -B -m netfish.campaign status -o Reports/v3-campaign-2500-20261109
```

Status shows completed/pending/error counts, the active class and network,
incremental scanner checks, the PID, log path, and latest evaluation directory.
Evaluations are refreshed every 50 completed fault trials and on exit.

The completed-case counter changes after a whole case finishes. Scanner checks
can still be progressing within that case; deliberately broken paths may wait
for timeouts. Compare check counts and log timestamps before concluding it stalled.

Find the latest launch's log and read its tail:

```bash
NETFISH_LOG="$(python3 -B -c 'import json, sys; print(json.load(open(sys.argv[1]))["log"])' "$NETFISH_CAMPAIGN/launcher.json")"
tail -n 60 "$NETFISH_LOG"
```

Follow new output:

```bash
tail -f "$NETFISH_LOG"
```

**Ctrl+C in `tail -f` stops the viewer, not the background campaign.**

| Status | Meaning / next action |
| --- | --- |
| `prepared`, `ready_to_resume` | Inputs exist; the campaign is waiting to start or resume. |
| `running` and `runner_alive: true` | The runner is active. Monitor its attempt and log. |
| `partial` | A bounded invocation finished with work remaining. Resume with `start`. |
| `interrupted` | A stop signal interrupted execution. Confirm cleanup before resuming. |
| `stopped_unexpectedly` | Saved status said running, but the process exited. Inspect the last log and attempt. |
| `needs_attention` | A baseline, setup, resource, cleanup, or other error stopped execution. Follow the recovery section. |
| `completed` | All selected cases have terminal statuses, including possible errors. Review outcomes and `exit_code`. |

Run status in the same VM/process namespace as the runner. An isolated container
can read shared result files while being unable to see the VM's PID. If status
says the runner is gone but files keep updating, check from the VM terminal.

## Stop safely

For a foreground `run`, press **Ctrl+C once** and allow cleanup to finish.
For a background `start`, run status and confirm `runner_alive: true`, then
replace `PID_NUMBER` with the **current** PID shown there:

```bash
sudo kill -INT PID_NUMBER
```

Check status again until `runner_alive` becomes `false`:

```bash
python3 -B -m netfish.campaign status -o "$NETFISH_CAMPAIGN"
```

SIGINT unwinds the active scan and owned lab and saves progress/evaluation.
Cleanup can take time. The latest attempt's `runtime/lifecycle.json` should
record `stage: stopped` with an empty `errors` list before another lab starts.

If `kill` says **No such process**, that PID has already exited. The saved PID
and launcher file remain as history after shutdown. Recheck current status
instead of repeatedly signaling an old PID. A forced kill or VM reset can
prevent cleanup; SIGINT is the normal stop method.

### What resumes

Run the same `start` command after a clean stop. Completed fault trials stay
saved and are skipped. An interrupted case restarts **from its beginning in a
fresh lab**; it does not resume individual checks or sockets. Previous partial
observations and attempt directories remain intact. There is no need to run
`prepare` again or delete incomplete attempts.

Clean baselines are cached for the same implementation; a recorded code repair
requires a fresh baseline. Cases with `status: error` are skipped on a normal
resume. `--retry-errors` targets those execution errors, not completed misses,
unexpected findings, or inconclusive outcomes.

## What to do when a run has an error

Start with status and the log tail above. If later cases are progressing, the
runner may have isolated a per-case error and continued after successful
cleanup. Record it for follow-up and keep the scanner implementation stable
during the current campaign. If the process stopped, inspect its saved error,
the affected attempt, and cleanup before restarting.

A printed `violation` is not automatically an execution error: detecting the
injected discrepancy is the purpose of a mutation trial.

### Locate the affected attempt

This read-only command lists execution errors, unfinished cases, and flagged
verification outcomes with their latest evidence paths:

```bash
python3 -B - "$NETFISH_CAMPAIGN" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
summary = json.loads((root / "summary.json").read_text())
flagged = {"missed", "partially_detected", "detected_with_unexpected",
           "unexpected_findings", "inconclusive"}
for case in summary["cases"]:
    if case["status"] in {"error", "running", "interrupted"} or case.get("outcome") in flagged:
        print(case["case_id"], case["rule"], case["status"], case.get("outcome"))
        if case.get("error"):
            print("  error:", case["error"])
        if case.get("attempts"):
            print("  attempt:", root / case["attempts"][-1])
for name, control in summary["baselines"].items():
    if control["status"] != "completed" and control.get("attempts"):
        print("baseline:", name, control["status"], root / control["attempts"][-1])
if summary.get("cleanup_blocked"):
    print("cleanup blocked:", root / summary["cleanup_blocked"])
PY
```

| Evidence | What to inspect |
| --- | --- |
| `summary.json` | Overall error, case/baseline status, source version, attempt pointers, and `cleanup_blocked`. |
| Attempt `error.json` | Per-case exception and traceback. |
| Root `error-*.json` | Exception stopping the overall run, including baseline errors. |
| `runtime/lifecycle.json` | Last setup/cleanup stage, memory state, cleanup errors. |
| `runtime/commands.json`, `runtime/*.log` | Installed commands and daemon/helper diagnostics. |
| `scanner/results.json`, `scanner/checks/*.json` | Check completion, raw observations, and scanner uncertainty. |
| `verification.json` | Expected/matched/missed/inconclusive/unexpected cells and `evidence_complete`. |

### Recovery by error type

| Situation | Response |
| --- | --- |
| Root/Python/OVS prerequisites unavailable | Read `preflight.json`; use system Python with sudo and restore the listed VM dependency/service. Resume after resolving it. |
| Clean baseline fails | Check its service controls and scanner results. Resolve the environment/fixture issue before its mutations proceed. |
| One mutant fails setup, cleanup succeeds | The runner records an execution error and can continue. Investigate and retry after a compatible fix. |
| `Cannot assign requested address` after a gateway/address mutation | Check whether a fixture helper is binding an original address removed by the mutation. Preserve the mutant and fix the helper's runtime binding; this is a setup failure, not a detected fault. |
| Missing optional OVS map key | Inspect the traceback and implementation revision. The multicast snapshot fix reads the complete map and records defaults; an old process can still have earlier code loaded. |
| Low memory, disk full, resource exhaustion | Let cleanup finish; inspect `free -h`, `df -h .`, and resource evidence. Restore capacity. Use a new prepared campaign if frozen execution settings must change. |
| Cleanup fails or is unconfirmed | Do not start another lab. Follow the cleanup procedure below. |
| Another process holds a campaign lock | Inspect the actual runner in the VM. Lock files can remain after exit; do not delete them to bypass a live lock. |
| Implementation hash changed | Stop the old runner. Use a new campaign for changed measurements, or record a reviewed compatible runtime repair. |
| Frozen manifest/baseline/label/mutant changed | Preserve evidence and investigate. Intentional input changes require a new campaign; code adoption does not bypass integrity checks. |

### Unconfirmed cleanup

An unconfirmed cleanup blocks later runs. Inspect that attempt's
`runtime/lifecycle.json` and the owned lab resources. Only after verifying they
are gone should you resume with `--cleanup-verified`. No global Mininet cleanup
is run automatically.

If this is the dedicated test VM, the runner is stopped, and **no other Mininet
experiment needs its resources**, manual system-wide cleanup is available:

```bash
sudo mn -c
```

This is recovery after a failed cleanup, not the normal stop command. Verify
the affected processes/interfaces/bridges are gone, then resume:

```bash
sudo /usr/bin/python3 -B -m netfish.campaign start \
  -o "$NETFISH_CAMPAIGN" --cleanup-verified
```

`--cleanup-verified` asserts that the operator checked cleanup. It does not
perform cleanup or remove the historical failed lifecycle record.

## Retry errors

After investigating and resolving execution errors, resume a stopped campaign
and retry its `status: error` cases:

```bash
sudo /usr/bin/python3 -B -m netfish.campaign start \
  -o "$NETFISH_CAMPAIGN" --retry-errors
```

For up to one eligible fault attempt in the foreground:

```bash
sudo /usr/bin/python3 -u -B -m netfish.campaign run \
  -o "$NETFISH_CAMPAIGN" --retry-errors --max-cases 1
```

Eligible cases are processed in manifest order. An earlier pending case may be
selected before the error you had in mind. Previous attempts remain intact.
Completed cases are skipped even when their outcome was unexpected or
inconclusive. There is currently no CLI switch to select a completed case ID
for an in-place rerun; prepare a separate focused campaign for a repeat and
compare its baseline/mutation identity with the original.

### Retest execution errors in a separate campaign

`prepare-retest` copies exactly the stopped source campaign's `status: error`
cases into a new directory. It checks frozen baseline, mutation, label, and
cleanup evidence, preserves the original intent and execution settings, and
records source manifest/summary hashes and attempt pointers. Running the copy
uses the current implementation and fresh clean baselines; the source campaign
and its completed trials remain intact. Preparation requires no root.

```bash
python3 -B -m netfish.campaign prepare-retest \
  --source Reports/v3-campaign-2500-20261109 \
  -o Reports/my-v3-error-retest
sudo /usr/bin/python3 -u -B -m netfish.campaign run \
  -o Reports/my-v3-error-retest
```

The November 11 gateway-error retest is already prepared at
`Reports/v3-campaign-errors-retest-20261111`: 12 faults and six baseline
contexts. Its [investigation report](../Reports/V3_CAMPAIGN_ERROR_REPORT_2026-11-11.md)
explains the repair, regression tests, and live execution status. Run that
prepared directory with `run` as above; it does not need another preparation
or `adopt-code`. `prepare-retest` excludes completed inconclusive/unexpected
outcomes, which remain separate follow-up items.

Foreground exit codes are **0** for requested work without flagged issues,
**1** for disagreements needing evaluation, **2** for errors/incomplete evidence,
and **130** for interruption. A bounded invocation can exit 0 with work pending.
A detached `start` returning 0 confirms launch; status and the child's saved
`exit_code` describe the campaign result. `completed` means all cases have
terminal statuses, not that all trials passed.

## Generate a different campaign

Use a new directory for each prepared campaign:

```bash
python3 -B -m netfish.campaign prepare -o Reports/my-v3-campaign --count 2500
```

Preparation requires no root and starts no network. It pregenerates all distinct
mutants, then selects and labels the requested cases. `--all` queues all 7,522
instead. `--config`, `--recipe`, and `--rule` restrict preparation for a pilot;
use an appropriate smaller `--count` or `--all` with these restrictions.

A small focused pilot uses a new directory:

```bash
python3 -B -m netfish.campaign prepare -o Reports/my-v3-pilot \
  --config small --recipe POLICY_PORT_REPLACE \
  --rule DEFAULT_ACTION_FLIP --all
```

Set `NETFISH_CAMPAIGN` to that new directory before using the launch, status,
stop, and recovery commands. Preparation creates configurations only; it does
not establish live detection. Do not overwrite or edit the existing campaign
to change its settings or selection.

Runtime defaults are four scanner workers, a shared 500-probe concurrency
ceiling, 100 new connections per second, and a 2,048 MiB free-memory reserve.
Networks run sequentially; additional workers do not multiply the global limit.
The existing runtime permits at most 64 endpoint hosts, sufficient for these
three unchanged networks. No super-large network is included.

Code, manifest, baseline, intent, mutation, and label hashes are checked before
use. Preserve the source implementation while a campaign is in progress.
After changing its code or frozen inputs, prepare a new campaign.

## Record a reviewed code repair

For a reviewed runtime repair that preserves the frozen inputs and labels,
`adopt-code --reason "description of the repair"` records the implementation
change before resuming. It retains the immutable manifest, snapshots the source
and previous summary, and records the implementation hash for each attempt.
Completed fault trials are retained; a fresh baseline is required under the
repaired code. Existing results are not relabeled or rewritten. Status checks
whether the recorded runner process is still alive, and setup errors retain
tracebacks in the affected attempt directory.

Use this sequence for a repair that preserves the frozen dataset, intended
checks, and expected labels:

1. Stop the existing runner and confirm cleanup.
2. Preserve attempts, review the repair, and run relevant tests.
3. Record the new implementation and why the existing inputs remain valid:

```bash
sudo /usr/bin/python3 -B -m netfish.campaign adopt-code \
  -o "$NETFISH_CAMPAIGN" \
  --reason "Describe the reviewed runtime repair and why the frozen inputs remain valid"
```

4. Resume with `start`, adding `--retry-errors` when recorded execution-error
   cases require another attempt.

Adoption records provenance; it does not prove a repair correct, regenerate
labels, or permit changes to the frozen manifest. Changes to intended checks,
measurement scope, or label/scoring semantics need a separate prepared campaign
with clearly separated results. Documentation-only changes do not change the
implementation fingerprint.

## What runs and what is verified

Each selected context first gets a fresh clean control. Each fault then gets
its own lab built from the complete mutant, so link, VLAN, address, and policy
changes are actually installed. Protocol daemons/NAT/snooping settings are
rendered from that same mutant through the existing v3 scenario code.

The scanner receives frozen desired intent from the unmutated baseline. Its
only runtime bindings are namespace PIDs and fresh mDNS publisher names. The
scanner checks both the declared TCP service matrix from actual named hosts
and the context's existing protocol checks. Declared TCP listeners test
reachability, not full application behavior. Reserved fixture ports use explicit
protocol/identity checks rather than a conflicting generic service expectation.

The verifier independently predicts expected TCP cells with its forwarding
model and reclassifies saved raw TCP observations with its classifier. Protocol
labels describe the fixed probes using engine metadata; protocol interpretation
comes from scanner v3, as in the existing v3 campaign evaluator. The existing
`match_detection`, class aggregation, CSV, JSON, and Markdown report functions
produce the evaluation. The complete evidence is also readable directly with:

```bash
python3 -B -m verifier campaign Reports/v3-campaign-2500-20261109 \
  -o /tmp/netfish-evaluation-new
```

The output directory must be new or empty. This verifier command can read saved
evidence while the campaign runs without updating its progress. The separate
`netfish.campaign evaluate` command updates the campaign's own evaluation pointer
and takes its lock; use that command when the runner is stopped.

`detected` means the predicted violation cells matched. `no_effect_confirmed`
means complete observations agreed with an unobservable-in-this-scope label;
it is not a detection or a miss. Inconclusive, missed, partial, unexpected, and
missing-evidence outcomes remain separate. Pending cases appear as `not_run`
and are excluded from attempted-class denominators. Complete-evidence rates
use complete evidence in both numerator and denominator.

For example, this is an expected successful fault detection:

```text
detected; scanner {'pass': 58, 'violation': 37}
```

The 37 violations are individual checks affected by one mutation; 58 checks
still agree with original intent. Detection matches the predicted specific
cells and verdicts, not just the same number of violations. Check
`evidence_complete`: a match can coexist with other inconclusive measurements.

| Outcome | What to do |
| --- | --- |
| `detected` | Inspect matched cells and evidence completeness; expected violations matched with no extra scoped violations. |
| `no_effect_confirmed` | Complete observations matched a label predicting no change in these checks. Do not count it as a detection or miss. |
| `control_loss_confirmed` | A predicted positive-control failure was retained separately from policy violations. |
| `missed`, `partially_detected` | Review the expected effect and probes; predicted violations were absent or only partly matched. |
| `unexpected_findings`, `detected_with_unexpected` | Investigate additional/different scoped violations. A focused repeat may distinguish a transient event from a model/fixture/forwarding problem. |
| `inconclusive`, `evidence_missing` | Evidence does not support a complete conclusion; inspect raw checks, service controls, and collection state. |

Labels are hypotheses under the forwarding/protocol model's assumptions.
Unexpected observations can indicate a model problem as well as a network
finding. Some classes have no observable candidates in a given fixed probe
scope. Trying all 30 classes does not establish successful detection of all 30.
Baseline false alerts are observed controls, not a statistical guarantee.
Elapsed time includes lab construction and teardown; readiness timestamps do
not establish fault-injection-to-alert latency.

## Evidence layout

```text
manifest.json                  immutable inventory, selected cases, hashes, settings
summary.json                   current status, attempt pointers, detection outcomes
baselines/<context>/           preserved bundle, experiment spec, frozen scanner intent
mutants/<bundle-sha256>/       every distinct generated configuration
labels/<bundle-sha256>.json    expected effects for selected mutations
runs/<case-or-baseline>/<attempt>/
  fixture/ mutant/             exact baseline and runtime bundle used by that attempt
  runtime/                    commands, process logs, resources, lab lifecycle
  scanner/                    v3 frozen intent, incremental checks, results
  activation.json installed.json trial.json
  verification.json           verifier records and matched/missed/unexpected cells
evaluations/<snapshot>/        campaign.json/md, cases.csv, classes.csv, clean_controls.csv
launcher.json                  detached process PID and log path
runner-*.log                   campaign progress and errors
```
