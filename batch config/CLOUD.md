# Cloud execution and batch reports

`.github/workflows/netfish-cloud.yml` runs the v2 batches on GitHub-hosted Ubuntu
VMs. It never uses a self-hosted runner. The cloud entrypoint rejects local
execution, so invoking it on the development VM cannot start a Mininet build.
The original v1 scanner, engine, verifier, and input configurations are unchanged.

Pushing a dedicated `codex/cloud-netfish-*` branch starts the workflow. Each of
the four standard configurations gets a separate fresh hosted VM. At most two
jobs run simultaneously; each has a 90-minute work deadline and a 120-minute
job limit. Standard hosted runners use the repository's GitHub Actions allowance
and billing rules; this workflow does not provision a larger paid runner.

Each job installs Mininet/Open vSwitch, preserves baseline intent, runs a clean
control, and runs one accepted mutation per applicable engine rule. The
super-large job first runs a 100-host/50-VLAN smoke test, then attempts the full
1,000-host topology. The full build retains the 2 GiB available-memory reserve.
Resource-limited, incomplete, and inconclusive runs are recorded as such.

Each job publishes real-time status and final results on its own branch:

```text
netfish-results/<source-branch>/<configuration>-<run-id>-<attempt>
  status.json       current stage, runner resources, run URL, error/exit status
  report.md         readable baseline and per-mutation results
  summary.json      original v2 summary
  summary.csv       original v2 case table
  evidence.tar.gz   configs, raw observations, verification reports, and logs
```

The archive is committed when at most 25 MiB. The full report directory is also
uploaded as a GitHub Actions artifact with seven-day retention, including on
failure. Only the dedicated results branch is updated; `main` is unchanged.
The workflow token is used only for repository-local report publication and
is not included in reports or archives.

The reports distinguish observed policy mismatches from measured detector
accuracy. The engine's mutation IDs, classes, metadata, and patches are retained.
No precision/recall or detection rate is inferred without expected observable
effects, and elapsed runtime is not represented as time-to-detect.

Reports describe the exact source SHA, scope, runner resources, and outcomes.
A successful dependency installation or completed job does not establish that
all mutations were detected. Inspect baseline health, coverage, per-case errors,
and the saved lifecycle stages along with any mismatches.
