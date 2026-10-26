#!/usr/bin/env python3
"""Run bounded live batches only on a GitHub-hosted VM and publish real evidence."""
import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = {"small": "small network", "medium": "medium network", "large": "large network",
           "super-large": "super large network"}


def now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def require_cloud():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("This command runs only on GitHub-hosted VMs; it will not start Mininet locally")


class Publisher:
    """Return reports over Git when the external GitHub connector lacks API access."""
    def __init__(self, slug):
        self.repo = os.environ["GITHUB_REPOSITORY"]
        self.token = os.environ["GITHUB_TOKEN"]
        ref = os.environ["GITHUB_REF_NAME"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.repo):
            raise ValueError("Unexpected repository name")
        if not re.fullmatch(r"codex/cloud-netfish-[A-Za-z0-9_-]+", ref):
            raise ValueError("Cloud runs must use a dedicated codex/cloud-netfish-* branch")
        self.branch = f"netfish-results/{ref}/{slug}-{os.environ['GITHUB_RUN_ID']}-{os.environ.get('GITHUB_RUN_ATTEMPT', '1')}"
        self.head = None
        self.tree = None
        self.run_url = f"https://github.com/{self.repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}"

    def api(self, method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        request = Request(f"https://api.github.com/repos/{self.repo}/{path}", data=data, method=method,
                          headers={"Authorization": f"Bearer {self.token}",
                                   "Accept": "application/vnd.github+json", "Content-Type": "application/json",
                                   "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with urlopen(request, timeout=30) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except HTTPError as exc:
            raise RuntimeError(f"GitHub report API {method} {path}: HTTP {exc.code}") from exc

    def publish(self, files, archive=None):
        entries = [{"path": name, "type": "blob", "mode": "100644", "content": text}
                   for name, text in files.items()]
        if archive is not None and archive.stat().st_size <= 25 * 1024 * 1024:
            blob = self.api("POST", "git/blobs", {"encoding": "base64",
                            "content": base64.b64encode(archive.read_bytes()).decode()})
            entries.append({"path": "evidence.tar.gz", "type": "blob", "mode": "100644", "sha": blob["sha"]})
        payload = {"tree": entries}
        if self.tree:
            payload["base_tree"] = self.tree
        tree = self.api("POST", "git/trees", payload)["sha"]
        commit = self.api("POST", "git/commits", {"message": "Record Netfish cloud batch evidence",
                          "tree": tree, "parents": [self.head] if self.head else []})["sha"]
        if self.head:
            self.api("PATCH", f"git/refs/heads/{quote(self.branch, safe='/')}", {"sha": commit, "force": False})
        else:
            self.api("POST", "git/refs", {"ref": f"refs/heads/{self.branch}", "sha": commit})
        self.head, self.tree = commit, tree


def machine_info():
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("MemTotal", "MemAvailable", "SwapTotal"):
            memory[key] = value.strip()
    return {"kernel": platform.release(), "python": platform.python_version(), "memory": memory,
            "cpus": os.cpu_count(), "source_sha": os.environ.get("GITHUB_SHA"),
            "runner_os": os.environ.get("RUNNER_OS"), "recorded_at": now()}


def report_text(slug, summary, state):
    lines = [f"# Netfish cloud batch: {slug}", "", f"State: **{state['state']}**",
             f"Run: {state.get('run_url', '')}", f"Source: `{state.get('source_sha', '')}`", ""]
    if summary is None:
        lines.extend(["No complete batch summary was produced. Inspect the logs and status error.", ""])
    else:
        lines.extend([f"Batch phase: `{summary.get('phase')}`", "",
                      "| Case | Rule | Status | Evaluated | Inconclusive | Security | Availability | Elapsed s |",
                      "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |"])
        for case in summary.get("cases", []):
            metrics = case.get("metrics", {})
            values = [case.get("case_id"), case.get("rule") or "baseline", case.get("status"),
                      metrics.get("evaluated", ""), metrics.get("inconclusive", ""),
                      metrics.get("security_violations", ""), metrics.get("availability_violations", ""),
                      case.get("elapsed_seconds", "")]
            lines.append("| " + " | ".join(str(value).replace("|", "\\|") for value in values) + " |")
            for error in case.get("errors", []):
                lines.append(f"\nCase error: {error}\n")
    lines.extend(["", "Scope: declared IPv4 TCP services from dedicated VLAN observers.",
                  "Mutation IDs/classes/patches are retained. Mismatch counts are not detection rates.",
                  "Elapsed time includes construction and teardown; time-to-detect is not measured.",
                  "A failed or resource-limited run does not establish correct forwarding.", ""])
    if state.get("error"):
        lines.extend([f"Error: {state['error']}", ""])
    return "\n".join(lines)


def execute(command, output, log_name, stage, state, publisher, deadline):
    state.update(state=stage, updated_at=now())
    publisher.publish({"status.json": json.dumps(state, indent=2) + "\n"})
    print(f"Cloud stage: {stage}", flush=True)
    seconds = max(1, int(deadline - time.monotonic()))
    bounded = ["timeout", "--signal=INT", "--kill-after=150s", f"{seconds}s", *command]
    with (output / log_name).open("w") as log:
        with subprocess.Popen(bounded, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT) as process:
            while True:
                try:
                    code = process.wait(timeout=45)
                    break
                except subprocess.TimeoutExpired:
                    state.update(updated_at=now(), machine=machine_info())
                    batch = read_json(output / "batch/summary.json")
                    if batch:
                        state["case_counts"] = batch.get("counts")
                        running = next((case for case in batch.get("cases", []) if case["status"] == "running"), None)
                        if running:
                            state["current_case"] = running["case_id"]
                            lifecycle = read_json(Path(running["scan_directory"]) / "lifecycle.json")
                            if lifecycle:
                                state["lifecycle"] = lifecycle
                    publisher.publish({"status.json": json.dumps(state, indent=2) + "\n"})
    state["last_exit_code"] = code
    if code:
        raise RuntimeError(f"{stage} exited {code}; inspect {log_name}")


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("config", choices=CONFIGS)
    cli.add_argument("-o", "--output", type=Path, required=True)
    args = cli.parse_args(argv)
    require_cloud()
    output = args.output.resolve()
    if output.exists() and any(output.iterdir()):
        raise ValueError("Use a new cloud report directory")
    output.mkdir(parents=True, exist_ok=True)
    publisher = Publisher(args.config)
    state = {"configuration": args.config, "state": "starting", "started_at": now(),
             "source_sha": os.environ["GITHUB_SHA"], "run_url": publisher.run_url,
             "report_branch": publisher.branch, "machine": machine_info()}
    (output / "machine.json").write_text(json.dumps(state["machine"], indent=2) + "\n")
    deadline = time.monotonic() + 90 * 60
    result = 0
    try:
        publisher.publish({"status.json": json.dumps(state, indent=2) + "\n"})
        execute(["sudo", "apt-get", "update", "-qq"], output, "apt-update.log", "installing_dependencies",
                state, publisher, min(deadline, time.monotonic() + 600))
        execute(["sudo", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
                 "--no-install-recommends", "mininet", "openvswitch-switch", "iproute2", "iptables"],
                output, "apt-install.log", "installing_mininet", state, publisher,
                min(deadline, time.monotonic() + 600))
        execute(["sudo", "systemctl", "start", "openvswitch-switch"], output, "ovs-start.log", "starting_ovs",
                state, publisher, min(deadline, time.monotonic() + 120))
        execute(["sudo", "ovs-vsctl", "--timeout=10", "list-br"], output, "ovs-check.log", "checking_ovs",
                state, publisher, min(deadline, time.monotonic() + 30))
        if args.config == "super-large":
            pilot_config = output / "pilot-config"
            execute(["/usr/bin/python3", "-B", "examples/generate_super_large_network.py", "--sites", "10",
                     "--hosts-per-zone", "2", "--output", str(pilot_config)], output, "pilot-generate.log",
                    "preparing_100_host_pilot", state, publisher, deadline)
            execute(["sudo", "/usr/bin/python3", "-B", "batch config/run_batch.py", "smoke", str(pilot_config),
                     "-o", str(output / "pilot")], output, "pilot.log", "pilot_100_hosts",
                    state, publisher, min(deadline, time.monotonic() + 900))
        command = ["sudo", "/usr/bin/python3", "-B", "batch config/run_batch.py", "batch",
                   str(ROOT / "config" / CONFIGS[args.config]), "--max-per-rule", "1",
                   "--max-live-hosts", "1000", "--min-free-mib", "2048", "-o", str(output / "batch")]
        state["batch_command"] = command
        state["mutation_selection"] = "One accepted mutation per applicable rule"
        execute(command, output, "batch.log", "running_live_batch", state, publisher, deadline)
        state["state"] = "completed"
    except Exception as exc:
        result = 2
        state.update(state="failed", error=str(exc))
        print(str(exc), file=sys.stderr, flush=True)
    finally:
        state.update(finished_at=now(), exit_code=result)
        summary = read_json(output / "batch/summary.json")
        if summary:
            state["batch_counts"] = summary.get("counts")
            state["batch_phase"] = summary.get("phase")
        text = report_text(args.config, summary, state)
        (output / "report.md").write_text(text)
        (output / "status.json").write_text(json.dumps(state, indent=2) + "\n")
        archive = output.parent / f"{args.config}-evidence.tar.gz"
        with tarfile.open(archive, "w:gz") as stream:
            stream.add(output, arcname="reports")
        files = {"status.json": json.dumps(state, indent=2) + "\n", "report.md": text}
        if summary:
            files["summary.json"] = json.dumps(summary, indent=2) + "\n"
            csv = output / "batch/summary.csv"
            if csv.is_file():
                files["summary.csv"] = csv.read_text()
        publisher.publish(files, archive)
        step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if step_summary:
            with Path(step_summary).open("a") as stream:
                stream.write(text)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
