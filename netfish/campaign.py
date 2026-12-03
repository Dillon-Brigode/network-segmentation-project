"""Pregenerate engine mutations, scan with v3, and evaluate with verifier.

python3 -B -m netfish.campaign prepare -o Reports/v3-campaign --count 2500
sudo /usr/bin/python3 -u -B -m netfish.campaign run -o Reports/v3-campaign
python3 -B -m netfish.campaign status -o Reports/v3-campaign
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback

from permutation_engine import ConfigBundle, Mutation, PermutationEngine
from permutation_engine.rules import RULES
from verifier.v3_campaign import label, verify
from .catalog import BASE_CONFIGS, RECIPES, select_recipes
from .cli import doctor, scanner_preflight, positive, bounded_seconds
from .compat import ROOT, graceful_signals
from .fixtures import digest, make_fixture, write_json
from .campaign_runtime import desired_plan, execute


def now():
    return datetime.now(timezone.utc).isoformat()


def read(path):
    return json.loads(Path(path).read_text())


def implementation_files():
    files = {}
    for name in ("netfish", "permutation_engine", "verifier", "scanner_v2", "scanner_v1", "examples/mutation-setup-test"):
        for path in (ROOT / name).rglob("*.py"):
            if "tests" not in path.parts and not path.name.startswith("test_"):
                files[str(path.relative_to(ROOT))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def implementation_hash():
    return digest(implementation_files())


@contextmanager
def locked(path):
    # flock does not require write access to an existing lock. This permits
    # inspection/adoption after a sudo runner created it, without changing owners.
    with path.open("r" if path.exists() else "a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError(f"Another campaign process holds {path}") from exc
        yield


def balanced(candidates, count):
    """Deterministic round robin by class and topology, with validated recipe anchors first."""
    groups = defaultdict(list)
    for item in candidates:
        groups[(item["rule"], item["config"])].append(item)
    queues = {key: deque(sorted(values, key=lambda c: (not c["anchor"], c["case_id"]))) for key, values in groups.items()}
    result = []
    while queues and len(result) < count:
        for key in list(sorted(queues)):
            result.append(queues[key].popleft())
            if not queues[key]:
                del queues[key]
            if len(result) == count:
                break
    return result


def new_output(output):
    """Reject reused evidence and paths containing source/configuration inputs."""
    if output == ROOT or output in ROOT.parents or any(output == ROOT / name or ROOT / name in output.parents
        for name in ("networks", "netfish", "verifier", "permutation_engine", "scanner_v2", "scanner_v1", "examples")):
        raise ValueError("Use a separate evidence directory, for example Reports/v3-campaign")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Use a new or empty output directory; run resumes an existing campaign")


def prepare(args):
    output = args.output.resolve()
    new_output(output)
    output.mkdir(parents=True, exist_ok=True)
    settings = {key: getattr(args, key) for key in ("workers", "min_free_mib", "window_seconds", "settle_seconds",
                                                 "max_concurrent_probes", "max_new_connections_per_second")}
    contexts, candidates, generated = {}, {}, 0
    for config in list(dict.fromkeys(args.config or BASE_CONFIGS)):
        for recipe in select_recipes(args.recipe):
            _, baseline, _, anchor, spec = make_fixture(config, recipe)
            context_id = config + "-" + recipe.id.lower()
            context = output / "baselines" / context_id
            baseline.write(context / "bundle")
            write_json(context / "experiment.json", spec)
            plan = desired_plan(context / "bundle", spec, settings)
            write_json(context / "scanner-intent.json", plan)
            contexts[context_id] = {"config": config, "recipe": recipe.id, "bundle_hash": baseline.baseline_hash(),
                                    "spec_hash": digest(spec), "intent_hash": digest(plan)}
            engine = PermutationEngine(baseline)
            manifest = engine.generate(args.rule)
            for mutation in manifest.mutations:
                mutant = engine.apply(mutation)
                case_id = mutant.baseline_hash()
                generated += 1
                item = {"case_id": case_id, "config": config, "rule": mutation.rule, "category": mutation.category,
                        "context": context_id, "mutation": mutation.to_dict(),
                        "anchor": mutation.id == anchor["id"] if anchor else False}
                previous = candidates.get(case_id)
                if previous is None:
                    mutant.write(output / "mutants" / case_id)
                if previous is None or (item["anchor"] and not previous["anchor"]) or (
                    mutation.rule == recipe.id and not previous["anchor"] and previous["rule"] != contexts[previous["context"]]["recipe"]):
                    candidates[case_id] = item
            print(f"Enumerated {context_id}: {len(manifest.mutations)} mutations; {len(candidates)} distinct total", flush=True)
    requested = len(candidates) if args.all else args.count
    if requested > len(candidates):
        raise ValueError(f"Requested {requested} cases, but these inputs produce {len(candidates)} distinct configurations; use --all")
    selected = balanced(candidates.values(), requested)
    for index, item in enumerate(selected, 1):
        context = output / "baselines" / item["context"]
        expected = label(ConfigBundle.load(context / "bundle"), ConfigBundle.load(output / "mutants" / item["case_id"]),
                         Mutation.from_dict(item["mutation"]), read(context / "scanner-intent.json"), read(context / "experiment.json"))
        write_json(output / "labels" / (item["case_id"] + ".json"), expected)
        item["label_hash"] = digest(expected)
        if expected["errors"]:
            raise ValueError(f"Expected-effect model error for {item['case_id']}: {expected['errors']}")
        if index % 100 == 0:
            print(f"Labeled {index}/{len(selected)} selected cases", flush=True)
    immutable = {"format_version": 1, "kind": "v3_mutation_campaign", "created_at": now(),
                 "implementation_hash": implementation_hash(), "settings": settings, "contexts": contexts,
                 "generated_mutations": generated, "distinct_mutants": len(candidates),
                 "selected": sorted(selected, key=lambda c: (c["context"], not c["anchor"], c["rule"], c["case_id"])),
                 "inventory": list(candidates.values()),
                 "selection": "Deterministic round robin by mutation class and topology; recipe anchors first"}
    write_json(output / "manifest.json", immutable)
    summary = {"format_version": 1, "kind": "v3_mutation_campaign", "manifest_hash": digest(immutable),
               "status": "prepared", "updated_at": now(), "active": None, "baselines": {},
               "cases": [{key: item[key] for key in ("case_id", "config", "rule", "category", "context")}
                         | {"status": "pending", "attempts": []} for item in immutable["selected"]]}
    save_summary(output, summary)
    print(f"Pregenerated {len(candidates)} distinct mutants; queued {len(selected)} across "
          f"{len({c['rule'] for c in selected})} classes. {output / 'summary.json'}")
    return immutable


def prepare_retest(args):
    """Copy exact execution-error cases to a separate campaign under current code."""
    source, output = args.source.resolve(), args.output.resolve()
    if source == output or source in output.parents or output in source.parents:
        raise ValueError("Retest output must be separate from the source campaign")
    new_output(output)
    manifest, summary = read(source / "manifest.json"), read(source / "summary.json")
    check_inputs(source, manifest, summary, check_code=False)
    if summary.get("status") == "running" or runner_alive(source, summary.get("pid")):
        raise ValueError("Stop the source campaign before preparing its retest")
    if summary.get("cleanup_blocked"):
        raise ValueError("Resolve the source campaign's unconfirmed cleanup before retesting")
    errors = {c["case_id"]: c for c in summary["cases"] if c["status"] == "error"}
    selected = [item for item in manifest["selected"] if item["case_id"] in errors]
    if not selected or len(selected) != len(errors):
        raise ValueError("Source must contain execution errors matching its frozen selection")
    for item in selected:
        case_id = item["case_id"]
        context = source / "baselines" / item["context"]
        expected = read(source / "labels" / (case_id + ".json"))
        if (digest(expected) != item["label_hash"]
            or ConfigBundle.load(source / "mutants" / case_id).baseline_hash() != case_id
            or Mutation.from_dict(item["mutation"]).apply(ConfigBundle.load(context / "bundle")).baseline_hash() != case_id):
            raise ValueError(f"Frozen mutation or label changed: {case_id}")
        attempts = errors[case_id].get("attempts", [])
        if not attempts or not cleaned(source / attempts[-1]):
            raise ValueError(f"Source error cleanup is unconfirmed: {case_id}")
    contexts = {item["context"]: manifest["contexts"][item["context"]] for item in selected}
    for key in contexts:
        origin, target = source / "baselines" / key, output / "baselines" / key
        shutil.copytree(origin / "bundle", target / "bundle")
        for name in ("experiment.json", "scanner-intent.json"):
            shutil.copyfile(origin / name, target / name)
    (output / "labels").mkdir()
    for item in selected:
        case_id = item["case_id"]
        shutil.copytree(source / "mutants" / case_id, output / "mutants" / case_id)
        shutil.copyfile(source / "labels" / (case_id + ".json"), output / "labels" / (case_id + ".json"))
    immutable = {"format_version": 1, "kind": "v3_mutation_campaign", "created_at": now(),
                 "implementation_hash": implementation_hash(), "settings": manifest["settings"],
                 "contexts": contexts, "generated_mutations": 0, "distinct_mutants": len(selected),
                 "selected": selected, "inventory": selected,
                 "selection": "Exact execution-error cases copied from the source campaign",
                 "retest_source": {"directory": str(source), "manifest_hash": digest(manifest),
                                   "summary_hash": digest(summary),
                                   "attempts": {key: value["attempts"] for key, value in errors.items()}}}
    write_json(output / "manifest.json", immutable)
    state = {"format_version": 1, "kind": "v3_mutation_campaign", "manifest_hash": digest(immutable),
             "status": "prepared", "active": None, "baselines": {},
             "cases": [{key: item[key] for key in ("case_id", "config", "rule", "category", "context")}
                       | {"status": "pending", "attempts": []} for item in selected]}
    save_summary(output, state)
    print(f"Prepared {len(selected)} exact error retests across {len(contexts)} fresh baseline contexts: {output}")
    return immutable


def save_summary(output, summary):
    summary.update(updated_at=now(), counts=dict(Counter(c["status"] for c in summary["cases"])))
    write_json(output / "summary.json", summary)


def check_inputs(output, manifest, summary, check_code=True):
    if digest(manifest) != summary["manifest_hash"]:
        raise ValueError("Frozen manifest changed")
    if check_code and implementation_hash() != summary.get("implementation_hash", manifest["implementation_hash"]):
        raise ValueError("Implementation changed; prepare a new campaign or record an audited adopt-code revision before resuming")
    for key, context in manifest["contexts"].items():
        directory = output / "baselines" / key
        if ConfigBundle.load(directory / "bundle").baseline_hash() != context["bundle_hash"] or \
            digest(read(directory / "experiment.json")) != context["spec_hash"] or \
            digest(read(directory / "scanner-intent.json")) != context["intent_hash"]:
            raise ValueError(f"Frozen baseline changed: {key}")


def cleaned(attempt):
    path = attempt / "runtime/lifecycle.json"
    return path.is_file() and read(path).get("stage") == "stopped" and not read(path).get("errors")


def runner_alive(output, pid):
    if not isinstance(pid, int) or pid < 1:
        return False
    try:
        directory = Path("/proc") / str(pid)
        state = (directory / "stat").read_text().rsplit(")", 1)[1].split()[0]
        argv = (directory / "cmdline").read_bytes().decode().split("\0")
        return state != "Z" and "netfish.campaign" in argv and "run" in argv and str(output.resolve()) in argv
    except (OSError, ValueError, UnicodeError):
        return False


def adopt_code(args):
    """Record a reviewed repair without rewriting the frozen campaign or old trials."""
    output = args.output.resolve()
    manifest, summary = read(output / "manifest.json"), read(output / "summary.json")
    check_inputs(output, manifest, summary, check_code=False)
    if runner_alive(output, summary.get("pid")):
        raise ValueError("Stop the existing runner and let its cleanup finish before adopting code")
    previous = summary.get("implementation_hash", manifest["implementation_hash"])
    files = implementation_files()
    fingerprint = digest(files)
    if fingerprint == previous:
        raise ValueError("The current implementation is already recorded")
    revision = output / "revisions" / fingerprint
    revision.mkdir(parents=True, exist_ok=False)
    write_json(revision / "summary-before-adoption.json", summary)
    for name in files:
        destination = revision / "source" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    write_json(revision / "source-hashes.json", files)
    for record in [*summary["cases"], *summary["baselines"].values()]:
        if record.get("attempts"):
            record.setdefault("implementation_hash", previous)
            versions = record.setdefault("attempt_implementations", {})
            for attempt in record["attempts"]:
                versions.setdefault(attempt, previous)
            if record.get("status") == "running":
                record["status"] = "interrupted"
    summary.setdefault("implementation_history", []).append({"previous": previous, "current": fingerprint,
        "recorded_at": now(), "reason": args.reason, "snapshot": str(revision.relative_to(output)),
        "completed_cases_retained": sum(c["status"] == "completed" for c in summary["cases"])})
    summary.update(implementation_hash=fingerprint, status="ready_to_resume", active=None, error=None, exit_code=None)
    save_summary(output, summary)
    print(f"Recorded implementation repair {previous[:12]} -> {fingerprint[:12]}; completed evidence retained")


def attempt_trial(output, context_id, mutant, record, settings, fault, cleanup_verified=False, executor=None):
    if record.get("status") in ("running", "interrupted") and record.get("attempts"):
        previous = output / record["attempts"][-1]
        if previous.exists() and not cleaned(previous) and not cleanup_verified:
            raise RuntimeError(f"Unfinished lab at {previous}; verify/clean owned resources before resuming with --cleanup-verified")
    parent = Path("runs") / (mutant.name if fault else "baseline-" + context_id)
    relative = parent / str(time.time_ns())
    record.setdefault("attempts", []).append(str(relative))
    for field in ("error", "verification", "outcome", "finished_at"):
        record.pop(field, None)
    record.update(status="running", started_at=now())
    return relative, (executor or execute)


def run(args):
    output = args.output.resolve()
    manifest, summary = read(output / "manifest.json"), read(output / "summary.json")
    check_inputs(output, manifest, summary)
    execution_hash = summary.get("implementation_hash", manifest["implementation_hash"])
    if summary.get("cleanup_blocked"):
        previous = output / summary["cleanup_blocked"]
        if not cleaned(previous) and not args.cleanup_verified:
            raise ValueError(f"Cleanup is unconfirmed at {previous}; inspect owned resources before using --cleanup-verified")
        summary.pop("cleanup_blocked", None)
    contexts = {item["context"] for item in manifest["selected"]}
    report = scanner_preflight(doctor(select_recipes([manifest["contexts"][key]["recipe"] for key in contexts])))
    write_json(output / "preflight.json", report)
    if not report["ready"]:
        raise ValueError("VM prerequisites are not ready; inspect preflight.json and use sudo /usr/bin/python3")
    completed, code = 0, 0
    selected = {item["case_id"]: item for item in manifest["selected"]}
    summary.update(status="running", pid=os.getpid(), error=None)
    try:
        with graceful_signals():
            for case in summary["cases"]:
                if case["status"] == "completed" or (case["status"] == "error" and not args.retry_errors):
                    continue
                if args.max_cases and completed >= args.max_cases:
                    break
                item = selected[case["case_id"]]
                context = output / "baselines" / case["context"]
                mutant = output / "mutants" / case["case_id"]
                baseline_record = summary["baselines"].setdefault(case["context"], {"status": "pending", "attempts": []})
                if baseline_record["status"] != "completed" or baseline_record.get("implementation_hash") != execution_hash:
                    relative, executor = attempt_trial(output, case["context"], context / "bundle", baseline_record,
                        manifest["settings"], False, args.cleanup_verified)
                    summary["active"] = "baseline:" + case["context"]
                    baseline_record["implementation_hash"] = execution_hash
                    baseline_record.setdefault("attempt_implementations", {})[str(relative)] = execution_hash
                    save_summary(output, summary)
                    print(f"Baseline {case['context']}", flush=True)
                    result = executor(context, context / "bundle", output / relative, manifest["settings"], fault=False)
                    if (result["status"] != "completed" or result["counts"].get("violation") or result["counts"].get("inconclusive")
                        or not cleaned(output / relative)):
                        raise RuntimeError(f"Baseline is not clean: {output / relative}; no fault injected for this context")
                    baseline_record.update(status="completed", results=str(relative / "scanner/results.json"))
                    save_summary(output, summary)
                expected = read(output / "labels" / (case["case_id"] + ".json"))
                mutation = Mutation.from_dict(item["mutation"])
                if (digest(expected) != item["label_hash"] or ConfigBundle.load(mutant).baseline_hash() != case["case_id"]
                    or mutation.apply(ConfigBundle.load(context / "bundle")).baseline_hash() != case["case_id"]):
                    raise ValueError(f"Frozen mutation or label changed: {case['case_id']}")
                relative, executor = attempt_trial(output, case["context"], mutant, case, manifest["settings"], True, args.cleanup_verified)
                summary["active"] = case["case_id"]
                case["implementation_hash"] = execution_hash
                case.setdefault("attempt_implementations", {})[str(relative)] = execution_hash
                save_summary(output, summary)
                print(f"Case {sum(c['status'] == 'completed' for c in summary['cases']) + 1}/{len(summary['cases'])}: "
                      f"{case['config']} {case['rule']} {case['case_id'][:12]}", flush=True)
                try:
                    result = executor(context, mutant, output / relative, manifest["settings"], fault=True)
                    verification = verify(expected, read(context / "scanner-intent.json"), output / relative / "scanner")
                    write_json(output / relative / "verification.json", verification)
                    case.update(status="completed", verification=str(relative / "verification.json"),
                                outcome=verification["detection"]["outcome"], finished_at=now(),
                                evidence_complete=verification["detection"]["evidence_complete"])
                    print(f"  {case['outcome']}; scanner {result['counts']}", flush=True)
                except Exception as exc:
                    case.update(status="error", error=f"{type(exc).__name__}: {exc}", finished_at=now())
                    write_json(output / relative / "error.json", {"error": case["error"], "traceback": traceback.format_exc()})
                    print(f"  {case['error']}", flush=True)
                finally:
                    save_summary(output, summary)
                if not cleaned(output / relative):
                    summary["cleanup_blocked"] = str(relative)
                    raise RuntimeError(f"Lab cleanup is not confirmed at {output / relative}; remaining cases stopped")
                if "Low available memory" in case.get("error", ""):
                    raise RuntimeError("VM memory reserve reached; remaining cases stopped")
                completed += 1
                if completed % args.evaluate_every == 0:
                    evaluate(output, summary)
            summary["status"] = "completed" if all(c["status"] in ("completed", "error") for c in summary["cases"]) else "partial"
    except KeyboardInterrupt:
        summary["status"], code = "interrupted", 130
    except Exception as exc:
        summary.update(status="needs_attention", error=f"{type(exc).__name__}: {exc}")
        write_json(output / f"error-{time.time_ns()}.json", {"error": summary["error"], "traceback": traceback.format_exc()})
        print(summary["error"], file=sys.stderr)
        code = 2
    finally:
        summary.update(active=None, exit_code=code)
        save_summary(output, summary)
        try:
            evaluate(output, summary)
        except Exception as exc:
            summary["evaluation_error"] = f"{type(exc).__name__}: {exc}"
            code = 2 if code != 130 else code
            summary["exit_code"] = code
            save_summary(output, summary)
            print(f"Evaluation failed: {summary['evaluation_error']}", file=sys.stderr)
    if code == 0:
        if any(c["status"] == "error" or c.get("outcome") in ("inconclusive", "evidence_missing", "label_error")
               or (c["status"] == "completed" and not c.get("evidence_complete") and c.get("outcome") != "control_loss_confirmed")
               for c in summary["cases"]):
            code = 2
        elif any(c.get("outcome") not in (None, "detected", "no_effect_confirmed", "control_loss_confirmed") for c in summary["cases"]):
            code = 1
    summary["exit_code"] = code
    save_summary(output, summary)
    return code


def evaluate(output, summary=None):
    from verifier.campaign import write_campaign
    from verifier.v3_campaign import evaluate_campaign
    summary = summary if summary is not None else read(output / "summary.json")
    report = evaluate_campaign(output)
    destination = output / "evaluations" / str(time.time_ns())
    write_campaign(report, destination)
    summary["evaluation"] = str(destination.relative_to(output))
    save_summary(output, summary)
    print(f"Evaluation: {destination / 'campaign.md'}", flush=True)
    return report


def start(args):
    """Authenticate sudo in the caller's terminal, then detach an owned runner."""
    output = args.output.resolve()
    manifest, summary = read(output / "manifest.json"), read(output / "summary.json")
    check_inputs(output, manifest, summary)
    recipes = {manifest["contexts"][item["context"]]["recipe"] for item in manifest["selected"]}
    report = scanner_preflight(doctor(select_recipes(sorted(recipes))))
    write_json(output / "preflight.json", report)
    if not report["ready"]:
        raise ValueError("VM prerequisites are not ready; inspect preflight.json and launch with sudo /usr/bin/python3")
    with locked(output / ".campaign.lock"), locked(ROOT / ".v3-vm.lock"):
        pass
    log_path = output / f"runner-{time.time_ns()}.log"
    command = [sys.executable, "-u", "-B", "-m", "netfish.campaign", "run", "-o", str(output),
               "--evaluate-every", str(args.evaluate_every)]
    if args.max_cases:
        command.extend(["--max-cases", str(args.max_cases)])
    for option in ("retry_errors", "cleanup_verified"):
        if getattr(args, option):
            command.append("--" + option.replace("_", "-"))
    with log_path.open("x") as log:
        process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=log,
                                   stderr=subprocess.STDOUT, start_new_session=True)
    write_json(output / "launcher.json", {"pid": process.pid, "log": str(log_path), "started_at": now()})
    try:
        code = process.wait(timeout=.25)
    except subprocess.TimeoutExpired:
        code = None
    if code is not None and code != 0:
        raise RuntimeError(f"Runner exited {code}; inspect {log_path}")
    print(f"Runner PID {process.pid}. Log: {log_path}")
    print("Detached from this terminal; use the status command to monitor progress.")
    return 0


def parser():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = cli.add_subparsers(dest="command", required=True)
    prep = sub.add_parser("prepare", help="generate all distinct mutants and freeze a selected campaign")
    size = prep.add_mutually_exclusive_group()
    size.add_argument("--count", type=positive, default=2500)
    size.add_argument("--all", action="store_true", help="queue every distinct mutant")
    prep.add_argument("--config", choices=tuple(BASE_CONFIGS), action="append")
    prep.add_argument("--recipe", action="append", help="restrict fixture baselines for a pilot")
    prep.add_argument("--rule", action="append", help="restrict engine classes for a pilot")
    prep.add_argument("--workers", type=positive, choices=range(1, 17), default=4)
    prep.add_argument("--min-free-mib", type=positive, default=2048)
    prep.add_argument("--window-seconds", type=bounded_seconds(.5, 60), default=3)
    prep.add_argument("--settle-seconds", type=bounded_seconds(0, 10), default=1)
    prep.add_argument("--max-concurrent-probes", type=positive, choices=range(3, 501), default=500)
    prep.add_argument("--max-new-connections-per-second", type=bounded_seconds(.01, 100000), default=100)
    retest = sub.add_parser("prepare-retest", help="copy execution errors to a separate campaign with fresh baselines")
    retest.add_argument("--source", type=Path, required=True, help="stopped source campaign; evidence is preserved")
    for command, help_text in (("run", "run in this terminal; repeat to resume"),
                               ("start", "detach a runner that continues after terminal logout")):
        live = sub.add_parser(command, help=help_text)
        live.add_argument("--max-cases", type=positive, help="stop cleanly after this many new fault trials")
        live.add_argument("--evaluate-every", type=positive, default=50)
        live.add_argument("--retry-errors", action="store_true")
        live.add_argument("--cleanup-verified", action="store_true", help="resume an abandoned attempt after verifying its lab was cleaned up")
    sub.add_parser("status", help="show saved progress")
    sub.add_parser("evaluate", help="evaluate saved evidence without starting a network")
    revision = sub.add_parser("adopt-code", help="record a reviewed implementation repair and retain existing trials")
    revision.add_argument("--reason", required=True)
    for child in sub.choices.values():
        child.add_argument("-o", "--output", type=Path, required=True)
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    output = args.output.resolve()
    try:
        if args.command == "prepare":
            prepare(args)
        elif args.command == "prepare-retest":
            with locked(args.source.resolve() / ".campaign.lock"):
                prepare_retest(args)
        elif args.command == "status":
            summary = read(output / "summary.json")
            display = {k: summary.get(k) for k in ("status", "updated_at", "counts", "active", "pid", "evaluation", "error", "exit_code")}
            display["runner_alive"] = runner_alive(output, summary.get("pid"))
            if display["status"] == "running" and not display["runner_alive"]:
                display.update(status="stopped_unexpectedly", warning="Saved progress says running, but the runner process has exited")
            print(json.dumps(display, indent=2))
            if (output / "launcher.json").is_file():
                print(f"Log: {read(output / 'launcher.json')['log']}")
            active = next((c for c in summary["cases"] if c["case_id"] == summary.get("active")), None)
            if active:
                print(f"Active: {active['config']} / {active['rule']}")
                if active.get("attempts"):
                    path = output / active["attempts"][-1] / "scanner/results.json"
                    if path.is_file():
                        results = read(path)
                        print(f"Checks: {results.get('completed_checks')}/{results.get('planned_checks')}; {results.get('counts')}")
        elif args.command == "start":
            return start(args)
        else:
            with locked(output / ".campaign.lock"):
                if args.command == "evaluate":
                    evaluate(output)
                elif args.command == "adopt-code":
                    with locked(ROOT / ".v3-vm.lock"):
                        adopt_code(args)
                else:
                    with locked(ROOT / ".v3-vm.lock"):
                        return run(args)
        return 0
    except (ValueError, RuntimeError, OSError, KeyError) as exc:
        print(f"v3 campaign: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
