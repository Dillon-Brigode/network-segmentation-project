from __future__ import annotations

import copy
import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from ipaddress import IPv4Interface
from pathlib import Path

from permutation_engine import ConfigBundle, SemanticModel
from verifier.classify import classify
from verifier.compare import compare, expected_action
from verifier.experiment import main, run_experiment
from verifier.metrics import calculate_metrics


ROOT = Path(__file__).resolve().parents[2]


def plan_for(directory=None):
    bundle = ConfigBundle.load(directory or ROOT / "config" / "small network")
    model = SemanticModel.build(bundle)
    sources = []
    for ref in model.router_vlans:
        gateway = IPv4Interface(ref.ip)
        sources.append({"name": f"scan{ref.vlan}", "vlan": ref.vlan,
                        "address": f"{gateway.network.broadcast_address - 1}/{gateway.network.prefixlen}",
                        "gateway": str(gateway.ip)})
    targets = []
    for name in model.hosts:
        interface = model.host_interface(name)
        targets.append({"name": name, "vlan": next(iter(model.host_vlans[name])),
                        "ip": str(interface.ip),
                        "tcp_ports": sorted(model.services_by_host.get(name, {}).get("tcp", []))})
    return {"format_version": 1, "baseline_hash": bundle.baseline_hash(),
            "sources": sources, "targets": targets, "policy": copy.deepcopy(bundle.policy),
            "scope": "IPv4 TCP dedicated observers"}


def single_target_plan():
    plan = plan_for()
    target = next(t for t in plan["targets"] if t["tcp_ports"])
    plan["targets"] = [target]
    local_source = next(s for s in plan["sources"] if s["vlan"] == target["vlan"])
    remote_source = next(s for s in plan["sources"] if s["vlan"] != target["vlan"])
    plan["sources"] = [remote_source, local_source]
    return plan


def observation(source, target, outcome="connected", port=None):
    return {"source": source["name"], "source_vlan": source["vlan"],
            "destination": target["ip"], "destination_vlan": target["vlan"],
            "protocol": "tcp", "port": port or target["tcp_ports"][0],
            "outcome": outcome, "duration_ms": 0.5}


def worker(mode, source, rows, errors=None):
    return {"mode": mode, "source": copy.deepcopy(source), "observations": rows,
            "errors": errors or []}


class ClassificationTests(unittest.TestCase):
    def test_connection_truth_table(self):
        for healthy in (False, True):
            self.assertEqual(classify("allow", "connected", healthy).verdict, "expected_reachability")
            self.assertEqual(classify("deny", "connected", healthy).category, "security_violation")

    def test_failed_connections_need_local_controls(self):
        for outcome in ("timeout", "refused", "network_unreachable"):
            for action in ("allow", "deny"):
                self.assertEqual(classify(action, outcome, False).verdict, "inconclusive")
            self.assertEqual(classify("allow", outcome, True).verdict, "unexpected_unreachability")
            self.assertEqual(classify("deny", outcome, True).verdict, "consistent_with_deny")

    def test_missing_and_error_are_never_passes(self):
        for outcome in ("probe_error", "not_observed"):
            for action in ("allow", "deny"):
                self.assertEqual(classify(action, outcome, True).verdict, "inconclusive")

    def test_pressure_makes_failures_inconclusive_and_preserves_successful_connections(self):
        for expected in ("allow", "deny"):
            for outcome in ("timeout", "refused", "network_unreachable"):
                self.assertEqual(classify(expected, outcome, True, True).verdict, "inconclusive")
        self.assertEqual(classify("deny", "connected", True, True).category, "security_violation")


    def test_unknown_values_rejected(self):
        for args in (("drop", "connected", True), ("deny", "unknown", True), ("allow", "timeout", 1),
                     ([], "connected", True), ("allow", [], True)):
            with self.assertRaises(ValueError):
                classify(*args)


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.plan = single_target_plan()
        self.remote, self.local = self.plan["sources"]
        self.target = self.plan["targets"][0]
        self.controls = [worker("inventory", self.local, [observation(self.local, self.target)])]

    def report(self, outcome="connected", controls=None):
        rows = [observation(self.remote, self.target, outcome)]
        return compare(self.plan, self.controls if controls is None else controls,
                       [worker("segmentation", self.remote, rows)])

    def test_first_match_protocol_port_and_direction(self):
        policy = {"inter_vlan_default_action": "deny", "vlan_policies": [
            {"source_vlan": 10, "destination_vlan": 20, "protocol": "udp", "action": "allow"},
            {"source_vlan": 10, "destination_vlan": 20, "protocol": "tcp", "port": 80, "action": "deny"},
            {"source_vlan": 10, "destination_vlan": 20, "protocol": "any", "action": "allow"},
        ]}
        self.assertEqual(expected_action(policy, 10, 20, 80), "deny")
        self.assertEqual(expected_action(policy, 10, 20, 443), "allow")
        self.assertEqual(expected_action(policy, 20, 10, 443), "deny")
        self.assertEqual(expected_action(policy, 10, 10, 80), "allow")
        self.assertEqual(expected_action({}, 10, 20, 80), "allow")

    def test_observer_does_not_inherit_named_host_exception(self):
        self.plan["policy"] = {"inter_vlan_default_action": "deny", "policies": [
            {"source": "laptop1", "destination": self.target["name"], "protocol": "any", "action": "allow"}]}
        report = self.report()
        self.assertEqual(report.records[0].expected, "deny")
        self.assertEqual(report.records[0].verdict, "unexpected_reachability")

    def test_frozen_intent_and_inputs_are_preserved(self):
        before = copy.deepcopy((self.plan, self.controls))
        report = self.report()
        self.assertEqual((self.plan, self.controls), before)
        self.assertEqual(report.baseline_hash, self.plan["baseline_hash"])

    def test_health_controls_and_success_without_control(self):
        self.plan["policy"] = {"inter_vlan_default_action": "allow"}
        self.assertEqual(self.report("timeout").records[0].verdict, "unexpected_unreachability")
        self.assertEqual(self.report("timeout", []).records[0].verdict, "inconclusive")
        self.assertEqual(self.report("connected", []).records[0].verdict, "expected_reachability")
        self.plan["policy"]["inter_vlan_default_action"] = "deny"
        self.assertEqual(self.report("timeout").records[0].verdict, "consistent_with_deny")

    def test_pressure_flags_prevent_false_policy_findings(self):
        self.plan["policy"] = {"inter_vlan_default_action": "allow"}
        for flag in ("resource_exhaustion", "measurement_interference"):
            row = dict(observation(self.remote, self.target, "timeout"), **{flag: True})
            report = compare(self.plan, self.controls, [worker("segmentation", self.remote, [row])])
            self.assertEqual(report.metrics["violations"], 0)
            self.assertEqual(report.records[0].verdict, "inconclusive")
            row[flag] = "yes"
            with self.assertRaisesRegex(ValueError, "must be a boolean"):
                compare(self.plan, self.controls, [worker("segmentation", self.remote, [row])])

    def test_missing_probes_are_counted(self):
        report = compare(self.plan, [], [])
        self.assertEqual(report.metrics["total"], len(self.target["tcp_ports"]))
        self.assertEqual(report.metrics["missing"], report.metrics["total"])
        self.assertEqual(report.metrics["inconclusive"], report.metrics["total"])
        self.assertIsNone(report.metrics["agreement_rate"])

    def test_discovered_services_extend_coverage_but_router_input_does_not(self):
        discovered = dict(self.target, ip=self.local["gateway"].rsplit(".", 1)[0] + ".99")
        gateway = dict(self.target, ip=self.local["gateway"])
        local_rows = [observation(self.local, discovered), observation(self.local, gateway)]
        report = compare(self.plan, [worker("inventory", self.local, local_rows)], [])
        self.assertTrue(any(r.destination == discovered["ip"] for r in report.records))
        self.assertFalse(any(r.destination == gateway["ip"] for r in report.records))
        self.assertTrue(all(r.outcome == "not_observed" for r in report.records))

    def test_cross_vlan_control_cannot_fake_health(self):
        spoofed = worker("inventory", self.remote, [observation(self.remote, self.target)])
        with self.assertRaisesRegex(ValueError, "Inventory must be local"):
            self.report("timeout", [spoofed])

    def test_duplicate_observation_and_worker_rejected(self):
        row = observation(self.remote, self.target)
        for workers in ([worker("segmentation", self.remote, [row, row])],
                        [worker("segmentation", self.remote, [row])] * 2):
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                compare(self.plan, [], workers)

    def test_worker_identity_and_out_of_scope_rows_rejected(self):
        source = dict(self.remote, address="192.168.99.254/24")
        with self.assertRaisesRegex(ValueError, "does not match plan"):
            compare(self.plan, [], [worker("segmentation", source, [])])
        row = observation(self.remote, self.target, port=65535)
        with self.assertRaisesRegex(ValueError, "outside planned"):
            compare(self.plan, [], [worker("segmentation", self.remote, [row])])

    def test_unknown_outcomes_protocols_and_invalid_duration_rejected(self):
        for key, value in (("outcome", "unknown"), ("protocol", "udp"), ("duration_ms", float("nan")),
                           ("port", True), ("destination_vlan", 4095)):
            row = observation(self.remote, self.target)
            row[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(self.plan, [], [worker("segmentation", self.remote, [row])])

    def test_invalid_plan_policy_rejected(self):
        for key, value in (("format_version", 2), ("baseline_hash", "not-a-hash"),
                           ("sources", []), ("policy", {"inter_vlan_default_action": "drop"})):
            plan = copy.deepcopy(self.plan)
            plan[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(plan, [], [])

    def test_preserved_baseline_hash_and_policy_checks(self):
        intent = ConfigBundle.load(ROOT / "config" / "small network")
        compare(self.plan, [], [], intent=intent)
        self.plan["policy"]["inter_vlan_default_action"] = "allow"
        with self.assertRaisesRegex(ValueError, "hash/policy"):
            compare(self.plan, [], [], intent=intent)
        self.plan = single_target_plan()
        self.plan["baseline_hash"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "hash/policy"):
            compare(self.plan, [], [], intent=intent)

    def test_baseline_observer_collision_rejected(self):
        intent = ConfigBundle.load(ROOT / "config" / "small network")
        self.local["address"] = self.target["ip"] + "/24"
        with self.assertRaisesRegex(ValueError, "collides"):
            compare(self.plan, [], [], intent=intent)

    def test_all_repository_vlan_configs_validate(self):
        for size in ("small", "medium", "large"):
            folder = ROOT / "config" / f"{size} network"
            report = compare(plan_for(folder), [], [], intent=ConfigBundle.load(folder))
            self.assertGreater(report.metrics["total"], 0)
            self.assertEqual(report.metrics["total"], report.metrics["missing"])

    def test_worker_errors_are_preserved(self):
        self.controls[0]["errors"] = ["ARP discovery failed"]
        self.assertIn("ARP discovery failed", self.report().errors[0])

    def test_missing_workers_do_not_hide_planned_scope(self):
        plan = plan_for()
        report = compare(plan, [], [])
        self.assertEqual({r.source for r in report.records}, {s["name"] for s in plan["sources"]})
        self.assertTrue(all(r.verdict == "inconclusive" for r in report.records))

    def test_same_vlan_and_gateway_segmentation_are_not_scored(self):
        for source, target in ((self.local, self.target),
                               (self.remote, dict(self.target, ip=self.local["gateway"]))):
            row = observation(source, target)
            with self.assertRaises(ValueError):
                compare(self.plan, [], [worker("segmentation", source, [row])])

    def test_failed_inventory_is_not_a_positive_control(self):
        controls = [worker("inventory", self.local, [observation(self.local, self.target, "refused")])]
        self.assertEqual(self.report("timeout", controls).records[0].verdict, "inconclusive")

    def test_malformed_identity_and_outcome_types_rejected(self):
        rows = [worker("segmentation", self.remote, [observation(self.remote, self.target)])]
        for key, value in (("source_vlan", True), ("outcome", [])):
            malformed = copy.deepcopy(rows)
            malformed[0]["observations"][0][key] = value
            with self.assertRaises(ValueError):
                compare(self.plan, [], malformed)
        rows[0]["source"]["name"] = []
        with self.assertRaises(ValueError):
            compare(self.plan, [], rows)


class MetricsAndExperimentTests(unittest.TestCase):
    def setUp(self):
        self.plan = single_target_plan()
        self.remote, self.local = self.plan["sources"]
        self.target = self.plan["targets"][0]

    def write_run(self, path, outcome="connected", errors=None):
        path.mkdir()
        values = {"plan": self.plan,
                  "inventory": [worker("inventory", self.local, [observation(self.local, self.target)])],
                  "segmentation": [worker("segmentation", self.remote,
                                          [observation(self.remote, self.target, outcome)], errors)]}
        for name, value in values.items():
            (path / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")

    def cli(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return main(list(map(str, args)))

    def test_undefined_metrics_are_null_not_perfect(self):
        metrics = calculate_metrics([])
        self.assertEqual(metrics["total"], 0)
        for field in ("agreement_rate", "observation_coverage", "unexpected_reachability_rate"):
            self.assertIsNone(metrics[field])

    def test_mixed_metrics_use_evaluated_denominators(self):
        from dataclasses import replace
        row = compare(self.plan, [], []).records[0]
        records = [replace(row, expected="deny", outcome="connected", verdict="unexpected_reachability"),
                   replace(row, expected="deny", outcome="timeout", verdict="consistent_with_deny"),
                   replace(row, expected="allow", outcome="timeout", verdict="unexpected_unreachability"),
                   row]
        metrics = calculate_metrics(records)
        self.assertEqual(metrics["total"], 4)
        self.assertEqual(metrics["evaluated"], 3)
        self.assertEqual(metrics["violations"], 2)
        self.assertEqual(metrics["agreement_rate"], 1 / 3)
        self.assertEqual(metrics["unexpected_reachability_rate"], 0.5)
        self.assertEqual(metrics["unexpected_unreachability_rate"], 1.0)
        self.assertEqual(metrics["observation_coverage"], 0.75)

    def test_json_csv_export_and_overwrite_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, out = Path(tmp) / "run", Path(tmp) / "output"
            self.write_run(run)
            report = run_experiment(run, mutation_id="mutation-123")
            report.write(out)
            payload = json.loads((out / "report.json").read_text())
            self.assertEqual(payload["mutation_id"], "mutation-123")
            self.assertEqual(payload["records"], [r.to_dict() for r in report.records])
            with (out / "results.csv").open(newline="", encoding="utf-8") as stream:
                self.assertEqual(len(list(csv.DictReader(stream))), len(report.records))
            before = (out / "report.json").read_bytes()
            with self.assertRaisesRegex(ValueError, "new or empty"):
                report.write(out)
            self.assertEqual((out / "report.json").read_bytes(), before)

    def test_cli_pass_violation_and_incomplete_exit_codes(self):
        for action, outcome, expected_code in (("allow", "connected", 0), ("deny", "connected", 1),
                                               ("allow", "probe_error", 2), ("deny", "timeout", 0)):
            with self.subTest(action=action, outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                self.plan["policy"] = {"inter_vlan_default_action": action}
                run, out = Path(tmp) / "run", Path(tmp) / "out"
                self.write_run(run, outcome)
                self.assertEqual(self.cli(run, "-o", out), expected_code)
                self.assertTrue((out / "report.json").is_file())

    def test_partial_failure_and_missing_artifacts_remain_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "run"
            self.write_run(run)
            (run / "segmentation.json").unlink()
            (run / "failure.json").write_text(json.dumps({"error": "worker stopped"}))
            report = run_experiment(run)
            self.assertTrue(any("Missing scanner artifact" in e for e in report.errors))
            self.assertTrue(any("worker stopped" in e for e in report.errors))
            self.assertEqual(report.metrics["observed"], 0)
            self.assertEqual(self.cli(run, "-o", Path(tmp) / "out"), 2)

    def test_partial_pressure_evidence_survives_missing_final_worker_annotations(self):
        self.plan["policy"] = {"inter_vlan_default_action": "allow"}
        for artifact, value in (("metrics", {"warnings": ["Potential measurement interference"]}),
                                ("failure", {"error": "Low available memory", "measurement_interference": True})):
            with self.subTest(artifact=artifact), tempfile.TemporaryDirectory() as tmp:
                run = Path(tmp) / "run"
                self.write_run(run, "timeout")
                (run / f"{artifact}.json").write_text(json.dumps(value))
                report = run_experiment(run)
                self.assertEqual(report.metrics["violations"], 0)
                self.assertEqual(report.metrics["inconclusive"], report.metrics["total"])
                self.assertTrue(report.errors)

    def test_cli_malformed_input_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, out = Path(tmp) / "run", Path(tmp) / "out"
            run.mkdir()
            (run / "plan.json").write_text("{")
            self.assertEqual(self.cli(run, "-o", out), 2)
            self.assertFalse(out.exists())

    def test_worker_error_cannot_return_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.plan["policy"] = {"inter_vlan_default_action": "allow"}
            run, out = Path(tmp) / "run", Path(tmp) / "out"
            self.write_run(run, errors=["worker diagnostics unavailable"])
            self.assertEqual(self.cli(run, "-o", out), 2)
            report = run_experiment(run)
            self.assertEqual(report.metrics["violations"], 0)
            self.assertTrue(report.errors)

    def test_inventory_only_and_empty_scope_cannot_return_success(self):
        for inventory_only in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                if not inventory_only:
                    self.plan["sources"] = [self.local]
                run = Path(tmp) / "run"
                self.write_run(run)
                (run / "segmentation.json").write_text("[]")
                self.assertEqual(self.cli(run, "-o", Path(tmp) / "out"), 2)

    def test_csv_preserves_quotes_newlines_and_unicode(self):
        from dataclasses import replace
        report = compare(self.plan, [], [])
        message = 'Service "caf\u00e9", unavailable\nsecond line'
        report.records = [replace(report.records[0], error=message)]
        with tempfile.TemporaryDirectory() as tmp:
            report.write(Path(tmp) / "output")
            with (Path(tmp) / "output" / "results.csv").open(newline="", encoding="utf-8") as stream:
                self.assertEqual(next(csv.DictReader(stream))["error"], message)


if __name__ == "__main__":
    unittest.main()
