"""Exercise v2 orchestration with simulated scans and the real v1 engine/verifier.

These tests never start Mininet. The smoke CLI is the live integration test.
"""
import copy
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

HERE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("batch_v2", HERE / "run_batch.py")
batch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(batch)
ROOT = HERE.parent
SMALL = ROOT / "config/small network"


def simulated_scan(argv, *, ignore_mutation=False, all_connected=False, missing=False):
    """Write labeled simulated evidence; the real verifier consumes these files."""
    runtime = Path(argv[1])
    intent = Path(argv[argv.index("--intent") + 1])
    output = Path(argv[argv.index("-o") + 1])
    vlans = batch.integers(argv[argv.index("--vlans") + 1]) if "--vlans" in argv else None
    plan = batch.make_plan(intent, vlans)
    policy = batch.ConfigBundle.load(intent if ignore_mutation else runtime).policy
    inventory, segmentation = [], []
    for source in plan["sources"]:
        local, remote = [], []
        for target in plan["targets"]:
            for port in target["tcp_ports"]:
                same_vlan = target["vlan"] == source["vlan"]
                allowed = same_vlan or all_connected or batch.expected_action(
                    policy, source["vlan"], target["vlan"], port) == "allow"
                row = {"source": source["name"], "source_vlan": source["vlan"],
                       "destination": target["ip"], "destination_vlan": target["vlan"],
                       "protocol": "tcp", "port": port,
                       "outcome": "connected" if allowed else "timeout"}
                (local if same_vlan else remote).append(row)
        for mode, rows, workers in (("inventory", local, inventory),
                                     ("segmentation", remote, segmentation)):
            workers.append({"mode": mode, "source": copy.deepcopy(source),
                            "observations": rows, "errors": []})
    if missing:
        next(worker for worker in segmentation if worker["observations"])["observations"].pop()
    for name, value in (("plan", plan), ("inventory", inventory), ("segmentation", segmentation)):
        batch.write_json(output / f"{name}.json", value)
    return 0


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name) / "results"
        self.root_patch = patch.object(batch.os, "geteuid", return_value=0)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    def args(self, mode="smoke", *extra):
        return batch.parser().parse_args([mode, str(SMALL), "-o", str(self.output),
                                          "--max-live-hosts", "1000", *extra])

    def run_suite(self, args=None, scan=simulated_scan):
        with redirect_stdout(io.StringIO()):
            return batch.run_suite(args or self.args(), scan_function=scan)

    def summary(self):
        return json.loads((self.output / "summary.json").read_text())

    def test_dry_run_preserves_baseline_and_does_not_call_scanner(self):
        originals = {path: path.read_bytes() for path in SMALL.glob("*.json")}
        def forbidden_scan(argv):
            self.fail("Dry run must not start a network")
        self.assertEqual(self.run_suite(self.args("smoke", "--dry-run"), forbidden_scan), 0)
        report = self.summary()
        self.assertEqual(report["phase"], "prepared")
        self.assertEqual(report["planned_tcp_checks_per_case"], 6)
        self.assertEqual(len(report["smoke_expected_mismatches"]), 2)
        self.assertEqual([c["status"] for c in report["cases"]], ["pending", "pending"])
        self.assertEqual(originals, {path: path.read_bytes() for path in SMALL.glob("*.json")})

    def test_smoke_chains_real_engine_and_verifier_against_frozen_intent(self):
        calls = []
        def scan(argv):
            calls.append(argv)
            return simulated_scan(argv)
        self.assertEqual(self.run_suite(scan=scan), 0)
        report = self.summary()
        self.assertEqual(report["smoke_check"], "passed")
        self.assertEqual([c["status"] for c in report["cases"]], ["clean", "detected"])
        self.assertEqual([c["metrics"]["violations"] for c in report["cases"]], [0, 2])
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(calls[0][1], calls[1][1])
        self.assertEqual(calls[0][calls[0].index("--intent") + 1],
                         calls[1][calls[1].index("--intent") + 1])
        for case in report["cases"]:
            verified = json.loads((Path(case["verification_directory"]) / "report.json").read_text())
            self.assertEqual(verified["baseline_hash"], report["baseline_hash"])
            self.assertTrue((Path(case["verification_directory"]) / "results.csv").is_file())

    def test_smoke_fails_when_expected_fault_is_not_observed(self):
        self.assertEqual(self.run_suite(scan=lambda argv: simulated_scan(argv, ignore_mutation=True)), 1)
        report = self.summary()
        self.assertEqual(report["smoke_check"], "failed")
        self.assertEqual(report["cases"][1]["status"], "no_mismatch_observed")

    def test_baseline_mismatch_stops_before_any_mutation(self):
        calls = []
        def scan(argv):
            calls.append(argv)
            return simulated_scan(argv, all_connected=True)
        self.assertEqual(self.run_suite(scan=scan), 1)
        self.assertEqual(len(calls), 1)
        report = self.summary()
        self.assertEqual(report["phase"], "baseline_failed")
        self.assertEqual(report["cases"][1]["status"], "not_run")

    def test_missing_mutant_evidence_cannot_pass_smoke(self):
        def scan(argv):
            return simulated_scan(argv, missing=Path(argv[1]).name == "config")
        self.assertEqual(self.run_suite(scan=scan), 2)
        case = self.summary()["cases"][1]
        self.assertEqual(case["status"], "inconclusive")
        self.assertEqual(case["metrics"]["missing"], 1)
        self.assertEqual(case["metrics"]["inconclusive"], 1)

    def test_batch_distinguishes_no_observed_effect_from_detected_mismatch(self):
        args = self.args("batch", "--rule", "POLICY_ACTION_FLIP", "--rule", "DEFAULT_ACTION_FLIP",
                         "--max-per-rule", "3")
        self.assertEqual(self.run_suite(args), 0)
        report = self.summary()
        self.assertEqual(report["counts"], {"clean": 1, "no_mismatch_observed": 3, "detected": 1})
        baseline = batch.ConfigBundle.load(report["intent_directory"])
        for case in report["cases"][1:]:
            mutated = batch.ConfigBundle.load(case["config_directory"])
            self.assertEqual(mutated.network, baseline.network)
            self.assertEqual(mutated.links, baseline.links)
            if case["rule"] == "POLICY_ACTION_FLIP":
                self.assertEqual(mutated.policy["inter_vlan_default_action"], "deny")
                self.assertEqual(mutated.policy["vlan_policies"], baseline.policy["vlan_policies"])
            else:
                self.assertEqual(mutated.policy["policies"], baseline.policy["policies"])

    def test_batch_records_scan_failure_and_continues_other_cases(self):
        calls = []
        def scan(argv):
            calls.append(argv)
            return 1 if len(calls) == 2 else simulated_scan(argv)
        args = self.args("batch", "--rule", "DEFAULT_ACTION_FLIP", "--rule", "FIREWALL_DISABLE")
        self.assertEqual(self.run_suite(args, scan), 2)
        self.assertEqual(len(calls), 3)
        self.assertEqual([c["status"] for c in self.summary()["cases"]],
                         ["clean", "scan_error", "detected"])

    def test_total_limit_selects_only_requested_number_of_mutants(self):
        args = self.args("batch", "--rule", "POLICY_ACTION_FLIP", "--limit", "2", "--dry-run")
        self.assertEqual(self.run_suite(args), 0)
        self.assertEqual(len(self.summary()["cases"]), 3)
        manifest = json.loads((self.output / "mutations.json").read_text())
        self.assertEqual(manifest["mutation_count"], 2)

    def test_full_medium_topology_no_longer_needs_common_observer(self):
        args = self.args("smoke", "--dry-run")
        args.config_dir = ROOT / "config/medium network"
        self.assertEqual(self.run_suite(args), 0)
        plan = json.loads((self.output / "plan.json").read_text())
        self.assertEqual({s["vlan"] for s in plan["sources"]}, {10, 20, 30, 40})
        self.assertEqual({s["switch"] for s in plan["sources"]}, {"s1", "s2"})

    def protocol_config(self):
        """A copy of the small network that also declares protocol services."""
        bundle = batch.ConfigBundle.load(SMALL)
        bundle.network["protocol_services"] = {
            "mdns_reflector": {"router": "router1", "vlans": [10, 20]},
            "upnp": {"router": "router1", "secure_mode": True, "permissions": [
                {"action": "allow", "vlan": 10, "external_ports": "48080-48081", "internal_ports": "47080"},
                {"action": "deny", "vlan": None, "external_ports": "0-65535", "internal_ports": "0-65535"}]},
            "igmp_snooping": {"switches": ["s1"], "flood_hosts": []}}
        folder = Path(self.temporary.name) / "protocol network"
        bundle.write(folder)
        # The engine itself would generate protocol mutants for this config.
        names = {mutation.rule for mutation in batch.PermutationEngine(bundle).generate().mutations}
        self.assertTrue(names & {"MDNS_REFLECTOR_SCOPE_LEAK", "UPNP_THIRD_PARTY_MAPPING", "IGMP_NONMEMBER_FLOOD"})
        return folder

    def test_batch_never_generates_protocol_service_mutants(self):
        args = self.args("batch", "--max-per-rule", "1", "--dry-run")
        args.config_dir = self.protocol_config()
        self.assertEqual(self.run_suite(args), 0)
        manifest = json.loads((self.output / "mutations.json").read_text())
        categories = {rule.name: rule.category for rule in batch.RULES}
        generated = {mutation["rule"] for mutation in manifest["mutations"]}
        self.assertTrue(generated)
        self.assertEqual({categories[name] for name in generated} - batch.TCP_BATCH_CATEGORIES, set())

    def test_batch_refuses_an_explicit_protocol_service_rule(self):
        args = self.args("batch", "--rule", "DEFAULT_ACTION_FLIP", "--rule", "UPNP_THIRD_PARTY_MAPPING", "--dry-run")
        args.config_dir = self.protocol_config()
        with self.assertRaisesRegex(ValueError, "UPNP_THIRD_PARTY_MAPPING; run them with python3 -m v3"):
            self.run_suite(args)
        self.assertFalse(self.output.exists())

    def test_batch_rule_selection_is_unchanged_for_tcp_rules(self):
        self.assertEqual(batch.batch_rules(["FIREWALL_DISABLE"]), ["FIREWALL_DISABLE"])
        self.assertEqual(len(batch.batch_rules(None)), 22)

    def test_rejects_unobservable_smoke_scope(self):
        with self.assertRaisesRegex(ValueError, "no effect"):
            self.run_suite(self.args("smoke", "--vlans", "10,20", "--dry-run"))
        self.assertFalse(self.output.exists())

    def test_refuses_to_overwrite_previous_results(self):
        self.output.mkdir()
        marker = self.output / "keep.txt"
        marker.write_text("previous run")
        with self.assertRaisesRegex(ValueError, "existing results"):
            self.run_suite(self.args("smoke", "--dry-run"))
        self.assertEqual(marker.read_text(), "previous run")

    def test_rejects_overlapping_output_and_input(self):
        args = self.args("smoke", "--dry-run")
        args.output = SMALL / "results"
        with self.assertRaisesRegex(ValueError, "must not overlap"):
            self.run_suite(args)

    def test_live_run_requires_root_but_preparation_does_not(self):
        with patch.object(batch.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(ValueError, "require root"):
                self.run_suite()
            self.assertEqual(self.run_suite(self.args("smoke", "--dry-run")), 0)

    def test_interrupt_saves_partial_results_and_stops(self):
        calls = []
        def scan(argv):
            calls.append(argv)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return simulated_scan(argv)
        args = self.args("batch", "--rule", "DEFAULT_ACTION_FLIP", "--rule", "FIREWALL_DISABLE")
        self.assertEqual(self.run_suite(args, scan), 130)
        report = self.summary()
        self.assertEqual(report["phase"], "interrupted")
        self.assertEqual([c["status"] for c in report["cases"]], ["clean", "interrupted", "not_run"])

    def test_real_scanner_cli_runs_in_separate_process_and_writes_case_log(self):
        log_path = Path(self.temporary.name) / "scanner-help.log"
        with log_path.open("w") as log, redirect_stdout(log), batch.redirect_stderr(log):
            self.assertEqual(batch.scan_cli(["--help"]), 0)
        self.assertIn("{plan,lab}", log_path.read_text())

    def test_child_interrupt_is_relayed_and_cleanup_is_joined(self):
        process = MagicMock()
        process.wait.side_effect = [KeyboardInterrupt(), 0]
        process.poll.return_value = None
        manager = MagicMock()
        manager.__enter__.return_value = process
        with patch.object(batch.subprocess, "Popen", return_value=manager) as popen:
            with self.assertRaises(KeyboardInterrupt):
                batch.scan_cli(["lab"])
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        process.send_signal.assert_called_once_with(batch.signal.SIGINT)
        process.wait.assert_called_with(timeout=batch.CLEANUP_GRACE_SECONDS)
        process.terminate.assert_not_called()

    def test_all_four_configs_chain_engine_scanner_evidence_and_real_verifier(self):
        args = self.args()
        args.config_dir = Path("all")
        self.assertEqual(self.run_suite(args), 0)
        suite = self.summary()
        self.assertEqual(len(suite["configurations"]), 4)
        self.assertEqual([entry["exit_code"] for entry in suite["configurations"]], [0, 0, 0, 0])
        self.assertEqual([entry["planned_tcp_checks_per_case"] for entry in suite["configurations"]],
                         [6, 12, 18, 490])
        self.assertTrue(all(entry["smoke_check"] == "passed" for entry in suite["configurations"]))
        final = json.loads((self.output / "super-large-network/summary.json").read_text())
        self.assertEqual(final["cases"][1]["metrics"]["security_violations"], 380)

    def test_all_configs_preserves_partial_failure_and_continues(self):
        args = self.args()
        args.config_dir = Path("all")
        def scan(argv):
            intent = Path(argv[argv.index("--intent") + 1])
            return 1 if "medium-network" in intent.parts else simulated_scan(argv)
        self.assertEqual(self.run_suite(args, scan), 2)
        self.assertEqual([entry["exit_code"] for entry in self.summary()["configurations"]], [0, 2, 0, 0])

    def test_super_large_batch_has_explicit_saved_default_generation_bound(self):
        args = self.args("batch", "--dry-run", "--vlans", "11,12,13,14,15")
        args.config_dir = ROOT / "config/super large network"
        original = batch.PermutationEngine.generate
        def bounded_generation(engine, rules, maximum):
            self.assertEqual(maximum, 1, "Never enumerate the full super-large space by default")
            return original(engine, rules, maximum)
        with patch.object(batch.PermutationEngine, "generate", bounded_generation):
            self.assertEqual(self.run_suite(args), 0)
        summary = self.summary()
        self.assertTrue(summary["generation"]["large_config_default"])
        self.assertEqual(summary["generation"]["max_per_rule"], 1)
        rules = [case["rule"] for case in summary["cases"][1:]]
        self.assertTrue(rules)
        self.assertEqual(len(rules), len(set(rules)))

    def test_live_super_large_build_requires_explicit_host_budget_even_with_vlan_subset(self):
        args = self.args("smoke", "--max-live-hosts", "256", "--vlans", "11,12,13,14,15")
        args.config_dir = ROOT / "config/super large network"
        with self.assertRaisesRegex(ValueError, "1000 endpoint hosts; limit is 256"):
            self.run_suite(args)
        self.assertFalse(self.output.exists())

    def test_standard_selects_three_configs_and_records_concurrency(self):
        args = self.args("smoke", "--workers", "8")
        args.config_dir = Path("standard")
        calls = []
        def scan(argv):
            calls.append(argv)
            self.assertEqual(argv[argv.index("--workers") + 1], "8")
            return simulated_scan(argv)
        self.assertEqual(self.run_suite(args, scan), 0)
        suite = self.summary()
        self.assertEqual(suite["selection"], "standard")
        self.assertEqual(len(suite["configurations"]), 3)
        self.assertEqual(len(calls), 6)
        child = json.loads((self.output / "large-network/summary.json").read_text())
        self.assertEqual(child["probe_settings"]["workers"], 8)

    def test_invalid_worker_counts_are_rejected_before_preparation(self):
        for value in ("0", "17"):
            with self.subTest(value=value), self.assertRaises(SystemExit), \
                    batch.redirect_stderr(io.StringIO()):
                self.args("smoke", "--workers", value)

    def test_probe_limits_reach_every_case_and_saved_settings(self):
        args = self.args("smoke", "--max-concurrent-probes", "31",
                         "--max-new-connections-per-second", "7.5", "--retries", "2")
        calls = []
        def scan(argv):
            calls.append(argv)
            for flag, value in (("--max-concurrent-probes", "31"),
                                ("--max-new-connections-per-second", "7.5"), ("--retries", "2")):
                self.assertEqual(argv[argv.index(flag) + 1], value)
            return simulated_scan(argv)
        self.assertEqual(self.run_suite(args, scan), 0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.summary()["probe_settings"]["max_concurrent_probes"], 31)

    def test_invalid_probe_limits_are_rejected_before_preparation(self):
        for flag, value in (("--max-concurrent-probes", "0"), ("--max-new-connections-per-second", "nan"),
                            ("--max-new-connections-per-second", "inf"), ("--retries", "-1")):
            with self.subTest(flag=flag, value=value), self.assertRaises(SystemExit), \
                    batch.redirect_stderr(io.StringIO()):
                self.args("smoke", flag, value)

    def test_killed_scanner_stops_batch_before_next_mutation(self):
        calls = []
        def scan(argv):
            calls.append(argv)
            return -9 if len(calls) == 2 else simulated_scan(argv)
        args = self.args("batch", "--rule", "DEFAULT_ACTION_FLIP", "--rule", "FIREWALL_DISABLE")
        self.assertEqual(self.run_suite(args, scan), 2)
        self.assertEqual(len(calls), 2)
        report = self.summary()
        self.assertEqual(report["phase"], "aborted")
        self.assertTrue(report["stop_suite"])
        self.assertEqual(report["cases"][2]["status"], "not_run")

    def test_memory_reserve_failure_stops_remaining_cases(self):
        calls = []
        def scan(argv):
            calls.append(argv)
            if len(calls) == 1:
                return simulated_scan(argv)
            folder = Path(argv[argv.index("-o") + 1])
            batch.write_json(folder / "failure.json", {"error": "Low available memory during building_nodes"})
            return 1
        args = self.args("batch", "--rule", "DEFAULT_ACTION_FLIP", "--rule", "FIREWALL_DISABLE")
        self.assertEqual(self.run_suite(args, scan), 2)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.summary()["phase"], "aborted")


if __name__ == "__main__":
    unittest.main()
