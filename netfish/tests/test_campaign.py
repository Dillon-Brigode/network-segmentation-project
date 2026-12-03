"""Exercise generation, frozen intent, verification, and interruption recovery.

Simulated network observations follow the independent policy importer, not the
expected-effect labels. These tests do not establish live Mininet forwarding.
"""
from collections import Counter
from contextlib import redirect_stdout
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from unittest.mock import MagicMock
from types import SimpleNamespace

from permutation_engine import ConfigBundle, PermutationEngine, SemanticModel
from verifier.v3_campaign import connected, label, same_intent, verify
from verifier.topology import ForwardingModel
from netfish import campaign
from netfish.campaign_runtime import desired_plan
from netfish.catalog import BY_ID
from netfish.fixtures import digest, make_fixture, write_json
from netfish.scanner.engine import evaluate as scanner_evaluate
from netfish.scanner.importer import expected


class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / "campaign"
        self.calls = []

    def prepare(self, *extra):
        args = campaign.parser().parse_args(["prepare", "-o", str(self.output), "--config", "small",
            "--recipe", "POLICY_PORT_REPLACE", "--rule", "DEFAULT_ACTION_FLIP", "--count", "1", *extra])
        with redirect_stdout(io.StringIO()):
            return campaign.prepare(args)

    def simulated(self, context, mutant_directory, output, settings, fault=True):
        self.calls.append((context.name, fault))
        output.mkdir(parents=True)
        frozen = campaign.read(context / "scanner-intent.json")
        bound = copy.deepcopy(frozen)
        for endpoint in bound["endpoints"].values():
            endpoint["transport"]["pid"] = 2
        bundle = ConfigBundle.load(mutant_directory)
        model = SemanticModel.build(bundle)
        spec = campaign.read(context / "experiment.json")
        nodes = {n["name"]: n for n in bundle.network["nodes"] if n["type"] == "host"}
        hosts = {n["ip"].split("/")[0]: name for name, n in nodes.items()}
        observations = []
        for check in bound["checks"]:
            name = check["source"]
            source = name.removeprefix("host.") if name.startswith("host.") else spec["roles"][name.removeprefix("fixture.")]["name"]
            target = hosts[check["host"]]
            connected_ = source == target or expected(bundle.policy, source, target,
                next(iter(model.host_vlans[source])), next(iter(model.host_vlans[target])), "tcp", check["port"])
            evidence = {"connected": connected_, "outcome": "connected" if connected_ else "refused",
                        "backend": {"identity": check.get("identity"), "nonce": "test"}}
            status, reason = scanner_evaluate(check, evidence, True)
            row = {"id": check["id"], "kind": "tcp", "classes": check["classes"], "status": status,
                   "reason": reason, "evidence_file": "checks/" + check["id"] + ".json"}
            write_json(output / "scanner" / row["evidence_file"], dict(row, evidence=evidence))
            observations.append(row)
        results = {"status": "completed", "observations": observations,
                   "counts": dict(Counter(r["status"] for r in observations)), "cleanup_errors": []}
        write_json(output / "scanner/intent.json", bound)
        write_json(output / "scanner/results.json", results)
        write_json(output / "runtime/lifecycle.json", {"stage": "stopped", "errors": []})
        write_json(output / "trial.json", {"elapsed_seconds": .001})
        return results

    def run_campaign(self, executor=None, *extra):
        args = campaign.parser().parse_args(["run", "-o", str(self.output), *extra])
        with patch.object(campaign, "doctor", return_value={"ready": True, "recipes": {}}), \
             patch.object(campaign, "scanner_preflight", side_effect=lambda r: r), \
             patch.object(campaign, "execute", side_effect=executor or self.simulated), redirect_stdout(io.StringIO()):
            return campaign.run(args)

    def test_engine_scanner_verifier_pipeline_and_repeat_skips_completed(self):
        manifest = self.prepare()
        self.assertEqual(manifest["distinct_mutants"], 1)
        self.assertEqual(self.run_campaign(), 0)
        summary = campaign.read(self.output / "summary.json")
        self.assertEqual(summary["cases"][0]["outcome"], "detected")
        evaluation = campaign.read(self.output / summary["evaluation"] / "campaign.json")
        self.assertEqual(evaluation["outcomes"], {"detected": 1})
        self.assertEqual(evaluation["clean_controls"][0]["false_alerts"], 0)
        self.assertEqual(self.run_campaign(), 0)
        self.assertEqual(self.calls, [("small-policy_port_replace", False), ("small-policy_port_replace", True)])

    def test_interrupt_preserves_attempt_and_resumes_without_repeating_baseline(self):
        self.prepare()
        def interrupt(context, mutant, output, settings, fault=True):
            if not fault:
                return self.simulated(context, mutant, output, settings, fault)
            output.mkdir(parents=True)
            write_json(output / "runtime/lifecycle.json", {"stage": "stopped", "errors": []})
            write_json(output / "partial.json", {"retained": True})
            raise KeyboardInterrupt
        self.assertEqual(self.run_campaign(interrupt), 130)
        old = campaign.read(self.output / "summary.json")["cases"][0]["attempts"][0]
        self.assertEqual(self.run_campaign(), 0)
        summary = campaign.read(self.output / "summary.json")
        self.assertEqual(len(summary["cases"][0]["attempts"]), 2)
        self.assertTrue((self.output / old / "partial.json").is_file())
        self.assertEqual(sum(not fault for _, fault in self.calls), 1)

    def test_unsafe_cleanup_blocks_later_resume(self):
        self.prepare()
        def failed(context, mutant, output, settings, fault=True):
            if not fault:
                return self.simulated(context, mutant, output, settings, fault)
            output.mkdir(parents=True)
            write_json(output / "runtime/lifecycle.json", {"stage": "cleanup_failed"})
            raise RuntimeError("cleanup failed")
        self.assertEqual(self.run_campaign(failed), 2)
        with self.assertRaisesRegex(ValueError, "Cleanup is unconfirmed"):
            self.run_campaign()

    def test_intent_and_mutation_tampering_are_rejected(self):
        manifest = self.prepare()
        path = self.output / "baselines" / next(iter(manifest["contexts"])) / "scanner-intent.json"
        frozen = campaign.read(path)
        frozen["checks"][0]["expect"] = False
        write_json(path, frozen)
        with self.assertRaisesRegex(ValueError, "Frozen baseline changed"):
            self.run_campaign()
        self.assertFalse(self.calls)

    def test_duplicate_prepare_and_concurrent_run_are_rejected(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError, "new or empty"):
            self.prepare()
        with campaign.locked(self.output / ".test.lock"):
            with self.assertRaisesRegex(ValueError, "Another campaign"):
                with campaign.locked(self.output / ".test.lock"):
                    pass

    def test_pid_rebinding_preserves_intent_but_changed_expectations_do_not(self):
        manifest = self.prepare()
        key = next(iter(manifest["contexts"]))
        plan = campaign.read(self.output / "baselines" / key / "scanner-intent.json")
        bound = copy.deepcopy(plan)
        for endpoint in bound["endpoints"].values():
            endpoint["transport"]["pid"] = 42
        self.assertTrue(same_intent(plan, bound))
        bound["checks"][0]["expect"] = not bound["checks"][0]["expect"]
        self.assertFalse(same_intent(plan, bound))

    def test_campaign_rate_excludes_incomplete_detections_from_complete_denominator(self):
        from verifier.campaign import aggregate_classes
        rows = [{"rule": "DEFAULT_ACTION_FLIP", "category": "firewall", "outcome": "detected",
                 "observability": "observable", "evidence_complete": complete} for complete in (True, False)]
        row = aggregate_classes(rows, "small", ["DEFAULT_ACTION_FLIP"])[0]
        self.assertEqual(row["detected"], 2)
        self.assertEqual(row["observable_complete"], 1)
        self.assertEqual(row["detection_rate"], 1.0)

    def test_endpoint_labels_observe_named_host_and_wrong_port_faults(self):
        self.prepare()
        original = ConfigBundle.load(self.output / "baselines/small-policy_port_replace/bundle")
        self.assertTrue(connected(ForwardingModel(original), "laptop1", "192.168.2.10", 8000))
        engine = PermutationEngine(original)
        mutations = engine.generate(["ACCESS_VLAN_REASSIGN"]).mutations
        mutation = next(m for m in mutations if m.metadata["peer"] == "nas1")
        self.assertFalse(connected(ForwardingModel(engine.apply(mutation)), "laptop1", "192.168.2.10", 8000))

    def test_native_recipe_anchors_have_predicted_effects_and_unprobed_flood_does_not(self):
        args = campaign.parser().parse_args(["prepare", "-o", str(self.output)])
        settings = {k: getattr(args, k) for k in ("workers", "min_free_mib", "window_seconds", "settle_seconds",
                                                "max_concurrent_probes", "max_new_connections_per_second")}
        for recipe in BY_ID.values():
            with self.subTest(recipe=recipe.id):
                _, baseline, mutant, mutation, spec = make_fixture("small", recipe)
                directory = Path(self.temp.name) / recipe.id
                baseline.write(directory)
                plan = desired_plan(directory, spec, settings)
                from permutation_engine import Mutation
                result = label(baseline, mutant, Mutation.from_dict(mutation), plan, spec)
                self.assertFalse(result["errors"])
                self.assertEqual(result["observability"], "observable")
                self.assertTrue(result["expected_violations"])
                if recipe.id == "IGMP_NONMEMBER_FLOOD":
                    engine = PermutationEngine(baseline)
                    other = next(m for m in engine.generate([recipe.id]).mutations if m.metadata["host"] == spec["roles"]["client"]["name"])
                    expected = label(baseline, engine.apply(other), other, plan, spec)
                    self.assertEqual(expected["observability"], "unobservable")

    def test_unexpected_setup_exception_is_saved_and_never_leaves_running_status(self):
        self.prepare()
        def fail(context, mutant, output, settings, fault=True):
            if not fault:
                return self.simulated(context, mutant, output, settings, fault)
            output.mkdir(parents=True)
            write_json(output / "runtime/lifecycle.json", {"stage": "stopped", "errors": []})
            raise KeyError(None)
        self.assertEqual(self.run_campaign(fail), 2)
        summary = campaign.read(self.output / "summary.json")
        case = summary["cases"][0]
        self.assertEqual(case["status"], "error")
        self.assertEqual(case["error"], "KeyError: None")
        self.assertNotEqual(summary["status"], "running")
        self.assertIn("KeyError", campaign.read(self.output / case["attempts"][-1] / "error.json")["traceback"])

    def test_adopted_repair_retains_manifest_trials_and_implementation_provenance(self):
        self.prepare()
        self.assertEqual(self.run_campaign(), 0)
        original_manifest = (self.output / "manifest.json").read_bytes()
        summary = campaign.read(self.output / "summary.json")
        summary["implementation_hash"] = "previous-runtime-version"
        summary["cases"][0]["implementation_hash"] = "previous-runtime-version"
        original_verification = self.output / summary["cases"][0]["verification"]
        original_bytes = original_verification.read_bytes()
        write_json(self.output / "summary.json", summary)
        args = campaign.parser().parse_args(["adopt-code", "-o", str(self.output), "--reason", "repair runtime router lookup"])
        with redirect_stdout(io.StringIO()):
            campaign.adopt_code(args)
        repaired = campaign.read(self.output / "summary.json")
        campaign.check_inputs(self.output, campaign.read(self.output / "manifest.json"), repaired)
        self.assertEqual((self.output / "manifest.json").read_bytes(), original_manifest)
        self.assertEqual(original_verification.read_bytes(), original_bytes)
        self.assertEqual(repaired["cases"][0]["implementation_hash"], "previous-runtime-version")
        self.assertEqual(repaired["implementation_history"][-1]["completed_cases_retained"], 1)
        self.assertTrue((self.output / repaired["implementation_history"][-1]["snapshot"] / "source-hashes.json").is_file())

    def error_attempt(self, context, mutant, output, settings, fault=True):
        if not fault:
            return self.simulated(context, mutant, output, settings, fault)
        write_json(output / "runtime/lifecycle.json", {"stage": "stopped", "errors": []})
        raise RuntimeError("historical setup failure")

    def prepare_retest(self):
        args = campaign.parser().parse_args(["prepare-retest", "--source", str(self.output),
                                             "-o", str(Path(self.temp.name) / "retest")])
        with redirect_stdout(io.StringIO()):
            return campaign.prepare_retest(args)

    def test_error_retest_copies_exact_cases_preserves_source_and_runs_fresh_control(self):
        original = self.prepare("--rule", "POLICY_ACTION_FLIP", "--count", "2")
        first = True
        def fail_once(context, mutant, output, settings, fault=True):
            nonlocal first
            if fault and first:
                first = False
                return self.error_attempt(context, mutant, output, settings, fault)
            return self.simulated(context, mutant, output, settings, fault)
        self.assertEqual(self.run_campaign(fail_once), 2)
        source = self.output
        before = {path: path.read_bytes() for path in source.rglob("*") if path.is_file()}
        retest = self.prepare_retest()
        self.assertEqual(len(retest["selected"]), 1)
        self.assertEqual(retest["settings"], original["settings"])
        self.assertEqual(retest["selected"][0], original["selected"][0])
        self.assertEqual(retest["retest_source"]["manifest_hash"], digest(original))
        for name in ("mutants", "labels", "baselines"):
            for path in (Path(self.temp.name) / "retest" / name).rglob("*"):
                if path.is_file():
                    self.assertEqual(path.read_bytes(), (source / path.relative_to(Path(self.temp.name) / "retest")).read_bytes())
        self.output = Path(self.temp.name) / "retest"
        self.calls.clear()
        self.assertEqual(self.run_campaign(), 0)
        self.assertEqual(self.calls, [("small-policy_port_replace", False), ("small-policy_port_replace", True)])
        self.assertEqual({path: path.read_bytes() for path in before}, before)

    def test_error_retest_rejects_changed_frozen_evidence_and_unconfirmed_cleanup(self):
        manifest = self.prepare()
        self.assertEqual(self.run_campaign(self.error_attempt), 2)
        label_path = self.output / "labels" / (manifest["selected"][0]["case_id"] + ".json")
        original = label_path.read_bytes()
        expected = campaign.read(label_path)
        expected["observability"] = "unobservable"
        write_json(label_path, expected)
        with self.assertRaisesRegex(ValueError, "Frozen mutation or label changed"):
            self.prepare_retest()
        label_path.write_bytes(original)
        case = campaign.read(self.output / "summary.json")["cases"][0]
        write_json(self.output / case["attempts"][-1] / "runtime/lifecycle.json", {"stage": "cleanup_failed", "errors": ["busy"]})
        with self.assertRaisesRegex(ValueError, "cleanup is unconfirmed"):
            self.prepare_retest()
        self.assertFalse((Path(self.temp.name) / "retest").exists())

    def test_error_retest_rejects_sources_without_execution_errors(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError, "Source must contain execution errors"):
            self.prepare_retest()
        self.assertFalse((Path(self.temp.name) / "retest").exists())

    def test_firewall_disable_still_builds_wan_using_topology_router(self):
        import importlib.util
        from netfish import runtime
        from netfish.compat import ROOT
        spec = importlib.util.spec_from_file_location("campaign_policy_regression", ROOT / "examples/mutation-setup-test/network_policy.py")
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        _, baseline, _, _, _ = make_fixture("small", BY_ID["HAIRPIN_SOURCE_SCOPE_BYPASS"])
        engine = PermutationEngine(baseline)
        disabled = engine.apply(engine.generate(["FIREWALL_DISABLE"]).mutations[0])
        self.assertEqual(compiler.compile_policy(disabled.network, disabled.links, disabled.policy), (None, []))
        net = MagicMock()
        net.addHost.side_effect = lambda name, **kwargs: SimpleNamespace(name=name, pid=1)
        net.addSwitch.side_effect = lambda name, **kwargs: SimpleNamespace(name=name, pid=1)
        deps = SimpleNamespace(compile_policy=compiler.compile_policy, Mininet=MagicMock(return_value=net),
                               LinuxRouter=object(), OVSSwitch=object())
        with patch.object(runtime, "_load_dependencies", return_value=deps), patch.object(runtime, "BuildGuard"), \
             patch.object(runtime, "preflight"), patch.object(runtime, "configure_ports"), patch.object(runtime, "cleanup_lab"), \
             patch.object(runtime.Runtime, "command", return_value=""), patch.object(runtime.Runtime, "close_agents"):
            with runtime.lab_session(disabled, Path(self.temp.name) / "runtime", wan=True) as lab:
                self.assertEqual(lab.router, "router1")
                net.addLink.assert_any_call(lab.nodes["router1"], lab.nodes["v3wan"], intfName1="v3-wan0", intfName2="v3-wan1")

    def test_multicast_snapshot_accepts_absent_optional_key_but_rejects_missing_port(self):
        from netfish.scenarios import Scenario
        from netfish.runtime import SetupError
        _, _, _, _, spec = make_fixture("large", BY_ID["IGMP_NONMEMBER_FLOOD"])
        runtime = MagicMock()
        scenario = Scenario(runtime, Path(self.temp.name), spec)
        for settings in ({}, {"mcast-snooping-flood": "false"}, {"mcast-snooping-flood": "true"}):
            with self.subTest(settings=settings):
                def command(name, argv, *args, **kwargs):
                    if argv[0] == "ovs-vsctl":
                        self.assertEqual(argv[1:4], ["--format=json", "--columns=other_config", "list"])
                        return json.dumps({"headings": ["other_config"], "data": [[["map", list(settings.items())]]]})
                    return ""
                runtime.command.side_effect = command
                snapshot = scenario.snapshot()
                self.assertEqual(snapshot["port_flood_setting"], settings.get("mcast-snooping-flood", "false"))
                self.assertEqual(snapshot["port_other_config"], settings)
                self.assertEqual(snapshot["port_flood_setting_defaulted"], not settings)
        runtime.command.side_effect = lambda name, argv, *a, **k: json.dumps({"headings": ["other_config"], "data": []}) if argv[0] == "ovs-vsctl" else ""
        with self.assertRaisesRegex(SetupError, "Cannot inspect multicast port"):
            scenario.snapshot()


if __name__ == "__main__":
    unittest.main()
