"""Campaign aggregation over v2 batches, v2 suite roots, and v3 fixture suites.

A synthetic v2 batch is produced by the real batch runner with a simulated
scanner that only models firewall policy, so layer-2 mutations become genuine
misses for the evaluator to report. The retained live evidence, when present,
is evaluated as a whole.
"""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import csv
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from verifier import campaign
from verifier import __main__ as cli

ROOT = Path(__file__).resolve().parents[2]
SMALL = ROOT / "config" / "small network"
RETAINED = ROOT / "Reports" / "netfish-all-fast.e8WNUL"
RETAINED_V3 = ROOT / "Reports" / "v3-scanner-standard-001"
_SPEC = importlib.util.spec_from_file_location("batch_v2_for_campaign", ROOT / "batch config" / "run_batch.py")
batch = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(batch)


def policy_only_scan(argv):
    """Simulated evidence that follows the mutated firewall policy but ignores topology."""
    runtime, intent = Path(argv[1]), Path(argv[argv.index("--intent") + 1])
    output = Path(argv[argv.index("-o") + 1])
    plan = batch.make_plan(intent)
    policy = batch.ConfigBundle.load(runtime).policy
    inventory, segmentation = [], []
    for source in plan["sources"]:
        local, remote = [], []
        for target in plan["targets"]:
            for port in target["tcp_ports"]:
                same = target["vlan"] == source["vlan"]
                allowed = same or batch.expected_action(policy, source["vlan"], target["vlan"], port) == "allow"
                row = {"source": source["name"], "source_vlan": source["vlan"], "destination": target["ip"],
                       "destination_vlan": target["vlan"], "protocol": "tcp", "port": port,
                       "outcome": "connected" if allowed else "timeout"}
                (local if same else remote).append(row)
        inventory.append({"mode": "inventory", "source": copy.deepcopy(source), "observations": local, "errors": []})
        segmentation.append({"mode": "segmentation", "source": copy.deepcopy(source), "observations": remote, "errors": []})
    for name, value in (("plan", plan), ("inventory", inventory), ("segmentation", segmentation)):
        batch.write_json(output / f"{name}.json", value)
    return 0


def synthetic_batch(output: Path) -> dict:
    args = batch.parser().parse_args(["batch", str(SMALL), "-o", str(output), "--max-live-hosts", "1000",
                                      "--rule", "DEFAULT_ACTION_FLIP", "--rule", "TRUNK_VLAN_REMOVE",
                                      "--rule", "POLICY_ACTION_FLIP", "--max-per-rule", "1"])
    with patch.object(batch.os, "geteuid", return_value=0), redirect_stdout(io.StringIO()):
        code = batch.run_suite(args, scan_function=policy_only_scan)
    assert code == 0, code
    return json.loads((output / "summary.json").read_text())


class SyntheticBatchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name) / "batch"
        self.summary = synthetic_batch(self.output)

    def by_rule(self, report):
        return {case["rule"]: case for case in report["cases"] if case["rule"]}

    def test_detected_missed_and_no_effect_are_distinguished(self):
        report = campaign.evaluate(self.output)
        self.assertEqual(report["kind"], "v2_batch")
        self.assertEqual(report["configuration"], "small network")
        cases = self.by_rule(report)
        self.assertEqual(cases["DEFAULT_ACTION_FLIP"]["outcome"], "detected")
        self.assertEqual(cases["TRUNK_VLAN_REMOVE"]["outcome"], "missed")
        self.assertEqual(cases["TRUNK_VLAN_REMOVE"]["batch_status"], "no_mismatch_observed")
        self.assertEqual(cases["POLICY_ACTION_FLIP"]["outcome"], "no_effect_confirmed")
        classes = {row["rule"]: row for row in report["classes"]}
        self.assertEqual((classes["TRUNK_VLAN_REMOVE"]["observable"], classes["TRUNK_VLAN_REMOVE"]["missed"],
                          classes["TRUNK_VLAN_REMOVE"]["detection_rate"]), (1, 1, 0.0))
        self.assertEqual(classes["DEFAULT_ACTION_FLIP"]["detection_rate"], 1.0)
        self.assertIsNone(classes["POLICY_ACTION_FLIP"]["detection_rate"])
        self.assertEqual(classes["POLICY_ACTION_FLIP"]["unobservable"], 1)
        self.assertEqual(classes["FIREWALL_DISABLE"]["attempted"], 0)
        self.assertIn("FIREWALL_DISABLE", report["rules_not_generated"])
        control = report["clean_controls"][0]
        self.assertEqual((control["runs"], control["clean_runs"], control["false_alerts"], control["evaluated_probes"]), (1, 1, 0, 6))
        self.assertEqual(control["probe_false_alert_rate"], 0.0)

    def test_missing_report_is_evidence_missing_and_cli_signals_it(self):
        case = next(c for c in self.summary["cases"] if c["rule"] == "DEFAULT_ACTION_FLIP")
        (self.output / "cases" / case["case_id"] / "verification" / "report.json").unlink()
        report = campaign.evaluate(self.output)
        self.assertEqual(self.by_rule(report)["DEFAULT_ACTION_FLIP"]["outcome"], "evidence_missing")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["campaign", str(self.output)]), 2)

    def test_written_files_and_overwrite_protection(self):
        destination = Path(self.temporary.name) / "evaluation"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["campaign", str(self.output), "-o", str(destination)]), 0)
        names = {path.name for path in destination.iterdir()}
        self.assertEqual(names, {"campaign.json", "campaign.md", "cases.csv", "classes.csv", "clean_controls.csv"})
        with (destination / "cases.csv").open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 4)
        self.assertEqual({row["outcome"] for row in rows}, {"clean", "detected", "missed", "no_effect_confirmed"})
        markdown = (destination / "campaign.md").read_text()
        self.assertIn("| TRUNK_VLAN_REMOVE | 1 | 1 | 1 | 0 | 0 | 1 |", markdown)
        self.assertIn("## Clean controls", markdown)
        payload = json.loads((destination / "campaign.json").read_text())
        self.assertEqual(payload["format_version"], 1)
        with self.assertRaisesRegex(ValueError, "new or empty"):
            campaign.write_campaign(payload, destination)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["label", str(self.output), "-o", str(destination / "labels.json")]), 0)
            self.assertEqual(cli.main(["label", str(self.output), "-o", str(destination / "labels.json")]), 2)
        labels = json.loads((destination / "labels.json").read_text())
        self.assertEqual(labels["observability_counts"], {"observable": 2, "unobservable": 1})

    def test_unknown_layout_is_rejected(self):
        folder = Path(self.temporary.name) / "odd"
        folder.mkdir()
        (folder / "summary.json").write_text(json.dumps({"format_version": 9}))
        with self.assertRaisesRegex(ValueError, "Unrecognized"):
            campaign.evaluate(folder)


class SyntheticV3SuiteTests(unittest.TestCase):
    def write_case(self, root, config, fault, phases):
        case_dir = root / config / fault
        case_dir.mkdir(parents=True)
        (case_dir / "expected_fault.json").write_text(json.dumps({"class": fault}))
        entries = []
        for phase, observations in phases.items():
            entry = {"phase": phase, "passed": True}
            if observations is not None:
                path = case_dir / phase / "scanner" / "results.json"
                path.parent.mkdir(parents=True)
                status = "completed" if observations != "incomplete" else "interrupted"
                rows = [] if observations == "incomplete" else observations
                path.write_text(json.dumps({"status": status, "observations": rows}))
                entry["scanner"] = {"results": "/vm/path/that/does/not/exist/results.json"}
            entries.append(entry)
        return {"config": config, "fault": fault, "family": "test", "directory": "/vm/" + fault,
                "status": "passed", "started_at": "2026-11-01T18:00:00+00:00",
                "completed_at": "2026-11-01T18:00:10+00:00", "phases": entries}

    def test_fault_phase_tagging_and_clean_control_accounting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ok = lambda ident: {"id": ident, "status": "pass", "classes": []}
            tagged = {"id": "leak", "status": "violation", "classes": ["MDNS_REFLECTOR_SCOPE_LEAK"]}
            untagged = {"id": "other", "status": "violation", "classes": []}
            inconclusive = {"id": "unsure", "status": "inconclusive", "classes": ["IGMP_NONMEMBER_FLOOD"]}
            cases = [
                self.write_case(root, "small", "MDNS_REFLECTOR_SCOPE_LEAK",
                                {"baseline": [ok("h")], "fault": [ok("h"), tagged], "restored": [ok("h")]}),
                self.write_case(root, "small", "UPNP_THIRD_PARTY_MAPPING",
                                {"baseline": [ok("h"), untagged], "fault": [ok("h")], "restored": [ok("h")]}),
                self.write_case(root, "small", "IGMP_NONMEMBER_FLOOD",
                                {"baseline": [ok("h")], "fault": [inconclusive], "restored": [ok("h")]}),
                self.write_case(root, "small", "HAIRPIN_WRONG_BACKEND",
                                {"baseline": [ok("h")], "fault": [ok("h"), untagged], "restored": "incomplete"}),
                self.write_case(root, "medium", "POLICY_ORDER_SWAP", {"baseline": None, "fault": None, "restored": None}),
            ]
            (root / "summary.json").write_text(json.dumps({"format_version": 3, "kind": "fixed_protocol_fixture_tests",
                                                            "status": "completed", "cases": cases}))
            report = campaign.evaluate(root)
            outcomes = {case["rule"]: case["outcome"] for case in report["cases"]}
            self.assertEqual(outcomes, {"MDNS_REFLECTOR_SCOPE_LEAK": "detected", "UPNP_THIRD_PARTY_MAPPING": "missed",
                                        "IGMP_NONMEMBER_FLOOD": "inconclusive", "HAIRPIN_WRONG_BACKEND": "unexpected_findings",
                                        "POLICY_ORDER_SWAP": "fixture_only"})
            control = next(row for row in report["clean_controls"] if row["configuration"] == "small")
            self.assertEqual((control["runs"], control["clean_runs"], control["runs_with_false_alerts"],
                              control["incomplete_runs"], control["false_alerts"]), (8, 6, 1, 1, 1))
            self.assertEqual(report["cases"][0]["elapsed_seconds"], 10.0)
            classes = {(row["configuration"], row["rule"]): row for row in report["classes"]}
            self.assertEqual(classes[("small", "MDNS_REFLECTOR_SCOPE_LEAK")]["detection_rate"], 1.0)
            self.assertEqual(classes[("small", "HAIRPIN_WRONG_BACKEND")]["unexpected_findings"], 1)
            with tempfile.TemporaryDirectory() as out:
                campaign.write_campaign(report, Path(out) / "eval")
                markdown = (Path(out) / "eval" / "campaign.md").read_text()
                self.assertIn("v3_suite", markdown)


@unittest.skipUnless(RETAINED.is_dir(), "retained live batch is not present")
class RetainedSuiteTests(unittest.TestCase):
    def test_retained_four_configuration_suite(self):
        report = campaign.evaluate(RETAINED)
        self.assertEqual(report["kind"], "v2_suite")
        self.assertEqual(report["problems"], [])
        outcomes = {}
        for case in report["cases"]:
            if case["rule"]:
                outcomes[case["outcome"]] = outcomes.get(case["outcome"], 0) + 1
        self.assertEqual(outcomes, {"detected": 32, "no_effect_confirmed": 43})
        self.assertEqual(len(report["clean_controls"]), 4)
        self.assertTrue(all(row["false_alerts"] == 0 and row["clean_runs"] == 1 for row in report["clean_controls"]))
        rows = {row["rule"]: row for row in report["classes_all"]}
        self.assertEqual(len(rows), 22)
        self.assertEqual(rows["POLICY_PORT_REPLACE"]["attempted"], 0)
        self.assertEqual((rows["TRUNK_TO_ACCESS"]["detected"], rows["TRUNK_TO_ACCESS"]["detection_rate"]), (4, 1.0))
        self.assertEqual((rows["HOST_GATEWAY_WRONG"]["unobservable"], rows["HOST_GATEWAY_WRONG"]["detection_rate"]), (4, None))
        self.assertEqual(sum(row["missed"] + row["partially_detected"] + row["unexpected_findings"]
                             for row in report["classes_all"]), 0)


@unittest.skipUnless(RETAINED_V3.is_dir(), "retained v3 scanner suite is not present")
class RetainedV3SuiteTests(unittest.TestCase):
    def test_retained_v3_scanner_suite(self):
        report = campaign.evaluate(RETAINED_V3)
        self.assertEqual(report["kind"], "v3_suite")
        self.assertEqual({case["outcome"] for case in report["cases"]}, {"detected"})
        self.assertEqual(len(report["cases"]), 30)
        self.assertEqual(sum(row["runs"] for row in report["clean_controls"]), 60)
        self.assertEqual(sum(row["false_alerts"] for row in report["clean_controls"]), 0)
        self.assertEqual(len([row for row in report["classes_all"] if row["attempted"]]), 10)


if __name__ == "__main__":
    unittest.main()
