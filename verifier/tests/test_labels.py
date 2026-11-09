"""Forwarding model, expected-effect labels, detection matching, and report diffs.

These tests use the repository configurations and the real permutation
engine. Scenario tests mutate copies of the small network by hand so that each
modeled failure mode is exercised independently of which instances the engine
happens to generate first. The retained live batch, when present, checks that
every label agrees with what the scanner actually observed.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from permutation_engine import ConfigBundle, Mutation, PermutationEngine
from verifier.detection import match_detection
from verifier.diff import diff_reports, format_text
from verifier.labels import (TCP_SCOPE_CATEGORIES, label_manifest, label_mutation, labels_document,
                             load_batch_inputs, plan_cells)
from verifier.policy import decide
from verifier.topology import ForwardingModel, Observer, PortMode, link_carries, port_mode
from verifier import __main__ as cli

ROOT = Path(__file__).resolve().parents[2]
SMALL = ROOT / "config" / "small network"
RETAINED = ROOT / "Reports" / "netfish-all-fast.e8WNUL"
_SPEC = importlib.util.spec_from_file_location("planning_v2", ROOT / "batch config" / "planning_v2.py")
planning_v2 = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(planning_v2)
VIOLATIONS = {"unexpected_reachability", "unexpected_unreachability"}


def small_bundle() -> ConfigBundle:
    return ConfigBundle.load(SMALL)


def small_plan() -> dict:
    return planning_v2.make_plan(SMALL)


def mutation_for(bundle: ConfigBundle, rule: str, operations: list[dict], category: str | None = None,
                 metadata: dict | None = None) -> Mutation:
    categories = {"ACCESS_VLAN_REASSIGN": "layer2", "TRUNK_VLAN_REMOVE": "layer2", "HOST_PREFIX_CHANGE": "layer3",
                  "HOST_GATEWAY_WRONG": "layer3", "ROUTER_PREFIX_CHANGE": "layer3", "POLICY_ACTION_FLIP": "firewall"}
    return Mutation(f"{rule.lower().replace('_', '-')}-test", rule, category or categories[rule], f"test {rule}",
                    bundle.baseline_hash(), operations, metadata or {})


def node_index(bundle: ConfigBundle, name: str) -> int:
    return next(i for i, node in enumerate(bundle.network["nodes"]) if node["name"] == name)


def link_index(bundle: ConfigBundle, host: str) -> int:
    return next(i for i, link in enumerate(bundle.links["links"]) if link["node1"] == host)


def cells_of(items: list[dict]) -> set[tuple[str, str, int]]:
    return {(item["source"], item["destination"], item["port"]) for item in items}


def report_from_label(label, verdicts: dict[tuple[str, str, int], str] | None = None, *, errors=None,
                      drop: set | None = None) -> dict:
    """Build a saved-report dict whose records follow the label unless overridden."""
    records, verdicts, drop = [], verdicts or {}, drop or set()
    for record in label.records:
        key = record.key()
        if key in drop:
            continue
        verdict = verdicts.get(key, record.predicted_verdict)
        outcome = "connected" if verdict in ("expected_reachability", "unexpected_reachability") else \
            "not_observed" if verdict == "inconclusive" else "timeout"
        records.append({"source": record.source, "source_vlan": record.source_vlan, "destination": record.destination,
                        "destination_vlan": record.destination_vlan, "protocol": "tcp", "port": record.port,
                        "expected": record.expected, "outcome": outcome,
                        "local_service_observed": verdict != "inconclusive", "verdict": verdict})
    inconclusive = sum(r["verdict"] == "inconclusive" for r in records)
    return {"records": records, "errors": list(errors or []),
            "metrics": {"total": len(records), "inconclusive": inconclusive,
                        "violations": sum(r["verdict"] in VIOLATIONS for r in records)}}


class PolicyAndPortTests(unittest.TestCase):
    def test_port_modes_and_link_tagging_forms(self):
        access, trunk, every = port_mode({"mode": "access", "vlan": 10}), port_mode({"mode": "trunk", "allowed_vlans": [10, 20]}), port_mode(None)
        self.assertTrue(access.carries(10, tagged=False) and not access.carries(10, tagged=True))
        self.assertTrue(trunk.carries(20, tagged=True) and not trunk.carries(20, tagged=False) and not trunk.carries(30, True))
        self.assertTrue(every.carries(4000, tagged=True) and not every.carries(10, tagged=False))
        self.assertTrue(link_carries(trunk, every, 10))
        self.assertFalse(link_carries(trunk, access, 10), "a trunk/access mismatch exchanges no VLAN")
        self.assertTrue(link_carries(access, PortMode("access", 10), 10))
        self.assertEqual(port_mode({"mode": "weird"}).kind, "none")

    def test_decide_prefers_host_rules_then_vlan_rules_then_default(self):
        policy = {"inter_vlan_default_action": "deny",
                  "policies": [{"source": "a", "destination": "b", "protocol": "tcp", "port": 80, "action": "deny"}],
                  "vlan_policies": [{"source_vlan": 10, "destination_vlan": 20, "protocol": "any", "action": "allow"}]}
        hosts = {"a": "10.0.1.5", "b": "10.0.2.5"}
        common = dict(in_vlan=10, out_vlan=20, port=80, hosts=hosts)
        self.assertEqual(decide(policy, source_ip="10.0.1.5", destination_ip="10.0.2.5", **common), "deny")
        self.assertEqual(decide(policy, source_ip="10.0.1.254", destination_ip="10.0.2.5", **common), "allow")
        self.assertEqual(decide(policy, source_ip="10.0.1.254", destination_ip="10.0.2.5", in_vlan=20, out_vlan=10, port=80), "deny")
        self.assertEqual(decide(policy, source_ip="x", destination_ip="y", in_vlan=10, out_vlan=10, port=1), "allow")
        self.assertEqual(decide({}, source_ip="x", destination_ip="y", in_vlan=10, out_vlan=20, port=1), "allow")
        udp_only = {"inter_vlan_default_action": "deny", "vlan_policies": [
            {"source_vlan": 10, "destination_vlan": 20, "protocol": "udp", "action": "allow"}]}
        self.assertEqual(decide(udp_only, source_ip="x", destination_ip="y", in_vlan=10, out_vlan=20, port=53), "deny")


class ForwardingModelTests(unittest.TestCase):
    def setUp(self):
        self.bundle, self.plan = small_bundle(), small_plan()
        self.model = ForwardingModel(self.bundle)
        self.observers = {s["vlan"]: Observer.from_plan(s, self.plan) for s in self.plan["sources"]}

    def test_baseline_predictions_agree_with_policy_for_every_cell(self):
        for source, target, port in plan_cells(self.plan):
            path = self.model.cross_vlan(self.observers[source["vlan"]], target["ip"], port)
            expected = decide(self.plan["policy"], source_ip="observer", destination_ip=target["ip"],
                              in_vlan=source["vlan"], out_vlan=target["vlan"], port=port)
            self.assertEqual(path.reachable, expected == "allow", (source["name"], target["ip"], port, path.reasons))
            self.assertTrue(self.model.local_control(self.observers[target["vlan"]], target["ip"]).reachable)

    def test_reasons_name_the_broken_element(self):
        mutated = self.bundle.clone()
        mutated.links["links"][8]["node2_switch_port"]["allowed_vlans"] = [20, 30]
        path = ForwardingModel(mutated).cross_vlan(self.observers[10], "192.168.2.10", 8000)
        self.assertFalse(path.reachable)
        self.assertTrue(any("does not carry tagged VLAN 10" in reason for reason in path.reasons), path.reasons)

    def test_route_uses_longest_prefix_and_flags_ties(self):
        self.assertEqual(self.model.route(self.observers[20].ip)[0].vlan, 20)
        self.assertEqual(self.model.route("10.9.9.9"), (None, False))
        mutated = self.bundle.clone()
        mutated.links["links"][8]["node1_vlan_interfaces"][0]["ip"] = "192.168.2.1/24"
        interface, ambiguous = ForwardingModel(mutated).route("192.168.2.10")
        self.assertTrue(ambiguous)

    def test_unconfigured_inter_switch_port_trunks_every_vlan(self):
        mutated = self.bundle.clone()
        mutated.network["nodes"].append({"name": "s2", "type": "switch"})
        camera = link_index(mutated, "camera1")
        mutated.links["links"][camera].update(node2="s2", node2_interface="s2-eth1")
        mutated.links["links"].append({"node1": "s1", "node2": "s2", "node1_interface": "s1-eth30", "node2_interface": "s2-eth30"})
        model = ForwardingModel(mutated)
        self.assertTrue(model.l2_connected(30, "s1", "s2"))
        self.assertTrue(model.cross_vlan(self.observers[10], "192.168.3.10", 8081).reachable)
        mutated.links["links"][-1]["node1_switch_port"] = {"mode": "trunk", "allowed_vlans": [10, 20]}
        mutated.links["links"][-1]["node2_switch_port"] = {"mode": "trunk", "allowed_vlans": [10, 20]}
        model = ForwardingModel(mutated)
        self.assertFalse(model.l2_connected(30, "s1", "s2"))
        self.assertFalse(model.cross_vlan(self.observers[10], "192.168.3.10", 8081).reachable)

    def test_plan_without_observer_placement_is_rejected(self):
        source = dict(self.plan["sources"][0])
        source.pop("switch")
        observer = Observer.from_plan(source, {})
        self.assertIsNone(observer.switch)
        self.assertFalse(self.model.cross_vlan(observer, "192.168.2.10", 8000).reachable)


class LabelScenarioTests(unittest.TestCase):
    def setUp(self):
        self.bundle, self.plan = small_bundle(), small_plan()

    def label(self, rule, operations, **kwargs):
        return label_mutation(self.bundle, self.plan, mutation_for(self.bundle, rule, operations, **kwargs))

    def test_vlan_rule_flip_is_observable_as_unexpected_unreachability(self):
        label = self.label("POLICY_ACTION_FLIP", [{"file": "policies.json", "op": "replace",
                                                   "path": "/vlan_policies/1/action", "expect": "allow", "value": "deny"}])
        self.assertEqual(label.observability, "observable")
        self.assertEqual(cells_of(label.expected_violations), {("scan10", "192.168.3.10", 8081)})
        self.assertEqual(label.expected_violations[0]["verdict"], "unexpected_unreachability")
        self.assertTrue(any("policy denies" in reason for reason in label.expected_violations[0]["reasons"]))

    def test_host_rule_flip_is_unobservable_from_dedicated_observers(self):
        label = self.label("POLICY_ACTION_FLIP", [{"file": "policies.json", "op": "replace",
                                                   "path": "/policies/1/action", "expect": "allow", "value": "deny"}])
        self.assertEqual(label.observability, "unobservable")
        self.assertFalse(any(record.changed for record in label.records))
        self.assertTrue(any("named-host" in item for item in label.limitations))

    def test_serviced_host_moved_to_another_vlan_loses_only_its_local_control(self):
        nas = link_index(self.bundle, "nas1")
        label = self.label("ACCESS_VLAN_REASSIGN", [{"file": "links.json", "op": "replace",
                                                     "path": f"/links/{nas}/node2_switch_port/vlan", "expect": 20, "value": 30}])
        self.assertEqual(label.observability, "control_loss_only")
        self.assertEqual(label.expected_violations, [])
        self.assertEqual(cells_of(label.expected_inconclusive),
                         {("scan10", "192.168.2.10", 8000), ("scan30", "192.168.2.10", 8000)})
        self.assertTrue(all(not record.predicted_local_control for record in label.records
                            if record.destination == "192.168.2.10"))

    def test_widened_host_prefix_breaks_replies_to_an_observer_it_now_treats_as_on_link(self):
        printer = node_index(self.bundle, "printer1")
        label = self.label("HOST_PREFIX_CHANGE", [{"file": "network.json", "op": "replace",
                                                   "path": f"/nodes/{printer}/ip", "expect": "192.168.2.11/24",
                                                   "value": "192.168.2.11/23"}])
        self.assertEqual(label.observability, "observable")
        self.assertEqual(cells_of(label.expected_violations), {("scan30", "192.168.2.11", 9100)})
        self.assertTrue(any("on-link" in reason for reason in label.expected_violations[0]["reasons"]))

    def test_router_prefix_that_excludes_the_observer_breaks_every_return_path(self):
        label = self.label("ROUTER_PREFIX_CHANGE", [{"file": "links.json", "op": "replace",
                                                     "path": "/links/8/node1_vlan_interfaces/0/ip",
                                                     "expect": "192.168.1.1/24", "value": "192.168.1.1/25"}])
        self.assertEqual(label.observability, "observable")
        self.assertEqual({cell["source"] for cell in label.expected_violations}, {"scan10"})
        self.assertEqual(len(label.expected_violations), 3)
        self.assertTrue(any("no route back" in reason for reason in label.expected_violations[0]["reasons"]))

    def test_wrong_gateway_on_a_serviced_host_is_observable_only_on_allowed_cells(self):
        nas = node_index(self.bundle, "nas1")
        label = self.label("HOST_GATEWAY_WRONG", [{"file": "network.json", "op": "replace",
                                                   "path": f"/nodes/{nas}/default_route", "expect": "via 192.168.2.1",
                                                   "value": "via 192.168.2.11"}])
        self.assertEqual(label.observability, "observable")
        self.assertEqual(cells_of(label.expected_violations), {("scan10", "192.168.2.10", 8000)})
        deny_cell = next(record for record in label.records if record.key() == ("scan30", "192.168.2.10", 8000))
        self.assertEqual(deny_cell.predicted_verdict, "consistent_with_deny")
        self.assertFalse(deny_cell.changed)

    def test_protocol_rules_are_unsupported_in_this_scope(self):
        label = self.label("MDNS_REFLECTOR_SCOPE_LEAK", [], category="mdns")
        self.assertEqual(label.observability, "unsupported")
        self.assertEqual(label.records, [])
        self.assertIn("v3", label.limitations[0])

    def test_hash_mismatch_and_failed_patch_are_errors_not_labels(self):
        mutation = mutation_for(self.bundle, "POLICY_ACTION_FLIP", [])
        mutation.baseline_hash = "0" * 64
        label = label_mutation(self.bundle, self.plan, mutation)
        self.assertEqual(label.observability, "error")
        bad = self.label("POLICY_ACTION_FLIP", [{"file": "policies.json", "op": "replace",
                                                 "path": "/vlan_policies/1/action", "expect": "deny", "value": "allow"}])
        self.assertEqual(bad.observability, "error")
        self.assertTrue(any("does not apply" in error for error in bad.errors))

    def test_baseline_model_disagreement_is_reported_instead_of_hidden(self):
        bundle = self.bundle.clone()
        bundle.network["nodes"].append({"name": "s2", "type": "switch"})
        camera = link_index(bundle, "camera1")
        bundle.links["links"][camera].update(node2="s2", node2_interface="s2-eth1")
        bundle.links["links"].append({"node1": "s1", "node2": "s2", "node1_interface": "s1-eth30", "node2_interface": "s2-eth30",
                                      "node1_switch_port": {"mode": "trunk", "allowed_vlans": [10]},
                                      "node2_switch_port": {"mode": "trunk", "allowed_vlans": [10]}})
        plan = copy.deepcopy(self.plan)
        plan["baseline_hash"] = bundle.baseline_hash()
        mutation = mutation_for(bundle, "POLICY_ACTION_FLIP", [{"file": "policies.json", "op": "replace",
                                                                 "path": "/vlan_policies/1/action", "expect": "allow", "value": "deny"}])
        label = label_mutation(bundle, plan, mutation)
        self.assertEqual(label.observability, "error")
        self.assertTrue(any("baseline model predicts" in error for error in label.errors))

    def test_labels_never_change_inputs_and_document_is_serializable(self):
        engine = PermutationEngine(self.bundle)
        before = (copy.deepcopy(self.bundle.network), copy.deepcopy(self.bundle.links), copy.deepcopy(self.bundle.policy))
        manifest = engine.generate(["DEFAULT_ACTION_FLIP", "TRUNK_TO_ACCESS"], max_per_rule=1)
        labels = label_manifest(self.bundle, self.plan, manifest.mutations)
        self.assertEqual(before, (self.bundle.network, self.bundle.links, self.bundle.policy))
        document = labels_document(labels, self.plan)
        payload = json.loads(json.dumps(document, allow_nan=False))
        self.assertEqual(payload["observability_counts"], {"observable": 2})
        self.assertEqual(payload["planned_cells"], 6)
        self.assertEqual(len(payload["labels"][0]["records"]), 6)
        self.assertTrue(all(label.category in TCP_SCOPE_CATEGORIES for label in labels))

    def test_every_generated_mutation_on_core_configs_labels_without_model_errors(self):
        for name in ("small network", "medium network", "large network"):
            engine = PermutationEngine.from_directory(ROOT / "config" / name)
            plan = planning_v2.make_plan(ROOT / "config" / name)
            labels = label_manifest(engine.baseline, plan, engine.generate(max_per_rule=2).mutations)
            with self.subTest(name=name):
                self.assertTrue(labels)
                self.assertEqual([label.errors for label in labels if label.errors], [])
                self.assertTrue(any(label.observability == "observable" for label in labels))
                self.assertTrue(any(label.observability == "unobservable" for label in labels))


@unittest.skipUnless(RETAINED.is_dir(), "retained live batch is not present")
class RetainedBatchAgreementTests(unittest.TestCase):
    def test_every_retained_live_case_matches_its_label(self):
        for configuration in ("small-network", "medium-network", "large-network", "super-large-network"):
            directory = RETAINED / configuration
            baseline, plan, manifest = load_batch_inputs(directory)
            summary = json.loads((directory / "summary.json").read_text())
            for case in summary["cases"]:
                if not case["rule"]:
                    continue
                with self.subTest(configuration=configuration, rule=case["rule"]):
                    label = label_mutation(baseline, plan, manifest.find(case["case_id"]))
                    report = json.loads((directory / "cases" / case["case_id"] / "verification" / "report.json").read_text())
                    observed = {(r["source"], r["destination"], r["port"], r["verdict"])
                                for r in report["records"] if r["verdict"] in VIOLATIONS}
                    expected = {(c["source"], c["destination"], c["port"], c["verdict"]) for c in label.expected_violations}
                    self.assertEqual(label.errors, [])
                    self.assertEqual(expected, observed)
                    self.assertEqual(label.observability, "observable" if case["status"] == "detected" else "unobservable")
                    detection = match_detection(label, report)
                    self.assertEqual(detection.outcome, "detected" if observed else "no_effect_confirmed")


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.bundle, self.plan = small_bundle(), small_plan()
        self.label = label_mutation(self.bundle, self.plan, mutation_for(self.bundle, "TRUNK_VLAN_REMOVE", [
            {"file": "links.json", "op": "replace", "path": "/links/8/node2_switch_port/allowed_vlans",
             "expect": [10, 20, 30], "value": [20, 30]}]))
        self.expected = sorted(cells_of(self.label.expected_violations))
        self.assertEqual(len(self.expected), 3)

    def test_exact_match_is_detected_and_counts_are_complete(self):
        result = match_detection(self.label, report_from_label(self.label))
        self.assertEqual(result.outcome, "detected")
        self.assertEqual((result.expected_violations, result.matched, result.missed, result.inconclusive, result.unexpected), (3, 3, 0, 0, 0))
        self.assertTrue(result.evidence_complete)
        self.assertEqual(json.loads(json.dumps(result.to_dict()))["rule"], "TRUNK_VLAN_REMOVE")

    def test_partial_missed_and_inconclusive_cells_are_separated(self):
        first, second, third = self.expected
        report = report_from_label(self.label, {first: "expected_reachability", second: "inconclusive"})
        result = match_detection(self.label, report)
        self.assertEqual(result.outcome, "partially_detected")
        self.assertEqual((result.matched, result.missed, result.inconclusive), (1, 1, 1))
        self.assertFalse(result.evidence_complete)
        all_pass = report_from_label(self.label, {cell: "expected_reachability" for cell in self.expected})
        self.assertEqual(match_detection(self.label, all_pass).outcome, "missed")
        all_inconclusive = report_from_label(self.label, {cell: "inconclusive" for cell in self.expected})
        self.assertEqual(match_detection(self.label, all_inconclusive).outcome, "inconclusive")
        dropped = report_from_label(self.label, drop=set(self.expected))
        self.assertEqual(match_detection(self.label, dropped).outcome, "inconclusive")

    def test_unrelated_violation_never_counts_as_detection(self):
        report = report_from_label(self.label, {("scan20", "192.168.3.10", 8081): "unexpected_reachability"})
        result = match_detection(self.label, report)
        self.assertEqual(result.outcome, "detected_with_unexpected")
        self.assertEqual(result.unexpected, 1)
        unobservable = label_mutation(self.bundle, self.plan, mutation_for(self.bundle, "POLICY_ACTION_FLIP", [
            {"file": "policies.json", "op": "replace", "path": "/policies/1/action", "expect": "allow", "value": "deny"}]))
        clean = match_detection(unobservable, report_from_label(unobservable))
        self.assertEqual(clean.outcome, "no_effect_confirmed")
        noisy = match_detection(unobservable, report_from_label(unobservable, {("scan20", "192.168.3.10", 8081): "unexpected_reachability"}))
        self.assertEqual(noisy.outcome, "unexpected_findings")
        incomplete = match_detection(unobservable, report_from_label(unobservable, errors=["worker lost"]))
        self.assertEqual(incomplete.outcome, "inconclusive")

    def test_control_loss_labels_are_confirmed_by_inconclusive_cells(self):
        nas = link_index(self.bundle, "nas1")
        label = label_mutation(self.bundle, self.plan, mutation_for(self.bundle, "ACCESS_VLAN_REASSIGN", [
            {"file": "links.json", "op": "replace", "path": f"/links/{nas}/node2_switch_port/vlan", "expect": 20, "value": 30}]))
        self.assertEqual(match_detection(label, report_from_label(label)).outcome, "control_loss_confirmed")
        healthy = {cell: "expected_reachability" for cell in cells_of(label.expected_inconclusive)}
        self.assertEqual(match_detection(label, report_from_label(label, healthy)).outcome, "control_loss_not_observed")

    def test_missing_report_unsupported_and_error_labels(self):
        self.assertEqual(match_detection(self.label, None).outcome, "evidence_missing")
        unsupported = label_mutation(self.bundle, self.plan, mutation_for(self.bundle, "UPNP_THIRD_PARTY_MAPPING", [], category="upnp"))
        self.assertEqual(match_detection(unsupported, report_from_label(self.label)).outcome, "unsupported")
        broken = mutation_for(self.bundle, "POLICY_ACTION_FLIP", [])
        broken.baseline_hash = "f" * 64
        self.assertEqual(match_detection(label_mutation(self.bundle, self.plan, broken), None).outcome, "label_error")


class DiffTests(unittest.TestCase):
    def test_changed_added_removed_and_transitions(self):
        row = {"source": "scan10", "destination": "192.168.2.10", "port": 8000, "expected": "allow",
               "outcome": "connected", "local_service_observed": True, "verdict": "expected_reachability"}
        other = dict(row, destination="192.168.2.11", port=9100)
        before = {"baseline_hash": "a", "records": [row, other], "errors": []}
        after = {"baseline_hash": "a", "mutation_id": "m", "records": [
            dict(row, outcome="timeout", verdict="unexpected_unreachability"),
            dict(row, destination="192.168.3.10", port=8081)], "errors": ["x"]}
        diff = diff_reports(before, after)
        self.assertEqual(diff["cells"], {"before": 2, "after": 2, "changed": 1, "added": 1, "removed": 1})
        self.assertEqual(diff["verdict_transitions"], {"expected_reachability -> unexpected_unreachability": 1})
        self.assertTrue(diff["same_baseline"])
        self.assertIn("=> timeout/unexpected_unreachability", format_text(diff))
        self.assertIn("WARNING", format_text(diff_reports(before, dict(after, baseline_hash="b"))))
        self.assertEqual(diff_reports(before, before)["cells"]["changed"], 0)

    def test_cli_exit_codes_and_overwrite_protection(self):
        row = {"source": "s", "destination": "1.1.1.1", "port": 1, "expected": "allow",
               "outcome": "connected", "local_service_observed": True, "verdict": "expected_reachability"}
        with tempfile.TemporaryDirectory() as tmp:
            before, after = Path(tmp) / "before.json", Path(tmp) / "after.json"
            before.write_text(json.dumps({"records": [row]}))
            after.write_text(json.dumps({"records": [dict(row, verdict="unexpected_reachability", expected="deny")]}))
            output = Path(tmp) / "diff.json"
            with open(Path(tmp) / "log", "w") as log:
                import contextlib
                with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
                    self.assertEqual(cli.main(["diff", str(before), str(after), "-o", str(output)]), 1)
                    self.assertEqual(cli.main(["diff", str(before), str(before)]), 0)
                    self.assertEqual(cli.main(["diff", str(before), str(after), "-o", str(output)]), 2)
                    self.assertEqual(cli.main(["nope"]), 2)
                    self.assertEqual(cli.main(["--help"]), 0)
                    self.assertEqual(cli.main([]), 2)
            self.assertEqual(json.loads(output.read_text())["cells"]["changed"], 1)


if __name__ == "__main__":
    unittest.main()
