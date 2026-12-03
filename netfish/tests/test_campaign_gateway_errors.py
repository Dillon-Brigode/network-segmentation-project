"""Reproduce and retest the 12 gateway setup errors without requiring root.

Real fixture generation and scenario setup run against a runtime that rejects
nonlocal helper binds, as the kernel and MiniUPnPd did in the saved campaign.
This verifies setup and frozen intent, not live network forwarding.
"""
import copy
from ipaddress import IPv4Interface
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from permutation_engine import PermutationEngine, SemanticModel
from verifier.v3_campaign import label
from netfish.campaign_runtime import CampaignScenario, desired_plan
from netfish.catalog import BY_ID
from netfish.fixtures import digest, make_fixture
from netfish.runtime import SetupError
from netfish.scenarios import Scenario


CASES = json.loads((Path(__file__).parent / "fixtures/campaign_gateway_errors.json").read_text())["cases"]
SETTINGS = {"workers": 4, "min_free_mib": 2048, "window_seconds": 3, "settle_seconds": 1,
            "max_concurrent_probes": 500, "max_new_connections_per_second": 100}


class GatewayErrorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)

    def scenario(self, case, fault=True):
        _, baseline, _, _, spec = make_fixture(case["config"], BY_ID[case["recipe"]])
        engine = PermutationEngine(baseline)
        mutation = next(m for m in engine.generate(["ROUTER_GATEWAY_CHANGE"]).mutations
                        if m.metadata == case["metadata"])
        mutant = engine.apply(mutation)
        self.assertEqual(mutant.baseline_hash(), case["case_id"])
        baseline.write(self.folder / "fixture")
        mutant.write(self.folder / "mutant")
        plan = desired_plan(self.folder / "fixture", spec, SETTINGS)
        expected = label(baseline, mutant, mutation, plan, spec)
        self.assertEqual(digest(expected), case["label_hash"])

        installed = mutant if fault else baseline
        addresses = {str(IPv4Interface(ref.ip).ip) for ref in SemanticModel.build(installed).router_vlans}
        runtime = MagicMock(router=case["metadata"]["router"])
        runtime.nodes = {node["name"]: SimpleNamespace(name=node["name"]) for node in installed.network["nodes"]}

        def require_local(address):
            if address not in addresses:
                raise SetupError(f"Cannot assign requested address: {address}")

        def call(job):
            if job.get("kind") == "querier":
                require_local(job["source"])
            return {}

        runtime.agent.return_value.call.side_effect = call

        def start(name, argv, log):
            text = Path(argv[argv.index("-f") + 1]).read_text()
            for line in text.splitlines():
                if line.startswith("listening_ip="):
                    require_local(line.split("=", 1)[1])
            return SimpleNamespace(pid=42, poll=lambda: None)

        runtime.start.side_effect = start
        scenario = CampaignScenario(runtime, self.folder, spec)
        scenario.stage, scenario.nonce = "fault" if fault else "baseline", "regression"
        return scenario, baseline, mutant, spec, plan

    def retest(self, case):
        scenario, baseline, mutant, spec, plan = self.scenario(case)
        original_spec, original_mutant = copy.deepcopy(spec), mutant.baseline_hash()
        # Exercise the old binding behavior first: every recorded failure must
        # reproduce, so a permissive fake cannot accidentally validate the fix.
        with patch.object(CampaignScenario, "helper_gateway", Scenario.helper_gateway):
            with self.assertRaisesRegex(SetupError, "Cannot assign requested address"):
                if case["recipe"] == "IGMP_NONMEMBER_FLOOD":
                    scenario.prepare()
                else:
                    scenario.configure("fault")
        scenario.prepare()
        scenario.configure("fault")
        if case["recipe"] == "IGMP_NONMEMBER_FLOOD":
            calls = scenario.runtime.agent.return_value.call.call_args_list
            queriers = [call.args[0] for call in calls if call.args[0].get("kind") == "querier"]
            self.assertEqual(queriers[-1]["source"], case["metadata"]["to_address"])
        else:
            text = (self.folder / "fault/miniupnpd.conf").read_text()
            self.assertIn("listening_ip=" + case["metadata"]["to_address"] + "\n", text)
            self.assertNotIn("listening_ip=" + case["metadata"]["from_address"] + "\n", text)
            self.assertEqual(len(scenario.phase_processes), 1)
        self.assertEqual(spec, original_spec)
        self.assertEqual(plan, desired_plan(self.folder / "fixture", spec, SETTINGS))
        self.assertEqual(mutant.baseline_hash(), original_mutant)
        self.assertNotEqual(baseline.baseline_hash(), original_mutant)

    def test_fresh_clean_baselines_keep_original_bindings(self):
        contexts = {(case["config"], case["recipe"]): case for case in CASES}
        for case in contexts.values():
            with self.subTest(config=case["config"], recipe=case["recipe"]):
                scenario, _, _, spec, _ = self.scenario(case, fault=False)
                for role in spec["roles"]:
                    self.assertEqual(scenario.helper_gateway(role), spec["roles"][role]["gateway"])
                scenario.prepare()
                scenario.configure("baseline")

    def test_missing_installed_interface_is_an_explicit_setup_error(self):
        scenario, _, _, _, _ = self.scenario(CASES[0])
        scenario.roles = copy.deepcopy(scenario.roles)
        scenario.roles["client"]["router_interface"] = "missing.10"
        with self.assertRaisesRegex(SetupError, "No installed router address"):
            scenario.helper_gateway("client")


def gateway_test(case):
    def test(self):
        self.retest(case)
    return test


# Separate test names make each of the 12 historical cases visible in CI output.
for case in CASES:
    setattr(GatewayErrorTests, f"test_{case['config']}_{case['recipe'].lower()}_vlan_{case['metadata']['vlan']}",
            gateway_test(case))


if __name__ == "__main__":
    unittest.main()
