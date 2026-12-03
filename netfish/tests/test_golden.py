"""Golden comparison of section-driven rendering with saved live-run evidence.

``Reports/v3-scanner-standard-001`` is a 30/30-passed live run made by the
pre-``protocol_services`` harness, which rendered each fault from recipe IDs
and a fault flag. These tests rebuild every case with the current fixtures and
engine mutants and check that each stage installs what that run installed.

Known, intended differences are normalized explicitly:
  * per-trial values (avahi host-name nonce, absolute MiniUPnPd lease path);
  * igmpproxy ``disabled`` lines are compared per interface, not by line order;
  * the engine inserts a copied UPnP allow ahead of its template, so allow lines
    are compared as a set that must all precede the unchanged deny lines. The
    allowed subnets do not overlap, so first-match results are identical.
"""
import importlib.util
import json
import unittest

from permutation_engine import ConfigBundle
from permutation_engine.model import PROTOCOL_SERVICES_KEY
from netfish.catalog import BASE_CONFIGS, RECIPES
from netfish.compat import ROOT
from netfish.fixtures import make_fixture
from netfish.templates import (avahi_config, igmpproxy_config, mdns_reflector_settings, miniupnp_config,
                          nat_reflection_rules, snooping_flood_settings)

EVIDENCE = ROOT / "Reports" / "v3-scanner-standard-001"
STAGES = ("baseline", "fault", "restored")


def load_compiler():
    spec = importlib.util.spec_from_file_location("v3_golden_policy_compiler",
                                                  ROOT / "examples/mutation-setup-test/network_policy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stage_commands(commands, is_reset, is_leaf):
    """Split a run's command log into the three configure() stages.

    Each stage begins with a reset command (a chain flush or, for OVS, the
    first port setting); the leaf commands that follow belong to that stage.
    """
    stages = []
    for argv in commands:
        if is_reset(argv):
            stages.append([])
        if stages and is_leaf(argv):
            stages[-1].append(argv)
    return stages


def igmpproxy_phyints(text):
    result, current = {}, None
    for line in text.splitlines():
        words = line.split()
        if words[0] == "phyint":
            current = words[1]
            result[current] = (words[2], [])
        else:
            result[current][1].append(words[1])
    return result


def upnp_normal_form(text):
    """(other lines, allow set, deny lines, every allow precedes every deny)."""
    lines = [line for line in text.splitlines() if not line.startswith("lease_file=")]
    allows = [index for index, line in enumerate(lines) if line.startswith("allow ")]
    denies = [index for index, line in enumerate(lines) if line.startswith("deny ")]
    return ([line for line in lines if not line.startswith(("allow ", "deny "))],
            sorted(lines[index] for index in allows), [lines[index] for index in denies],
            max(allows, default=-1) < min(denies, default=len(lines)))


def without_host_name(text):
    return "\n".join(line for line in text.splitlines() if not line.startswith("host-name="))


@unittest.skipUnless(EVIDENCE.is_dir(), "Saved live-run evidence is not present")
class GoldenEvidenceTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.compiler = load_compiler()
        cls.cases = {}
        for config in BASE_CONFIGS:
            for recipe in RECIPES:
                folder = EVIDENCE / config / recipe.id
                _, baseline, mutant, _, spec = make_fixture(config, recipe)
                cls.cases[config, recipe.id] = (folder, recipe, baseline, mutant, spec)

    def bundles(self, baseline, mutant):
        return dict(zip(STAGES, (baseline, mutant, baseline)))

    def commands(self, folder):
        return [entry["argv"] for entry in json.loads((folder / "runtime/commands.json").read_text())]

    def test_every_case_passed_and_has_the_same_roles_and_topology(self):
        for (config, recipe_id), (folder, recipe, baseline, _, spec) in self.cases.items():
            with self.subTest(config=config, fault=recipe_id):
                result = json.loads((folder / "result.json").read_text())
                self.assertEqual(result["status"], "passed")
                saved = json.loads((folder / "experiment.json").read_text())
                self.assertEqual(saved["roles"], spec["roles"])
                self.assertEqual(saved["original_hash"], spec["original_hash"])
                self.assertEqual(saved["router_interfaces"], spec["router_interfaces"])
                old = ConfigBundle.load(folder / "fixture")
                self.assertEqual(old.links, baseline.links)
                self.assertEqual(old.policy, baseline.policy)
                if recipe.family == "firewall":
                    # Firewall fixtures did not change; only the hash of the code did.
                    self.assertEqual(old.baseline_hash(), baseline.baseline_hash())
                else:
                    self.assertNotIn(PROTOCOL_SERVICES_KEY, old.network)
                    self.assertFalse((folder / "mutant").exists())

    def test_firewall_stages_install_the_saved_rules(self):
        for (config, recipe_id), (folder, recipe, baseline, mutant, _) in self.cases.items():
            if recipe.family != "firewall":
                continue
            saved = stage_commands(self.commands(folder), lambda argv: argv[2:4] == ["-F", "NETFISH_VLAN"],
                                   lambda argv: argv[2:4] == ["-A", "NETFISH_VLAN"])
            self.assertEqual(len(saved), 3)
            for stage, bundle in self.bundles(baseline, mutant).items():
                with self.subTest(config=config, fault=recipe_id, stage=stage):
                    _, commands = self.compiler.compile_policy(bundle.network, bundle.links, bundle.policy)
                    rendered = [command for command in commands if command[2:4] == ["-A", "NETFISH_VLAN"]]
                    self.assertEqual(rendered, saved[STAGES.index(stage)])

    def test_mdns_reflector_configs_match_the_saved_files(self):
        for (config, recipe_id), (folder, recipe, baseline, mutant, _) in self.cases.items():
            if recipe.family != "mdns":
                continue
            for stage, bundle in self.bundles(baseline, mutant).items():
                with self.subTest(config=config, fault=recipe_id, stage=stage):
                    interfaces, filters = mdns_reflector_settings(bundle)
                    rendered = avahi_config("trial", interfaces, True, filters)
                    saved = (folder / stage / "router-avahi.conf").read_text()
                    self.assertEqual(without_host_name(rendered), without_host_name(saved))

    def test_upnp_configs_match_the_saved_files(self):
        for (config, recipe_id), (folder, recipe, baseline, mutant, spec) in self.cases.items():
            if recipe.family != "upnp":
                continue
            listening = [role["gateway"] for role in spec["roles"].values()]
            for stage, bundle in self.bundles(baseline, mutant).items():
                with self.subTest(config=config, fault=recipe_id, stage=stage):
                    rendered = miniupnp_config(bundle, listening, "/owned/leases")
                    saved = (folder / stage / "miniupnpd.conf").read_text()
                    self.assertEqual(upnp_normal_form(rendered), upnp_normal_form(saved))
                    self.assertTrue(upnp_normal_form(rendered)[3])
                    if not (recipe_id == "UPNP_UNTRUSTED_CLIENT_MAPPING" and stage == "fault"):
                        # Outside the one reordered fault, the text is identical but for the lease path.
                        strip = lambda text: [line for line in text.splitlines() if not line.startswith("lease_file=")]
                        self.assertEqual(strip(rendered), strip(saved))

    def test_igmp_proxy_configs_match_the_saved_files(self):
        for (config, recipe_id), (folder, recipe, baseline, mutant, _) in self.cases.items():
            if recipe_id != "IGMP_INTERVLAN_FORWARD_LEAK":
                continue
            for stage, bundle in self.bundles(baseline, mutant).items():
                with self.subTest(config=config, stage=stage):
                    saved = (folder / stage / "igmpproxy.conf").read_text()
                    self.assertEqual(igmpproxy_phyints(igmpproxy_config(bundle)), igmpproxy_phyints(saved))

    def test_snooping_flood_commands_match_the_saved_log(self):
        for (config, recipe_id), (folder, recipe, baseline, mutant, _) in self.cases.items():
            if recipe_id != "IGMP_NONMEMBER_FLOOD":
                continue
            saved = [argv for argv in self.commands(folder) if argv[:3] == ["ovs-vsctl", "set", "Port"]]
            hosts = sorted(set(baseline.network[PROTOCOL_SERVICES_KEY]["igmp_snooping"]["flood_hosts"]) |
                           set(mutant.network[PROTOCOL_SERVICES_KEY]["igmp_snooping"]["flood_hosts"]))
            rendered = [["ovs-vsctl", "set", "Port", port, f"other_config:mcast-snooping-flood={str(flood).lower()}"]
                        for bundle in self.bundles(baseline, mutant).values()
                        for _, port, flood in snooping_flood_settings(bundle, hosts)]
            with self.subTest(config=config):
                self.assertEqual(rendered, saved)

    def test_nat_reflection_rules_match_the_saved_log(self):
        for (config, recipe_id), (folder, recipe, baseline, mutant, _) in self.cases.items():
            if recipe.family != "nat":
                continue
            saved = stage_commands(self.commands(folder),
                                   lambda argv: argv[2:6] == ["-t", "nat", "-F", "NFV3_N"],
                                   lambda argv: argv[2:6] == ["-t", "nat", "-A", "NFV3_N"])
            self.assertEqual(len(saved), 3)
            for stage, bundle in self.bundles(baseline, mutant).items():
                with self.subTest(config=config, fault=recipe_id, stage=stage):
                    self.assertEqual(nat_reflection_rules(bundle),
                                     [argv[6:] for argv in saved[STAGES.index(stage)]])


if __name__ == "__main__":
    unittest.main()
