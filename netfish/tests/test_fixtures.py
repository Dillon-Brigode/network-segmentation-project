"""All 30 fixed cases, engine-generated faults, realistic templates, and CLI boundaries."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from permutation_engine import ConfigBundle, validate_bundle
from permutation_engine.mutation import Mutation
from permutation_engine.model import PROTOCOL_SERVICES_KEY
from netfish.catalog import (ADMIN_PORT, APP_PORT, BASE_CONFIGS, BY_ID, EXTERNAL_PORT, MCAST_GROUP, RECIPES,
                       UPNP_HTTP_PORT, select_configs)
from netfish.cli import execute_case, main
from netfish.compat import ROOT
from netfish.fixtures import make_fixture, prepare_case
from netfish.templates import (avahi_config, avahi_service, igmpproxy_config, mdns_reflector_settings,
                          miniupnp_config, nat_reflection_rules, snooping_flood_settings)
from netfish import namespace_daemon
from netfish.runtime import Runtime
from netfish.scenarios import Scenario


def render(recipe_id, bundle, roles):
    """What the scenario installs for one bundle, in a comparable form."""
    if recipe_id.startswith("MDNS_"):
        return mdns_reflector_settings(bundle)
    if recipe_id.startswith("UPNP_"):
        return miniupnp_config(bundle, [role["gateway"] for role in roles.values()], "/owned/leases")
    if recipe_id == "IGMP_NONMEMBER_FLOOD":
        return snooping_flood_settings(bundle, [roles["nonmember"]["name"]])
    if recipe_id == "IGMP_INTERVLAN_FORWARD_LEAK":
        return igmpproxy_phyints(igmpproxy_config(bundle))
    return nat_reflection_rules(bundle)


def igmpproxy_phyints(text):
    """interface -> (mode, whitelist); line order and ratelimit options are not compared."""
    result, current = {}, None
    for line in text.splitlines():
        words = line.split()
        if words[0] == "phyint":
            current = words[1]
            result[current] = (words[2], [])
        else:
            result[current][1].append(words[1])
    return result


def legacy_render(recipe_id, spec, fault):
    """The pre-Phase-5 hardcoded templates, keyed on recipe ID and the fault flag."""
    roles = spec["roles"]
    client, server, restricted = roles["client"], roles["server"], roles["restricted"]
    if recipe_id.startswith("MDNS_"):
        interfaces = [client["router_interface"], server["router_interface"]]
        if recipe_id == "MDNS_REFLECTOR_SCOPE_LEAK" and fault:
            interfaces.append(restricted["router_interface"])
        filtered = recipe_id == "MDNS_SERVICE_FILTER_LEAK" and not fault
        return interfaces, (["_ipp._tcp.local"] if filtered else None)
    if recipe_id.startswith("UPNP_"):
        third_party = recipe_id == "UPNP_THIRD_PARTY_MAPPING"
        allowed = [client["subnet"]]
        if fault and not third_party:
            # The engine inserts the copied allow ahead of its template (first match wins).
            allowed.insert(0, restricted["subnet"])
        text = ("ext_ifname=v3-wan0\nenable_upnp=yes\n"
                f"http_port={UPNP_HTTP_PORT}\nsecure_mode={'no' if fault and third_party else 'yes'}\n"
                "lease_file=/owned/leases\nnotify_interval=30\nclean_ruleset_interval=0\n"
                "upnp_forward_chain=NFV3_UPNP_F\nupnp_nat_chain=NFV3_UPNP_N\n"
                "upnp_nat_postrouting_chain=NFV3_UPNP_P\n"
                "uuid=78d870a8-39a7-4f38-b130-333333333333\n")
        text += "".join(f"listening_ip={address}\n" for address in sorted({role["gateway"] for role in roles.values()}))
        text += "".join(f"allow 48080-48081 {subnet} {APP_PORT}\n" for subnet in allowed)
        return text + "deny 0-65535 0.0.0.0/0 0-65535\n"
    if recipe_id == "IGMP_NONMEMBER_FLOOD":
        nonmember = roles["nonmember"]
        return [(nonmember["switch"], nonmember["switch_port"], fault)]
    if recipe_id == "IGMP_INTERVLAN_FORWARD_LEAK":
        result = {interface: ("disabled", []) for interface in spec["router_interfaces"]}
        result[server["router_interface"]] = ("upstream", [])
        for role in ("client", "restricted"):
            if role == "client" or fault:
                result[roles[role]["router_interface"]] = ("downstream", [f"{MCAST_GROUP}/32"])
        return result
    destination = "alternate" if fault and recipe_id == "HAIRPIN_WRONG_BACKEND" else "server"
    sources = [client["subnet"]]
    if fault and recipe_id == "HAIRPIN_SOURCE_SCOPE_BYPASS":
        sources.append(restricted["subnet"])
    return [["-s", subnet, "-p", "tcp", "--dport", str(EXTERNAL_PORT), "-j", "DNAT",
             "--to-destination", f"{roles[destination]['ip']}:{APP_PORT}"] for subnet in sources]


class FixtureTests(unittest.TestCase):
    def test_all_thirty_cases_preserve_base_topology_and_original_files(self):
        before = {path: path.read_bytes() for config in BASE_CONFIGS.values()
                  for path in (ROOT / "networks" / config).glob("*.json")}
        hashes = set()
        for config in BASE_CONFIGS:
            for recipe in RECIPES:
                with self.subTest(config=config, fault=recipe.id):
                    original, baseline, mutant, mutation, spec = make_fixture(config, recipe)
                    validate_bundle(baseline)
                    self.assertEqual(original.links, baseline.links)
                    self.assertEqual([(node["name"], node["ip"] if "ip" in node else None)
                                      for node in original.network["nodes"]],
                                     [(node["name"], node["ip"] if "ip" in node else None)
                                      for node in baseline.network["nodes"]])
                    self.assertNotEqual(spec["roles"]["client"]["vlan"], spec["roles"]["server"]["vlan"])
                    self.assertNotEqual(spec["roles"]["restricted"]["vlan"], spec["roles"]["server"]["vlan"])
                    for role in ("peer", "nonmember"):
                        self.assertEqual(spec["roles"][role]["vlan"], spec["roles"]["client"]["vlan"])
                    self.assertTrue(recipe.native)
                    validate_bundle(mutant)
                    self.assertEqual(mutation["rule"], recipe.id)
                    reapplied = Mutation.from_dict(mutation).apply(baseline)
                    self.assertEqual(reapplied.baseline_hash(), mutant.baseline_hash())
                    self.assertEqual(original.links, mutant.links)
                    if recipe.id == "POLICY_PORT_REPLACE":
                        self.assertEqual(baseline.policy["policies"][0]["port"], APP_PORT)
                        self.assertEqual(mutant.policy["policies"][0]["port"], ADMIN_PORT)
                    elif recipe.id == "POLICY_ORDER_SWAP":
                        self.assertEqual(mutant.policy["policies"][:2], list(reversed(baseline.policy["policies"][:2])))
                    else:
                        self.assertNotIn(PROTOCOL_SERVICES_KEY, original.network)
                        self.assertEqual(original.policy, baseline.policy)
                        self.assertEqual(baseline.policy, mutant.policy)
                        # Exactly the family's section, and the mutation touches only it.
                        self.assertEqual(len(baseline.network[PROTOCOL_SERVICES_KEY]), 1)
                        self.assertTrue(all(op["path"].startswith("/protocol_services/")
                                            for op in mutation["operations"]))
                        strip = lambda bundle: {key: value for key, value in bundle.network.items()
                                                if key != PROTOCOL_SERVICES_KEY}
                        self.assertEqual(strip(baseline), strip(mutant))
                    hashes.add(spec["experiment_hash"])
        self.assertEqual(len(hashes), 30)
        self.assertTrue(all(path.read_bytes() == data for path, data in before.items()))

    def test_engine_mutants_describe_the_fault_each_scenario_renders(self):
        """Phase 4 bridge: the engine's mutant section equals the scenario's fault stage."""
        for config in BASE_CONFIGS:
            for recipe in RECIPES:
                if recipe.family == "firewall":
                    continue
                with self.subTest(config=config, fault=recipe.id):
                    _, baseline, mutant, _, spec = make_fixture(config, recipe)
                    roles = spec["roles"]
                    client, server, restricted = (roles[key] for key in ("client", "server", "restricted"))
                    before = baseline.network[PROTOCOL_SERVICES_KEY]
                    after = mutant.network[PROTOCOL_SERVICES_KEY]
                    if recipe.id == "MDNS_REFLECTOR_SCOPE_LEAK":
                        self.assertEqual(before["mdns_reflector"], {"router": "router1",
                                         "vlans": [client["vlan"], server["vlan"]]})
                        self.assertEqual(after["mdns_reflector"]["vlans"],
                                         [client["vlan"], server["vlan"], restricted["vlan"]])
                    elif recipe.id == "MDNS_SERVICE_FILTER_LEAK":
                        self.assertEqual(before["mdns_reflector"]["reflect_filters"], ["_ipp._tcp.local"])
                        self.assertNotIn("reflect_filters", after["mdns_reflector"])
                        self.assertEqual(before["mdns_reflector"]["vlans"], after["mdns_reflector"]["vlans"])
                    elif recipe.id == "UPNP_UNTRUSTED_CLIENT_MAPPING":
                        allowed = lambda section: {line["vlan"] for line in section["upnp"]["permissions"]
                                                   if line["action"] == "allow"}
                        self.assertEqual(allowed(before), {client["vlan"]})
                        self.assertEqual(allowed(after), {client["vlan"], restricted["vlan"]})
                        self.assertTrue(after["upnp"]["secure_mode"])
                        self.assertEqual(after["upnp"]["permissions"][-1]["action"], "deny")
                    elif recipe.id == "UPNP_THIRD_PARTY_MAPPING":
                        self.assertEqual((before["upnp"]["secure_mode"], after["upnp"]["secure_mode"]), (True, False))
                        self.assertEqual(before["upnp"]["permissions"], after["upnp"]["permissions"])
                    elif recipe.id == "IGMP_NONMEMBER_FLOOD":
                        self.assertEqual(before["igmp_snooping"]["switches"], [roles["nonmember"]["switch"]])
                        self.assertEqual(before["igmp_snooping"]["flood_hosts"], [])
                        self.assertEqual(after["igmp_snooping"]["flood_hosts"], [roles["nonmember"]["name"]])
                    elif recipe.id == "IGMP_INTERVLAN_FORWARD_LEAK":
                        self.assertEqual(before["igmp_proxy"]["upstream_vlan"], server["vlan"])
                        self.assertEqual([entry["vlan"] for entry in after["igmp_proxy"]["downstream"]],
                                         [client["vlan"], restricted["vlan"]])
                        self.assertTrue(all(entry["whitelist"] == ["239.252.3.1/32"]
                                            for entry in after["igmp_proxy"]["downstream"]))
                    elif recipe.id == "HAIRPIN_SOURCE_SCOPE_BYPASS":
                        self.assertEqual(before["nat_reflection"][0]["source_vlans"], [client["vlan"]])
                        self.assertEqual(after["nat_reflection"][0]["source_vlans"], [client["vlan"], restricted["vlan"]])
                        self.assertEqual(after["nat_reflection"][0]["backend"], server["name"])
                    else:
                        reflection = after["nat_reflection"][0]
                        self.assertEqual(before["nat_reflection"][0]["backend"], server["name"])
                        self.assertEqual(reflection["backend"], roles["alternate"]["name"])
                        self.assertEqual((reflection["external_port"], reflection["backend_port"]),
                                         (EXTERNAL_PORT, APP_PORT))
                        self.assertEqual(reflection["source_vlans"], [client["vlan"]])

    def test_daemon_templates_render_each_stage_from_its_bundle(self):
        """Section-driven rendering reproduces the former recipe/fault-flag templates."""
        for config in BASE_CONFIGS:
            for recipe in RECIPES:
                if recipe.family == "firewall":
                    continue
                _, baseline, mutant, _, spec = make_fixture(config, recipe)
                for fault, bundle in ((False, baseline), (True, mutant)):
                    with self.subTest(config=config, fault_id=recipe.id, active=fault):
                        self.assertEqual(render(recipe.id, bundle, spec["roles"]),
                                         legacy_render(recipe.id, spec, fault))
        self.assertIn("reflect-filters=_ipp._tcp.local", avahi_config("trial", ["eth0"], True, ["_ipp._tcp.local"]))
        self.assertNotIn("reflect-filters", avahi_config("trial", ["eth0"], True))
        self.assertIn("trial-private", avahi_service("trial-private", "_ssh._tcp", ADMIN_PORT, "trial"))

    def test_renderers_refuse_a_bundle_without_the_section(self):
        _, baseline, _, _, _ = make_fixture("small", BY_ID["POLICY_ORDER_SWAP"])
        for renderer in (mdns_reflector_settings, igmpproxy_config, nat_reflection_rules,
                         lambda bundle: miniupnp_config(bundle, [], "/owned/leases"),
                         lambda bundle: snooping_flood_settings(bundle, [])):
            with self.assertRaisesRegex(ValueError, "no protocol_services"):
                renderer(baseline)

    def test_upnp_permission_order_keeps_the_inserted_allow_ahead_of_the_deny(self):
        _, baseline, mutant, _, spec = make_fixture("small", BY_ID["UPNP_UNTRUSTED_CLIENT_MAPPING"])
        roles = spec["roles"]
        lines = [line for line in miniupnp_config(mutant, [], "/owned/leases").splitlines()
                 if line.startswith(("allow ", "deny "))]
        self.assertEqual(lines, [f"allow 48080-48081 {roles['restricted']['subnet']} {APP_PORT}",
                                 f"allow 48080-48081 {roles['client']['subnet']} {APP_PORT}",
                                 "deny 0-65535 0.0.0.0/0 0-65535"])

    def test_compiled_port_mutation_still_changes_access_above_a_broad_vlan_allow(self):
        spec = importlib.util.spec_from_file_location("v3_test_policy_compiler",
            ROOT / "examples/mutation-setup-test/network_policy.py")
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        for base in BASE_CONFIGS:
            _, baseline, mutant, _, fixture = make_fixture(base, BY_ID["POLICY_PORT_REPLACE"])
            source, destination = fixture["roles"]["client"], fixture["roles"]["server"]
            for phase, bundle, expected in (
                    ("baseline", baseline, ("ACCEPT", "DROP", "ACCEPT")),
                    ("fault", mutant, ("DROP", "ACCEPT", "ACCEPT")),
                    ("restored", baseline, ("ACCEPT", "DROP", "ACCEPT"))):
                with self.subTest(config=base, phase=phase):
                    bundle = bundle.clone()
                    # Stress every topology with the permissive VLAN decision
                    # that exposed the real medium fixture bug. It must remain
                    # effective for traffic outside the two controlled ports.
                    bundle.policy["vlan_policies"].insert(0, {"source_vlan": source["vlan"],
                        "destination_vlan": destination["vlan"], "protocol": "any", "action": "allow"})
                    _, commands = compiler.compile_policy(bundle.network, bundle.links, bundle.policy)
                    rules = [command[4:] for command in commands if command[2:4] == ["-A", "NETFISH_VLAN"]]
                    def decision(port):
                        packet = {"-s": source["ip"], "-d": destination["ip"], "-i": source["router_interface"],
                                  "-o": destination["router_interface"], "-p": "tcp", "--dport": str(port)}
                        for rule in rules:
                            fields = dict(zip(rule[::2], rule[1::2]))
                            if "--ctstate" in fields and "NEW" not in fields["--ctstate"].split(","):
                                continue
                            if all(packet[key] == value for key, value in fields.items() if key in packet):
                                return fields["-j"]
                    actual = tuple(decision(port) for port in (APP_PORT, ADMIN_PORT, APP_PORT + 10))
                    self.assertEqual(actual, expected)

    def test_super_large_is_excluded(self):
        for value in ("super large", "super-large", "all"):
            with self.assertRaises(ValueError):
                select_configs(value)

    def test_daemon_wrapper_refuses_to_mount_in_the_parent_mount_namespace(self):
        with patch("netfish.namespace_daemon.sys.argv", ["wrapper", "/owned/run", "/owned/services", "avahi-daemon"]), \
                patch("netfish.namespace_daemon.Path.is_dir", return_value=True), \
                patch("netfish.namespace_daemon.os.readlink", return_value="mnt:[same]"), \
                patch("netfish.namespace_daemon.subprocess.run") as command:
            with self.assertRaisesRegex(RuntimeError, "private mount namespace"):
                namespace_daemon.main()
            command.assert_not_called()

    @unittest.skipUnless(shutil.which("miniupnpd"), "MiniUPnPd parser is not installed")
    def test_upnp_templates_parse_in_the_installed_daemon_before_startup(self):
        # Deliberately omit the mandatory external interface: the real parser
        # validates every option, then exits before sockets or firewall setup.
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "parse-only.conf"
            for base in BASE_CONFIGS:
                for fault_id in ("UPNP_UNTRUSTED_CLIENT_MAPPING", "UPNP_THIRD_PARTY_MAPPING"):
                    _, baseline, mutant, _, spec = make_fixture(base, BY_ID[fault_id])
                    listening = [role["gateway"] for role in spec["roles"].values()]
                    for fault, bundle in ((False, baseline), (True, mutant)):
                        with self.subTest(config=base, fault_id=fault_id, active=fault):
                            text = miniupnp_config(bundle, listening, Path(temporary) / "leases")
                            config.write_text(text.replace("ext_ifname=v3-wan0\n", ""))
                            result = subprocess.run([shutil.which("miniupnpd"), "-4", "-d", "-f", str(config),
                                "-P", str(Path(temporary) / "pid")], capture_output=True, text=True, timeout=3)
                            output = result.stdout + result.stderr
                            self.assertIn("Option -i missing and ext_ifname is not set", output)
                            self.assertNotIn("invalid option in file", output)
                            self.assertNotIn("Error reading configuration", output)

    def test_hairpin_leaf_rules_match_tcp_port_and_restore_source_and_backend(self):
        for base in BASE_CONFIGS:
            for fault_id in ("HAIRPIN_SOURCE_SCOPE_BYPASS", "HAIRPIN_WRONG_BACKEND"):
                with tempfile.TemporaryDirectory() as temporary:
                    folder, spec = prepare_case(temporary, base, BY_ID[fault_id])
                    roles = spec["roles"]
                    runtime = Mock(router="router1")
                    scenario = Scenario(runtime, folder, spec, settle=0)
                    for phase in ("baseline", "fault", "restored"):
                        with self.subTest(base=base, fault_id=fault_id, phase=phase):
                            runtime.command.reset_mock()
                            scenario.configure(phase)
                            commands = [call.args[1] for call in runtime.command.call_args_list]
                            leaves = [argv for argv in commands if "--to-destination" in argv]
                            expected_sources = [roles["client"]["subnet"]]
                            if phase == "fault" and fault_id == "HAIRPIN_SOURCE_SCOPE_BYPASS":
                                expected_sources.append(roles["restricted"]["subnet"])
                            self.assertEqual([argv[argv.index("-s") + 1] for argv in leaves], expected_sources)
                            destination = "alternate" if phase == "fault" and fault_id == "HAIRPIN_WRONG_BACKEND" else "server"
                            for argv in leaves:
                                self.assertEqual(argv[argv.index("-p") + 1], "tcp")
                                self.assertEqual(argv[argv.index("--dport") + 1], str(EXTERNAL_PORT))
                                self.assertEqual(argv[argv.index("--to-destination") + 1], f"{roles[destination]['ip']}:{APP_PORT}")

    def test_snooping_flood_is_set_by_the_mutant_and_cleared_on_restore(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder, spec = prepare_case(temporary, "small", BY_ID["IGMP_NONMEMBER_FLOOD"])
            nonmember = spec["roles"]["nonmember"]
            runtime = Mock(router="router1")
            scenario = Scenario(runtime, folder, spec, settle=0)
            for phase, flood in (("baseline", "false"), ("fault", "true"), ("restored", "false")):
                with self.subTest(phase=phase):
                    runtime.command.reset_mock()
                    scenario.configure(phase)
                    self.assertEqual([call.args for call in runtime.command.call_args_list],
                                     [(nonmember["switch"], ["ovs-vsctl", "set", "Port", nonmember["switch_port"],
                                       f"other_config:mcast-snooping-flood={flood}"])])

    def test_upnp_uses_legacy_tables_for_commands_and_evidence_only_in_its_case(self):
        for backend in ("iptables", "iptables-legacy"):
            with tempfile.TemporaryDirectory() as temporary:
                process = Mock(returncode=0)
                process.communicate.return_value = ("", "")
                process.poll.return_value = 0
                node = Mock()
                node.popen.return_value = process
                runtime = Runtime({"router": node}, Mock(), temporary, [], [], firewall_backend=backend)
                original = ["iptables", "-w", "-t", "nat", "-S"]
                runtime.command("router", original)
                self.assertEqual(node.popen.call_args.args[0][0], backend)
                runtime.command("router", ["iptables-save"])
                self.assertEqual(node.popen.call_args.args[0][0], backend + "-save")
                self.assertEqual(original[0], "iptables")


class CliTests(unittest.TestCase):
    def invoke(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return main(list(map(str, args)))

    def test_plan_prepares_thirty_cases_without_runtime_or_root(self):
        with tempfile.TemporaryDirectory() as temporary, patch("netfish.cli.lab_session") as lab:
            output = Path(temporary) / "plan"
            self.assertEqual(self.invoke("plan", "standard", "-o", output), 0)
            lab.assert_not_called()
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["counts"], {"prepared": 30})
            self.assertEqual(len(list(output.glob("*/*/experiment.json"))), 30)
            self.assertEqual(len(list(output.glob("*/*/native_mutation.json"))), 30)
            original = (output / "small/POLICY_PORT_REPLACE/fixture/policies.json").read_bytes()
            self.assertEqual(self.invoke("plan", "standard", "-o", output), 2)
            self.assertEqual((output / "small/POLICY_PORT_REPLACE/fixture/policies.json").read_bytes(), original)

    def test_blocked_dependencies_are_not_reported_as_passed(self):
        report = {"ready": False, "recipes": {recipe.id: {"ready": False, "reasons": ["not available"]} for recipe in RECIPES}}
        with tempfile.TemporaryDirectory() as temporary, patch("netfish.cli.doctor", return_value=report), \
                patch("netfish.cli.lab_session") as lab:
            output = Path(temporary) / "run"
            self.assertEqual(self.invoke("run", "standard", "-o", output), 2)
            lab.assert_not_called()
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["counts"], {"blocked": 30})
            self.assertEqual(summary["status"], "incomplete")

    def test_invalid_fault_and_config_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "run"
            self.assertEqual(self.invoke("plan", "small", "--fault", "made-up", "-o", output), 2)
            self.assertFalse(output.exists())
            with self.assertRaises(SystemExit):
                self.invoke("plan", "super-large", "-o", output)

    def test_fault_checks_and_restoration_are_both_required_for_pass(self):
        for failed_phase in ("baseline", "fault", "restored", None):
            with self.subTest(failed_phase=failed_phase), tempfile.TemporaryDirectory() as temporary:
                folder, spec = prepare_case(temporary, "small", BY_ID["HAIRPIN_WRONG_BACKEND"])
                case = {"directory": str(folder), "family": "nat"}
                args = SimpleNamespace(min_free_mib=1, max_concurrent_probes=5,
                                       max_new_connections_per_second=100, window_seconds=1, settle_seconds=0)
                @contextmanager
                def fake_lab(*a, **kw):
                    yield object()
                with patch("netfish.cli.lab_session", fake_lab), patch("netfish.cli.Scenario") as scenario:
                    scenario.return_value.phase.side_effect = lambda phase: {"phase": phase, "passed": phase != failed_phase}
                    execute_case(case, args)
                self.assertEqual(case["status"], "passed" if failed_phase is None else "baseline_failed" if failed_phase == "baseline" else "failed")
                self.assertEqual(len(case["phases"]), 1 if failed_phase == "baseline" else 3)

    def test_cleanup_failure_overrides_successful_fixture_assertions(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder, spec = prepare_case(temporary, "small", BY_ID["HAIRPIN_WRONG_BACKEND"])
            case = {"directory": str(folder), "family": "nat"}
            args = SimpleNamespace(min_free_mib=1, max_concurrent_probes=5,
                                   max_new_connections_per_second=100, window_seconds=1, settle_seconds=0)
            @contextmanager
            def fake_lab(*a, **kw):
                yield object()
                raise RuntimeError("cleanup failed")
            with patch("netfish.cli.lab_session", fake_lab), patch("netfish.cli.Scenario") as scenario:
                scenario.return_value.phase.return_value = {"passed": True}
                execute_case(case, args)
            self.assertEqual(case["status"], "error")
            self.assertIn("cleanup failed", case["error"])
