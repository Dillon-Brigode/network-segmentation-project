"""All 30 fixed cases, native-engine reuse, realistic templates, and CLI boundaries."""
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
from v3.catalog import ADMIN_PORT, APP_PORT, BASE_CONFIGS, BY_ID, EXTERNAL_PORT, RECIPES, select_configs
from v3.cli import execute_case, main
from v3.compat import ROOT
from v3.fixtures import make_fixture, prepare_case
from v3.templates import avahi_config, avahi_service, igmpproxy_config, miniupnp_config
from v3 import namespace_daemon
from v3.runtime import Runtime
from v3.scenarios import Scenario


class FixtureTests(unittest.TestCase):
    def test_all_thirty_cases_preserve_base_topology_and_original_files(self):
        before = {path: path.read_bytes() for config in BASE_CONFIGS.values()
                  for path in (ROOT / "config" / config).glob("*.json")}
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
                    if recipe.native:
                        validate_bundle(mutant)
                        reapplied = Mutation.from_dict(mutation).apply(baseline)
                        self.assertEqual(reapplied.baseline_hash(), mutant.baseline_hash())
                        if recipe.id == "POLICY_PORT_REPLACE":
                            self.assertEqual(baseline.policy["policies"][0]["port"], APP_PORT)
                            self.assertEqual(mutant.policy["policies"][0]["port"], ADMIN_PORT)
                        else:
                            self.assertEqual(mutant.policy["policies"][:2], list(reversed(baseline.policy["policies"][:2])))
                    else:
                        self.assertEqual(original.baseline_hash(), baseline.baseline_hash())
                        self.assertIsNone(mutant)
                    hashes.add(spec["experiment_hash"])
        self.assertEqual(len(hashes), 30)
        self.assertTrue(all(path.read_bytes() == data for path, data in before.items()))

    def test_daemon_templates_change_distinct_runtime_mechanisms(self):
        _, _, _, _, spec = make_fixture("small", BY_ID["UPNP_UNTRUSTED_CLIENT_MAPPING"])
        roles = spec["roles"]
        for name in ("UPNP_UNTRUSTED_CLIENT_MAPPING", "UPNP_THIRD_PARTY_MAPPING"):
            baseline = miniupnp_config(roles, name, False, "/owned/leases")
            mutant = miniupnp_config(roles, name, True, "/owned/leases")
            if name == "UPNP_UNTRUSTED_CLIENT_MAPPING":
                self.assertIn("secure_mode=yes", mutant)
                self.assertNotIn(f"allow 48080-48081 {roles['restricted']['subnet']}", baseline)
                self.assertIn(f"allow 48080-48081 {roles['restricted']['subnet']}", mutant)
            else:
                self.assertEqual(baseline.replace("secure_mode=yes", "secure_mode=no"), mutant)
        self.assertIn("reflect-filters=_ipp._tcp.local", avahi_config("trial", ["eth0"], True, ["_ipp._tcp.local"]))
        self.assertNotIn("reflect-filters", avahi_config("trial", ["eth0"], True))
        self.assertIn("trial-private", avahi_service("trial-private", "_ssh._tcp", ADMIN_PORT, "trial"))
        self.assertIn(f"{roles['restricted']['router_interface']} disabled", igmpproxy_config(roles, False))
        self.assertIn(f"{roles['restricted']['router_interface']} downstream", igmpproxy_config(roles, True))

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
        with patch("v3.namespace_daemon.sys.argv", ["wrapper", "/owned/run", "/owned/services", "avahi-daemon"]), \
                patch("v3.namespace_daemon.Path.is_dir", return_value=True), \
                patch("v3.namespace_daemon.os.readlink", return_value="mnt:[same]"), \
                patch("v3.namespace_daemon.subprocess.run") as command:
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
                    _, _, _, _, spec = make_fixture(base, BY_ID[fault_id])
                    for fault in (False, True):
                        with self.subTest(config=base, fault_id=fault_id, active=fault):
                            text = miniupnp_config(spec["roles"], fault_id, fault, Path(temporary) / "leases")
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
                _, _, _, _, spec = make_fixture(base, BY_ID[fault_id])
                roles = spec["roles"]
                with tempfile.TemporaryDirectory() as temporary:
                    runtime = Mock(router="router1")
                    scenario = Scenario(runtime, temporary, spec, settle=0)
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
        with tempfile.TemporaryDirectory() as temporary, patch("v3.cli.lab_session") as lab:
            output = Path(temporary) / "plan"
            self.assertEqual(self.invoke("plan", "standard", "-o", output), 0)
            lab.assert_not_called()
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["counts"], {"prepared": 30})
            self.assertEqual(len(list(output.glob("*/*/experiment.json"))), 30)
            self.assertEqual(len(list(output.glob("*/*/native_mutation.json"))), 6)
            original = (output / "small/POLICY_PORT_REPLACE/fixture/policies.json").read_bytes()
            self.assertEqual(self.invoke("plan", "standard", "-o", output), 2)
            self.assertEqual((output / "small/POLICY_PORT_REPLACE/fixture/policies.json").read_bytes(), original)

    def test_blocked_dependencies_are_not_reported_as_passed(self):
        report = {"ready": False, "recipes": {recipe.id: {"ready": False, "reasons": ["not available"]} for recipe in RECIPES}}
        with tempfile.TemporaryDirectory() as temporary, patch("v3.cli.doctor", return_value=report), \
                patch("v3.cli.lab_session") as lab:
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
                with patch("v3.cli.lab_session", fake_lab), patch("v3.cli.Scenario") as scenario:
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
            with patch("v3.cli.lab_session", fake_lab), patch("v3.cli.Scenario") as scenario:
                scenario.return_value.phase.return_value = {"passed": True}
                execute_case(case, args)
            self.assertEqual(case["status"], "error")
            self.assertIn("cleanup failed", case["error"])
