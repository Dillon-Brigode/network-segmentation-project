"""Check the evidence plan and in-place mutation arguments without a live lab."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call

from permutation_engine.validator import _policy_compiler
from netfish.timing_fixtures import CONTROL_ID, PATH_ID, RULES, make_fixture, scanner_plan, set_fault


class TimingFixtureTests(unittest.TestCase):
    def test_selected_mutations_and_constant_scanner_intent(self):
        for rule in RULES:
            with self.subTest(rule=rule):
                fixture = make_fixture(rule)
                self.assertEqual(fixture.mutation.rule, rule)
                self.assertEqual(fixture.mutation.apply(fixture.baseline).baseline_hash(), fixture.mutant.baseline_hash())
                self.assertEqual(len(fixture.mutation.operations), 1)
                plan = scanner_plan(fixture, {fixture.source: 201, fixture.destination: 202})
                control, path = plan["checks"]
                self.assertEqual((control["id"], control["source"], control["expect"]),
                                 (CONTROL_ID, fixture.destination, True))
                self.assertEqual((path["id"], path["source"], path["expect"], path["controls"]),
                                 (PATH_ID, fixture.source, rule != "TRUNK_VLAN_ADD", [CONTROL_ID]))

    def test_trunk_apply_and_restore_exact_selected_vlan_lists(self):
        fixture = make_fixture("TRUNK_VLAN_ADD")
        runtime = SimpleNamespace(command=Mock(side_effect=[None, "[10, 20]", None, "[10]"]))
        set_fault(runtime, fixture, True)
        set_fault(runtime, fixture, False)
        self.assertEqual(runtime.command.call_args_list, [
            call("tms1", ["ovs-vsctl", "--timeout=4", "set", "Port", "tms1-eth2", "trunks=10,20"]),
            call("tms1", ["ovs-vsctl", "--timeout=4", "get", "Port", "tms1-eth2", "trunks"]),
            call("tms1", ["ovs-vsctl", "--timeout=4", "set", "Port", "tms1-eth2", "trunks=10"]),
            call("tms1", ["ovs-vsctl", "--timeout=4", "get", "Port", "tms1-eth2", "trunks"]),
        ])

    def test_failed_prefix_add_attempts_to_restore_previous_address(self):
        fixture = make_fixture("ROUTER_PREFIX_CHANGE")
        current = '[{"addr_info": [{"local": "198.51.100.1", "prefixlen": 24}]}]'
        runtime = SimpleNamespace(command=Mock(side_effect=[current, None, RuntimeError("interface error"), None, current]))
        with self.assertRaisesRegex(RuntimeError, "interface error"):
            set_fault(runtime, fixture, True)
        set_fault(runtime, fixture, False)
        query = call("tmr1", ["ip", "-j", "-4", "address", "show", "dev", "tmr1-eth0.20"])
        self.assertEqual(runtime.command.call_args_list, [
            query,
            call("tmr1", ["ip", "-4", "address", "del", "198.51.100.1/24", "dev", "tmr1-eth0.20"]),
            call("tmr1", ["ip", "-4", "address", "add", "198.51.100.1/25", "dev", "tmr1-eth0.20"]),
            call("tmr1", ["ip", "-4", "address", "add", "198.51.100.1/24", "dev", "tmr1-eth0.20"]),
            query,
        ])

    def test_policy_updates_only_the_compiled_test_rule(self):
        fixture = make_fixture("POLICY_ACTION_FLIP")
        runtime = SimpleNamespace(command=Mock(), dependencies=SimpleNamespace(compile_policy=_policy_compiler()))
        set_fault(runtime, fixture, True)
        set_fault(runtime, fixture, False)
        match = ["-s", fixture.source_ip, "-d", fixture.destination_ip, "-p", "tcp", "--dport", str(fixture.port), "-j"]
        self.assertEqual(runtime.command.call_args_list, [
            call("tmr1", ["iptables", "-w", "-R", "NETFISH_VLAN", "3", *match, "DROP"]),
            call("tmr1", ["iptables", "-w", "-C", "NETFISH_VLAN", *match, "DROP"]),
            call("tmr1", ["iptables", "-w", "-R", "NETFISH_VLAN", "3", *match, "ACCEPT"]),
            call("tmr1", ["iptables", "-w", "-C", "NETFISH_VLAN", *match, "ACCEPT"]),
        ])
