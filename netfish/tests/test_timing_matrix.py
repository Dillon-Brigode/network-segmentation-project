"""Exercise the live timing transition adapters without a privileged lab."""

from contextlib import nullcontext
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from netfish.catalog import BY_ID
from netfish.fixtures import make_fixture as protocol_fixture
from netfish.timing_fixtures import PATH_ID, make_fixture, scanner_plan
from netfish.timing_matrix import CampaignScenario, run_case, scoped_plan, set_case, set_compiled_policy


class TimingMatrixTests(unittest.TestCase):
    def test_previously_denied_timing_path_requests_owned_listener_identity(self):
        fixture = make_fixture("TRUNK_VLAN_ADD")
        raw = scanner_plan(fixture, {fixture.source: 201, fixture.destination: 202})
        original = next(check for check in raw["checks"] if check["id"] == PATH_ID)
        original.pop("identity")
        plan = scoped_plan(raw, PATH_ID, fixture.baseline)
        check = next(row for row in plan["checks"] if row["id"] == PATH_ID)
        self.assertFalse(check["expect"])
        self.assertEqual(check["identity"], "declared-" + fixture.destination)
        self.assertNotIn("identity", original)

    def test_igmp_preparation_can_resolve_gateway_before_first_scan(self):
        _, baseline, mutant, _, spec = protocol_fixture("small", BY_ID["IGMP_NONMEMBER_FLOOD"])
        case = SimpleNamespace(baseline=baseline, mutant=mutant, spec=spec, protocol=True,
                               target={"source": "protocol.multicast-scope"}, plan={},
                               settings={"min_free_mib": 2048, "window_seconds": 3, "settle_seconds": 1})
        seen = []

        def prepare(scenario):
            seen.append(scenario.helper_gateway("client"))

        record = {}
        with (tempfile.TemporaryDirectory() as folder,
              patch("netfish.timing_matrix.lab_session", return_value=nullcontext(SimpleNamespace(router="router1"))),
              patch.object(CampaignScenario, "prepare", prepare), patch.object(CampaignScenario, "configure"),
              patch("netfish.timing_matrix.bind_plan"),
              patch("netfish.timing_matrix.measure_phase", return_value={"status": "inconclusive"})):
            run_case(case, Path(folder), 1, 0, record, Mock())
        self.assertEqual(seen, [spec["roles"]["client"]["gateway"]])
        self.assertEqual(record["status"], "baseline_failed")

    def test_switch_transition_attests_settings_and_flushes_only_fixture_hosts(self):
        fixture = make_fixture("TRUNK_VLAN_ADD")
        runtime = SimpleNamespace(command=Mock(side_effect=[None, 'trunk\n[]\n[10, 20]\n', None, None, None]))
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder)
            set_case(runtime, fixture, True, destination)
            self.assertIn("[10, 20]", (destination / "port-installed.txt").read_text())
        self.assertEqual(runtime.command.call_args_list, [
            call("tms1", ["ovs-vsctl", "--timeout=4", "set", "Port", "tms1-eth2", "vlan_mode=trunk",
                          "tag=[]", "trunks=10,20"]),
            call("tms1", ["ovs-vsctl", "--timeout=4", "get", "Port", "tms1-eth2", "vlan_mode", "tag", "trunks"]),
            call("tmclient", ["ip", "-4", "neigh", "flush", "all"]),
            call("tmserver", ["ip", "-4", "neigh", "flush", "all"]),
            call("tmr1", ["ip", "-4", "neigh", "flush", "all"]),
        ])

    def test_policy_updates_only_the_owned_chain_in_one_transaction(self):
        fixture = make_fixture("POLICY_ACTION_FLIP")
        rule = ["-A", "NETFISH_VLAN", "-p", "tcp", "--dport", "47881", "-j", "DROP"]
        compile_policy = Mock(return_value=("tmr1", [["iptables", "-w", *rule]]))
        runtime = SimpleNamespace(router="tmr1", firewall_backend="iptables-legacy",
                                  dependencies=SimpleNamespace(compile_policy=compile_policy),
                                  command=Mock(side_effect=[None, " ".join(rule) + "\n"]))
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder)
            set_compiled_policy(runtime, fixture.mutant, destination)
            transaction = destination / "filter.restore"
            self.assertEqual(transaction.read_text(), "\n".join(["*filter", "-F NETFISH_VLAN", " ".join(rule), "COMMIT", ""]))
            self.assertEqual(runtime.command.call_args_list, [
                call("tmr1", ["iptables-legacy-restore", "--wait", "4", "--noflush", transaction]),
                call("tmr1", ["iptables", "-w", "-S", "NETFISH_VLAN"]),
            ])


if __name__ == "__main__":
    unittest.main()
