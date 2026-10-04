"""Lifecycle and namespace routing checks without creating a real network."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location("scanner_lab", Path(__file__).parents[1] / "lab.py")
lab = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lab)


class FakeNode:
    def __init__(self, name):
        self.name, self.pid, self.commands = name, 12345, []

    def pexec(self, command):
        self.commands.append(command)
        return "", "", 0


class FakeNet:
    def __init__(self, fail_start=False):
        self.nodes, self.links = {}, []
        self.stopped = False
        self.fail_start = fail_start

    def addHost(self, name, **kwargs):
        self.nodes[name] = FakeNode(name)
        return self.nodes[name]

    addSwitch = addHost

    def addLink(self, node1, node2, **kwargs):
        self.links.append((node1.name, node2.name, kwargs))

    def start(self):
        if self.fail_start:
            raise RuntimeError("startup failed")

    def stop(self):
        self.stopped = True


class LabTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.network = {"nodes": [{"name": "s1", "type": "switch"}]}
        (self.directory / "network.json").write_text(json.dumps(self.network))
        (self.directory / "links.json").write_text('{"links": []}')
        self.plan = {"observer_switch": "s1", "targets": [], "sources": [
            {"name": "scan10", "vlan": 10, "interface": "sv10",
             "address": "192.168.1.254/24", "gateway": "192.168.1.1"},
            {"name": "scan20", "vlan": 20, "interface": "sv20",
             "address": "192.168.2.254/24", "gateway": "192.168.2.1"}]}

    def dependencies(self, network):
        return SimpleNamespace(Mininet=Mock(return_value=network), OVSSwitch=object,
                               LinuxRouter=object, configure_link_ports=Mock(),
                               compile_policy=Mock(return_value=(None, [])))

    def session(self, network):
        self.addCleanup(patch.stopall)
        patch.object(lab, "_preflight").start()
        patch.object(lab, "_load_dependencies", return_value=self.dependencies(network)).start()
        return lab.lab_session(self.directory, self.plan, self.directory / "results")

    def test_one_observer_trunk_and_isolated_source_routes(self):
        network = FakeNet()
        with self.session(network) as session:
            self.assertEqual(set(session["workers"]), {"scan10", "scan20"})
            self.assertEqual([(a, b) for a, b, _ in network.links], [("observer", "s1")])
            self.assertIn(["ovs-vsctl", "set", "Port", "s1-scan", "vlan_mode=trunk",
                           "tag=[]", "trunks=10,20"], network.nodes["s1"].commands)
            for source in self.plan["sources"]:
                commands = network.nodes[source["name"]].commands
                self.assertIn(["sysctl", "-w", "net.ipv4.ip_forward=0"], commands)
                self.assertIn(["ip", "route", "add", "default", "via", source["gateway"],
                               "dev", source["interface"]], commands)
                addresses = [cmd[3] for cmd in commands if cmd[:3] == ["ip", "address", "add"]]
                self.assertEqual(addresses, [source["address"]])
            self.assertFalse(network.stopped)
        self.assertTrue(network.stopped)

    def test_teardown_after_consumer_error(self):
        network = FakeNet()
        with self.assertRaisesRegex(RuntimeError, "probe failed"):
            with self.session(network):
                raise RuntimeError("probe failed")
        self.assertTrue(network.stopped)

    def test_teardown_after_partial_startup(self):
        network = FakeNet(fail_start=True)
        with self.assertRaisesRegex(RuntimeError, "startup failed"):
            with self.session(network):
                self.fail("must not yield")
        self.assertTrue(network.stopped)

    def test_service_specs_ignore_commands_and_unconfigured_ports(self):
        network = {"nodes": [{"name": "nas", "type": "host", "ip": "10.0.0.2/24",
                               "services": [
                                   {"protocol": "tcp", "port": 8000, "command": ["anything"]},
                                   {"protocol": "udp", "port": 9999}]}]}
        specs = lab._service_specs(network, [{"name": "nas", "ip": "10.0.0.2",
                                               "tcp_ports": [22, 8000, 9999]}])
        self.assertEqual(specs, [{"host": "nas", "ip": "10.0.0.2", "ports": [8000],
                                  "kind": "tcp_accept_standin"}])

    def test_process_cleanup_escalates_only_for_owned_handle(self):
        process = Mock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired("owned-listener", 2), 0]
        lab._stop_process(process)
        process.terminate.assert_called_once()
        process.kill.assert_called_once()

    def test_reserved_name_collision_is_rejected(self):
        self.network["nodes"].append({"name": "observer", "type": "host"})
        with self.assertRaisesRegex(lab.LabError, "names must be unique"):
            lab._validate_plan(self.network, self.plan)

    def test_preflight_rejects_existing_switch_before_any_creation(self):
        with patch.object(lab.os, "geteuid", return_value=0), \
                patch.object(lab.shutil, "which", return_value="/usr/bin/tool"), \
                patch.object(lab.subprocess, "run", side_effect=[
                    SimpleNamespace(stdout="s1\n"), SimpleNamespace(stdout="[]")]):
            with self.assertRaisesRegex(lab.LabError, "Lab names already exist.*s1"):
                lab._preflight(self.network, {"links": []}, "s1-scan")


if __name__ == "__main__":
    unittest.main()
