"""Unprivileged tests for observations, namespace-local IO, and scope limits."""

import errno
import importlib.util
from pathlib import Path
import socket
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch


SPEC = importlib.util.spec_from_file_location("scanner_probes", Path(__file__).parents[1] / "probes.py")
probes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probes)


def make_job(**overrides):
    job = {
        "mode": "inventory",
        "source": {"name": "observer10", "vlan": 10, "interface": "lo",
                   "address": "127.0.0.1/8", "gateway": None},
        "targets": [{"name": "service", "ip": "127.0.0.1", "vlan": 10, "tcp_ports": []}],
        "timeout": 0.2, "interval": 0, "arp": False, "tcp_ports": [],
    }
    job.update(overrides)
    return job


class TcpTests(unittest.TestCase):
    def test_loopback_listener_connected_and_closed_port_refused(self):
        job = make_job()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            observation = probes.tcp_probe(job["source"], job["targets"][0], port, 0.5)
            self.assertEqual(observation["outcome"], "connected")
            connection, address = listener.accept()
            connection.close()
            self.assertEqual(address[0], "127.0.0.1")
        # Keep a port reserved but not listening, so another process cannot claim it.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
            reserved.bind(("127.0.0.1", 0))
            observation = probes.tcp_probe(job["source"], job["targets"][0], reserved.getsockname()[1], 0.5)
            self.assertEqual(observation["outcome"], "refused")
            self.assertGreaterEqual(observation["duration_ms"], 0)

    def test_error_classification_and_source_binding(self):
        job = make_job()
        for error, outcome in [
            (socket.timeout("deadline"), "timeout"),
            (OSError(errno.ENETUNREACH, "no route"), "network_unreachable"),
            (OSError(errno.EADDRNOTAVAIL, "bad source"), "probe_error"),
            (PermissionError(errno.EACCES, "local restriction"), "probe_error"),
        ]:
            with self.subTest(outcome=outcome), patch.object(probes.socket, "create_connection", side_effect=error) as connect:
                result = probes.tcp_probe(job["source"], job["targets"][0], 8000, 0.2)
                self.assertEqual(result["outcome"], outcome)
                connect.assert_called_once_with(("127.0.0.1", 8000), timeout=0.2,
                                                source_address=("127.0.0.1", 0))


class InventoryTests(unittest.TestCase):
    def test_arp_uses_source_interface_and_keeps_only_requested_reply_evidence(self):
        job = probes.validate_job(make_job(arp=True, discovery_cidr="127.0.0.0/29"))
        arp_layer = Mock()
        ethernet_layer = MagicMock()
        def reply(address, operation=2):
            packet = MagicMock()
            packet.haslayer.return_value = True
            packet.__getitem__.return_value = SimpleNamespace(op=operation, psrc=address,
                                                              hwsrc="02:00:00:00:00:02")
            return packet
        srp = Mock(return_value=([(None, reply("127.0.0.2")),
                                 (None, reply("127.0.0.2")),
                                 (None, reply("127.0.0.3", 1)),
                                 (None, reply("127.0.1.2"))], []))
        scapy = SimpleNamespace(ARP=arp_layer, Ether=ethernet_layer,
                                get_if_hwaddr=Mock(return_value="02:00:00:00:00:01"), srp=srp)
        with patch.dict(sys.modules, {"scapy": SimpleNamespace(), "scapy.all": scapy}):
            neighbors = probes.discover_arp(job)
        self.assertEqual(neighbors, [{"ip": "127.0.0.2", "mac": "02:00:00:00:00:02",
                                      "vlan": 10, "evidence": "arp_reply"}])
        arp_layer.assert_called_once_with(op=1, hwsrc="02:00:00:00:00:01", psrc="127.0.0.1",
                                           pdst=["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6"])
        self.assertEqual(srp.call_args.kwargs,
                         {"iface": "lo", "timeout": 0.2, "inter": 0.0, "retry": 0, "verbose": False})

    @patch.object(probes, "local_inventory", return_value=({}, []))
    @patch.object(probes, "tcp_probe", return_value={"outcome": "timeout"})
    def test_arp_failure_keeps_seeded_tcp_tests(self, tcp, local):
        job = make_job(arp=True)
        job["targets"][0]["ip"] = "127.0.0.2"
        job["targets"][0]["tcp_ports"] = [8000]
        with patch.object(probes, "discover_arp", side_effect=RuntimeError("Scapy unavailable")):
            result = probes.execute_job(job)
        tcp.assert_called_once()
        self.assertEqual(result["observations"], [{"outcome": "timeout"}])
        self.assertIn("Scapy unavailable", result["errors"][0])

    @patch.object(probes, "local_inventory", return_value=({}, []))
    @patch.object(probes, "tcp_probe", return_value={"outcome": "connected"})
    def test_discovered_neighbors_add_targets_without_duplicate_probes(self, tcp, local):
        job = make_job(arp=True, tcp_ports=[443], discovery_cidr="127.0.0.0/29")
        job["targets"][0].update(ip="127.0.0.2", tcp_ports=[8000, 8000])
        neighbors = [{"ip": address, "mac": "02:00:00:00:00:01", "vlan": 10, "evidence": "arp_reply"}
                     for address in ("127.0.0.2", "127.0.0.3", "127.0.0.3")]
        with patch.object(probes, "discover_arp", return_value=neighbors):
            result = probes.execute_job(job)
        self.assertEqual(len(result["observations"]), 2)
        self.assertEqual([(call.args[1]["ip"], call.args[2]) for call in tcp.call_args_list],
                         [("127.0.0.2", 8000), ("127.0.0.3", 443)])

    @patch.object(probes, "local_inventory", return_value=({}, []))
    @patch.object(probes, "discover_arp", return_value=[])
    @patch.object(probes, "tcp_probe", return_value={"outcome": "refused"})
    def test_silent_arp_does_not_suppress_tcp(self, tcp, arp, local):
        job = make_job(arp=True)
        job["targets"][0].update(ip="127.0.0.2", tcp_ports=[8000])
        self.assertEqual(len(probes.execute_job(job)["observations"]), 1)
        tcp.assert_called_once()

    def test_local_inventory_is_read_only_and_deadline_bounded(self):
        with patch.object(probes.subprocess, "run") as run:
            run.return_value.stdout = "[]"
            local, errors = probes.local_inventory("observer0.10")
        self.assertFalse(errors)
        self.assertEqual(set(local), {"addresses", "routes", "neighbors"})
        self.assertEqual(len(run.call_args_list), 3)
        for call in run.call_args_list:
            self.assertIn("show", call.args[0])
            self.assertEqual(call.kwargs["timeout"], 3)
            self.assertNotIn("shell", call.kwargs)


class ValidationTests(unittest.TestCase):
    def test_large_or_remote_discovery_rejected_before_io(self):
        for cidr in ("127.0.0.0/16", "192.168.1.0/24"):
            with self.subTest(cidr=cidr), patch.object(probes, "local_inventory") as local:
                with self.assertRaises(ValueError):
                    probes.execute_job(make_job(arp=True, discovery_cidr=cidr))
                local.assert_not_called()

    def test_segmentation_requires_different_vlan_and_no_arp(self):
        with self.assertRaises(ValueError):
            probes.validate_job(make_job(mode="segmentation"))
        job = make_job(mode="segmentation", arp=True)
        job["targets"][0]["vlan"] = 20
        with self.assertRaises(ValueError):
            probes.validate_job(job)

    def test_arp_candidates_are_bounded_deduplicated_and_exclude_self(self):
        job = probes.validate_job(make_job(arp=True, discovery_cidr="127.0.0.0/30"))
        self.assertEqual(probes.arp_candidates(job), ["127.0.0.2"])

    def test_bad_deadlines_and_ports_rejected(self):
        for value in (0, float("nan"), 11, True):
            with self.subTest(timeout=value), self.assertRaises(ValueError):
                probes.validate_job(make_job(timeout=value))
        with self.assertRaises(ValueError):
            probes.validate_job(make_job(tcp_ports=[65536]))


if __name__ == "__main__":
    unittest.main()
