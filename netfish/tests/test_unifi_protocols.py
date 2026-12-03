"""Protocol gating, witness placement, and read-only gateway inventory."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from netfish.unifi_protocols import ReadOnlyIGD, igmp_checks, inventory, mdns_plan, run_mdns, run_upnp


POLICY = SimpleNamespace(networks={1: SimpleNamespace(id="default"), 2: SimpleNamespace(id="iot")})
ROWS = [{"_id": "default", "mdns_enabled": True, "igmp_snooping": True, "upnp_lan_enabled": False},
        {"_id": "iot", "mdns_enabled": True, "igmp_snooping": False},
        {"_id": "wan", "purpose": "wan", "igmp_proxy_upstream": False}]
NETWORKS = {1: {"subnet": "192.0.2.0/24", "gateway": "192.0.2.1"},
            2: {"subnet": "198.51.100.0/24", "gateway": "198.51.100.1"}}
ENDPOINTS = {1: {"ip": "192.0.2.10", "interface": "lab1", "transport": {"kind": "netns", "name": "lab-ns1"}},
             2: {"ip": "198.51.100.10", "interface": "lab2", "transport": {"kind": "netns", "name": "lab-ns2"}}}


class UniFiProtocolTests(unittest.TestCase):
    def test_settings_distinguish_enabled_disabled_and_unknown(self):
        report = inventory(POLICY, ROWS, NETWORKS)
        self.assertEqual(report["mdns"]["vlans"][1]["configured"], "enabled")
        self.assertEqual(report["upnp"]["vlans"][1]["configured"], "disabled")
        self.assertEqual(report["upnp"]["vlans"][2]["configured"], "unknown")
        self.assertEqual(report["igmp_proxy"]["configured"], "disabled")
        with patch("netfish.unifi_protocols.subprocess.run") as command:
            run_upnp(report["upnp"], ENDPOINTS, NETWORKS)
        command.assert_not_called()
        self.assertEqual(report["upnp"]["status"], "not_run")

    def test_mdns_needs_a_healthy_publisher_and_preserves_observational_scope(self):
        plan = mdns_plan(ENDPOINTS, 1, [2], "netfish-run")
        self.assertEqual(plan["checks"][1]["controls"], ["publisher"])
        self.assertEqual(plan["checks"][1]["instance"], "netfish-run._ipp._tcp.local")
        report = inventory(POLICY, ROWS, NETWORKS)["mdns"]
        scanned = {"status": "completed", "cleanup_errors": [], "observations": [
            {"id": "publisher", "status": "pass"}, {"id": "mdns-vlan-2", "status": "violation"}]}
        with (TemporaryDirectory() as root, patch("netfish.unifi_protocols.shutil.which", return_value="/bin/tool"),
              patch("netfish.unifi_protocols.subprocess.Popen"), patch("netfish.unifi_protocols.multicast_route"),
              patch("netfish.unifi_protocols.run_with_signals", return_value=scanned)):
            run_mdns(report, ENDPOINTS, 1, 47880, Path(root), [])
        self.assertEqual(report["vlans"][1]["status"], "observed")
        self.assertEqual(report["vlans"][2]["status"], "not_observed")

    def test_snooping_only_uses_distinct_physical_ports_on_an_enabled_vlan(self):
        addresses = [f"192.0.2.{last}" for last in (10, 11, 12)]
        plan = {"schema": "netfish.scanner/v3", "endpoints": {role: {"ip": ip, "interface": "eth1"}
                for role, ip in zip(("sender", "member", "excluded"), addresses)}, "checks": [
                    {"id": "snooping", "kind": "multicast", "sender": "sender", "member": "member",
                     "excluded": "excluded", "expect": False, "group": "239.252.3.1", "port": 47001,
                     "nonmember": True}]}
        report = inventory(POLICY, ROWS, NETWORKS)
        stations = [{"ip": ip, "is_wired": True, "sw_mac": "same-switch", "sw_port": port}
                    for ip, port in zip(addresses, (1, 2, 2))]
        self.assertIsNone(igmp_checks(report, plan, NETWORKS, stations))
        self.assertEqual(report["igmp_snooping"]["checks"]["snooping"]["status"], "inconclusive")
        stations[-1]["sw_port"] = 3
        allowed = igmp_checks(report, plan, NETWORKS, stations)
        self.assertEqual(allowed["checks"][0]["packets_per_second"], 5)
        report["igmp_snooping"]["vlans"][1]["configured"] = "disabled"
        self.assertIsNone(igmp_checks(report, plan, NETWORKS, stations))
        self.assertEqual(report["igmp_snooping"]["checks"]["snooping"]["status"], "not_run")

    def test_upnp_inventory_uses_only_the_read_only_mapping_action(self):
        endpoint = ReadOnlyIGD(None)
        endpoint.discover = AsyncMock(return_value={"location": "http://192.0.2.1/description"})
        description = b"""<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                          <controlURL>/control</controlURL></service></root>"""
        entry = b"<body><NewExternalPort>8000</NewExternalPort><NewProtocol>TCP</NewProtocol></body>"
        endpoint.http = AsyncMock(side_effect=[(200, description), (200, entry), (500, b"<fault><errorCode>713</errorCode></fault>")])
        result = asyncio.run(endpoint.inventory("192.0.2.10", "192.0.2.1"))
        self.assertEqual(result, {"discovered": True, "complete": True,
                                  "entries": [{"NewExternalPort": "8000", "NewProtocol": "TCP"}]})
        for call in endpoint.http.await_args_list[1:]:
            self.assertEqual(call.args[1], "http://192.0.2.1/control")
            self.assertTrue(call.args[3].endswith("#GetGenericPortMappingEntry"))

    def test_proxy_uses_only_a_verified_enabled_upstream(self):
        ids = ("sender", "member", "excluded")
        addresses = ("203.0.113.10", "192.0.2.10", "198.51.100.10")
        plan = {"schema": "netfish.scanner/v3", "endpoints": {role: {"ip": ip} for role, ip in zip(ids, addresses)},
                "checks": [{"id": "proxy", "kind": "multicast", "sender": "sender", "member": "member",
                            "excluded": "excluded", "expect": False, "group": "239.252.3.2", "port": 47001,
                            "nonmember": False}]}
        upstream = {"_id": "wan", "purpose": "wan", "igmp_proxy_upstream": True}
        report = inventory(POLICY, [*ROWS[:2], upstream], NETWORKS)
        self.assertIsNone(igmp_checks(report, plan, NETWORKS, []))
        self.assertEqual(report["igmp_proxy"]["checks"]["proxy"]["status"], "inconclusive")
        report = inventory(POLICY, [*ROWS[:2], {**upstream, "ip_subnet": "203.0.113.1/24"}], NETWORKS)
        allowed = igmp_checks(report, plan, NETWORKS, [])
        self.assertEqual(allowed["checks"][0]["id"], "proxy")
        self.assertEqual(report["igmp_proxy"]["checks"]["proxy"]["status"], "pending")


if __name__ == "__main__":
    unittest.main()
