"""Exercise physical lab planning and partial setup without privileged networking."""

from contextlib import nullcontext
from ipaddress import IPv4Address
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from netfish.unifi_lab import Config, Namespaces, main, results_for, scanner_plan


SAMPLE = Path(__file__).resolve().parents[2] / "examples" / "unifi-sample-export" / "zone-based"


class UniFiLabTests(unittest.TestCase):
    def test_plan_keeps_expected_results_separate_from_observations(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config = root / "config.json"
            config.write_text(json.dumps({"trunk_interface": "eth1", "native_vlan": 1,
                                          "vlans": {"1": "192.168.1.249", "20": "192.168.20.249"}}))
            output = root / "review"
            with patch("netfish.unifi_lab.command") as command, patch("netfish.unifi_lab.os.umask"):
                code = main(["plan", "--config", str(config), "--export", str(SAMPLE), "-o", str(output)])
            command.assert_not_called()
            self.assertEqual(code, 0)
            self.assertTrue((output / "import" / "import_report.json").is_file())
            self.assertFalse((output / "scanner").exists())
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["counts"], {"planned": 2})
            self.assertEqual(summary["import"]["status"], "complete")

    def test_all_vlans_uses_inventory_and_reports_unavailable_addresses(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            export = root / "export"
            export.mkdir()
            for path in SAMPLE.glob("*.json"):
                (export / path.name).write_bytes(path.read_bytes())
            reservations = json.loads((export / "user.json").read_text())
            reservations["data"].append({"fixed_ip": "192.168.1.200", "use_fixedip": True})
            (export / "user.json").write_text(json.dumps(reservations))
            clients = json.loads((export / "sta.json").read_text())
            clients["data"].append({"ip": "192.168.1.201"})
            (export / "sta.json").write_text(json.dumps(clients))
            output = root / "review"
            with patch("netfish.unifi_lab.command") as command, patch("netfish.unifi_lab.os.umask"):
                code = main(["plan", "--all-vlans", "--trunk-interface", "eth1", "--native-vlan", "1",
                             "--export", str(export), "-o", str(output)])
            command.assert_not_called()
            self.assertEqual(code, 2)
            plan = json.loads((output / "plan.json").read_text())
            self.assertEqual(set(plan["vlans"]), {"1", "20", "30", "40"})
            self.assertEqual(plan["vlans"]["1"]["address_candidates"],
                             ["192.168.1.202", "192.168.1.203", "192.168.1.204"])
            self.assertFalse(plan["vlans"]["1"]["tagged"])
            self.assertIn("DHCP pool bounds", plan["vlans"]["20"]["address_error"])
            self.assertEqual(len(plan["paths"]), 12)

    def test_live_all_vlans_retries_conflicts_and_routes_to_selected_addresses(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            export = root / "export"
            export.mkdir()
            for path in SAMPLE.glob("*.json"):
                (export / path.name).write_bytes(path.read_bytes())
            networks = json.loads((export / "networkconf.json").read_text())
            for row in networks["data"][:4]:
                subnet = row["ip_subnet"].rsplit(".", 1)[0]
                row.update(dhcpd_start=f"{subnet}.100", dhcpd_stop=f"{subnet}.199")
            (export / "networkconf.json").write_text(json.dumps(networks))
            commands = []

            def command(*args, duplicate_probe=False):
                commands.append(args)
                return None if duplicate_probe and args[-1] == "192.168.1.200" else ""

            def listener(args, **_):
                Path(args[-1]).touch()
                return Mock(**{"poll.return_value": 0})

            def verify(plan, _):
                records = [{"id": check["id"], "status": "pass"} for check in plan["checks"]]
                return {"status": "completed", "counts": {"pass": len(records)}, "errors": [], "records": records}

            output = root / "run"
            with (patch("netfish.unifi_lab.os.geteuid", return_value=0), patch("netfish.unifi_lab.os.umask"),
                  patch("netfish.unifi_lab.trunk_details", return_value={"ifindex": 2, "mac": "02:00:00:00:00:01"}),
                  patch("netfish.unifi_lab.trunk_lock", return_value=nullcontext()),
                  patch("netfish.unifi_lab.command", side_effect=command), patch("netfish.unifi_lab.subprocess.Popen", listener),
                  patch("netfish.unifi_lab.run_with_signals", return_value={"status": "completed", "counts": {},
                                                                    "cleanup_errors": []}) as scan,
                  patch("netfish.unifi_lab.verify", side_effect=verify)):
                code = main(["run", "--all-vlans", "--trunk-interface", "eth1", "--native-vlan", "1",
                             "--export", str(export), "-o", str(output)])
            self.assertEqual(code, 0)
            plan = json.loads((output / "plan.json").read_text())
            self.assertEqual(plan["vlans"]["1"]["address"], "192.168.1.201")
            self.assertTrue(any("192.168.1.201/32" in args for args in commands))
            self.assertFalse(any("192.168.1.200/32" in args for args in commands))
            self.assertEqual(scan.call_args.args[0]["endpoints"]["vlan-1"]["ip"], "192.168.1.201")

    def test_scanner_only_runs_eligible_paths_and_keeps_service_controls(self):
        plan = {"tcp_port": 47880, "paths": [
            {"id": "vlan-1-to-20", "source_vlan": 1, "destination_vlan": 20, "action": "deny", "reason": "Rule"},
            {"id": "vlan-20-to-1", "source_vlan": 20, "destination_vlan": 1, "action": "unknown", "reason": "Selector"},
            {"id": "vlan-1-to-30", "source_vlan": 1, "destination_vlan": 30, "action": "allow", "reason": "Rule"},
        ]}
        endpoints = {vlan: {"ip": address, "transport": {"kind": "netns", "name": f"lab-{vlan}"}}
                     for vlan, address in ((1, "192.168.1.249"), (20, "192.168.20.249"))}
        checks = scanner_plan(plan, endpoints)["checks"]
        self.assertEqual([item["id"] for item in checks], ["health-vlan-1", "health-vlan-20", "vlan-1-to-20"])
        self.assertEqual(checks[-1]["controls"], ["health-vlan-1", "health-vlan-20"])
        self.assertFalse(checks[-1]["expect"])
        result = results_for(plan, [{"id": "vlan-1-to-20", "status": "pass"}], offline=False)
        self.assertEqual([row["status"] for row in result], ["pass", "inconclusive", "not_run"])

    def test_failed_link_move_cleans_only_resources_owned_by_the_run(self):
        config = Config("eth1", None, 47880, {20: IPv4Address("192.168.20.249")})
        network = {"address": "192.168.20.249", "tagged": True}
        registry = []

        def command(*args):
            registry.append(args)
            if args[1:3] == ("link", "set"):
                raise RuntimeError("fixture move failure")

        with patch("netfish.unifi_lab.command", command), self.assertRaisesRegex(RuntimeError, "move failure"):
            with Namespaces(config, Path("unused")) as lab:
                lab.prepare(20, network)
        self.assertEqual(registry[-2:], [("ip", "link", "delete", "dev", f"{lab.prefix}20"),
                                        ("ip", "netns", "delete", f"{lab.prefix}-20")])
        self.assertEqual(lab.cleanup_errors, [])


if __name__ == "__main__":
    unittest.main()
