"""Planning, probe bounds, distributed placement, and cleanup without root/Mininet."""
from contextlib import contextmanager, redirect_stdout
import io
import json
from pathlib import Path
import sys
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scanner_1.0"))

from permutation_engine import ConfigBundle, PermutationEngine
from planning_v2 import make_plan
import lab_v2
import scanner_v2
from probes import validate_job
from verifier.compare import expected_action
from verifier.experiment import run_experiment


class FakeNode:
    def __init__(self, name):
        self.name, self.commands = name, []

    def pexec(self, command):
        self.commands.append(command)
        return "", "", 0


class FakeNet:
    def __init__(self, fail_start=False):
        self.nodes, self.links, self.stopped = {}, [], False
        self.fail_start = fail_start

    def addHost(self, name, **kwargs):
        self.nodes[name] = FakeNode(name)
        return self.nodes[name]

    addSwitch = addHost

    def addLink(self, first, second, **kwargs):
        self.links.append((first.name, second.name, kwargs))

    def start(self):
        if self.fail_start:
            raise RuntimeError("startup failed")

    def stop(self):
        self.stopped = True


class PlanningTests(unittest.TestCase):
    def test_complete_four_topologies_and_collision_free_addresses(self):
        for folder, hosts, vlans in (("small network", 8, 3), ("medium network", 10, 4),
                                     ("large network", 15, 4), ("super large network", 1000, 50)):
            with self.subTest(folder=folder):
                plan = make_plan(ROOT / "config" / folder)
                self.assertEqual(len(plan["targets"]), hosts)
                self.assertEqual(len(plan["sources"]), vlans)
                self.assertEqual(plan["observer_mode"], "distributed_access_ports")
                targets = {target["ip"] for target in plan["targets"]}
                for source in plan["sources"]:
                    self.assertNotIn(source["address"].split("/")[0], targets)

    def test_large_uses_existing_switch_for_each_vlan(self):
        plan = make_plan(ROOT / "config/large network")
        self.assertEqual(len({source["switch"] for source in plan["sources"]}), 4)

    def test_explicit_switch_requires_real_l2_access_for_every_selected_vlan(self):
        with self.assertRaisesRegex(ValueError, "No observer switch"):
            make_plan(ROOT / "config/medium network", observer_switch_name="s1")
        plan = make_plan(ROOT / "config/medium network", [30, 40], "s2")
        self.assertEqual({source["switch"] for source in plan["sources"]}, {"s2"})

    def test_reservation_avoids_existing_host_address(self):
        bundle = ConfigBundle.load(ROOT / "config/small network")
        bundle.network["nodes"][0]["ip"] = "192.168.1.254/24"
        with tempfile.TemporaryDirectory() as folder:
            bundle.write(folder)
            plan = make_plan(folder)
        self.assertEqual(plan["sources"][0]["address"], "192.168.1.253/24")


class ProbeJobTests(unittest.TestCase):
    def args(self):
        return SimpleNamespace(timeout=0.05, interval=0, no_arp=True, discover=False)

    def test_chunks_preserve_all_targets_and_respect_both_v1_limits(self):
        source = {"name": "scan10", "interface": "sv10", "vlan": 10,
                  "address": "10.1.0.254/16", "gateway": "10.1.0.1"}
        ports = list(range(1, 65))
        targets = [{"name": f"h{i}", "ip": f"10.2.{i // 250}.{i % 250 + 1}",
                    "vlan": 20, "tcp_ports": ports} for i in range(600)]
        jobs = scanner_v2.jobs_for({"tcp_ports": ports}, source, "segmentation", targets, self.args())
        self.assertGreater(len(jobs), 1)
        attempted = []
        for job in jobs:
            validate_job(job)
            self.assertLessEqual(len(job["targets"]), 256)
            self.assertLessEqual(sum(len(target["tcp_ports"]) for target in job["targets"]), 4096)
            attempted.extend((target["ip"], port) for target in job["targets"] for port in target["tcp_ports"])
        self.assertEqual(len(attempted), 600 * 64)
        self.assertEqual(len(set(attempted)), len(attempted))

    def test_super_large_initial_inventory_and_segmentation_jobs_are_valid(self):
        plan = make_plan(ROOT / "config/super large network")
        for source in plan["sources"]:
            for mode in ("inventory", "segmentation"):
                for job in scanner_v2.jobs_for(plan, source, mode, plan["targets"], self.args()):
                    validate_job(job)

    def test_chunk_collection_keeps_one_worker_and_every_observation(self):
        source = {"name": "scan10"}
        jobs = [{"mode": "segmentation", "source": source, "index": i} for i in range(3)]
        def worker(host, job):
            return {"mode": job["mode"], "source": source,
                    "observations": [{"index": job["index"]}], "neighbors": [], "errors": [],
                    "started_at": str(job["index"]), "finished_at": str(job["index"])}
        result = scanner_v2.collect(None, jobs, worker)
        self.assertEqual(result["job_chunks"], 3)
        self.assertEqual(result["observations"], [{"index": 0}, {"index": 1}, {"index": 2}])
        self.assertEqual(result["started_at"], "0")
        self.assertEqual(result["finished_at"], "2")


class DistributedLabTests(unittest.TestCase):
    def session(self, folder, plan, network):
        deps = SimpleNamespace(Mininet=Mock(return_value=network), OVSSwitch=object,
                               LinuxRouter=object, configure_link_ports=Mock(),
                               compile_policy=Mock(return_value=(None, [])))
        self.addCleanup(patch.stopall)
        patch.object(lab_v2, "preflight").start()
        patch.object(lab_v2, "BuildGuard", return_value=Mock()).start()
        patch.object(lab_v2.v1, "_load_dependencies", return_value=deps).start()
        patch.object(lab_v2.v1, "_start_services", return_value=[]).start()
        return lab_v2.lab_session(folder, plan, folder)

    def test_added_links_are_only_vlan_workers_and_do_not_join_switches(self):
        folder = ROOT / "config/medium network"
        plan = make_plan(folder)
        network = FakeNet()
        original = json.loads((folder / "links.json").read_text())["links"]
        with self.session(folder, plan, network) as session:
            self.assertEqual(set(session["workers"]), {source["name"] for source in plan["sources"]})
            additions = network.links[len(original):]
            self.assertEqual([(a, b) for a, b, _ in additions],
                             [(source["name"], source["switch"]) for source in plan["sources"]])
            for source in plan["sources"]:
                self.assertIn(["ovs-vsctl", "set", "Port", source["switch_interface"],
                               "vlan_mode=access", f"tag={source['vlan']}", "trunks=[]"],
                              network.nodes[source["switch"]].commands)
                commands = network.nodes[source["name"]].commands
                self.assertIn(["sysctl", "-w", "net.ipv4.ip_forward=0"], commands)
                self.assertEqual([cmd[3] for cmd in commands if cmd[:3] == ["ip", "address", "add"]],
                                 [source["address"]])
        self.assertTrue(network.stopped)

    def test_partial_startup_is_always_cleaned_up(self):
        folder = ROOT / "config/small network"
        network = FakeNet(fail_start=True)
        with self.assertRaisesRegex(RuntimeError, "startup failed"):
            with self.session(folder, make_plan(folder), network):
                self.fail("Must not yield after failed startup")
        self.assertTrue(network.stopped)

    def test_probe_failure_is_always_cleaned_up(self):
        folder = ROOT / "config/large network"
        network = FakeNet()
        with self.assertRaisesRegex(RuntimeError, "probe failed"):
            with self.session(folder, make_plan(folder), network):
                raise RuntimeError("probe failed")
        self.assertTrue(network.stopped)

    def test_preflight_rejects_existing_worker_port(self):
        folder = ROOT / "config/small network"
        network = json.loads((folder / "network.json").read_text())
        links = json.loads((folder / "links.json").read_text())
        with patch.object(lab_v2.os, "geteuid", return_value=0), \
                patch.object(lab_v2.shutil, "which", return_value="/usr/bin/tool"), \
                patch.object(lab_v2.subprocess, "run", side_effect=[
                    SimpleNamespace(stdout=""), SimpleNamespace(stdout='[{"ifname":"nf10"}]')]):
            with self.assertRaisesRegex(lab_v2.v1.LabError, "already exist.*nf10"):
                lab_v2.preflight(network, links, make_plan(folder))

    def test_memory_guard_failure_unwinds_partial_network(self):
        folder = ROOT / "config/small network"
        network = FakeNet()
        session = self.session(folder, make_plan(folder), network)
        guard = lab_v2.BuildGuard.return_value
        def check(stage, *args):
            if stage == "building_links":
                raise RuntimeError("Low available memory")
        guard.check.side_effect = check
        with self.assertRaisesRegex(RuntimeError, "Low available memory"):
            with session:
                self.fail("Must not reach probing")
        self.assertTrue(network.stopped)

    def test_owned_shell_handles_are_joined_after_mininet_stop(self):
        folder = ROOT / "config/small network"
        network = FakeNet()
        shell = Mock()
        shell.poll.return_value = None
        network.hosts, network.switches = [SimpleNamespace(shell=shell)], []
        session = self.session(folder, make_plan(folder), network)
        with session:
            pass
        self.assertTrue(network.stopped)
        shell.terminate.assert_called_once_with()
        self.assertIn("timeout", shell.wait.call_args.kwargs)
        self.assertFalse(network.hosts[0].waitExited)

    def test_stubborn_shells_are_all_signaled_before_bounded_waits_and_killed_together(self):
        events = []
        shells = []
        for index in range(4):
            shell = Mock()
            shell.poll.return_value = None
            shell.terminate.side_effect = lambda index=index: events.append(("terminate", index))
            shell.kill.side_effect = lambda index=index: events.append(("kill", index))
            shell.wait.side_effect = [subprocess.TimeoutExpired("shell", 2), 0]
            shells.append(shell)
        self.assertEqual(lab_v2.stop_shells(shells), [])
        self.assertEqual(events[:4], [("terminate", index) for index in range(4)])
        self.assertEqual(events[4:], [("kill", index) for index in range(4)])
        self.assertTrue(all(shell.wait.call_count == 2 for shell in shells))
        self.assertTrue(all(0 <= call.kwargs["timeout"] <= 2
                            for shell in shells for call in shell.wait.call_args_list))

    def test_batched_switch_updates_preserve_access_trunk_and_router_settings(self):
        switch = FakeNode("s1")
        deps = SimpleNamespace(OVSSwitch=FakeNode, configure_link_ports=Mock())
        links = [{"node1": "s1", "node2": "h1", "node1_interface": f"s1-eth{i}",
                  "node1_switch_port": {"mode": "access", "vlan": i + 1}} for i in range(65)]
        router = {"node1": "s1", "node2": "r1", "node1_interface": "s1-router",
                  "node1_switch_port": {"mode": "trunk", "allowed_vlans": [10, 20]},
                  "node2_interface": "r1-eth0",
                  "node2_vlan_interfaces": [{"vlan": 10, "ip": "10.0.10.1/24"}]}
        lab_v2.configure_ports(deps, {"s1": switch}, {"links": [*links, router]}, Mock())
        self.assertEqual(len(switch.commands), 2)
        self.assertEqual([command.count("--") for command in switch.commands], [64, 2])
        updates = []
        for command in switch.commands:
            for token in command[2:]:
                if token == "--":
                    updates.append([])
                else:
                    updates[-1].append(token)
        for index, command in enumerate(updates[:-1]):
            self.assertEqual(command, ["set", "Port", f"s1-eth{index}",
                                       "vlan_mode=access", f"tag={index+1}", "trunks=[]"])
        self.assertEqual(updates[-1], ["set", "Port", "s1-router", "vlan_mode=trunk",
                                       "tag=[]", "trunks=10,20"])
        passed = deps.configure_link_ports.call_args.args[1]["links"][0]
        self.assertEqual(passed["node2_vlan_interfaces"], router["node2_vlan_interfaces"])
        self.assertNotIn("node1_switch_port", passed)

    def test_batched_port_failure_still_unwinds_the_owned_lab(self):
        folder = ROOT / "config/small network"
        network = FakeNet()
        session = self.session(folder, make_plan(folder), network)
        with patch.object(lab_v2, "configure_ports", side_effect=RuntimeError("OVS transaction failed")):
            with self.assertRaisesRegex(RuntimeError, "OVS transaction failed"):
                with session:
                    self.fail("Must not probe after a configuration failure")
        self.assertTrue(network.stopped)


class ScannerIntegrationTests(unittest.TestCase):
    def test_one_budget_spans_both_phases_and_pressure_survives_saved_verification(self):
        budgets = set()
        @contextmanager
        def fake_lab(config_dir, plan, output_dir, **limits):
            yield {"workers": {source["name"]: source["name"] for source in plan["sources"]},
                   "service_health": []}
        def worker(host, job, cancel=None, budget=None):
            budgets.add(id(budget))
            rows = []
            for target in job["targets"]:
                for port in target["tcp_ports"]:
                    row = {"source": host, "source_vlan": job["source"]["vlan"],
                           "destination": target["ip"], "destination_vlan": target["vlan"],
                           "protocol": "tcp", "port": port,
                           "outcome": "connected" if job["mode"] == "inventory" else "timeout"}
                    if job["mode"] == "segmentation" and not rows:
                        row.update(outcome="probe_error", resource_exhaustion=True)
                    while not budget.try_acquire(host):
                        time.sleep(.0001)
                    budget.complete(host, row)
                    rows.append(row)
            return {"mode": job["mode"], "source": job["source"], "observations": rows,
                    "local": {}, "neighbors": [], "errors": []}
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "scan"
            with patch.object(scanner_v2, "lab_session", fake_lab), \
                    patch.object(scanner_v2, "run_worker", worker), redirect_stdout(io.StringIO()):
                status = scanner_v2.main(["lab", str(ROOT / "config/small network"), "--no-arp",
                                          "--max-new-connections-per-second", "100000", "-o", str(output)])
            self.assertEqual(status, 2)
            self.assertEqual(len(budgets), 1)
            metrics = json.loads((output / "metrics.json").read_text())
            self.assertTrue(metrics["warnings"])
            self.assertGreater(metrics["resource_errors"], 0)
            self.assertEqual(metrics["active_probes"], 0)
            self.assertGreater(metrics["peak_sampled_scanner_rss_mib"], 0)
            report = run_experiment(output)
            self.assertEqual(report.metrics["violations"], 0)
            self.assertEqual(report.metrics["inconclusive"], report.metrics["total"])
            scan_report = json.loads((output / "report.json").read_text())
            self.assertEqual(set(scan_report["summary"]), {"inconclusive"})

    def test_real_v2_scanner_collects_and_verifier_scores_all_four_full_scopes(self):
        for name, total, leaks in (("small network", 6, 2), ("medium network", 12, 6),
                                   ("large network", 18, 10), ("super large network", 490, 380)):
            with self.subTest(config=name), tempfile.TemporaryDirectory() as temporary:
                source = ROOT / "config" / name
                engine = PermutationEngine.from_directory(source)
                mutation = engine.generate(["DEFAULT_ACTION_FLIP"], 1).mutations[0]
                mutant = Path(temporary) / "mutant"
                engine.apply(mutation).write(mutant)
                plan = make_plan(source)
                services = {(target["ip"], port) for target in plan["targets"] for port in target["tcp_ports"]}

                for label, runtime, expected in (("baseline", source, 0), ("mutant", mutant, leaks)):
                    policy = ConfigBundle.load(runtime).policy
                    @contextmanager
                    def fake_lab(config_dir, frozen_plan, output_dir, **limits):
                        yield {"workers": {s["name"]: s["name"] for s in frozen_plan["sources"]},
                               "service_health": []}

                    def fake_worker(host, job, cancel=None, budget=None):
                        source_info = job["source"]
                        rows = []
                        for target in job["targets"]:
                            for port in target["tcp_ports"]:
                                healthy = (target["ip"], port) in services
                                allowed = job["mode"] == "inventory" or expected_action(
                                    policy, source_info["vlan"], target["vlan"], port) == "allow"
                                rows.append({"source": host, "source_vlan": source_info["vlan"],
                                             "destination": target["ip"], "destination_vlan": target["vlan"],
                                             "protocol": "tcp", "port": port,
                                             "outcome": "connected" if healthy and allowed else "timeout"})
                        return {"mode": job["mode"], "source": source_info, "observations": rows,
                                "local": {}, "neighbors": [], "errors": []}

                    output = Path(temporary) / f"{label}-scan"
                    with patch.object(scanner_v2, "lab_session", fake_lab), \
                            patch.object(scanner_v2, "run_worker", fake_worker), redirect_stdout(io.StringIO()):
                        status = scanner_v2.main(["lab", str(runtime), "--intent", str(source),
                                                  "--no-arp", "--max-live-hosts", "1000",
                                                  "--workers", "1" if label == "baseline" else "8", "-o", str(output)])
                    self.assertEqual(status, 0)
                    report = run_experiment(output, intent_directory=source)
                    self.assertEqual(report.metrics["total"], total)
                    self.assertEqual(report.metrics["evaluated"], total)
                    self.assertEqual(report.metrics["security_violations"], expected)
                    self.assertEqual(report.metrics["availability_violations"], 0)
                    self.assertEqual(report.errors, [])


if __name__ == "__main__":
    unittest.main()
