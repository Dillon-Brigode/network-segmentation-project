"""Resource invariants across namespaces, async cancellation, and paced retries."""
import asyncio
from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import redirect_stdout
import errno
import io
from pathlib import Path
import socket
import sys
import threading
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import async_probes_v2 as probes
from benchmark_scanner import LocalHost
from budget_v2 import ProbeBudget, interference_warnings
from execution_v2 import run_sources, run_worker


def job(name="scan10", count=12, **extra):
    return {"mode": "inventory", "source": {"name": name, "vlan": 10, "interface": "lo",
            "address": "127.0.0.1/8", "gateway": None}, "targets": [
                {"ip": f"127.0.0.{i + 1}", "vlan": 10, "tcp_ports": [8000]} for i in range(count)],
            "timeout": .05, "interval": 0, "arp": False, "max_concurrent_probes": 3,
            "retries": 0, **extra}


class BudgetTests(unittest.TestCase):
    def test_concurrency_and_rate_are_independent_and_no_idle_burst_accumulates(self):
        budget = ProbeBudget(500, 100)
        with patch("budget_v2.time.monotonic", return_value=1) as clock:
            self.assertTrue(budget.try_acquire("vlan10"))
            self.assertFalse(budget.try_acquire("vlan20"))
            clock.return_value = 1.01
            self.assertTrue(budget.try_acquire("vlan20"))
            clock.return_value = 1000
            self.assertTrue(budget.try_acquire("vlan30"))
            self.assertFalse(budget.try_acquire("vlan40"))
        self.assertEqual(budget.active, 3)
        for owner in ("vlan10", "vlan20", "vlan30", "vlan40"):
            budget.abandon(owner)
        self.assertEqual(budget.active, 0)
        self.assertFalse(budget.waiting)

    def test_full_budget_stays_fair_and_cancellation_releases_pending_and_held_leases(self):
        budget = ProbeBudget(1, 1000)
        with patch("budget_v2.time.monotonic", return_value=1) as clock:
            self.assertTrue(budget.try_acquire("vlan10"))
            self.assertFalse(budget.try_acquire("vlan20"))
            self.assertFalse(budget.try_acquire("vlan30"))
            budget.complete("vlan10", {"outcome": "timeout"})
            clock.return_value = 2
            self.assertFalse(budget.try_acquire("vlan10"))
            self.assertTrue(budget.try_acquire("vlan20"))
            budget.abandon("vlan20")
            budget.abandon("vlan30")
            clock.return_value = 3
            self.assertTrue(budget.try_acquire("vlan10"))
            budget.abandon("vlan10")
        metrics = budget.snapshot()
        self.assertEqual(metrics["active_probes"], 0)
        self.assertEqual(metrics["peak_active_probes"], 1)
        self.assertEqual(metrics["cancelled_probes"], 2)
        self.assertEqual(metrics["completed_probes"], 1)

    def test_bad_limits_fail_before_io(self):
        for maximum, rate in ((0, 100), (True, 100), (500, 0), (500, float("inf")), (500, float("nan"))):
            with self.subTest(maximum=maximum, rate=rate), self.assertRaises(ValueError):
                ProbeBudget(maximum, rate)

    def test_interference_requires_resource_errors_or_equivalent_higher_load_reference(self):
        reference = {"configuration_hash": "runtime", "plan_hash": "scope", "timeout": 2,
                     "interval": 0, "retries": 0, "max_concurrent_probes": 10,
                     "max_new_connections_per_second": 100, "resource_errors": 0,
                     "completed_probes": 100, "timeout_rate": .1, "error_rate": 0}
        current = dict(reference, max_concurrent_probes=500, timeout_rate=.4)
        self.assertEqual(len(interference_warnings(current, reference)), 1)
        self.assertFalse(interference_warnings(current), "Denied probes alone do not establish pressure")
        self.assertTrue(interference_warnings(dict(current, resource_errors=1)))
        with self.assertRaisesRegex(ValueError, "same configuration"):
            interference_warnings(dict(current, configuration_hash="mutant"), reference)


class AsyncProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_all_namespaces_share_three_slots_and_preserve_every_observation(self):
        budget = ProbeBudget(3, 100000)
        async def fake_probe(source, source_ip, target, port, timeout):
            await asyncio.sleep(.003)
            return {"outcome": "connected", "destination": target["ip"]}
        async def run(name):
            async def acquire():
                while not budget.try_acquire(name):
                    await asyncio.sleep(.001)
            return await probes.execute_job(job(name), acquire, lambda row: budget.complete(name, row))
        with patch.object(probes, "local_inventory", return_value=({}, [])), \
                patch.object(probes, "tcp_probe", side_effect=fake_probe):
            results = await asyncio.gather(*(run(f"vlan{i}") for i in range(4)))
        self.assertEqual(budget.peak, 3)
        self.assertEqual(budget.active, 0)
        self.assertEqual(budget.completed, 48)
        for result in results:
            self.assertEqual([row["destination"] for row in result["observations"]],
                             [f"127.0.0.{i + 1}" for i in range(12)])

    async def test_retry_attempts_reenter_both_limits_and_only_final_observation_is_saved(self):
        outcomes = ["timeout", "timeout", "connected"]
        acquire, complete = AsyncMock(), Mock()
        async def fake_probe(*args):
            return {"outcome": outcomes.pop(0)}
        with patch.object(probes, "local_inventory", return_value=({}, [])), \
                patch.object(probes, "tcp_probe", side_effect=fake_probe):
            result = await probes.execute_job(job(count=1, retries=2), acquire, complete)
        self.assertEqual(acquire.await_count, 3)
        self.assertEqual(complete.call_count, 3)
        self.assertEqual(result["observations"], [{"outcome": "connected", "attempts": 3}])

    async def test_timeout_and_cancellation_close_socket_promptly(self):
        source, target = job()["source"], job()["targets"][0]
        for cancel in (False, True):
            with self.subTest(cancel=cancel):
                sock, started = Mock(), asyncio.Event()
                async def connect(*args):
                    started.set()
                    await asyncio.Event().wait()
                with patch.object(probes.socket, "socket", return_value=sock), \
                        patch.object(asyncio.get_running_loop(), "sock_connect", side_effect=connect):
                    task = asyncio.create_task(probes.tcp_probe(source, "127.0.0.1", target, 8000, .01))
                    await started.wait()
                    if cancel:
                        task.cancel()
                        with self.assertRaises(asyncio.CancelledError):
                            await task
                    else:
                        self.assertEqual((await task)["outcome"], "timeout")
                sock.close.assert_called_once()
                sock.bind.assert_called_once_with(("127.0.0.1", 0))

    async def test_socket_exhaustion_is_probe_error_and_has_pressure_evidence(self):
        with patch.object(probes.socket, "socket", side_effect=OSError(errno.EMFILE, "too many files")):
            row = await probes.tcp_probe(job()["source"], "127.0.0.1", job()["targets"][0], 8000, .05)
        self.assertEqual(row["outcome"], "probe_error")
        self.assertTrue(row["resource_exhaustion"])

    async def test_real_loopback_connection_and_refusal_bind_correct_source(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            row = await probes.tcp_probe(job()["source"], "127.0.0.2", job()["targets"][0], listener.getsockname()[1], .2)
            self.assertEqual(row["outcome"], "connected")
            connection, peer = listener.accept()
            connection.close()
            self.assertEqual(peer[0], "127.0.0.2")
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            row = await probes.tcp_probe(job()["source"], "127.0.0.1", job()["targets"][0], reserved.getsockname()[1], .2)
            self.assertEqual(row["outcome"], "refused")


class ProtocolTests(unittest.TestCase):
    def test_full_shared_budget_does_not_deadlock_worker_completion_events(self):
        hosts, budget = [LocalHost(.01) for _ in range(4)], ProbeBudget(2, 10000)
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            def collect(index, cancel):
                payload = job(f"vlan{index}", count=15)
                for target in payload["targets"]:
                    target["tcp_ports"] = [reserved.getsockname()[1]]
                return run_worker(hosts[index], payload, cancel, budget)
            before = len(list(Path("/proc/self/fd").iterdir()))
            with redirect_stdout(io.StringIO()):
                results = run_sources(list(range(4)), 4, collect, lambda rows: None)
        self.assertEqual(budget.peak, 2)
        self.assertEqual(budget.completed, 60)
        self.assertEqual(sum(len(row["observations"]) for row in results), 60)
        self.assertEqual(budget.active, 0)
        self.assertFalse(budget.waiting)
        self.assertLessEqual(len(list(Path("/proc/self/fd").iterdir())), before)
        self.assertTrue(all(len(host.processes) == 1 for host in hosts))

    def test_cancellation_reaps_worker_before_releasing_its_global_slots(self):
        host, cancel, budget = LocalHost(60), threading.Event(), ProbeBudget(3, 10000)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(run_worker, host, job(), cancel, budget)
            deadline = time.monotonic() + 3
            while budget.active < 3 and not future.done() and time.monotonic() < deadline:
                time.sleep(.005)
            self.assertEqual(budget.active, 3)
            cancel.set()
            with self.assertRaises(CancelledError):
                future.result(timeout=5)
        self.assertEqual(budget.active, 0)
        self.assertFalse(budget.waiting)
        self.assertIsNotNone(host.processes[0].poll())
        self.assertTrue(host.processes[0].stdout.closed)


if __name__ == "__main__":
    unittest.main()
