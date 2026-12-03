"""Exercise overlapping workers, partial evidence, and owned-process cancellation."""
from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from execution_v2 import run_sources, run_worker
from progress_v2 import LiveProgress
from runtime_v2 import BuildGuard


class ExecutionTests(unittest.TestCase):
    def test_overlapping_workers_respect_limit_and_keep_ordered_complete_evidence(self):
        lock = threading.Lock()
        barrier = threading.Barrier(4)
        active, peak = 0, 0
        snapshots = []
        def collect(source, cancel):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                if source < 4:
                    barrier.wait(timeout=3)
                time.sleep((4 - source % 4) * 0.01)
                return source
            finally:
                with lock:
                    active -= 1
        with redirect_stdout(io.StringIO()):
            results = run_sources(list(range(11)), 4, collect, snapshots.append)
        self.assertEqual(peak, 4)
        self.assertEqual(active, 0)
        self.assertEqual(results, list(range(11)))
        self.assertEqual(snapshots[-1], results)
        self.assertTrue(all(items == sorted(set(items)) for items in snapshots))
        self.assertEqual([len(items) for items in snapshots], list(range(1, 12)))

    def test_failed_worker_cancels_and_joins_the_other_active_worker(self):
        started, stopped = threading.Event(), threading.Event()
        def collect(source, cancel):
            if source == 0:
                if not started.wait(3):
                    raise AssertionError("Second worker never started")
                raise RuntimeError("probe failed")
            started.set()
            try:
                if not cancel.wait(3):
                    raise AssertionError("Cancellation was not delivered")
                raise CancelledError()
            finally:
                stopped.set()
        with self.assertRaisesRegex(RuntimeError, "probe failed"), redirect_stdout(io.StringIO()):
            run_sources([0, 1, 2], 2, collect, lambda results: None)
        self.assertTrue(stopped.is_set(), "All active workers must be joined before lab cleanup")

    def test_interrupt_joins_workers_before_returning_to_lab_cleanup(self):
        started, stopped = threading.Event(), threading.Event()
        def collect(source, cancel):
            started.set()
            try:
                cancel.wait(3)
                raise CancelledError()
            finally:
                stopped.set()
        class InterruptingGuard:
            def check(self, *args, **kwargs):
                if not started.wait(3):
                    raise AssertionError("Worker never started")
                raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            run_sources([0], 1, collect, lambda results: None, guard=InterruptingGuard())
        self.assertTrue(stopped.is_set())

    def test_cancellation_terminates_and_reaps_owned_probe_process(self):
        started = threading.Event()
        class Host:
            def popen(self, command, **kwargs):
                self.process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
                started.set()
                return self.process
        host, cancel = Host(), threading.Event()
        job = {"source": {"name": "scan10"}, "targets": [], "timeout": .75, "interval": .05}
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(run_worker, host, job, cancel)
            self.assertTrue(started.wait(3))
            cancel.set()
            with self.assertRaises(CancelledError):
                future.result(timeout=5)
        self.assertIsNotNone(host.process.poll())
        self.assertTrue(host.process.stdout.closed)

    def test_worker_preserves_json_input_and_output_across_communicate_timeouts(self):
        class Host:
            def popen(self, command, **kwargs):
                program = "import json,sys,time; data=json.load(sys.stdin); time.sleep(.35); print(json.dumps(data))"
                self.process = subprocess.Popen([sys.executable, "-c", program], **kwargs)
                return self.process
        host = Host()
        job = {"source": {"name": "scan10"}, "targets": [], "timeout": .75, "interval": .05,
               "payload": "x" * 200000}
        self.assertEqual(run_worker(host, job), job)
        self.assertEqual(host.process.returncode, 0)

    def test_build_progress_shows_counts_and_memory_and_clears_counts_on_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            guard = BuildGuard({"nodes": []}, {"sources": []}, folder, min_free_mib=1)
            guard.record("building_nodes", completed=250, total=1000)
            console = io.StringIO()
            LiveProgress(folder, console).refresh()
            self.assertIn("building nodes 250/1000 (25%)", console.getvalue())
            self.assertIn("RAM available", console.getvalue())
            guard.record("stopped")
            state = json.loads((Path(folder) / "lifecycle.json").read_text())
            self.assertNotIn("total", state)
            self.assertNotIn("completed", state)


if __name__ == "__main__":
    unittest.main()
