"""Resource and termination checks without building a live network."""
import json
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import runtime_v2 as runtime


class RuntimeTests(unittest.TestCase):
    def network(self, count=1):
        return {"nodes": [{"name": f"h{i}", "type": "host"} for i in range(count)]}

    def test_linux_memory_snapshot_uses_available_ram_and_records_swap(self):
        text = "MemTotal: 25165824 kB\nMemAvailable: 12582912 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
        with patch.object(runtime.Path, "read_text", return_value=text):
            self.assertEqual(runtime.memory_snapshot(), {"total_mib": 24576, "available_mib": 12288,
                                                        "swap_total_mib": 0, "swap_free_mib": 0})

    def test_host_limit_counts_runtime_nodes_not_observation_scope(self):
        with self.assertRaisesRegex(ValueError, "1000 endpoint hosts"):
            runtime.validate_host_budget(self.network(1000), 256)
        self.assertEqual(runtime.validate_host_budget(self.network(1000), 1000), 1000)

    def test_low_memory_raises_and_saves_last_build_stage(self):
        healthy = {"available_mib": 8000}
        low = {"available_mib": 1500}
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(runtime, "memory_snapshot", side_effect=[healthy, low, low]):
            guard = runtime.BuildGuard(self.network(), {"sources": []}, folder)
            with self.assertRaisesRegex(RuntimeError, "Low available memory"):
                guard.check("building_nodes")
            data = json.loads((Path(folder) / "lifecycle.json").read_text())
            self.assertEqual(data["stage"], "building_nodes")
            # Recording cleanup must work even while memory remains below the reserve.
            guard.record("stopped")
            self.assertEqual(json.loads((Path(folder) / "lifecycle.json").read_text())["stage"], "stopped")

    def test_signal_handlers_unwind_once_and_restore_original_handlers(self):
        watched = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        original = {number: signal.getsignal(number) for number in watched}
        for number in watched:
            with self.subTest(signal=number):
                with self.assertRaises(KeyboardInterrupt):
                    with runtime.graceful_signals():
                        handler = signal.getsignal(number)
                        try:
                            handler(number, None)
                        finally:
                            self.assertTrue(all(signal.getsignal(sig) == signal.SIG_IGN for sig in watched))
                self.assertEqual({sig: signal.getsignal(sig) for sig in watched}, original)

    def test_first_interrupt_during_cleanup_is_deferred_until_cleanup_finishes(self):
        completed = []
        original = signal.getsignal(signal.SIGINT)
        with self.assertRaisesRegex(KeyboardInterrupt, "during cleanup"):
            with runtime.deferred_cleanup_signals():
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                completed.append("owned resources released")
        self.assertEqual(completed, ["owned resources released"])
        self.assertEqual(signal.getsignal(signal.SIGINT), original)


if __name__ == "__main__":
    unittest.main()
