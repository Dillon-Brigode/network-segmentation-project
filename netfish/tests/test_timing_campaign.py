"""Check the timing evidence and nonprivileged preparation entry point."""

import contextlib
import io
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

from netfish.timing_campaign import main, timing, write_summary
from netfish.timing_fixtures import RULES


class TimingCampaignTests(unittest.TestCase):
    def test_measurement_includes_publication_and_brackets_application(self):
        activation = {"started_monotonic": 12.0, "confirmed_monotonic": 12.125}
        probe = {"started_monotonic": 12.25, "completed_monotonic": 12.5}
        measurement = timing(activation, probe, 12.75)
        self.assertEqual(measurement["lower_seconds"], 0.625)
        self.assertEqual(measurement["upper_seconds"], 0.750)

    def test_stale_and_unpublished_probes_do_not_count(self):
        activation = {"started_monotonic": 12.0, "confirmed_monotonic": 12.125}
        probe = {"started_monotonic": 12.0, "completed_monotonic": 12.25}
        with self.assertRaisesRegex(ValueError, "start after activation"):
            timing(activation, probe, 13.0)
        with self.assertRaisesRegex(ValueError, "finish before the alert"):
            timing(activation, dict(probe, started_monotonic=12.2), 12.24)

    def test_default_plan_preserves_all_three_exact_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["plan", "-o", str(root)]), 0)
            manifest = json.loads((root / "manifest.json").read_text())
            self.assertEqual(tuple(fixture["rule"] for fixture in manifest["fixtures"]), RULES)
            for fixture in manifest["fixtures"]:
                case = root / "fixtures" / fixture["rule"]
                for name in ("baseline/network.json", "mutant/network.json", "mutation.json"):
                    self.assertTrue((case / name).is_file())
            summary = json.loads((root / "summary.json").read_text())
            self.assertEqual(summary["status"], "planned")
            self.assertFalse((root / "trials").exists())

    def test_summary_counts_only_fully_confirmed_trials_as_measurements(self):
        rule = RULES[0]
        fault = {"timing": {"lower_seconds": 1.0, "upper_seconds": 1.25}}
        trials = [{"rule": rule, "status": "detected", "fault": fault},
                  {"rule": rule, "status": "restoration_failed", "fault": fault}]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report = {"trials": trials}
            write_summary(root, report, [rule])
            self.assertEqual(report["latency_by_class"][0]["attempted"], 2)
            self.assertEqual(report["latency_by_class"][0]["measured"], 1)
            self.assertEqual(report["latency_by_class"][0]["median_upper_seconds"], 1.25)

    def test_interrupt_reports_request_and_confirmed_cleanup(self):
        def interrupt_trial(_fixture, folder, _attempts, _interval, _record):
            lifecycle = folder / "runtime" / "lifecycle.json"
            lifecycle.parent.mkdir(parents=True)
            try:
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
            finally:
                lifecycle.write_text(json.dumps({"stage": "stopped", "errors": []}))

        with tempfile.TemporaryDirectory() as folder:
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                    patch("netfish.timing_campaign.os.geteuid", return_value=0), \
                    patch("netfish.timing_campaign.locked", return_value=contextlib.nullcontext()), \
                    patch("netfish.timing_campaign.run_trial", side_effect=interrupt_trial):
                code = main(["run", "--rule", RULES[0], "-o", folder])
            self.assertEqual(code, 130)
            self.assertIn("starting Mininet", stdout.getvalue())
            self.assertIn("Stop requested", stderr.getvalue())
            self.assertIn("Mininet cleanup confirmed", stdout.getvalue())
            report = json.loads((Path(folder) / "summary.json").read_text())
            self.assertEqual(report["counts"], {"interrupted": 1})
            self.assertTrue(report["trials"][0]["cleanup_confirmed"])

    def test_setup_exception_preserves_traceback_and_terminal_trial_status(self):
        def broken_trial(_fixture, folder, _attempts, _interval, _record):
            lifecycle = folder / "runtime" / "lifecycle.json"
            lifecycle.parent.mkdir(parents=True)
            lifecycle.write_text(json.dumps({"stage": "stopped", "errors": []}))
            raise AttributeError("fixture setup failed")

        with (tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()),
              contextlib.redirect_stderr(io.StringIO()), patch("netfish.timing_campaign.os.geteuid", return_value=0),
              patch("netfish.timing_campaign.locked", return_value=contextlib.nullcontext()),
              patch("netfish.timing_campaign.run_trial", side_effect=broken_trial)):
            code = main(["run", "--rule", RULES[0], "--repetitions", "1", "-o", folder])
            report = json.loads((Path(folder) / "summary.json").read_text())
        self.assertEqual(code, 2)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["trials"][0]["status"], "error")
        self.assertIn("AttributeError: fixture setup failed", report["trials"][0]["traceback"])
