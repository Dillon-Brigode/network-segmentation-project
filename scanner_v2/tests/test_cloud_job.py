"""Cloud publication boundaries; no network requests or live Mininet builds."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / "cloud_job.py"
SPEC = importlib.util.spec_from_file_location("netfish_cloud_job", PATH)
cloud = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cloud)


class CloudJobTests(unittest.TestCase):
    def test_local_execution_is_rejected_before_creating_output(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            output = Path(directory) / "reports"
            with self.assertRaisesRegex(RuntimeError, "only on GitHub-hosted"):
                cloud.main(["small", "-o", str(output)])
            self.assertFalse(output.exists())

    def test_missing_batch_summary_is_reported_as_missing_evidence(self):
        text = cloud.report_text("super-large", None, {"state": "failed", "error": "memory reserve"})
        self.assertIn("No complete batch summary", text)
        self.assertIn("memory reserve", text)
        self.assertNotIn("| baseline", text)

    def test_report_preserves_inconclusive_results_and_timing_limit(self):
        data = {"phase": "aborted", "cases": [{"case_id": "fault", "rule": "DEFAULT_ACTION_FLIP",
                "status": "inconclusive", "metrics": {"evaluated": 5, "inconclusive": 1,
                "security_violations": 2, "availability_violations": 0}}]}
        text = cloud.report_text("small", data, {"state": "failed"})
        self.assertIn("inconclusive | 5 | 1 | 2 | 0", text)
        self.assertIn("time-to-detect is not measured", text)

    def test_publication_uses_unique_result_branch_and_advances_only_that_branch(self):
        env = {"GITHUB_REPOSITORY": "owner/project", "GITHUB_TOKEN": "test-not-a-real-token",
               "GITHUB_REF_NAME": "codex/cloud-netfish-test", "GITHUB_RUN_ID": "123",
               "GITHUB_RUN_ATTEMPT": "1"}
        with patch.dict(os.environ, env):
            publisher = cloud.Publisher("small")
        calls = []
        def api(method, path, payload=None):
            calls.append((method, path, payload))
            return {"sha": f"sha-{len(calls)}"}
        publisher.api = api
        publisher.publish({"status.json": "starting"})
        first_head = publisher.head
        publisher.publish({"status.json": "completed"})
        self.assertEqual(calls[1][2]["parents"], [])
        self.assertEqual(calls[4][2]["parents"], [first_head])
        self.assertEqual(calls[2][2]["ref"],
                         "refs/heads/netfish-results/codex/cloud-netfish-test/small-123-1")
        self.assertEqual(calls[5][0], "PATCH")
        self.assertNotIn("main", calls[5][1])
        self.assertFalse(calls[5][2]["force"])


if __name__ == "__main__":
    unittest.main()
