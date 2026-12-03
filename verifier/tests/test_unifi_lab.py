import json
from pathlib import Path
import tempfile
import unittest

from netfish.scanner.model import digest
from verifier.unifi_lab import verify


class UniFiVerificationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        (self.folder / "checks").mkdir()
        self.plan = {"endpoints": {"vlan-1": {"ip": "192.0.2.10"}, "vlan-8": {"ip": "198.51.100.10"}},
                     "checks": [
                         {"id": "health-vlan-8", "kind": "tcp", "source": "vlan-8", "host": "198.51.100.10",
                          "port": 47880, "identity": "vlan-8", "expect": True, "controls": []},
                         {"id": "vlan-1-to-8", "kind": "tcp", "source": "vlan-1", "host": "198.51.100.10",
                          "port": 47880, "identity": "vlan-8", "expect": False, "controls": ["health-vlan-8"]},
                     ]}

    def write(self, path, data):
        (self.folder / path).write_text(json.dumps(data))

    def connected(self, source):
        return {"connected": True, "outcome": "connected", "nonce": "trial",
                "backend": {"nonce": "trial", "identity": "vlan-8", "local": ["198.51.100.10", 47880],
                            "peer": [source, 45000]}}

    def save(self, health, remote):
        self.write("intent.json", self.plan)
        observations = []
        for check, evidence in zip(self.plan["checks"], (health, remote)):
            path = f"checks/{check['id']}.json"
            row = {"id": check["id"], "kind": "tcp", "expected": check["expect"], "completed_at": "finished",
                   "status": "pass"}
            self.write(path, dict(row, evidence=evidence))
            observations.append(dict(row, evidence_file=path))
        self.write("results.json", {"status": "completed", "intent_hash": digest(self.plan), "observations": observations})

    def test_verifier_uses_raw_connections_instead_of_scanner_status(self):
        self.save(self.connected("198.51.100.10"), self.connected("192.0.2.10"))
        result = verify(self.plan, self.folder)
        self.assertEqual(result["counts"], {"pass": 1, "violation": 1})
        self.assertEqual(result["records"][1]["verdict"], "unexpected_reachability")
        self.assertEqual(result["records"][1]["scanner_status"], "pass")

    def test_failed_health_control_keeps_denied_path_inconclusive(self):
        self.save({"connected": False, "outcome": "refused"}, {"connected": False, "outcome": "timeout"})
        result = verify(self.plan, self.folder)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["counts"], {"inconclusive": 2})

    def test_altered_intent_is_rejected(self):
        self.save(self.connected("198.51.100.10"), self.connected("192.0.2.10"))
        self.plan["checks"][1]["expect"] = True
        with self.assertRaisesRegex(ValueError, "frozen verification plan"):
            verify(self.plan, self.folder)
