"""UniFi collector and field check against a stand-in controller.

The stand-in serves the sample export through the same paths, login flows and
envelopes as a UniFi OS console and a self-hosted Network application. It
checks the collector's requests and file handling; it is not a real
controller, so it cannot confirm the API paths themselves.
"""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from parsers import cli, parse_config
from parsers.unifi_check import check_export
from parsers.unifi_collect import CollectError, ENDPOINTS, REDACTED, collect, redact

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "examples" / "unifi-sample-export"
DEPLOYMENT = json.loads((SAMPLE / "deployment.json").read_text())


class FakeController:
    """kind 'unifi-os' proxies under /proxy/network; 'self-hosted' serves at the root."""

    def __init__(self, kind: str, variant: str = "classic", two_factor: bool = False, missing=()):
        self.kind, self.two_factor, self.missing = kind, two_factor, set(missing)
        self.data = {p.stem: json.loads(p.read_text())["data"] for p in (SAMPLE / variant).glob("*.json")}
        self.data["networkconf"][0]["x_ipsec_pre_shared_key"] = "hunter2"
        self.requests: list[tuple[str, str]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, body, cookie=False):
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if cookie:
                    self.send_header("Set-Cookie", "session=ok; Path=/")
                    self.send_header("X-CSRF-Token", "csrf")
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                outer.requests.append(("POST", self.path))
                login = "/api/auth/login" if outer.kind == "unifi-os" else "/api/login"
                if self.path == login:
                    if outer.two_factor:
                        return self.reply(401, {"code": "MFA_AUTH_REQUIRED", "message": "2fa token required"})
                    if body.get("password") != "s3cr3t-pw":
                        return self.reply(401 if outer.kind == "unifi-os" else 400,
                                          {"meta": {"rc": "error", "msg": "api.err.Invalid"}, "data": []})
                    return self.reply(200, {"meta": {"rc": "ok"}, "data": []}, cookie=True)
                if self.path in ("/api/auth/logout", "/api/logout"):
                    return self.reply(200, {})
                self.reply(404, {})

            def do_GET(self):
                outer.requests.append(("GET", self.path))
                if "session=ok" not in (self.headers.get("Cookie") or ""):
                    return self.reply(401, {"meta": {"rc": "error", "msg": "api.err.LoginRequired"}})
                prefix = "/proxy/network/" if outer.kind == "unifi-os" else "/"
                if not self.path.startswith(prefix):
                    return self.reply(404, {})
                path = self.path[len(prefix):]
                if path == "api/s/default/stat/sysinfo":
                    return self.reply(200, {"meta": {"rc": "ok"}, "data": [{"version": "9.9.9-test"}]})
                for name, (template, _) in ENDPOINTS.items():
                    if path == template.format(site="default") and name in outer.data and name not in outer.missing:
                        rows = outer.data[name]
                        return self.reply(200, rows if path.startswith("v2/") else {"meta": {"rc": "ok"}, "data": rows})
                self.reply(404, {})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class CollectTests(unittest.TestCase):
    def controller(self, *args, **kwargs) -> FakeController:
        controller = FakeController(*args, **kwargs)
        self.addCleanup(controller.close)
        return controller

    def test_both_controller_kinds_collect_an_importable_export(self):
        for kind, variant, model in (("unifi-os", "zone-based", "zone_based"), ("self-hosted", "classic", "classic")):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                controller = self.controller(kind, variant)
                out = Path(tmp) / "export"
                manifest = collect(controller.url, "readonly", "s3cr3t-pw", out)
                self.assertEqual((manifest["controller_kind"], manifest["firewall_model"], manifest["network_version"]),
                                 (kind, model, "9.9.9-test"))
                expected = {p.name for p in (SAMPLE / variant).glob("*.json")} | {"collection.json"}
                self.assertEqual({p.name for p in out.iterdir()}, expected)
                self.assertNotIn("s3cr3t-pw", (out / "collection.json").read_text())
                collected, sample = parse_config(out, DEPLOYMENT), parse_config(SAMPLE / variant, DEPLOYMENT)
                self.assertEqual(collected[0].baseline_hash(), sample[0].baseline_hash())
                methods = [m for m, path in controller.requests if "login" not in path and "logout" not in path]
                self.assertEqual(set(methods), {"GET"}, "only read requests follow the login")
                self.assertEqual(controller.requests[-1][1], "/api/auth/logout" if kind == "unifi-os" else "/api/logout")
                self.assertEqual(check_export(out)["findings"], [])

    def test_secrets_are_redacted_unless_kept(self):
        self.assertEqual(redact({"x_passphrase": "a", "name": "n", "nested": [{"psk": "b", "x_empty": ""}]}),
                         {"x_passphrase": REDACTED, "name": "n", "nested": [{"psk": REDACTED, "x_empty": ""}]})
        controller = self.controller("unifi-os")
        with tempfile.TemporaryDirectory() as tmp:
            collect(controller.url, "readonly", "s3cr3t-pw", Path(tmp) / "a")
            self.assertNotIn("hunter2", (Path(tmp) / "a" / "networkconf.json").read_text())
            collect(controller.url, "readonly", "s3cr3t-pw", Path(tmp) / "b", keep_secrets=True)
            self.assertIn("hunter2", (Path(tmp) / "b" / "networkconf.json").read_text())

    def test_failures_write_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "export"
            for kind in ("unifi-os", "self-hosted"):
                with self.assertRaisesRegex(CollectError, "login refused"):
                    collect(self.controller(kind).url, "readonly", "wrong", out)
            with self.assertRaisesRegex(CollectError, "two-factor"):
                collect(self.controller("unifi-os", two_factor=True).url, "readonly", "s3cr3t-pw", out)
            with self.assertRaisesRegex(CollectError, "required endpoint .*stat/device"):
                collect(self.controller("unifi-os", missing={"device"}).url, "readonly", "s3cr3t-pw", out)
            with self.assertRaisesRegex(CollectError, "site 'lab' may not exist"):
                collect(self.controller("self-hosted").url, "readonly", "s3cr3t-pw", out, site="lab")
            with self.assertRaisesRegex(CollectError, "must start with"):
                collect("192.168.1.1", "a", "b", out)
            self.assertFalse(out.exists())
            optional = collect(self.controller("self-hosted", missing={"portconf", "user"}).url, "readonly", "s3cr3t-pw", out)
            self.assertEqual(optional["files"]["portconf"], {"path": "api/s/default/rest/portconf", "status": 404, "rows": None})
            self.assertFalse((out / "portconf.json").exists())
            with self.assertRaisesRegex(ValueError, "new or empty"):
                collect(self.controller("self-hosted").url, "readonly", "s3cr3t-pw", out)

    def test_cli_reads_the_password_from_the_environment(self):
        controller = self.controller("unifi-os")
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            with mock.patch.dict(os.environ, {"UNIFI_PASSWORD": "s3cr3t-pw"}):
                self.assertEqual(cli.main(["collect-unifi", "--url", controller.url, "--username", "readonly",
                                           "-o", str(Path(tmp) / "ok")]), 0)
            with mock.patch.dict(os.environ, {"SITE_PW": "wrong"}):
                self.assertEqual(cli.main(["collect-unifi", "--url", controller.url, "--username", "readonly",
                                           "--password-env", "SITE_PW", "-o", str(Path(tmp) / "bad")]), 2)
            self.assertIn("networkconf.json", out.getvalue())
            self.assertNotIn("s3cr3t-pw", out.getvalue())


class CheckTests(unittest.TestCase):
    def test_samples_are_clean_and_field_drift_is_reported(self):
        for variant in ("classic", "zone-based"):
            self.assertEqual(check_export(SAMPLE / variant)["findings"], [], variant)
        with tempfile.TemporaryDirectory() as tmp:
            for path in (SAMPLE / "zone-based").glob("*.json"):
                (Path(tmp) / path.name).write_text(path.read_text())
            networks = json.loads((Path(tmp) / "networkconf.json").read_text())
            for row in networks["data"]:
                row["network_purpose"] = row.pop("purpose")
            (Path(tmp) / "networkconf.json").write_text(json.dumps(networks))
            policies = json.loads((Path(tmp) / "firewall_policy.json").read_text())
            policies["data"][0]["source"]["matching_target"] = "CLIENT"
            policies["data"][1]["action"] = "ALLOW_RETURN"
            (Path(tmp) / "firewall_policy.json").write_text(json.dumps(policies))
            (Path(tmp) / "device.json").write_text(json.dumps([{"mac": "aa:00:00:00:00:02", "type": "usw"}]))
            report = check_export(tmp)
            joined = " | ".join(report["findings"])
            for text in ("'purpose' is absent", "source.matching_target", "CLIENT", "ALLOW_RETURN"):
                self.assertIn(text, joined)
            self.assertTrue(any("0 gateway devices" in note for note in report["notes"]))
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["check-unifi", tmp]), 1)
            self.assertIn("FINDING", out.getvalue())


if __name__ == "__main__":
    unittest.main()
