"""Collect a UniFi Network export: python3 -m parsers collect-unifi --url URL -o DIR.

Logs in to a UniFi OS console (UDM, UCG, UDR, Cloud Key) or a self-hosted
Network application with a local account, saves the read-only API responses
the ``unifi`` parser reads, and logs out. Only GET requests follow the login;
nothing on the controller is changed. A read-only (viewer) local account is
enough. Accounts that require two-factor authentication cannot be used.

    UNIFI_PASSWORD=... python3 -m parsers collect-unifi --url https://192.168.1.1 \\
        --username readonly -o my-site-export

The password comes from the ``UNIFI_PASSWORD`` environment variable (or the
variable named by ``--password-env``), or is prompted for; it is never taken
from the command line. Controllers normally present a self-signed certificate,
so ``--insecure`` is needed unless the certificate is trusted.

Secrets are removed before anything is written: every field whose name starts
with ``x_`` (Wi-Fi passphrases, device auth keys, password hashes) and a short
list of others. ``collection.json`` records what was fetched and from which
controller version, without credentials.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import getpass
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import ssl
import sys
from typing import Any
import urllib.error
import urllib.request

# file name -> (path under the site API, required)
ENDPOINTS = {
    "networkconf": ("api/s/{site}/rest/networkconf", True),
    "device": ("api/s/{site}/stat/device", True),
    "portconf": ("api/s/{site}/rest/portconf", False),
    "sta": ("api/s/{site}/stat/sta", False),
    "user": ("api/s/{site}/rest/user", False),
    "firewallrule": ("api/s/{site}/rest/firewallrule", False),
    "firewallgroup": ("api/s/{site}/rest/firewallgroup", False),
    "firewall_zone": ("v2/api/site/{site}/firewall/zone", False),
    "firewall_policy": ("v2/api/site/{site}/firewall-policies", False),
}
SECRET_KEYS = frozenset({"password", "passphrase", "psk", "secret", "authkey", "auth_key", "token", "private_key",
                         "wpa_psk", "radius_secret", "openvpn_configuration", "wireguard_private_key"})
REDACTED = "<redacted>"


class CollectError(RuntimeError):
    """The controller could not be reached, refused the login, or lacks a required endpoint."""


def redact(value: Any) -> Any:
    """Replace secret fields recursively; UniFi marks most of them with an ``x_`` prefix."""
    if isinstance(value, dict):
        return {key: REDACTED if (key.startswith("x_") or key.lower() in SECRET_KEYS) and item not in (None, "", [], {})
                else redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


class Controller:
    def __init__(self, url: str, insecure: bool = False, timeout: float = 20.0):
        self.base = url.rstrip("/")
        if not self.base.startswith(("https://", "http://")):
            raise CollectError("--url must start with https:// or http://")
        context = ssl.create_default_context()
        if insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),
                                                  urllib.request.HTTPCookieProcessor(CookieJar()))
        self.timeout = timeout
        self.prefix = ""
        self.kind = "unknown"
        self.csrf: str | None = None

    def request(self, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
            if self.csrf:
                headers["X-CSRF-Token"] = self.csrf
        request = urllib.request.Request(f"{self.base}/{path}", data=data, headers=headers)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                status, raw, received = response.status, response.read(), response.headers
        except urllib.error.HTTPError as exc:
            status, raw, received = exc.code, exc.read(), exc.headers
            exc.close()
        except ssl.SSLCertVerificationError as exc:
            raise CollectError(f"TLS certificate not trusted ({exc.reason}); pass --insecure for a self-signed "
                               "controller certificate") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, ssl.SSLCertVerificationError):
                raise CollectError("TLS certificate not trusted; pass --insecure for a self-signed controller "
                                   "certificate") from exc
            raise CollectError(f"cannot reach {self.base}: {exc.reason}") from exc
        except (TimeoutError, OSError) as exc:
            raise CollectError(f"cannot reach {self.base}: {exc}") from exc
        self.csrf = received.get("X-CSRF-Token") or received.get("X-Updated-CSRF-Token") or self.csrf
        try:
            return status, json.loads(raw.decode("utf-8-sig")) if raw.strip() else None
        except (ValueError, UnicodeDecodeError):
            return status, None

    def login(self, username: str, password: str) -> None:
        credentials = {"username": username, "password": password}
        # UniFi OS consoles authenticate at /api/auth/login and proxy the Network application;
        # a self-hosted Network application authenticates at /api/login with no prefix.
        attempts = (("api/auth/login", "proxy/network/", "unifi-os"), ("api/login", "", "self-hosted"))
        refused = None
        for path, prefix, kind in attempts:
            status, body = self.request(path, {**credentials, "remember": False})
            if status == 200:
                self.prefix, self.kind = prefix, kind
                return
            if status in (400, 401, 403) and isinstance(body, dict):
                meta = body.get("meta") if isinstance(body.get("meta"), dict) else {}
                message = str(body.get("message") or meta.get("msg") or body.get("code") or status)
                if "2fa" in message.lower() or "mfa" in json.dumps(body).lower():
                    raise CollectError("this account requires two-factor authentication; create a local-only "
                                       "read-only account on the console")
                refused = f"login refused by {path}: {message}"
                if status in (401, 403) or "invalid" in message.lower():
                    break
        raise CollectError(refused or "no UniFi login endpoint answered at this URL (tried /api/auth/login and /api/login)")

    def get(self, path: str) -> tuple[int, Any]:
        return self.request(self.prefix + path)

    def logout(self) -> None:
        try:
            self.request("api/auth/logout" if self.kind == "unifi-os" else "api/logout", {})
        except CollectError:
            pass


def _rows(body: Any) -> list[Any] | None:
    if isinstance(body, dict) and isinstance(body.get("data"), list):
        return body["data"]
    return body if isinstance(body, list) else None


def collect(url: str, username: str, password: str, output: str | Path, site: str = "default",
            insecure: bool = False, keep_secrets: bool = False, timeout: float = 20.0) -> dict[str, Any]:
    """Save every endpoint under ``output`` and return the collection manifest."""
    output = Path(output)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Use a new or empty output directory to preserve earlier exports")
    controller = Controller(url, insecure, timeout)
    controller.login(username, password)
    manifest: dict[str, Any] = {"format_version": 1, "controller": controller.base, "controller_kind": controller.kind,
                                "site": site, "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                "secrets_redacted": not keep_secrets, "files": {}}
    try:
        status, body = controller.get(f"api/s/{site}/stat/sysinfo")
        info = (_rows(body) or [{}])[0] if status == 200 else {}
        manifest["network_version"] = info.get("version") if isinstance(info, dict) else None
        saved: dict[str, list[Any]] = {}
        for name, (path, required) in ENDPOINTS.items():
            path = path.format(site=site)
            status, body = controller.get(path)
            rows = _rows(body) if status == 200 else None
            entry = {"path": path, "status": status, "rows": None if rows is None else len(rows)}
            manifest["files"][name] = entry
            if rows is None:
                if required:
                    hint = f"; site {site!r} may not exist" if status in (401, 403, 404) else ""
                    raise CollectError(f"required endpoint {path} returned HTTP {status}{hint}")
                continue
            saved[name] = rows if keep_secrets else redact(rows)
    finally:
        controller.logout()
    output.mkdir(parents=True, exist_ok=True)
    for name, rows in saved.items():
        (output / f"{name}.json").write_text(json.dumps({"meta": {"rc": "ok"}, "data": rows}, indent=2) + "\n",
                                             encoding="utf-8")
    zone_based = bool(saved.get("firewall_policy") or saved.get("firewall_zone"))
    manifest["firewall_model"] = "zone_based" if zone_based else "classic"
    (output / "collection.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv=None, prog: str = "parsers collect-unifi") -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="console or controller URL, e.g. https://192.168.1.1 or https://host:8443")
    parser.add_argument("-o", "--output", type=Path, required=True, help="new or empty directory for the export")
    parser.add_argument("--username", help="local account name (prompted when omitted)")
    parser.add_argument("--password-env", default="UNIFI_PASSWORD", help="environment variable holding the password")
    parser.add_argument("--site", default="default", help="site name as it appears in the URL (default: default)")
    parser.add_argument("--insecure", action="store_true", help="accept a self-signed or untrusted TLS certificate")
    parser.add_argument("--keep-secrets", action="store_true", help="do not redact passphrases and keys in saved files")
    parser.add_argument("--timeout", type=float, default=20.0, help="seconds per request")
    args = parser.parse_args(argv)
    try:
        username = args.username or input("UniFi username: ")
        password = os.environ.get(args.password_env) or getpass.getpass("UniFi password: ")
        manifest = collect(args.url, username, password, args.output, args.site, args.insecure, args.keep_secrets, args.timeout)
    except (CollectError, ValueError, OSError, EOFError) as exc:
        print(f"{prog}: {exc}", file=sys.stderr)
        return 2
    for name, entry in manifest["files"].items():
        state = f"{entry['rows']} rows" if entry["rows"] is not None else f"not available (HTTP {entry['status']})"
        print(f"  {name + '.json':22} {state}")
    print(f"Saved {manifest['controller_kind']} export (Network {manifest.get('network_version') or 'unknown'}, "
          f"{manifest['firewall_model']} firewall) to {args.output}")
    print(f"Next: python3 -m parsers import {args.output} --deployment deployment.json -o BUNDLE_DIR")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
