"""Validate explicit lab intent before starting helpers or sending traffic."""
import copy
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re

from .catalog import CLASS_KINDS

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")
    temporary.replace(path)


def number(value, low, high, label, integer=False):
    if type(value) not in ((int,) if integer else (int, float)) or not low <= value <= high or not math.isfinite(value):
        raise ValueError(f"{label} must be {'an integer' if integer else 'finite'} in {low}..{high}")
    return value


def address(value):
    if not isinstance(value, str):
        raise ValueError("Use literal IPv4 addresses")
    parsed = ipaddress.IPv4Address(value)
    if parsed.is_multicast or parsed.is_unspecified or str(parsed) == "255.255.255.255":
        raise ValueError("Use a unicast IPv4 address")
    return str(parsed)


def text(value, label, maximum=256):
    if not isinstance(value, str) or not value or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise ValueError(f"Invalid {label}")
    return value


def identifier(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError(f"Invalid identifier: {value!r}")
    return value


def validate(raw):
    if not isinstance(raw, dict) or raw.get("schema") != "netfish.scanner/v3":
        raise ValueError("Expected schema netfish.scanner/v3")
    plan = copy.deepcopy(raw)
    endpoints, checks = plan.get("endpoints"), plan.get("checks")
    if not isinstance(endpoints, dict) or not 1 <= len(endpoints) <= 64:
        raise ValueError("Declare 1..64 endpoints")
    if not isinstance(checks, list) or not 1 <= len(checks) <= 10000:
        raise ValueError("Declare 1..10000 checks")
    for name, endpoint in endpoints.items():
        identifier(name)
        if not isinstance(endpoint, dict):
            raise ValueError("Endpoint must be an object")
        if not set(endpoint) <= {"ip", "interface", "transport"}:
            raise ValueError("Unknown endpoint fields")
        endpoint["ip"] = address(endpoint.get("ip"))
        transport = endpoint.get("transport", {"kind": "local"})
        endpoint["transport"] = transport
        if not isinstance(transport, dict) or transport.get("kind") not in ("local", "netns", "pid", "ssh"):
            raise ValueError("Endpoint transport must be local, netns, pid, or ssh")
        kind = transport["kind"]
        transport_keys = {"local": {"kind"}, "netns": {"kind", "name"}, "pid": {"kind", "pid"},
                          "ssh": {"kind", "host", "port", "python", "bundle"}}
        if not set(transport) <= transport_keys[kind]:
            raise ValueError("Unknown transport fields")
        if kind == "netns":
            identifier(transport.get("name"))
        if kind == "pid":
            number(transport.get("pid"), 1, 2**31-1, "namespace PID", True)
        if kind == "ssh":
            host = text(transport.get("host"), "SSH host")
            if not re.fullmatch(r"[A-Za-z0-9_.@:-]+", host) or host.startswith("-"):
                raise ValueError("Invalid SSH destination")
            number(transport.get("port", 22), 1, 65535, "SSH port", True)
            text(transport.get("bundle"), "remote bundle path", 1024)
            text(transport.get("python", "python3"), "remote Python path", 1024)
        if "interface" in endpoint:
            text(endpoint["interface"], "interface", 15)
    identifiers = set()
    for check in checks:
        if not isinstance(check, dict):
            raise ValueError("Check must be an object")
        check_id = identifier(check.get("id"))
        if check_id in identifiers:
            raise ValueError("Duplicate check id")
        identifiers.add(check_id)
        kind = check.get("kind")
        if kind not in ("tcp", "udp", "mdns", "multicast", "upnp"):
            raise ValueError(f"Unknown check kind: {kind}")
        if type(check.get("expect")) is not bool:
            raise ValueError("Each check needs boolean expect")
        allowed = {"id", "kind", "expect", "classes", "controls", "timeout", "duration"}
        allowed.update({
            "tcp": {"source", "host", "port", "identity"},
            "udp": {"source", "host", "port", "identity", "echo"},
            "mdns": {"source", "types", "instance"},
            "multicast": {"sender", "member", "excluded", "group", "port", "nonmember", "warmup", "packets_per_second"},
            "upnp": {"source", "witness", "gateway", "gateway_addresses", "target", "internal_port", "external_port", "external_host", "identity", "allow_temporary_mapping"},
        }[kind])
        if not set(check) <= allowed:
            raise ValueError(f"{check_id}: unknown check fields: {sorted(set(check) - allowed)}")
        check.setdefault("classes", [])
        if not isinstance(check["classes"], list) or any(not isinstance(name, str) or name not in CLASS_KINDS or kind not in CLASS_KINDS[name] for name in check["classes"]):
            raise ValueError("Unknown or incompatible class tag")
        check.setdefault("controls", [])
        if not isinstance(check["controls"], list) or any(not isinstance(x, str) for x in check["controls"]):
            raise ValueError("controls must be a list of check ids")
        number(check.setdefault("timeout", 2), .05, 30, "timeout")
        number(check.setdefault("duration", 3), .1, 60, "duration")
        refs = [check.get("source")] if kind != "multicast" else [check.get(key) for key in ("sender", "member", "excluded")]
        if kind == "upnp":
            refs.append(check.get("witness"))
        if any(not isinstance(ref, str) or ref not in endpoints for ref in refs):
            raise ValueError(f"{check_id}: unknown endpoint reference")
        if kind in ("tcp", "udp"):
            check["host"] = address(check.get("host"))
            number(check.get("port"), 1, 65535, "port", True)
            if "identity" in check:
                text(check["identity"], "backend identity")
            if kind == "udp" and "identity" not in check and check.get("echo") is not True:
                raise ValueError("UDP checks require identity or echo: true with a cooperative nonce witness")
        if kind == "mdns":
            if not isinstance(check.get("types"), list) or not 1 <= len(check["types"]) <= 8:
                raise ValueError("mDNS needs 1..8 service types")
            for name in check["types"]:
                text(name, "DNS service type")
            from .wire import dns_query
            dns_query(check["types"])
            text(check.get("instance"), "exact DNS-SD instance")
            if not any(check["instance"].lower().rstrip(".").endswith("." + name.lower().rstrip(".")) for name in check["types"]):
                raise ValueError("mDNS instance must belong to a queried type")
        if kind == "multicast":
            group = ipaddress.IPv4Address(check.get("group"))
            if not group.is_multicast or group in ipaddress.ip_network("224.0.0.0/24"):
                raise ValueError("Use a non-link-local multicast group")
            number(check.get("port"), 1024, 65535, "multicast port", True)
            if len(set(refs)) != 3:
                raise ValueError("Use distinct sender, member and excluded endpoints")
            if type(check.get("nonmember")) is not bool:
                raise ValueError("Multicast needs boolean nonmember")
            if check["nonmember"] and "interface" not in endpoints[check["excluded"]]:
                raise ValueError("Nonmember witness requires an interface")
            number(check.setdefault("warmup", 2), .1, 30, "multicast warmup")
            number(check.setdefault("packets_per_second", 25), 1, 25, "stream packet rate")
        if kind == "upnp":
            for key in ("gateway", "target", "external_host"):
                check[key] = address(check.get(key))
            addresses = check.setdefault("gateway_addresses", [check["gateway"]])
            if not isinstance(addresses, list) or not 1 <= len(addresses) <= 16:
                raise ValueError("Declare gateway address allowlist")
            for item in addresses:
                address(item)
            if check["gateway"] not in addresses:
                raise ValueError("Gateway must be in gateway_addresses")
            for key in ("external_port", "internal_port"):
                number(check.get(key), 1024, 65535, key, True)
            text(check.get("identity"), "mapped backend identity")
            if check.get("allow_temporary_mapping") is not True:
                raise ValueError("UPnP requires allow_temporary_mapping: true in the intent")
        if not check["expect"] and kind != "multicast" and not check["controls"]:
            raise ValueError(f"{check_id}: negative check requires positive health controls")
    by_id = {check["id"]: check for check in checks}
    for check in checks:
        for control in check["controls"]:
            if control not in identifiers or control == check["id"] or not by_id[control]["expect"]:
                raise ValueError("Controls must reference other positive checks")
    remaining, completed = list(checks), set()
    while remaining:
        ready = [c for c in remaining if set(c["controls"]) <= completed]
        if not ready:
            raise ValueError("Control dependency cycle")
        completed.update(c["id"] for c in ready)
        ready_ids = {c["id"] for c in ready}
        remaining = [c for c in remaining if c["id"] not in ready_ids]
    settings = plan.setdefault("settings", {})
    if not isinstance(settings, dict):
        raise ValueError("settings must be an object")
    if not set(settings) <= {"max_concurrent_probes", "max_new_connections_per_second", "workers", "min_free_mib"}:
        raise ValueError("Unknown resource settings")
    number(settings.setdefault("max_concurrent_probes", 32), 1, 500, "max_concurrent_probes", True)
    number(settings.setdefault("max_new_connections_per_second", 25), .01, 100000, "connection rate")
    number(settings.setdefault("workers", 4), 1, 16, "workers", True)
    number(settings.setdefault("min_free_mib", 128), 0, 1048576, "min_free_mib", True)
    if any(c["kind"] == "multicast" for c in checks) and settings["max_concurrent_probes"] < 3:
        raise ValueError("Multicast requires at least three global socket permits")
    # Concurrent UPnP checks cannot share an external mapping slot.
    slots = [(c["external_host"], c["external_port"]) for c in checks if c["kind"] == "upnp"]
    if len(set(slots)) != len(slots):
        raise ValueError("UPnP checks need unique external ports per external address")
    return plan


def load(path):
    path = Path(path)
    if path.stat().st_size > 8_000_000:
        raise ValueError("Manifest exceeds 8 MB")
    return validate(json.loads(path.read_text()))
