#!/usr/bin/env python3
"""Read-only IPv4 observation worker; run inside one source's network namespace.

One JSON job enters stdin and one JSON result leaves stdout. Scapy is optional
and used only for local ARP discovery. TCP probes use the kernel's routing stack.
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import errno
import ipaddress
import json
import math
import socket
import subprocess
import sys
import time
from typing import Any


MAX_TARGETS = 256
MAX_PORTS = 64
MAX_TCP_PROBES = 4096


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _ports(value: Any, label: str) -> list[int]:
    if not isinstance(value, list) or len(value) > MAX_PORTS:
        raise ValueError(f"{label} must be a list of at most {MAX_PORTS} ports")
    if any(type(port) is not int or not 1 <= port <= 65535 for port in value):
        raise ValueError(f"{label} must contain integer ports from 1 through 65535")
    return list(dict.fromkeys(value))


def _vlan(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 4094:
        raise ValueError("VLAN must be an integer from 1 through 4094")
    return value


def _ipv4(value: Any) -> ipaddress.IPv4Address:
    if not isinstance(value, str):
        raise ValueError("IPv4 addresses must be strings")
    address = ipaddress.ip_address(value)
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError("This draft supports IPv4 only")
    if address.is_multicast or address.is_unspecified or str(address) == "255.255.255.255":
        raise ValueError("Targets and source addresses must be unicast IPv4 addresses")
    return address


def validate_job(job: dict[str, Any]) -> dict[str, Any]:
    """Validate all network scope before any packet is sent; normalize a copy."""
    if not isinstance(job, dict) or job.get("mode") not in {"inventory", "segmentation"}:
        raise ValueError("mode must be inventory or segmentation")
    source = job.get("source")
    if not isinstance(source, dict):
        raise ValueError("source must be an object")
    for key in ("name", "interface", "address"):
        if not isinstance(source.get(key), str) or not source[key]:
            raise ValueError(f"source.{key} must be a nonempty string")
    _vlan(source.get("vlan"))
    interface = ipaddress.ip_interface(source["address"])
    _ipv4(str(interface.ip))
    if source.get("gateway") is not None:
        gateway = _ipv4(source["gateway"])
        if gateway not in interface.network:
            raise ValueError("source.gateway must belong to the source subnet")
    normalized = dict(job, source=dict(source))
    for key, default, low, high in (("timeout", 1.0, 0.05, 10.0), ("interval", 0.05, 0.0, 1.0)):
        value = job.get(key, default)
        if type(value) not in (int, float) or not math.isfinite(value) or not low <= value <= high:
            raise ValueError(f"{key} must be between {low} and {high} seconds")
        normalized[key] = float(value)
    normalized["arp"] = job.get("arp", False)
    if type(normalized["arp"]) is not bool:
        raise ValueError("arp must be a boolean")
    if job["mode"] == "segmentation" and (normalized["arp"] or job.get("discovery_cidr")):
        raise ValueError("ARP and CIDR discovery are inventory-only operations")
    normalized["tcp_ports"] = _ports(job.get("tcp_ports", []), "tcp_ports")
    targets = job.get("targets", [])
    if not isinstance(targets, list) or len(targets) > MAX_TARGETS:
        raise ValueError(f"targets must contain at most {MAX_TARGETS} entries")
    normalized["targets"] = []
    for target in targets:
        if not isinstance(target, dict):
            raise ValueError("Each target must be an object")
        address = _ipv4(target.get("ip"))
        vlan = _vlan(target.get("vlan"))
        if job["mode"] == "inventory":
            if vlan != source["vlan"] or address not in interface.network:
                raise ValueError("Inventory targets must be in the source VLAN and subnet")
        elif vlan == source["vlan"]:
            raise ValueError("Segmentation targets must be in a different VLAN")
        name = target.get("name", str(address))
        if not isinstance(name, str) or not name:
            raise ValueError("Target name must be a nonempty string")
        normalized["targets"].append(dict(target, name=name, ip=str(address),
                                         tcp_ports=_ports(target.get("tcp_ports", normalized["tcp_ports"]), "target.tcp_ports")))
    discovery_count = 0
    if job.get("discovery_cidr"):
        if not normalized["arp"]:
            raise ValueError("discovery_cidr requires arp=true")
        subnet = ipaddress.ip_network(job["discovery_cidr"], strict=True)
        if not isinstance(subnet, ipaddress.IPv4Network) or not subnet.subnet_of(interface.network):
            raise ValueError("discovery_cidr must be an IPv4 subnet of the source subnet")
        discovery_count = subnet.num_addresses if subnet.prefixlen >= 31 else subnet.num_addresses - 2
        if discovery_count > MAX_TARGETS:
            raise ValueError(f"discovery_cidr must contain at most {MAX_TARGETS} usable hosts")
        normalized["discovery_cidr"] = str(subnet)
    planned = sum(len(target["tcp_ports"]) for target in normalized["targets"])
    planned += discovery_count * len(normalized["tcp_ports"])
    if planned > MAX_TCP_PROBES:
        raise ValueError(f"Job exceeds the {MAX_TCP_PROBES}-attempt TCP limit")
    if normalized["arp"]:
        arp_candidates(normalized)
    return normalized


def local_inventory(interface: str) -> tuple[dict[str, Any], list[str]]:
    """Read this namespace's runtime state without changing networking."""
    local: dict[str, Any] = {}
    errors = []
    commands = {
        "addresses": ["ip", "-j", "address", "show", "dev", interface],
        "routes": ["ip", "-j", "route", "show", "table", "all"],
        "neighbors": ["ip", "-j", "neigh", "show", "dev", interface],
    }
    for name, command in commands.items():
        try:
            completed = subprocess.run(command, capture_output=True, text=True,
                                       timeout=3, check=True)
            local[name] = json.loads(completed.stdout)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            local[name] = []
            errors.append(f"Cannot read local {name}: {exc}")
    return local, errors


def arp_candidates(job: dict[str, Any]) -> list[str]:
    source_ip = str(ipaddress.ip_interface(job["source"]["address"]).ip)
    candidates = {target["ip"] for target in job["targets"]}
    if job.get("discovery_cidr"):
        candidates.update(str(address) for address in ipaddress.ip_network(job["discovery_cidr"]).hosts())
    candidates.discard(source_ip)
    if len(candidates) > MAX_TARGETS:
        raise ValueError(f"Combined ARP target list exceeds {MAX_TARGETS} addresses")
    return sorted(candidates, key=ipaddress.ip_address)


def discover_arp(job: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect replies on the already VLAN-scoped interface; do not add Dot1Q."""
    candidates = arp_candidates(job)
    if not candidates:
        return []
    try:
        from scapy.all import ARP, Ether, get_if_hwaddr, srp
    except ImportError as exc:
        raise RuntimeError("ARP discovery requires optional Scapy; TCP probes still run") from exc
    source = job["source"]
    mac = get_if_hwaddr(source["interface"])
    source_ip = str(ipaddress.ip_interface(source["address"]).ip)
    request = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1, hwsrc=mac, psrc=source_ip, pdst=candidates)
    answered, _ = srp(request, iface=source["interface"], timeout=job["timeout"],
                      inter=job["interval"], retry=0, verbose=False)
    seen = set()
    neighbors = []
    for _, reply in answered:
        if not reply.haslayer(ARP) or int(reply[ARP].op) != 2:
            continue
        address, responder_mac = str(reply[ARP].psrc), str(reply[ARP].hwsrc)
        if address not in candidates or (address, responder_mac) in seen:
            continue
        seen.add((address, responder_mac))
        neighbors.append({"ip": address, "mac": responder_mac, "vlan": source["vlan"],
                          "evidence": "arp_reply"})
    return neighbors


def tcp_probe(source: dict[str, Any], target: dict[str, Any], port: int,
              timeout: float) -> dict[str, Any]:
    record: dict[str, Any] = {
        "source": source["name"], "source_vlan": source["vlan"],
        "destination": target["ip"], "destination_vlan": target["vlan"],
        "protocol": "tcp", "port": port, "observed_at": timestamp(),
    }
    started = time.monotonic()
    try:
        source_ip = str(ipaddress.ip_interface(source["address"]).ip)
        with socket.create_connection((target["ip"], port), timeout=timeout,
                                      source_address=(source_ip, 0)):
            record["outcome"] = "connected"
    except OSError as exc:
        if isinstance(exc, (TimeoutError, socket.timeout)) or exc.errno == errno.ETIMEDOUT:
            outcome = "timeout"
        elif exc.errno == errno.ECONNREFUSED:
            outcome = "refused"
        elif exc.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN}:
            outcome = "network_unreachable"
        else:
            outcome = "probe_error"
        record.update(outcome=outcome, error=str(exc))
    record["duration_ms"] = round((time.monotonic() - started) * 1000, 3)
    return record


def execute_job(job: dict[str, Any]) -> dict[str, Any]:
    job = validate_job(job)
    result: dict[str, Any] = {
        "mode": job["mode"], "source": job["source"], "started_at": timestamp(),
        "local": {}, "neighbors": [], "observations": [], "errors": [],
    }
    result["local"], local_errors = local_inventory(job["source"]["interface"])
    result["errors"].extend(local_errors)
    if job["arp"]:
        try:
            # Third-party diagnostics must not contaminate the JSON stdout stream.
            with contextlib.redirect_stdout(sys.stderr):
                result["neighbors"] = discover_arp(job)
        except Exception as exc:
            result["errors"].append(f"ARP discovery failed: {exc}")
    targets = list(job["targets"])
    known = {target["ip"] for target in targets}
    for neighbor in result["neighbors"]:
        if neighbor["ip"] not in known:
            targets.append({"name": neighbor["ip"], "ip": neighbor["ip"],
                            "vlan": job["source"]["vlan"], "tcp_ports": job["tcp_ports"]})
            known.add(neighbor["ip"])
    attempted = set()
    for target in targets:
        for port in target["tcp_ports"]:
            key = (target["ip"], port)
            if key in attempted:
                continue
            if attempted and job["interval"]:
                time.sleep(job["interval"])
            attempted.add(key)
            result["observations"].append(tcp_probe(job["source"], target, port, job["timeout"]))
    result["finished_at"] = timestamp()
    return result


def main() -> int:
    try:
        # Large accidental jobs should fail before allocating unbounded input.
        raw = sys.stdin.read(1_000_001)
        if len(raw) > 1_000_000:
            raise ValueError("Job JSON exceeds 1 MB")
        result = execute_job(json.loads(raw))
    except (ValueError, TypeError, KeyError) as exc:
        print(f"Invalid probe job: {exc}", file=sys.stderr)
        print(json.dumps({"error": str(exc)}))
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
