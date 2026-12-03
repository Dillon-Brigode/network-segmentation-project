"""Run or plan segmentation checks on a dedicated UniFi test VM."""

import argparse
import asyncio
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, replace
import fcntl
import getpass
from ipaddress import IPv4Address
from itertools import chain, islice, permutations
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
from urllib.parse import urlsplit
import uuid

from parsers.common import ParseError, write_import
from parsers.unifi import FILES, UnifiImporter, load_export
from parsers.unifi_check import check_export
from parsers.unifi_collect import collect
from parsers.unifi_lab import LabPolicy
from verifier.unifi_lab import verify

from .scanner.cli import run_with_signals
from .scanner.model import number, validate, write_json
from .unifi_protocols import inventory, run_protocols


@dataclass(frozen=True)
class Config:
    trunk_interface: str
    native_vlan: int | None
    tcp_port: int
    vlans: dict[int, IPv4Address | None]


def read_config(path, all_vlans=False, trunk_interface=None, native_vlan=None):
    raw = json.loads(path.read_text()) if path else {}
    if not isinstance(raw, dict) or not raw.keys() <= {"trunk_interface", "native_vlan", "tcp_port", "vlans"}:
        raise ValueError("Use trunk_interface, native_vlan, tcp_port, and vlans in the lab config")
    interface = trunk_interface if trunk_interface is not None else raw.get("trunk_interface")
    if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", interface) or interface == "lo":
        raise ValueError("trunk_interface must name the VM's dedicated test NIC")
    choices = raw.get("vlans", {} if all_vlans else None)
    if not isinstance(choices, dict) or not (0 if all_vlans else 2) <= len(choices) <= 64:
        raise ValueError("Declare 2 to 64 VLANs or use --all-vlans")
    vlans = {}
    for key, address in choices.items():
        if (not re.fullmatch(r"[1-9][0-9]{0,3}", key) or int(key) > 4094
                or (address is not None and not isinstance(address, str))):
            raise ValueError("Each VLAN must use a decimal ID in 1..4094 and an IPv4 address or null")
        vlans[int(key)] = None if address is None else IPv4Address(address)
    fixed = [address for address in vlans.values() if address is not None]
    if len(set(fixed)) != len(fixed):
        raise ValueError("Reserve a distinct IPv4 address for each VLAN")
    native = native_vlan if native_vlan is not None else raw.get("native_vlan")
    if native is not None:
        number(native, 1, 4094, "native VLAN", True)
    port = number(raw.get("tcp_port", 47880), 1024, 65535, "TCP test port", True)
    return Config(interface, native, port, dict(sorted(vlans.items())))


def collect_export(args, destination):
    if args.export:
        source = args.export.resolve()
        if not source.is_dir() or source in destination.resolve().parents:
            raise ValueError("Use an existing export and an output directory outside it")
        destination.mkdir()
        for name in (*FILES, "collection"):
            path = source / (name + ".json")
            if path.is_file():
                shutil.copyfile(path, destination / path.name)
        return
    url = args.url or input("UniFi gateway HTTPS URL: ").strip()
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("Enter the console's direct HTTPS URL, such as https://192.168.1.1")
    username = args.username or input("UniFi local viewer username: ").strip()
    collect(url, username, getpass.getpass("UniFi local viewer password: "), destination,
            site=args.site, insecure=args.insecure)


def audit_import(export, imports, files, directory):
    # Preserve the general import diagnosis even when some policies cannot be
    # expressed in the bundle. The test pairs are evaluated against raw rules.
    importer = UnifiImporter(export)
    importer.report.files = files
    try:
        bundle, report = importer.run(str(imports))
    except (ParseError, TypeError, KeyError) as exc:
        importer.report.warnings.append(str(exc))
        write_import(None, importer.report, directory)
        return {"status": "error", "reason": str(exc)}
    write_import(None if report.unsupported else bundle, report, directory)
    return {"status": "unsupported" if report.unsupported else "complete", "unsupported": len(report.unsupported)}


def is_test_host(address, network):
    return (address in network.subnet and address not in (network.subnet.network_address,
            network.subnet.broadcast_address, network.gateway.ip) and not (address.is_unspecified
            or address.is_multicast or address.is_loopback or address.is_link_local))


def automatic_addresses(network, row, occupied, files):
    if not {"sta", "user"} <= files.keys():
        return [], "UniFi export is missing active clients or client reservations"
    if row.get("dhcpd_enabled") is not True:
        return [], "UniFi does not report an enabled local DHCP pool"
    try:
        start = IPv4Address(row.get("dhcpd_start"))
        stop = IPv4Address(row.get("dhcpd_stop"))
    except (TypeError, ValueError):
        return [], "UniFi did not report both IPv4 DHCP pool bounds"
    if start > stop or not all(is_test_host(bound, network) for bound in (start, stop)):
        return [], "UniFi reported invalid DHCP pool bounds for this subnet"
    outside_pool = chain(range(int(stop) + 1, int(network.subnet.broadcast_address)),
                         range(int(start) - 1, int(network.subnet.network_address), -1))
    candidates = (IPv4Address(value) for value in outside_pool)
    choices = list(islice((str(ip) for ip in candidates if is_test_host(ip, network) and str(ip) not in occupied), 3))
    return choices, None if choices else "No unassigned IPv4 candidates outside the exported DHCP pool"


def plan_networks(config, policy, export, files, mac):
    active = {row.get("ip"): str(row.get("mac", "")).lower() for row in export["sta"]}
    reserved = {row.get("fixed_ip"): str(row.get("mac", "")).lower()
                for row in export["user"] if row.get("use_fixedip")}
    occupied = {row[key] for table in ("sta", "user", "device") for row in export[table]
                for key in ("ip", "last_ip", "fixed_ip") if isinstance(row.get(key), str)}
    rows = {row.get("_id"): row for row in export["networkconf"] if isinstance(row.get("_id"), str)}
    networks = {}
    for vlan, address in config.vlans.items():
        network = policy.networks.get(vlan)
        if network is None:
            raise ValueError(f"VLAN {vlan} is absent from the exported routed IPv4 networks")
        if address is not None and not is_test_host(address, network):
            raise ValueError(f"VLAN {vlan}: use a host address in {network.subnet} distinct from the gateway")
        for inventory in (active, reserved):
            if address is not None and mac and str(address) in inventory and inventory[str(address)] != mac:
                raise ValueError(f"VLAN {vlan}: test address is already assigned in the UniFi export")
        entry = {"name": network.name, "address": str(address) if address is not None else None,
                 "subnet": str(network.subnet), "gateway": str(network.gateway.ip),
                 "prefix": network.subnet.prefixlen, "tagged": vlan != config.native_vlan}
        if address is None:
            choices, error = automatic_addresses(network, rows[network.id], occupied, files)
            entry["address_candidates"] = choices
            if choices:
                entry["address"] = choices[0]
            else:
                entry["address_error"] = error
        networks[vlan] = entry
    return networks


def plan_paths(config, policy, networks, mac):
    paths = []
    for source, target in permutations(networks, 2):
        source_ip, target_ip = networks[source]["address"], networks[target]["address"]
        if source_ip and target_ip:
            decision = policy.decide(source, source_ip, target, target_ip, config.tcp_port,
                                     source_mac=mac, destination_mac=mac)
        else:
            missing = source if not source_ip else target
            decision = {"action": "unknown", "origin": None,
                        "reason": f"No test IPv4 address for VLAN {missing}: {networks[missing]['address_error']}"}
        paths.append({"id": f"vlan-{source}-to-{target}", "source_vlan": source, "destination_vlan": target,
                      **decision})
    return {"trunk_interface": config.trunk_interface, "native_vlan": config.native_vlan,
            "tcp_port": config.tcp_port, "vlans": networks, "paths": paths}


def command(*args, duplicate_probe=False):
    result = subprocess.run(args, capture_output=True, text=True, timeout=12, check=False)
    if duplicate_probe and result.returncode == 1 and not result.stderr.strip():
        return None
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise RuntimeError(f"{' '.join(args)}: {detail}")
    return result.stdout


def trunk_details(interface):
    for tool in ("ip", "arping"):
        if shutil.which(tool) is None:
            raise ValueError(f"Install {tool} on the Ubuntu VM")
    rows = json.loads(command("ip", "-j", "address", "show", "dev", interface))
    if len(rows) != 1:
        raise ValueError("The dedicated test NIC must be visible in the VM")
    nic = rows[0]
    if nic.get("link_type") != "ether" or nic.get("master") or any(addr.get("family") == "inet" or addr.get("scope") == "global"
                                for addr in nic.get("addr_info", [])):
        raise ValueError("The test NIC must be dedicated and have no IPv4 or global IPv6 address")
    for family in ("-4", "-6"):
        routes = json.loads(command("ip", "-j", family, "route", "show", "table", "all", "dev", interface))
        if any(route.get("dst") == "default" for route in routes):
            raise ValueError("The test NIC must have no default route")
    if not {"UP", "LOWER_UP"} <= set(nic.get("flags", [])):
        raise ValueError("Bring up the dedicated test NIC and check its virtual cable")
    mac = nic.get("address", "").lower()
    if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac) or mac == "00:00:00:00:00:00":
        raise ValueError("The dedicated test NIC must have an Ethernet MAC address")
    return {"interface": interface, "ifindex": nic["ifindex"], "mac": mac,
            "scope": "VM link state. Per-VLAN gateway ARP results test the configured trunk path."}


@contextmanager
def trunk_lock(index):
    directory = Path("/run/netfish-unifi")
    directory.mkdir(mode=0o700, exist_ok=True)
    with (directory / str(index)).open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("Another Netfish run owns this test NIC") from exc
        yield


class Namespaces:
    def __init__(self, config, output):
        self.config = config
        self.output = output
        self.prefix = "nf" + uuid.uuid4().hex[:8]
        self.namespaces = []
        self.links = set()
        self.listeners = []
        self.cleanup_errors = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for listener in reversed(self.listeners):
            try:
                if listener.poll() is None:
                    listener.terminate()
                try:
                    listener.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    listener.kill()
                    listener.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired) as exc:
                self.cleanup_errors.append(str(exc))
        for link in sorted(self.links):
            self.remove("ip", "link", "delete", "dev", link)
        for namespace in reversed(self.namespaces):
            self.remove("ip", "netns", "delete", namespace)

    def remove(self, *args):
        try:
            command(*args)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            self.cleanup_errors.append(str(exc))

    def select_address(self, network, probe):
        candidates = network.get("address_candidates", [network["address"]])
        for address in candidates:
            if command(*probe, address, duplicate_probe=True) is not None:
                network["address"] = address
                return address
        reason = network.get("address_error") or "An ARP conflict was reported for every candidate"
        if "address_candidates" in network:
            network["address"] = None
            network["address_error"] = reason
        raise RuntimeError(reason)

    def prepare(self, vlan, network):
        namespace = f"{self.prefix}-{vlan}"
        link = f"{self.prefix}{vlan}"
        probe = ("arping", "-q", "-D", "-c", "2", "-w", "3", "-I")
        if not network["tagged"]:
            address = self.select_address(network, (*probe, self.config.trunk_interface))
        command("ip", "netns", "add", namespace)
        self.namespaces.append(namespace)
        mode = ("vlan", "id", str(vlan)) if network["tagged"] else ("ipvlan", "mode", "l2", "private")
        command("ip", "link", "add", "link", self.config.trunk_interface, "name", link, "type", *mode)
        self.links.add(link)
        command("ip", "link", "set", "dev", link, "netns", namespace)
        self.links.remove(link)
        prefix = ("ip", "-n", namespace)
        execute = ("ip", "netns", "exec", namespace)
        command(*prefix, "link", "set", "lo", "up")
        command(*prefix, "link", "set", link, "up")
        if network["tagged"]:
            address = self.select_address(network, (*execute, *probe, link))
        command(*prefix, "address", "add", f"{address}/{network['prefix']}", "dev", link)
        command(*execute, "arping", "-q", "-c", "1", "-w", "3", "-I", link,
                "-s", address, network["gateway"])
        identity = f"vlan-{vlan}"
        ready = self.output / f"{identity}.ready.json"
        with (self.output / f"{identity}.log").open("w") as log:
            listener = subprocess.Popen((*execute, sys.executable, "-u", "-B", "-m", "netfish.scanner", "serve",
                                         "--ip", address, "--ports", str(self.config.tcp_port),
                                         "--identity", identity, "--ready", str(ready)),
                                        stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        self.listeners.append(listener)
        deadline = time.monotonic() + 5
        while not ready.is_file():
            if listener.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"Test listener did not become ready on VLAN {vlan}. See {identity}.log")
            time.sleep(0.05)
        return {"ip": address, "interface": link, "transport": {"kind": "netns", "name": namespace}}

    def add_routes(self, vlan, endpoints, network):
        source = endpoints[vlan]
        for other_vlan, endpoint in endpoints.items():
            if other_vlan != vlan:
                command("ip", "-n", source["transport"]["name"], "route", "add", f"{endpoint['ip']}/32",
                        "via", network["gateway"], "dev", source["interface"])


def scanner_plan(plan, endpoints):
    checks = [{"id": f"health-vlan-{vlan}", "kind": "tcp", "source": f"vlan-{vlan}",
               "host": ep["ip"], "port": plan["tcp_port"], "identity": f"vlan-{vlan}", "expect": True}
              for vlan, ep in endpoints.items()]
    for path in plan["paths"]:
        source, target = path["source_vlan"], path["destination_vlan"]
        if path["action"] == "unknown" or source not in endpoints or target not in endpoints:
            continue
        checks.append({"id": path["id"], "kind": "tcp", "source": f"vlan-{source}",
                       "host": endpoints[target]["ip"], "port": plan["tcp_port"], "identity": f"vlan-{target}",
                       "expect": path["action"] == "allow", "controls": [f"health-vlan-{source}", f"health-vlan-{target}"]})
    return validate({"schema": "netfish.scanner/v3", "endpoints": {f"vlan-{v}": e for v, e in endpoints.items()},
                     "checks": checks, "origin": {"scope": "UniFi IPv4 TCP lab witnesses"}})


def results_for(plan, observations, offline):
    observed = {row["id"]: row for row in observations}
    paths = []
    for row in plan["paths"]:
        result = observed.get(row["id"])
        if result:
            status, reason = result["status"], result.get("reason") or result.get("error")
        elif row["action"] == "unknown":
            status, reason = "inconclusive", row["reason"]
        else:
            status, reason = ("planned", None) if offline else ("not_run", "See VLAN and scanner status")
        paths.append({**row, "status": status, "result_reason": reason})
    return paths


def run_lab(config, directory, plan, summary, trunk, policy, export, protocols=True, igmp=None):
    runtime = directory / "runtime"
    runtime.mkdir()
    lab = Namespaces(config, runtime)
    endpoints = {}
    try:
        with trunk_lock(trunk["ifindex"]), lab:
            for vlan, network in plan["vlans"].items():
                try:
                    if network.get("address_error"):
                        raise RuntimeError(network["address_error"])
                    endpoints[vlan] = lab.prepare(vlan, network)
                    summary["vlans"][vlan] = {"status": "ready", "endpoint": endpoints[vlan]}
                except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                    summary["vlans"][vlan] = {"status": "error", "reason": str(exc)}
                print(f"VLAN {vlan}: {summary['vlans'][vlan]['status']}", flush=True)
                write_json(directory / "summary.json", summary)
            plan.update(plan_paths(config, policy, plan["vlans"], trunk["mac"]))
            write_json(directory / "plan.json", plan)
            for vlan in tuple(endpoints):
                try:
                    lab.add_routes(vlan, endpoints, plan["vlans"][vlan])
                except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                    del endpoints[vlan]
                    summary["vlans"][vlan] = {"status": "error", "reason": str(exc)}
            write_json(directory / "summary.json", summary)
            if endpoints:
                frozen = scanner_plan(plan, endpoints)
                scans = asyncio.run(run_with_signals(frozen, directory / "scanner"))
                summary["scanner"] = {"status": scans["status"], "counts": scans["counts"],
                                      "cleanup_errors": scans["cleanup_errors"]}
                if protocols and scans["status"] == "completed":
                    summary["stage"] = "protocols"
                    write_json(directory / "summary.json", summary)
                    run_protocols(summary["protocols"], endpoints, plan, export, directory / "protocols", lab.listeners, igmp)
        if not endpoints:
            summary["scanner"] = {"status": "not_run", "reason": "No VLAN endpoint became ready"}
            summary["verification"] = {"status": "not_run", "reason": "No scanner evidence"}
            return []
        summary["stage"] = "verification"
        report = verify(frozen, directory / "scanner")
        write_json(directory / "verification.json", report)
        summary["verification"] = {key: report[key] for key in ("status", "counts", "errors")}
        return report["records"]
    finally:
        summary["cleanup_errors"] = lab.cleanup_errors


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="command", required=True)
    for name in ("plan", "run"):
        mode = modes.add_parser(name, help="review saved decisions offline" if name == "plan" else "run on the test VM")
        interface = mode.add_mutually_exclusive_group(required=True)
        interface.add_argument("--config", type=Path)
        interface.add_argument("--trunk-interface", help="dedicated Linux NIC when running without a config file")
        mode.add_argument("--native-vlan", type=int, help="untagged VLAN for --trunk-interface, if present")
        mode.add_argument("--export", required=name == "plan", type=Path)
        mode.add_argument("-o", "--output", required=True, type=Path)
        mode.add_argument("--all-vlans", action="store_true", help="discover all routed IPv4 VLANs from the export")
    live = modes.choices["run"]
    live.add_argument("--url", help="local UniFi HTTPS URL")
    live.add_argument("--username", help="local viewer username")
    live.add_argument("--site", default="default")
    live.add_argument("--insecure", action="store_true", help="accept an untrusted cert on the confirmed LAN console")
    protocol_options = live.add_mutually_exclusive_group()
    protocol_options.add_argument("--tcp-only", action="store_true", help="omit live protocol observations")
    protocol_options.add_argument("--igmp-plan", type=Path, help="explicit multicast scanner plan with independent lab witnesses")
    args = cli.parse_args(argv)
    if args.trunk_interface is not None and not args.all_vlans:
        cli.error("--trunk-interface requires --all-vlans")
    if args.config is not None and args.native_vlan is not None:
        cli.error("Set native_vlan in the config or use --native-vlan with --trunk-interface")
    offline = args.command == "plan"
    directory = args.output.resolve()
    os.umask(0o077)
    try:
        if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
            raise ValueError("Use a new or empty output directory")
        directory.mkdir(parents=True, exist_ok=True)
        (directory / ".run").touch(exist_ok=False)
    except (OSError, ValueError) as exc:
        print(f"UniFi lab: {exc}", file=sys.stderr)
        return 2
    summary = {"format_version": 1, "status": "error", "stage": "config", "vlans": {}, "paths": [],
               "errors": [], "cleanup_errors": []}
    plan, observations = None, []
    def stop(_signal, _frame):
        raise KeyboardInterrupt
    old_handler = signal.signal(signal.SIGTERM, stop)
    try:
        config = read_config(args.config, args.all_vlans, args.trunk_interface, args.native_vlan)
        if not offline and os.geteuid() != 0:
            raise ValueError("Use sudo on the Ubuntu VM to create the temporary VLAN namespaces")
        trunk = None
        if not offline:
            summary["stage"] = "trunk"
            trunk = trunk_details(config.trunk_interface)
            write_json(directory / "trunk.json", trunk)
        summary["stage"] = "collection"
        imports = directory / "export"
        collect_export(args, imports)
        summary["stage"] = "import"
        export, files = load_export(imports)
        write_json(directory / "export_check.json", check_export(imports))
        summary["import"] = audit_import(export, imports, files, directory / "import")
        policy = LabPolicy(export)
        if args.all_vlans:
            vlans = dict.fromkeys(policy.networks)
            vlans.update(config.vlans)
            if len(vlans) > 64:
                raise ValueError("The lab supports at most 64 VLANs in one run")
            config = replace(config, vlans=dict(sorted(vlans.items())))
            summary["network_mapping"] = {"skipped": policy.report.skipped_networks,
                                          "unsupported": policy.report.unsupported}
        summary["stage"] = "plan"
        mac = trunk["mac"] if trunk else None
        networks = plan_networks(config, policy, export, files, mac)
        plan = plan_paths(config, policy, networks, mac)
        write_json(directory / "plan.json", plan)
        summary["protocols"] = inventory(policy, export["networkconf"], networks)
        if offline:
            summary["status"] = "planned"
        else:
            summary["stage"] = "scanning"
            igmp = json.loads(args.igmp_plan.read_text()) if args.igmp_plan else None
            if args.tcp_only:
                for feature in summary["protocols"].values():
                    feature.update(status="not_run", reason="TCP-only run")
            observations = run_lab(config, directory, plan, summary, trunk, policy, export, not args.tcp_only, igmp)
            scan_status = summary["scanner"]["status"]
            summary["status"] = summary["verification"]["status"] if scan_status == "completed" else scan_status
    except KeyboardInterrupt:
        summary["status"] = "interrupted"
    except (OSError, RuntimeError, TypeError, ValueError, KeyError, EOFError, subprocess.TimeoutExpired) as exc:
        summary["errors"].append(str(exc))
        print(f"UniFi lab: {exc}", file=sys.stderr)
    finally:
        signal.signal(signal.SIGTERM, old_handler)
        if plan:
            summary["paths"] = results_for(plan, observations, offline)
        counts = dict(Counter(path["status"] for path in summary["paths"]))
        summary["counts"] = counts
        scanner = summary.get("scanner", {})
        unsupported_networks = summary.get("network_mapping", {}).get("unsupported")
        protocols = summary.get("protocols", {}).values()
        protocol_incomplete = any(item.get("status") == "inconclusive" or item.get("cleanup_errors")
                                  or item.get("counts", {}).get("inconclusive") for item in protocols)
        if (summary["status"] == "completed" and (summary["cleanup_errors"] or scanner.get("cleanup_errors")
                or counts.get("inconclusive") or counts.get("not_run") or unsupported_networks or protocol_incomplete)):
            summary["status"] = "incomplete"
        write_json(directory / "summary.json", summary)
        print(f"UniFi lab {summary['status']}: {counts}. {directory / 'summary.json'}")
    if summary["status"] == "interrupted":
        return 130
    if offline and summary["status"] == "planned":
        return 2 if counts.get("inconclusive") or unsupported_networks else 0
    if summary["status"] != "completed":
        return 2
    return 1 if counts.get("violation") or any(item.get("counts", {}).get("violation") for item in protocols) else 0


if __name__ == "__main__":
    raise SystemExit(main())
