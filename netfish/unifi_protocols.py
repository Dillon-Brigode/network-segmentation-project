"""Read-only protocol inventory and scoped witnesses for the live UniFi lab."""

import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import shutil
import subprocess
import sys
import uuid
from urllib.parse import urljoin
import xml.etree.ElementTree as ET

from .scanner.agent import Endpoint
from .scanner.cli import run_with_signals
from .scanner.model import validate, write_json
from .templates import avahi_config, avahi_service


MDNS_TYPE = "_ipp._tcp"
ADMIN_MULTICAST = IPv4Network("239.0.0.0/8")
SOAP = "http://schemas.xmlsoap.org/soap/envelope/"


def feature(value):
    return "enabled" if value is True else "disabled" if value is False else "unknown"


def inventory(policy, network_rows, vlans):
    selected = {vlan: policy.networks[vlan].id for vlan in vlans}
    rows = {row.get("_id"): row for row in network_rows}
    fields = {"mdns": "mdns_enabled", "igmp_snooping": "igmp_snooping", "upnp": "upnp_lan_enabled"}
    result = {name: {"vlans": {vlan: {"configured": feature(rows.get(identifier, {}).get(field))}
                              for vlan, identifier in selected.items()}}
              for name, field in fields.items()}
    upstreams = [{"id": row.get("_id"), "name": row.get("name"), "subnet": row.get("ip_subnet"),
                  "configured": feature(row.get("igmp_proxy_upstream"))}
                 for row in network_rows if row.get("enabled") is not False and
                 (row.get("purpose") == "wan" or "igmp_proxy_upstream" in row)]
    states = {item["configured"] for item in upstreams}
    proxy = "enabled" if "enabled" in states else "disabled" if states == {"disabled"} else "unknown"
    result["igmp_proxy"] = {"configured": proxy, "upstreams": upstreams}
    for item in result.values():
        item["status"] = "planned"
    return result


def enabled_vlans(report):
    return [vlan for vlan, row in report["vlans"].items() if row["configured"] == "enabled"]


def multicast_route(endpoint, address):
    subprocess.run(["ip", "-n", endpoint["transport"]["name"], "route", "replace", f"{address}/32",
                    "dev", endpoint["interface"]], capture_output=True, text=True, check=True, timeout=5)


def mdns_plan(endpoints, source, receivers, name):
    publisher = f"vlan-{source}"
    service = f"{MDNS_TYPE}.local"
    checks = [{"id": "publisher", "kind": "mdns", "source": publisher, "types": [service],
               "instance": f"{name}.{service}", "expect": True}]
    checks.extend({**checks[0], "id": f"mdns-vlan-{vlan}", "source": f"vlan-{vlan}",
                   "controls": ["publisher"]} for vlan in receivers)
    return validate({"schema": "netfish.scanner/v3", "checks": checks,
                     "endpoints": {f"vlan-{vlan}": endpoints[vlan] for vlan in (source, *receivers)},
                     "settings": {"workers": 2}, "origin": {"scope": "UniFi mDNS visibility observations"}})


def run_mdns(report, endpoints, native, port, directory, processes):
    eligible = enabled_vlans(report)
    available = [vlan for vlan in eligible if vlan in endpoints]
    for vlan in eligible:
        report["vlans"][vlan].update(status="inconclusive", reason="VLAN test endpoint was unavailable"
                                     if vlan not in available else "No healthy mDNS publisher evidence")
    if len(available) < 2:
        report.update(status="inconclusive" if eligible else "not_run",
                      reason="Cross-VLAN mDNS requires two ready mDNS-enabled VLANs")
        return
    missing = [name for name in ("avahi-daemon", "unshare", "mount") if shutil.which(name) is None]
    if missing:
        report.update(status="inconclusive", reason="Missing mDNS publisher prerequisites: " + ", ".join(missing))
        return
    for vlan in available:
        multicast_route(endpoints[vlan], "224.0.0.251")
    source = native if native in available else available[0]
    name = "netfish-" + uuid.uuid4().hex[:12]
    folder = directory / "mdns-publisher"
    services, private_run = folder / "services", folder / "run"
    services.mkdir(parents=True)
    (private_run / "avahi-daemon").mkdir(parents=True)
    (services / "test.service").write_text(avahi_service(name, MDNS_TYPE, port, name))
    endpoint = endpoints[source]
    config = folder / "avahi.conf"
    config.write_text(avahi_config(name, [endpoint["interface"]]))
    wrapper = Path(__file__).with_name("namespace_daemon.py")
    with (folder / "avahi.log").open("w") as log:
        process = subprocess.Popen(["ip", "netns", "exec", endpoint["transport"]["name"],
                                    "unshare", "--mount", "--propagation", "private", sys.executable,
                                    "-B", wrapper, private_run, services, "avahi-daemon", "--no-drop-root",
                                    "--no-chroot", "--no-rlimits", "--debug", "--file", config],
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    processes.append(process)
    receivers = [vlan for vlan in available if vlan != source]
    plan = mdns_plan(endpoints, source, receivers, name)
    scan = asyncio.run(run_with_signals(plan, directory / "mdns"))
    if scan["status"] == "interrupted":
        raise KeyboardInterrupt
    results = {row["id"]: row for row in scan["observations"]}
    publisher_ready = results.get("publisher", {}).get("status") == "pass"
    report.update(publisher_vlan=source, service_type=MDNS_TYPE, instance=name,
                  scope="Visibility of one test publisher; effective UniFi service filters are not in the export",
                  cleanup_errors=scan["cleanup_errors"])
    for vlan in available:
        result = results.get("publisher" if vlan == source else f"mdns-vlan-{vlan}", {})
        state = ("observed" if publisher_ready and result.get("status") == "pass" else
                 "not_observed" if publisher_ready and result.get("status") == "violation" else "inconclusive")
        report["vlans"][vlan].update(status=state, reason=result.get("reason") or result.get("error"))
    report["status"] = "completed" if scan["status"] == "completed" and publisher_ready else "inconclusive"


def interface_network(value):
    try:
        return IPv4Network(value, strict=False)
    except (ValueError, TypeError):
        return None


def igmp_checks(report, raw_plan, networks, stations):
    snooping, proxy = report["igmp_snooping"], report["igmp_proxy"]
    snooping_vlans = enabled_vlans(snooping)
    if snooping_vlans:
        snooping.update(status="inconclusive", reason="Snooping needs three witnesses on distinct physical switch ports")
    else:
        snooping.update(status="not_run", reason="No selected VLAN reports IGMP snooping enabled")
    for vlan in snooping_vlans:
        snooping["vlans"][vlan].update(status="inconclusive", reason="No independent switch-port witnesses verified")
    if proxy["configured"] == "enabled":
        proxy.update(status="inconclusive", reason="Proxy testing needs an owned upstream and two downstream VLAN witnesses")
    else:
        proxy.update(status="not_run", reason=f"IGMP proxy configuration is {proxy['configured']} in the export")
    if raw_plan is None:
        return None
    plan = validate(raw_plan)
    stations_per_ip = {}
    for row in stations:
        ip = row.get("ip")
        if isinstance(ip, str) and row.get("is_wired") is True and row.get("sw_mac") and row.get("sw_port") is not None:
            stations_per_ip.setdefault(ip, set()).add((row["sw_mac"], str(row["sw_port"])))
    subnets = {vlan: IPv4Network(network["subnet"]) for vlan, network in networks.items()}
    upstreams = [interface_network(row["subnet"]) for row in proxy["upstreams"] if row["configured"] == "enabled"]
    checks = []
    for check in plan["checks"]:
        if check["kind"] != "multicast" or check["controls"] or IPv4Address(check["group"]) not in ADMIN_MULTICAST:
            raise ValueError("The IGMP plan needs standalone multicast checks using administratively scoped groups")
        addresses = [plan["endpoints"][check[role]]["ip"] for role in ("sender", "member", "excluded")]
        if len(set(addresses)) != 3:
            raise ValueError("IGMP sender, member and excluded witnesses need distinct addresses")
        sender, member, excluded = (IPv4Address(address) for address in addresses)
        vlan = next((key for key, subnet in subnets.items() if member in subnet), None)
        branch = snooping if check["nonmember"] else proxy
        branch.setdefault("checks", {})
        if check["nonmember"]:
            configured = snooping["vlans"].get(vlan, {}).get("configured", "unknown")
            locations = [stations_per_ip.get(address, set()) for address in addresses]
            ports = set().union(*locations)
            ready = (vlan is not None and sender in subnets[vlan] and excluded in subnets[vlan]
                     and all(len(found) == 1 for found in locations) and len(ports) == 3
                     and len({switch for switch, _ in ports}) == 1)
            reason = "The export did not verify three distinct wired ports on one switch in this VLAN"
        else:
            configured = proxy["configured"]
            ready = (any(subnet is not None and sender in subnet for subnet in upstreams) and vlan is not None
                     and excluded not in subnets[vlan] and any(excluded in subnet for subnet in subnets.values()))
            reason = "The export did not verify the declared upstream subnet and separate LAN witness VLANs"
        if configured != "enabled" or not ready:
            branch["checks"][check["id"]] = {"status": "not_run" if configured != "enabled" else "inconclusive",
                                               "reason": f"Feature configuration is {configured}" if configured != "enabled" else reason}
            continue
        checks.append({**check, "packets_per_second": min(check["packets_per_second"], 5)})
        branch["checks"][check["id"]] = {"status": "pending", "vlan": vlan}
    return validate({**plan, "checks": checks, "settings": {**plan["settings"], "workers": 1}}) if checks else None


def run_igmp(report, plan, directory):
    if plan is None:
        return
    scan = asyncio.run(run_with_signals(plan, directory / "igmp"))
    if scan["status"] == "interrupted":
        raise KeyboardInterrupt
    records = {row["id"]: row for row in scan["observations"]}
    for key in ("igmp_snooping", "igmp_proxy"):
        branch = report[key]
        checks = branch.get("checks", {})
        if not any(row["status"] == "pending" for row in checks.values()):
            continue
        for name, row in checks.items():
            if row["status"] == "pending":
                observed = records.get(name, {})
                row.update(status=observed.get("status", "inconclusive"), reason=observed.get("reason") or observed.get("error"))
        if key == "igmp_snooping":
            for vlan in enabled_vlans(branch):
                states = {row["status"] for row in checks.values() if row.get("vlan") == vlan}
                if states:
                    branch["vlans"][vlan].update(status="inconclusive" if "inconclusive" in states else
                                                 "violation" if "violation" in states else "pass", reason=None)
        complete = (scan["status"] == "completed" and all(row["status"] in ("pass", "violation", "not_run")
                    for row in checks.values()) and not any(row.get("status") == "inconclusive"
                    for row in branch.get("vlans", {}).values()))
        branch.update(status="completed" if complete else "inconclusive",
            cleanup_errors=scan["cleanup_errors"])
        branch.pop("reason", None)


class ReadOnlyIGD(Endpoint):
    @asynccontextmanager
    async def admission(self):
        # The whole subprocess is bounded and one gateway is inspected at a time.
        yield {}

    async def inventory(self, source, gateway):
        job = {"source": source, "gateway": gateway, "timeout": 2}
        found = await self.discover(job)
        status, response = await self.http(job, found["location"])
        if status != 200:
            raise RuntimeError(f"Gateway description returned HTTP {status}")
        root = ET.fromstring(response)
        local = lambda node: node.tag.rsplit("}", 1)[-1]
        services = [{local(child): child.text for child in item} for item in root.iter() if local(item) == "service"]
        services = [item for item in services if item.get("controlURL") and any(
            (item.get("serviceType") or "").startswith(f"urn:schemas-upnp-org:service:{kind}:")
            for kind in ("WANIPConnection", "WANPPPConnection"))]
        if not services:
            raise RuntimeError("The gateway did not advertise a WAN connection service")
        service = services[0]
        base = next((item.text for item in root.iter() if local(item) == "URLBase" and item.text), found["location"])
        url = urljoin(base, service["controlURL"])
        service_type = service["serviceType"]
        entries = []
        for index in range(16):
            envelope = ET.Element(f"{{{SOAP}}}Envelope", {f"{{{SOAP}}}encodingStyle": f"{SOAP}encoding/"})
            body = ET.SubElement(envelope, f"{{{SOAP}}}Body")
            request = ET.SubElement(body, f"{{{service_type}}}GetGenericPortMappingEntry")
            ET.SubElement(request, "NewPortMappingIndex").text = str(index)
            try:
                status, response = await self.http(job, url, ET.tostring(envelope),
                                                   f"{service_type}#GetGenericPortMappingEntry")
                values = {local(item): item.text for item in ET.fromstring(response).iter() if not len(item)}
            except (ValueError, RuntimeError, OSError, ET.ParseError) as exc:
                return {"discovered": True, "entries": entries, "complete": False, "reason": str(exc) or type(exc).__name__}
            if values.get("errorCode") == "713":
                return {"discovered": True, "entries": entries, "complete": True}
            if status != 200 or "NewExternalPort" not in values:
                return {"discovered": True, "entries": entries, "complete": False,
                        "reason": f"Mapping inventory unavailable (HTTP {status}, IGD {values.get('errorCode')})"}
            fields = ("NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient", "NewEnabled", "NewLeaseDuration")
            entries.append({name: values[name] for name in fields if name in values})
        return {"discovered": True, "entries": entries, "complete": False, "reason": "Stopped at the 16-entry observation limit"}


def run_upnp(report, endpoints, networks):
    eligible = enabled_vlans(report)
    for vlan in eligible:
        row = report["vlans"][vlan]
        row["status"] = "inconclusive"
        if vlan not in endpoints:
            row["reason"] = "VLAN test endpoint was unavailable"
            continue
        endpoint = endpoints[vlan]
        try:
            multicast_route(endpoint, "239.255.255.250")
            completed = subprocess.run(["ip", "netns", "exec", endpoint["transport"]["name"], sys.executable,
                                        "-B", "-m", "netfish.unifi_protocols", endpoint["ip"], networks[vlan]["gateway"]],
                                       capture_output=True, text=True, timeout=45, check=True)
            evidence = json.loads(completed.stdout)
            row.update(status="observed" if evidence.get("discovered") else "inconclusive", evidence=evidence)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            row["reason"] = str(exc)
    report["status"] = ("not_run" if not eligible else "inconclusive" if any(
        report["vlans"][vlan]["status"] == "inconclusive" for vlan in eligible) else "completed")


def run_protocols(report, endpoints, plan, export, directory, processes, igmp=None):
    directory.mkdir()
    try:
        try:
            run_mdns(report["mdns"], endpoints, plan["native_vlan"], plan["tcp_port"], directory, processes)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            report["mdns"].update(status="inconclusive", reason=str(exc))
        try:
            multicast = igmp_checks(report, igmp, plan["vlans"], export["sta"])
            run_igmp(report, multicast, directory)
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            report["igmp_plan_error"] = {"status": "inconclusive", "reason": str(exc)}
        run_upnp(report["upnp"], endpoints, plan["vlans"])
    finally:
        for key, item in report.items():
            rows = item.get("checks") or item.get("vlans", {})
            observations = rows.values() if rows else item.get("upstreams", ())
            counts = Counter(row.get("status", row.get("configured")) for row in observations)
            item["counts"] = dict(counts)
            print(f"{key}: {item['status']} {dict(counts)}", flush=True)
        write_json(directory / "summary.json", report)


if __name__ == "__main__":
    source, gateway = map(IPv4Address, sys.argv[1:])
    try:
        evidence = asyncio.run(ReadOnlyIGD(None).inventory(str(source), str(gateway)))
    except (OSError, RuntimeError, ValueError, ET.ParseError) as exc:
        evidence = {"discovered": False, "reason": str(exc) or type(exc).__name__}
    print(json.dumps(evidence))
