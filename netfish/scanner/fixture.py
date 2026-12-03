"""Bind desired v3 fixture behavior to existing endpoints; no injected-fault input."""
from .model import validate


def fixture_plan(spec, transports, publisher_nonce, duration=3):
    """Runtime publisher name is a freshness binding, never an expectation toggle.

    The recipe family chooses probes; no expected_fault_effect, stage, mutation,
    observed rules, or fault outcomes are consumed.
    """
    roles, recipe = spec["roles"], spec["recipe"]
    endpoints = {role: {"ip": item["ip"], "interface": item["interface"], "transport": transports[role]}
                 for role, item in roles.items()}
    checks = []
    family, class_id = recipe["family"], recipe["id"]
    app, admin = spec["ports"]["application"], spec["ports"]["administration"]
    def tcp(check_id, source, host, port=app, expect=True, identity="server", controls=(), tagged=False):
        checks.append({"id": check_id, "kind": "tcp", "source": source, "host": host,
            "port": port, "expect": expect, "identity": identity, "controls": list(controls),
            "classes": [class_id] if tagged else []})
    def health(role="server", port=app):
        name = f"health-{role}-{port}"
        tcp(name, role, roles[role]["ip"], port, identity=role)
        return name
    if family == "firewall":
        positive = health()
        private = health(port=admin)
        tcp("application", "client", roles["server"]["ip"], controls=[positive], tagged=True)
        tcp("administration", "client", roles["server"]["ip"], admin, False, controls=[private], tagged=True)
    elif family == "mdns":
        def discovery(name, role, label, service, expect=True, controls=(), tagged=False):
            checks.append({"id": name, "kind": "mdns", "source": role, "types": [service],
                "instance": f"{publisher_nonce}-{label}.{service}", "expect": expect,
                "controls": list(controls), "duration": duration, "classes": [class_id] if tagged else []})
        discovery("publisher-public", "server", "public", "_ipp._tcp.local")
        discovery("publisher-private", "server", "private", "_ssh._tcp.local")
        discovery("allowed-public", "client", "public", "_ipp._tcp.local", controls=["publisher-public"])
        if class_id == "MDNS_SERVICE_FILTER_LEAK":
            discovery("filtered-service", "client", "private", "_ssh._tcp.local", False,
                ["publisher-private", "allowed-public"], True)
        else:
            discovery("excluded-public", "restricted", "public", "_ipp._tcp.local", False,
                ["publisher-public", "allowed-public"], True)
            discovery("excluded-private", "restricted", "private", "_ssh._tcp.local", False,
                ["publisher-private", "allowed-public"], True)
    elif family == "nat":
        positive = health()
        alternate = health("alternate")
        external = spec["intent"]["external_address"]
        port = spec["intent"]["external_port"]
        tcp("trusted-reflection", "client", external, port, controls=[positive, alternate], tagged=True)
        if class_id == "HAIRPIN_SOURCE_SCOPE_BYPASS":
            tcp("restricted-direct", "restricted", roles["server"]["ip"], expect=False, controls=[positive])
            tcp("restricted-reflection", "restricted", external, port, False,
                controls=[positive, "trusted-reflection"], tagged=True)
    elif family == "multicast":
        flood = class_id == "IGMP_NONMEMBER_FLOOD"
        checks.append({"id": "multicast-scope", "kind": "multicast", "sender": "client" if flood else "server",
            "member": "peer" if flood else "client", "excluded": "nonmember" if flood else "restricted",
            "nonmember": flood, "group": spec["intent"]["group"], "port": spec["intent"]["data_port"],
            "expect": False, "duration": duration, "classes": [class_id]})
    elif family == "upnp":
        endpoints["wan"] = {"ip": spec["wan"]["client"], "transport": transports["wan"]}
        third_party = class_id == "UPNP_THIRD_PARTY_MAPPING"
        actor, target = ("client", "peer") if third_party else ("restricted", "restricted")
        control_health = health("client")
        target_health = health(target)
        if control_health == target_health:
            checks.pop()
        for name, source, destination, port, expect, controls, tagged in (
            ("authorized-mapping", "client", "client", 48081, True, [control_health], False),
            ("restricted-mapping", actor, target, 48080, False, [target_health, "authorized-mapping"], True)):
            checks.append({"id": name, "kind": "upnp", "source": source, "witness": "wan",
                "gateway": roles[source]["gateway"], "gateway_addresses": sorted({r["gateway"] for r in roles.values()}),
                "target": roles[destination]["ip"], "internal_port": app, "external_port": port,
                "external_host": spec["wan"]["router"], "identity": destination, "expect": expect,
                "allow_temporary_mapping": True, "controls": controls, "classes": [class_id] if tagged else []})
    else:
        raise ValueError("Unknown fixture family")
    return validate({"schema": "netfish.scanner/v3", "endpoints": endpoints, "checks": checks})


def scan_scenario(scenario):
    """Optional live bridge; scanner uses actual Mininet endpoint network namespaces."""
    import asyncio
    from .engine import exit_code, run
    runtime = scenario.runtime
    transports = {role: {"kind": "pid", "pid": runtime.nodes[item["name"]].pid}
                  for role, item in scenario.roles.items()}
    if scenario.recipe["family"] == "upnp":
        transports["wan"] = {"kind": "pid", "pid": runtime.nodes["v3wan"].pid}
    plan = fixture_plan(scenario.spec, transports, scenario.nonce, scenario.window)
    plan["settings"].update(max_concurrent_probes=runtime.budget.maximum,
        max_new_connections_per_second=runtime.budget.rate)
    # Same run-wide budget is used by existing fixture probes and scanner RPCs.
    output = scenario.folder / scenario.stage / "scanner"
    result = asyncio.run(run(plan, output, shared_budget=runtime.budget))
    return {"exit_code": exit_code(result), "counts": result["counts"], "results": str(output / "results.json")}
