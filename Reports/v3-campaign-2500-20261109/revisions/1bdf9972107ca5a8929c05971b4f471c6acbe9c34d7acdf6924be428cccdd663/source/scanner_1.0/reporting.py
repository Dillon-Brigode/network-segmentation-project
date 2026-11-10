"""Compare raw TCP observations with preserved VLAN policy and local controls."""
from collections import Counter

from planning import vlan_action


def segmentation_targets(plan, inventory):
    """Keep declared targets even if silent; add services actually found locally."""
    targets = {(t["vlan"], t["ip"]): {**t, "tcp_ports": set(t["tcp_ports"])} for t in plan["targets"]}
    gateways = {s["gateway"] for s in plan["sources"]}
    for result in inventory:
        for row in result["observations"]:
            # Traffic addressed to the router is INPUT, outside the forwarding
            # policy being evaluated. Preserve it in inventory only.
            if row["outcome"] != "connected" or row["destination"] in gateways:
                continue
            key = (row["destination_vlan"], row["destination"])
            target = targets.setdefault(key, {"name": key[1], "ip": key[1], "vlan": key[0], "tcp_ports": set()})
            target["tcp_ports"].add(row["port"])
    return [{**t, "tcp_ports": sorted(t["tcp_ports"])} for t in targets.values() if t["tcp_ports"]]


def build_report(plan, inventory, segmentation):
    healthy = {(o["destination_vlan"], o["destination"], o["port"])
               for r in inventory for o in r["observations"] if o["outcome"] == "connected"}
    records = []
    for result in segmentation:
        for observation in result["observations"]:
            row = dict(observation)
            expected = vlan_action(plan["policy"], row["source_vlan"], row["destination_vlan"], row["port"])
            local_ok = (row["destination_vlan"], row["destination"], row["port"]) in healthy
            outcome = row["outcome"]
            if outcome == "connected":
                verdict = "unexpected_reachability" if expected == "deny" else "expected_reachability"
            elif not local_ok or outcome == "probe_error":
                verdict = "inconclusive"
            elif expected == "allow":
                verdict = "unexpected_unreachability"
            else:
                verdict = "consistent_with_deny"
            row.update(expected=expected, local_service_observed=local_ok, verdict=verdict)
            records.append(row)
    errors = [f"{r['mode']} {r['source']['name']}: {e}" for r in inventory + segmentation for e in r.get("errors", [])]
    inventory_rows = [o for r in inventory for o in r["observations"]]
    return {"format_version": 1, "baseline_hash": plan["baseline_hash"], "scope": plan["scope"],
            "summary": dict(Counter(r["verdict"] for r in records)), "records": records,
            "inventory_neighbors": [n for r in inventory for n in r.get("neighbors", [])],
            "inventory_services": [o for o in inventory_rows if o["outcome"] == "connected"],
            "errors": errors,
            "limitations": ["Consistent with deny describes an observation; it does not attribute failure to a firewall.",
                            "Local health checks precede segmentation and are not continuous.",
                            "Observer identities do not test named endpoint exceptions or application behavior."]}
