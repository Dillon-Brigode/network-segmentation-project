#!/usr/bin/env python3
"""Generate a multi-site VLAN lab using the repository's existing builder."""
import argparse
import json
from pathlib import Path

ZONES = ("users", "servers", "management", "iot", "guests")
ROOT = Path(__file__).resolve().parents[1]


def generate(sites=10, hosts_per_zone=20):
    if type(sites) is not int or not 1 <= sites <= 200:
        raise ValueError("sites must be an integer between 1 and 200")
    if type(hosts_per_zone) is not int or not 1 <= hosts_per_zone <= 245:
        raise ValueError("hosts per zone must be an integer between 1 and 245")
    vlans = [site * 10 + zone for site in range(1, sites + 1) for zone in range(1, 6)]
    nodes = [{"name": "r1", "type": "router"}, {"name": "s0", "type": "switch"}]
    links = [{"node1": "r1", "node2": "s0", "node1_port": 0, "node2_port": 1,
              "node1_interface": "r1-eth0", "node2_interface": "s0-eth1",
              "node2_switch_port": {"mode": "trunk", "allowed_vlans": vlans},
              "node1_vlan_interfaces": [
                  {"vlan": site * 10 + zone, "ip": f"10.{site}.{zone}.1/24"}
                  for site in range(1, sites + 1) for zone in range(1, 6)]}]
    host_rules, vlan_rules = [], []

    def trunk(a, a_port, b, b_port, allowed):
        return {"node1": a, "node2": b, "node1_port": a_port, "node2_port": b_port,
                "node1_interface": f"{a}-eth{a_port}", "node2_interface": f"{b}-eth{b_port}",
                "node1_switch_port": {"mode": "trunk", "allowed_vlans": allowed},
                "node2_switch_port": {"mode": "trunk", "allowed_vlans": allowed}}

    for site in range(1, sites + 1):
        distribution = f"s{site * 100}"
        site_vlans = [site * 10 + zone for zone in range(1, 6)]
        nodes.append({"name": distribution, "type": "switch", "site": site,
                      "role": "site distribution"})
        links.append(trunk("s0", site + 1, distribution, 1, site_vlans))
        for zone, role in enumerate(ZONES, 1):
            vlan = site * 10 + zone
            access = f"s{site * 100 + zone}"
            subnet = f"10.{site}.{zone}"
            nodes.append({"name": access, "type": "switch", "site": site, "zone": role})
            links.append(trunk(distribution, zone + 1, access, hosts_per_zone + 1, [vlan]))
            for ordinal in range(1, hosts_per_zone + 1):
                name = f"h{site:03d}{zone}{ordinal:03d}"
                ip = f"{subnet}.{ordinal + 9}"
                services = []
                if role == "servers" and ordinal == 1:
                    services = [{"name": "http-test", "protocol": "tcp", "port": 8080,
                                 "command": ["python3", "-m", "http.server", "8080",
                                             "--bind", ip, "--directory", "."]}]
                nodes.append({"name": name, "type": "host", "ip": f"{ip}/24",
                              "default_route": f"via {subnet}.1", "site": site,
                              "zone": role, "role": role, "services": services})
                links.append({"node1": name, "node2": access, "node1_port": 0,
                              "node2_port": ordinal, "node1_interface": f"{name}-eth0",
                              "node2_interface": f"{access}-eth{ordinal}",
                              "node2_switch_port": {"mode": "access", "vlan": vlan}})
            if role == "users":
                vlan_rules.append({"source_vlan": vlan, "destination_vlan": site * 10 + 2,
                                   "protocol": "tcp", "port": 8080, "action": "allow"})
            elif role == "management":
                vlan_rules.extend({"source_vlan": vlan, "destination_vlan": target,
                                   "protocol": "any", "action": "allow"}
                                  for target in vlans if target != vlan)
        # Named-host exception exercises precedence and host-policy mutations.
        host_rules.append({"source": f"h{site:03d}4001", "destination": f"h{site:03d}2001",
                           "protocol": "tcp", "port": 8080, "action": "allow"})
    network = {"name": f"multi-site-{sites * 5 * hosts_per_zone}-host-lab",
               "sites": sites, "zones": list(ZONES), "hosts_per_zone": hosts_per_zone,
               "nodes": nodes}
    policy = {"inter_vlan_default_action": "deny", "policies": host_rules,
              "vlan_policies": vlan_rules}
    return network, {"links": links}, policy


def write_config(output, documents):
    output = Path(output)
    # A checked-in guide may exist, but preserve previous generated baselines.
    if any((output / filename).exists() for filename in ("network.json", "links.json", "policies.json")):
        raise ValueError("configuration already exists; choose a new --output directory")
    output.mkdir(parents=True, exist_ok=True)
    for filename, document in zip(("network.json", "links.json", "policies.json"), documents):
        (output / filename).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sites", type=int, default=10)
    parser.add_argument("--hosts-per-zone", type=int, default=20)
    parser.add_argument("--output", type=Path, required=True,
                        help="new configuration directory; existing JSON is never replaced")
    args = parser.parse_args(argv)
    try:
        documents = generate(args.sites, args.hosts_per_zone)
        # Reuse the same validation as the permutation engine before writing files.
        import sys
        sys.path.insert(0, str(ROOT))
        from permutation_engine.model import ConfigBundle
        from permutation_engine.validator import validate_bundle
        validate_bundle(ConfigBundle(*documents))
        write_config(args.output, documents)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(f"Generated {documents[0]['name']}: {len(documents[0]['nodes'])} nodes, "
          f"{len(documents[1]['links'])} links in {args.output}")


if __name__ == "__main__":
    main()
