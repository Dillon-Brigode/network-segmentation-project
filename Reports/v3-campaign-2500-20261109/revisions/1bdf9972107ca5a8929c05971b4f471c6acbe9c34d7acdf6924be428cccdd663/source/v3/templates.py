"""Real daemon configuration rendered from a bundle's ``protocol_services`` section.

Every renderer reads only the configuration bundle (fixture or engine mutant);
none of them knows which recipe or stage is running. The fault is whatever the
permutation engine changed in the section.
"""
from ipaddress import IPv4Interface
import xml.etree.ElementTree as ET

from permutation_engine import SemanticModel
from permutation_engine.model import PROTOCOL_SERVICES_KEY

from .catalog import UPNP_HTTP_PORT


def section(bundle, name):
    services = bundle.network.get(PROTOCOL_SERVICES_KEY) or {}
    if name not in services:
        raise ValueError(f"Configuration has no protocol_services.{name} section")
    return services[name]


def router_interface(model, router, vlan):
    """The router's VLAN subinterface name, e.g. ``r1-eth1.10``."""
    for ref in model.router_vlans:
        if ref.router_name == router and ref.vlan == vlan:
            return f"{ref.interface}.{ref.vlan}"
    raise ValueError(f"{router} does not route VLAN {vlan}")


def router_interfaces(model, router):
    return sorted({f"{ref.interface}.{ref.vlan}" for ref in model.router_vlans if ref.router_name == router})


def host_ip(model, host):
    return str(IPv4Interface(model.node_by_name[host]["ip"]).ip)


def avahi_config(host, interfaces, reflector=False, filters=None):
    text = (f"[server]\nhost-name={host}\nuse-ipv4=yes\nuse-ipv6=no\n"
            f"allow-interfaces={','.join(dict.fromkeys(interfaces))}\nenable-dbus=no\n"
            "[publish]\npublish-addresses=yes\npublish-workstation=no\n"
            f"[reflector]\nenable-reflector={'yes' if reflector else 'no'}\nreflect-ipv=no\n")
    if filters is not None:
        text += f"reflect-filters={','.join(filters)}\n"
    return text


def avahi_service(instance, service_type, port, nonce):
    root = ET.Element("service-group")
    ET.SubElement(root, "name").text = instance
    service = ET.SubElement(root, "service")
    ET.SubElement(service, "type").text = service_type
    ET.SubElement(service, "port").text = str(port)
    ET.SubElement(service, "txt-record").text = f"trial={nonce}"
    return ET.tostring(root, encoding="unicode") + "\n"


def mdns_reflector_settings(bundle):
    """(router interfaces, reflect filters or None) for the router's avahi reflector."""
    reflector = section(bundle, "mdns_reflector")
    model = SemanticModel.build(bundle)
    interfaces = [router_interface(model, reflector["router"], vlan) for vlan in reflector["vlans"]]
    filters = reflector.get("reflect_filters")
    return interfaces, (list(filters) if filters is not None else None)


def miniupnp_config(bundle, listening, lease_file):
    """MiniUPnPd configuration; permission lines keep the section's order (first match wins)."""
    upnp = section(bundle, "upnp")
    model = SemanticModel.build(bundle)
    # Use options understood by the Ubuntu 22.04 MiniUPnPd 2.2.3 package.
    # NAT-PMP/PCP are disabled by default; no newer option spelling is needed.
    text = ("ext_ifname=v3-wan0\nenable_upnp=yes\n"
            f"http_port={UPNP_HTTP_PORT}\nsecure_mode={'yes' if upnp['secure_mode'] else 'no'}\n"
            f"lease_file={lease_file}\nnotify_interval=30\nclean_ruleset_interval=0\n"
            "upnp_forward_chain=NFV3_UPNP_F\nupnp_nat_chain=NFV3_UPNP_N\n"
            "upnp_nat_postrouting_chain=NFV3_UPNP_P\n"
            "uuid=78d870a8-39a7-4f38-b130-333333333333\n")
    text += "".join(f"listening_ip={address}\n" for address in sorted(dict.fromkeys(listening)))
    for line in upnp["permissions"]:
        scope = "0.0.0.0/0" if line["vlan"] is None else str(model.vlan_subnet(line["vlan"]))
        text += f"{line['action']} {line['external_ports']} {scope} {line['internal_ports']}\n"
    return text


def snooping_flood_settings(bundle, hosts):
    """(switch, switch port, flood?) for each named host's access port."""
    snooping = section(bundle, "igmp_snooping")
    model = SemanticModel.build(bundle)
    flooding = set(snooping["flood_hosts"])
    settings = []
    for host in hosts:
        port = model.access_port_for_host(host)
        if port is None:
            raise ValueError(f"{host} needs exactly one access port")
        link = bundle.links["links"][port.link_index]
        settings.append((port.switch_name, link[f"{port.switch_endpoint}_interface"], host in flooding))
    return settings


def igmpproxy_config(bundle):
    """igmpproxy configuration: one upstream, the listed downstreams, every other router VLAN disabled."""
    proxy = section(bundle, "igmp_proxy")
    model = SemanticModel.build(bundle)
    router = proxy["router"]
    upstream = router_interface(model, router, proxy["upstream_vlan"])
    lines = [f"phyint {upstream} upstream ratelimit 0 threshold 1"]
    used = {upstream}
    for entry in proxy["downstream"]:
        interface = router_interface(model, router, entry["vlan"])
        used.add(interface)
        lines.append(f"phyint {interface} downstream ratelimit 0 threshold 1")
        lines.extend(f"    whitelist {group}" for group in entry.get("whitelist", []))
    lines.extend(f"phyint {interface} disabled" for interface in router_interfaces(model, router)
                 if interface not in used)
    return "\n".join(lines) + "\n"


def nat_reflection_rules(bundle):
    """``iptables -t nat -A <chain>`` match/target arguments, one per (reflection, source VLAN)."""
    model = SemanticModel.build(bundle)
    rules = []
    for reflection in section(bundle, "nat_reflection"):
        target = f"{host_ip(model, reflection['backend'])}:{reflection['backend_port']}"
        for vlan in reflection["source_vlans"]:
            rules.append(["-s", str(model.vlan_subnet(vlan)), "-p", reflection["protocol"],
                          "--dport", str(reflection["external_port"]), "-j", "DNAT",
                          "--to-destination", target])
    return rules
