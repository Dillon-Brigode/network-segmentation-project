"""Real daemon configuration for the fixed experiments."""
import xml.etree.ElementTree as ET

from .catalog import APP_PORT, MCAST_GROUP, UPNP_HTTP_PORT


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


def miniupnp_config(roles, recipe_id, fault, lease_file):
    listening = sorted({role["gateway"] for role in roles.values()})
    third_party = recipe_id == "UPNP_THIRD_PARTY_MAPPING"
    allowed = [roles["client"]["subnet"]]
    if fault and not third_party:
        allowed.append(roles["restricted"]["subnet"])
    # Use options understood by the Ubuntu 22.04 MiniUPnPd 2.2.3 package.
    # NAT-PMP/PCP are disabled by default; no newer option spelling is needed.
    text = ("ext_ifname=v3-wan0\nenable_upnp=yes\n"
            f"http_port={UPNP_HTTP_PORT}\nsecure_mode={'no' if fault and third_party else 'yes'}\n"
            f"lease_file={lease_file}\nnotify_interval=30\nclean_ruleset_interval=0\n"
            "upnp_forward_chain=NFV3_UPNP_F\nupnp_nat_chain=NFV3_UPNP_N\n"
            "upnp_nat_postrouting_chain=NFV3_UPNP_P\n"
            "uuid=78d870a8-39a7-4f38-b130-333333333333\n")
    text += "".join(f"listening_ip={address}\n" for address in listening)
    text += "".join(f"allow 48080-48081 {subnet} {APP_PORT}\n" for subnet in dict.fromkeys(allowed))
    return text + "deny 0-65535 0.0.0.0/0 0-65535\n"


def igmpproxy_config(roles, fault):
    lines = [f"phyint {roles['server']['router_interface']} upstream ratelimit 0 threshold 1"]
    for role in ("client", "restricted"):
        interface = roles[role]["router_interface"]
        enabled = role == "client" or fault
        lines.append(f"phyint {interface} {'downstream' if enabled else 'disabled'} ratelimit 0 threshold 1")
        if enabled:
            lines.append(f"    whitelist {MCAST_GROUP}/32")
    # Other VLAN interfaces are supplied by the caller as explicit disabled entries.
    return "\n".join(lines) + "\n"
