"""Ten fixed experiment recipes; every fault is produced by the permutation engine."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Recipe:
    id: str
    family: str
    mechanism: str
    prerequisites: tuple[str, ...] = ()
    native: bool = False

    def to_dict(self):
        return asdict(self)


RECIPES = (
    Recipe("POLICY_PORT_REPLACE", "firewall", "A permitted destination port is replaced by a restricted service port", native=True),
    Recipe("POLICY_ORDER_SWAP", "firewall", "A broad allow precedes an overlapping specific deny", native=True),
    Recipe("MDNS_REFLECTOR_SCOPE_LEAK", "mdns", "The reflector also includes a prohibited VLAN", ("avahi-daemon", "unshare", "mount"), native=True),
    Recipe("MDNS_SERVICE_FILTER_LEAK", "mdns", "An allowed reflector loses its service-type allowlist", ("avahi-daemon", "unshare", "mount"), native=True),
    Recipe("UPNP_UNTRUSTED_CLIENT_MAPPING", "upnp", "Mapping permissions also accept a restricted client's own service", ("miniupnpd", "iptables-legacy", "iptables-legacy-save"), native=True),
    Recipe("UPNP_THIRD_PARTY_MAPPING", "upnp", "Disabling mapping ownership allows a client to publish another host", ("miniupnpd", "iptables-legacy", "iptables-legacy-save"), native=True),
    Recipe("IGMP_NONMEMBER_FLOOD", "multicast", "An OVS port receives a known group without joining it", ("ovs-appctl",), native=True),
    Recipe("IGMP_INTERVLAN_FORWARD_LEAK", "multicast", "A prohibited multicast interface becomes downstream", ("igmpproxy",), native=True),
    Recipe("HAIRPIN_SOURCE_SCOPE_BYPASS", "nat", "A reflection source restriction also includes a prohibited VLAN", native=True),
    Recipe("HAIRPIN_WRONG_BACKEND", "nat", "The reflected mapping targets the alternate backend", native=True),
)
BY_ID = {recipe.id: recipe for recipe in RECIPES}
BASE_CONFIGS = {"small": "small network", "medium": "medium network", "large": "large network"}
APP_PORT = 47080
ADMIN_PORT = 47443
MCAST_PORT = 47001
MCAST_GROUP = "239.252.3.1"
EXTERNAL_PORT = 48080
CONTROL_PORT = 48081
UPNP_HTTP_PORT = 49152
# Synthetic public-range values confined to the owned Mininet veth namespaces.
# MiniUPnPd 2.2.3 rejects RFC1918 and documentation ranges as external addresses.
# The WAN link has no physical uplink or Internet/default route.
WAN_ROUTER = "11.0.0.1"
WAN_CLIENT = "11.0.0.2"


def select_recipes(names=None):
    names = names or list(BY_ID)
    unknown = set(names) - BY_ID.keys()
    if unknown:
        raise ValueError("Unknown fault recipes: " + ", ".join(sorted(unknown)))
    return [recipe for recipe in RECIPES if recipe.id in names]


def select_configs(name):
    if name == "standard":
        return list(BASE_CONFIGS)
    if name not in BASE_CONFIGS:
        raise ValueError("V3 supports only small, medium, large, or standard; super large is excluded")
    return [name]
