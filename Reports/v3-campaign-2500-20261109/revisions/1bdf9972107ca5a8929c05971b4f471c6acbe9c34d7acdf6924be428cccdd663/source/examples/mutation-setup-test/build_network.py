import json
from pathlib import Path
from network_policy import compile_policy
from mininet.net import Mininet
from mininet.node import Host, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel


class LinuxRouter(Host):
    def config(self, **params):
        super().config(**params)
        self.cmd("sysctl -w net.ipv4.ip_forward=1")

    def terminate(self):
        self.cmd("sysctl -w net.ipv4.ip_forward=0")
        super().terminate()


def load_json(filename):
    with open(filename, "r") as f:
        return json.load(f)


def checked_command(node, *args):
    stdout, stderr, status = node.pexec(list(args))
    if status:
        raise RuntimeError(
            f"{node.name}: {' '.join(args)} failed: {stderr or stdout}"
        )


def configure_link_ports(nodes, link_config):
    """Apply optional switch VLAN settings and router VLAN subinterfaces."""
    for link in link_config["links"]:
        for endpoint in ("node1", "node2"):
            node = nodes[link[endpoint]]
            port_config = link.get(f"{endpoint}_switch_port")
            vlans = link.get(f"{endpoint}_vlan_interfaces", [])
            if port_config is None and not vlans:
                continue
            interface = link[f"{endpoint}_interface"]

            if port_config is not None:
                if not isinstance(node, OVSSwitch):
                    raise ValueError(f"{node.name}: switch_port requires a switch")
                mode = port_config["mode"]
                if mode == "access":
                    settings = [f"tag={port_config['vlan']}", "trunks=[]"]
                elif mode == "trunk":
                    allowed = port_config["allowed_vlans"]
                    if not allowed:
                        raise ValueError("Trunks require an explicit allowed VLAN list")
                    settings = ["tag=[]", "trunks=" + ",".join(map(str, allowed))]
                else:
                    raise ValueError(f"Unknown switch port mode: {mode}")
                checked_command(
                    node, "ovs-vsctl", "set", "Port", interface,
                    f"vlan_mode={mode}", *settings
                )

            if vlans:
                if not isinstance(node, LinuxRouter):
                    raise ValueError(f"{node.name}: VLAN interfaces require a router")
                if f"{endpoint}_ip" in link:
                    raise ValueError("Put gateway IPs on VLAN interfaces, not the parent")
                checked_command(node, "ip", "link", "set", "dev", interface, "up")
                for vlan in vlans:
                    name = f"{interface}.{vlan['vlan']}"
                    if len(name) > 15:
                        raise ValueError(f"VLAN interface name is too long: {name}")
                    checked_command(
                        node, "ip", "link", "add", "link", interface,
                        "name", name, "type", "vlan", "id", str(vlan["vlan"])
                    )
                    checked_command(node, "ip", "address", "add", vlan["ip"], "dev", name)
                    checked_command(node, "ip", "link", "set", "dev", name, "up")


def build_network():
    network_config = load_json("network.json")
    link_config = load_json("links.json")
    policy_config = load_json("policies.json") if Path("policies.json").exists() else {}
    policy_router, policy_commands = compile_policy(network_config, link_config, policy_config)

    net = Mininet(
        controller=None,
        switch=OVSSwitch
    )

    nodes = {}

    print(f"*** Building: {network_config['name']}")

    # Create all nodes
    for node in network_config["nodes"]:

        name = node["name"]
        node_type = node["type"]

        if node_type == "host":
            nodes[name] = net.addHost(
                name,
                ip=node.get("ip"),
                defaultRoute=node.get("default_route")
            )

        elif node_type == "router":
            nodes[name] = net.addHost(
                name,
                cls=LinuxRouter,
                ip=None
            )

        elif node_type == "switch":
            nodes[name] = net.addSwitch(
                name,
                failMode="standalone"
            )

        else:
            raise ValueError(
                f"Unknown node type: {node_type}"
            )

    # Create all links
    for link in link_config["links"]:

        node1 = nodes[link["node1"]]
        node2 = nodes[link["node2"]]

        kwargs = {}

        if "node1_port" in link:
            kwargs["port1"] = link["node1_port"]

        if "node2_port" in link:
            kwargs["port2"] = link["node2_port"]

        if "node1_interface" in link:
            kwargs["intfName1"] = link["node1_interface"]

        if "node2_interface" in link:
            kwargs["intfName2"] = link["node2_interface"]

        if "node1_ip" in link:
            kwargs["params1"] = {
                "ip": link["node1_ip"]
            }

        if "node2_ip" in link:
            kwargs["params2"] = {
                "ip": link["node2_ip"]
            }

        net.addLink(
            node1,
            node2,
            **kwargs
        )

    try:
        net.start()
        configure_link_ports(nodes, link_config)
        for command in policy_commands:
            checked_command(nodes[policy_router], *command)

        print("*** Network created")
        print("*** Entering Mininet CLI")
        CLI(net)
    finally:
        print("*** Stopping network")
        net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    build_network()
