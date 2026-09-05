import json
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


def build_network():
    network_config = load_json("network.json")
    link_config = load_json("links.json")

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

    net.start()

    print("*** Network created")
    print("*** Entering Mininet CLI")

    CLI(net)

    print("*** Stopping network")
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    build_network()
