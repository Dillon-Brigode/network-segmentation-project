# Thirteen-device home lab

A medium-sized network for a large home or small office, sized between the
[small mutation test](../../examples/mutation-setup-test/README.md) and the
[twenty-device office lab](../large%20network/README.md). There are
**13 devices total: 10 hosts, two switches, and one router**, with 12 links.

Unlike the large example, each switch carries two VLANs and reaches router1
over a single trunk that allows both. This is the usual home layout: one switch
in the house, one at the edge for untrusted devices, and a router-on-a-stick
link per switch rather than a physical interface per subnet.

```text
family devices + NAS/media/printer -- s1 -- VLAN 10,20 trunk --+--- router1
IoT + guest devices ---------------- s2 -- VLAN 30,40 trunk --+
```

| Segment | VLAN | Subnet | Hosts |
| --- | --- | --- | --- |
| Trusted / s1 | 10 | 192.168.1.0/24 | laptop1 (.10), desktop1 (.11), phone1 (.12) |
| Services / s1 | 20 | 192.168.2.0/24 | nas1 (.10), media1 (.11), printer1 (.12) |
| IoT / s2 | 30 | 192.168.3.0/24 | thermo1 (.10), doorbell1 (.11) |
| Guest / s2 | 40 | 192.168.4.0/24 | guest1 (.10), guest2 (.11) |

Each subnet's gateway is its `.1` address on router1. All four subnets are
directly connected to that router, so no additional static routes are needed.

## Switch ports and trunks

| Switch | Access ports | Access VLAN | Router trunk | Router VLAN interface / gateway |
| --- | --- | --- | --- | --- |
| s1 | 1–3 | 10 | s1-eth8, allows 10 and 20 | router1-eth0.10 / 192.168.1.1/24 |
| s1 | 4–6 | 20 | s1-eth8, allows 10 and 20 | router1-eth0.20 / 192.168.2.1/24 |
| s2 | 1–2 | 30 | s2-eth8, allows 30 and 40 | router1-eth1.30 / 192.168.3.1/24 |
| s2 | 3–4 | 40 | s2-eth8, allows 30 and 40 | router1-eth1.40 / 192.168.4.1/24 |

Port numbers identify Mininet switch ports; unused numbers do not create extra
interfaces. Neither trunk has a native untagged VLAN. The router has two
physical links, each with two VLAN subinterfaces.

Host names are kept short on purpose. Linux interface names are limited to 15
characters, and the builder rejects longer router VLAN subinterface names.
`router1-eth0.10` is exactly 15 characters, so a longer router name or a
four-digit VLAN ID would fail here.

To inspect the configuration from the Mininet CLI:

```text
sh ovs-vsctl --columns=name,vlan_mode,tag,trunks list Port
router1 ip -d link show router1-eth0.20
router1 ip -4 address show
laptop1 ping -c 2 192.168.1.1
laptop1 ping -c 2 192.168.2.10
```

## Services

`network.json` adds descriptive `role` and `services` fields to hosts. The
builder ignores these fields; start services explicitly as shown below. All
services use Python's standard library.

| Host | Protocol / port | Service |
| --- | --- | --- |
| nas1 | TCP 8000 | HTTP file browsing |
| media1 | TCP 8200 | HTTP placeholder for a media server |
| printer1 | TCP 9100 | Echoes one message of up to 4096 bytes per connection |
| thermo1 | UDP 9999 | Echoes received datagrams |
| doorbell1 | TCP 8081 | HTTP placeholder for a doorbell camera |

The HTTP services serve the config directory. The media, printer, thermostat,
and doorbell roles are test placeholders, not implementations of those
applications.

## Build and start services

From the repository root, with Mininet, Open vSwitch, and iptables installed:

```bash
cd "config/medium network"
sudo python3 ../../examples/mutation-setup-test/build_network.py
```

The builder reads JSON from the current working directory. At the Mininet CLI,
run these lines once to start the declared services inside their hosts:

```text
py import json, subprocess
py cfg = json.load(open("network.json"))
py services = [(n["name"], net[n["name"]].popen(s["command"], stdout=subprocess.DEVNULL)) for n in cfg["nodes"] for s in n.get("services", [])]
py [(name, process.poll()) for name, process in services]
```

After a moment, repeat the last line: `None` means the process is still running.
Startup errors appear in the terminal through stderr.

## Enforced IPv4 policy

`policies.json` enables enforcement with `inter_vlan_default_action: "deny"`.
The builder compiles the policy before building the network and installs an
iptables `NETFISH_VLAN` chain in router1 before opening the CLI. Restart the
network after editing policy; edits do not update a running network.

New connections are evaluated in this order:

1. Host-specific `policies`, in file order (first match wins).
2. `vlan_policies`, in file order (first match wins).
3. `inter_vlan_default_action` for unmatched inter-VLAN traffic.

Established connections and related replies are accepted before these rules,
so a permitted request still gets its answer back across the VLAN boundary.

| New traffic | Result |
| --- | --- |
| Trusted → services, any protocol | Allow |
| phone1 → nas1, TCP 8000 | Deny, host-specific exception |
| Trusted → IoT, TCP 8081 and UDP 9999 | Allow |
| laptop1 → thermo1, ICMP | Allow, host-specific exception |
| Guest → media1 TCP 8200, printer1 TCP 9100 | Allow |
| guest2 → media1, TCP 8200 | Deny, host-specific exception |
| doorbell1 → nas1, TCP 8000 | Allow, host-specific exception |
| Other IoT or guest traffic, including to trusted devices | Deny |
| Services initiating to any other VLAN | Deny |

The shape here is the one a home network usually wants: family devices reach
everything they own, guests reach only what they need to cast and print, and
IoT devices answer requests but initiate almost nothing. The doorbell's upload
to the NAS is the deliberate hole in that last rule, and thermo1 carries an
explicit deny to the same destination so the exception reads as intentional
rather than incidental.

After starting the services, compare allowed and blocked paths:

```text
laptop1 curl --max-time 3 http://192.168.2.10:8000/
phone1 curl --max-time 3 http://192.168.2.10:8000/
guest1 curl --max-time 3 http://192.168.2.11:8200/
guest2 curl --max-time 3 http://192.168.2.11:8200/
guest1 curl --max-time 3 http://192.168.2.10:8000/
laptop1 curl --max-time 3 http://192.168.3.11:8081/
laptop1 ping -c 2 -W 2 192.168.3.10
desktop1 ping -c 2 -W 2 192.168.3.10
laptop1 python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b'temperature=22',('192.168.3.10',9999)); print(s.recvfrom(4096)); s.close()"
guest1 python3 -c "import socket; s=socket.create_connection(('192.168.2.12',9100),3); s.sendall(b'print job'); print(s.recv(4096)); s.close()"
router1 iptables -L NETFISH_VLAN -n -v
```

The first, third, sixth, and seventh commands should succeed, along with both
Python probes. The `phone1`, `guest2`, and `guest1`-to-NAS curls and the
`desktop1` ping should time out. Use fresh connections for directional tests.

An all-pairs ping is expected to show loss, because most cross-VLAN ICMP is
denied by design:

```text
py net.ping(hosts=[h for h in net.hosts if h.name != 'router1'], timeout='2')
```

Plain `pingall` also includes router1, whose parent interfaces have no IP
addresses; its gateway addresses live on the VLAN subinterfaces. Test those
explicitly instead:

```text
laptop1 ping -c 2 192.168.1.1
nas1 ping -c 2 192.168.2.1
thermo1 ping -c 2 192.168.3.1
guest1 ping -c 2 192.168.4.1
```

Enforcement is limited to IPv4 forwarded between the configured VLAN
interfaces on a single router. Same-VLAN traffic bypasses the router entirely,
so nothing here restricts laptop1 from reaching desktop1, or nas1 from reaching
printer1. Traffic addressed to the router itself is outside these forwarding
rules, and IPv6 policies are not implemented. Host-specific rules identify
hosts by their configured IPv4 addresses.

## Stop

If you started services using the commands above, stop their processes before
exiting the network:

```text
py [process.terminate() for _, process in services if process.poll() is None]
py [process.wait(timeout=5) for _, process in services]
exit
```

If you did not start services, simply enter `exit`. The builder calls
`net.stop()`; the router's firewall rules disappear when its network namespace
is destroyed. After an interrupted run, use `sudo mn -c` from your normal shell
to clean up leftover Mininet resources. That cleanup is system-wide, so do not
use it while another Mininet experiment needs to remain running.

## Mutation targets

The two-VLANs-per-trunk layout adds failure modes the large example cannot
produce: dropping a VLAN from an `allowed_vlans` list breaks one subnet while
its trunk partner keeps working, and moving a host between access VLANs on the
same switch changes its policy class without changing any cabling. The guest
and IoT segments give a clear intended answer for reachability mutations, since
almost everything they originate is expected to be denied.
