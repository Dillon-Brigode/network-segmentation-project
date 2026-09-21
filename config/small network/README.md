# Ten-device small office lab

A small network for a home office or very small business, sized below the
[medium home lab](../medium%20network/README.md) and the
[twenty-device office lab](../large%20network/README.md). There are
**10 devices total: 8 hosts, one switch, and one router**, with 9 links.

This is the smallest realistic router-on-a-stick layout: one switch, one
physical link to router1, and one trunk that carries all three VLANs. Every
inter-VLAN packet enters and leaves router1 through the same physical
interface (`router1-eth0`), on different VLAN subinterfaces. The medium example
spreads VLANs over two trunks and the large example gives each VLAN its own.

```text
staff + services + IoT/guest devices -- s1 -- VLAN 10,20,30 trunk -- router1
```

| Segment | VLAN | Subnet | Hosts |
| --- | --- | --- | --- |
| Staff | 10 | 192.168.1.0/24 | laptop1 (.10), desktop1 (.11), phone1 (.12) |
| Services | 20 | 192.168.2.0/24 | nas1 (.10), printer1 (.11) |
| IoT and guest | 30 | 192.168.3.0/24 | camera1 (.10), sensor1 (.11), guest1 (.12) |

Each subnet's gateway is its `.1` address on router1. All three subnets are
directly connected to that router, so no additional static routes are needed.

## Switch ports and trunk

| Switch | Access ports | Access VLAN | Router trunk | Router VLAN interface / gateway |
| --- | --- | --- | --- | --- |
| s1 | 1–3 | 10 | s1-eth24, allows 10, 20, 30 | router1-eth0.10 / 192.168.1.1/24 |
| s1 | 4–5 | 20 | s1-eth24, allows 10, 20, 30 | router1-eth0.20 / 192.168.2.1/24 |
| s1 | 6–8 | 30 | s1-eth24, allows 10, 20, 30 | router1-eth0.30 / 192.168.3.1/24 |

Ports are assigned in host order: laptop1, desktop1, phone1 on ports 1–3;
nas1, printer1 on 4–5; camera1, sensor1, guest1 on 6–8. Port numbers identify
Mininet switch ports; unused numbers do not create extra interfaces. The trunk
has no native untagged VLAN. The router has one physical link with three VLAN
subinterfaces.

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
laptop1 ping -c 2 192.168.1.11
```

## Services

`network.json` adds descriptive `role` and `services` fields to hosts. The
builder ignores these fields; start services explicitly as shown below. All
services use Python's standard library.

| Host | Protocol / port | Service |
| --- | --- | --- |
| nas1 | TCP 8000 | HTTP file browsing |
| printer1 | TCP 9100 | Echoes one message of up to 4096 bytes per connection |
| camera1 | TCP 8081 | HTTP placeholder for an IP camera |
| sensor1 | UDP 9999 | Echoes received datagrams |

The HTTP services serve the config directory. The printer, camera, and sensor
roles are test placeholders, not implementations of those applications.

## Build and start services

From the repository root, with Mininet, Open vSwitch, and iptables installed:

```bash
cd "config/small network"
sudo python3 ../../examples/mutation-setup-test/build_network.py
```

The builder reads JSON from the current working directory. At the Mininet CLI,
run these lines once to start the declared services inside their hosts:

```text
px import json, subprocess
px cfg = json.load(open("network.json"))
px services = [(n["name"], net[n["name"]].popen(s["command"], stdout=subprocess.DEVNULL)) for n in cfg["nodes"] for s in n.get("services", [])]
py [(name, process.poll()) for name, process in services]
```

In the Mininet CLI, `py` evaluates a single expression, while `px` executes
statements such as `import` and assignments. The variables persist between
commands. After a moment, repeat the last line: `None` means the process is
still running. Startup errors appear in the terminal through stderr.

If you skip this step, probes to the service ports fail instantly with
"connection refused" (the firewall allowed the packet but nothing was
listening). A firewall drop instead shows up as a timeout, so the two are easy
to tell apart.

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
Invalid tracked packets are dropped.

| New traffic | Result |
| --- | --- |
| Staff → services, TCP 8000 and 9100 | Allow |
| Staff → IoT/guest, TCP 8081 and UDP 9999 | Allow |
| laptop1 → camera1, ICMP | Allow, host-specific exception |
| IoT/guest → printer1, TCP 9100 | Allow |
| guest1 → printer1, TCP 9100 | Deny, host-specific exception |
| camera1 → nas1, TCP 8000 | Allow, host-specific exception |
| Other IoT/guest traffic to services (including to nas1) | Deny |
| Staff → services or IoT/guest, any other port or ICMP | Deny |
| Anything initiated toward Staff, or by Services toward another VLAN | Deny |

The shape here is a small office in miniature: staff reach the file server,
printer, and camera they need, but only on specific ports; IoT and guest
devices can print and answer requests but initiate almost nothing else. The
camera's upload to the NAS is the deliberate hole in that rule, and guest1
carries an explicit deny on the printer so the host rule visibly overrides the
broader VLAN 30 → 20 allow.

After starting the services, compare allowed and blocked paths:

```text
laptop1 curl --max-time 3 http://192.168.2.10:8000/
phone1 curl --max-time 3 http://192.168.2.10:8000/
camera1 curl --max-time 3 http://192.168.2.10:8000/
sensor1 curl --max-time 3 http://192.168.2.10:8000/
guest1 curl --max-time 3 http://192.168.2.10:8000/
laptop1 curl --max-time 3 http://192.168.3.10:8081/
laptop1 ping -c 2 -W 2 192.168.3.10
desktop1 ping -c 2 -W 2 192.168.3.10
laptop1 ping -c 2 -W 2 192.168.2.10
laptop1 python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b'temperature=22',('192.168.3.11',9999)); print(s.recvfrom(4096)); s.close()"
camera1 python3 -c "import socket; s=socket.create_connection(('192.168.2.11',9100),3); s.sendall(b'print job'); print(s.recv(4096)); s.close()"
guest1 python3 -c "import socket; s=socket.create_connection(('192.168.2.11',9100),3); s.sendall(b'print job'); print(s.recv(4096)); s.close()"
router1 iptables -L NETFISH_VLAN -n -v
```

The first three curls, the `laptop1` curl to camera1, the `laptop1` ping to
camera1, the UDP probe, and the `camera1` printer probe should succeed. The
`sensor1` and `guest1` curls to the NAS, the `desktop1` ping to camera1, the
`laptop1` ping to nas1, and the `guest1` printer probe should time out. Use
fresh connections for directional tests.

An all-pairs ping is expected to show loss, because most cross-VLAN ICMP is
denied by design. Of the 56 ordered pairs, the 14 same-VLAN pairs and
laptop1 → camera1 should succeed, so expect about 73% dropped (15/56 received):

```text
py net.ping(hosts=[h for h in net.hosts if h.name != 'router1'], timeout='2')
```

Plain `pingall` also includes router1, whose parent interface has no IP
address; its gateway addresses live on the VLAN subinterfaces. Test those
explicitly instead:

```text
laptop1 ping -c 2 192.168.1.1
nas1 ping -c 2 192.168.2.1
camera1 ping -c 2 192.168.3.1
```

Enforcement is limited to IPv4 forwarded between the configured VLAN
interfaces on a single router. Same-VLAN traffic bypasses the router entirely,
so nothing here restricts laptop1 from reaching desktop1, nas1 from reaching
printer1, or guest1 from reaching camera1 and sensor1 directly. That last case
is a real weakness of putting IoT and guest devices in one VLAN to save
ports and subnets. Traffic addressed to the router itself is outside these
forwarding rules, and IPv6 policies are not implemented. Host-specific rules
identify hosts by their configured IPv4 addresses.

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

With one switch and one trunk, this topology has a small, sharp set of failure
modes:

- Dropping a VLAN from the trunk's `allowed_vlans` list breaks that whole
  segment while the other two keep working, since they share the same link.
- Removing the trunk link, or changing its interface name, severs every
  inter-VLAN path at once while same-VLAN traffic continues to work.
- Moving a host between access VLANs on `s1` changes its policy class without
  changing any cabling.
- Editing a router VLAN subinterface address or a host's `default_route` breaks
  the gateway relationship for that segment only.
- Moving guest1 to a new VLAN 40 without also adding 40 to the trunk's
  `allowed_vlans` and a router subinterface isolates it completely. Doing all
  three is the correct way to split guests from IoT devices, and it removes the
  same-VLAN path from guest1 to camera1.
