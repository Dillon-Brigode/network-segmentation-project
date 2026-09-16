# Twenty-device office lab

This example uses the existing builder's node, link, and policy formats. There
are **20 devices total: 15 hosts, four switches, and one router**, with 19 links.
Each subnet has its own VLAN. Host-facing ports are untagged access ports;
each switch's port 24 is a tagged trunk to router1.

```text
6 clients -------- s1 -- VLAN 10 trunk --+
4 servers -------- s2 -- VLAN 20 trunk --+--- router1
admin + monitor -- s3 -- VLAN 30 trunk --+
3 IoT hosts ------ s4 -- VLAN 40 trunk --+
```

| Segment | Subnet | Hosts |
| --- | --- | --- |
| Clients / s1 | 192.168.10.0/24 | client1–client6 (.10–.15) |
| Servers / s2 | 192.168.20.0/24 | web1 (.10), api1 (.11), files1 (.12), echo1 (.13) |
| Management / s3 | 192.168.30.0/24 | admin1 (.10), monitor1 (.11) |
| IoT / s4 | 192.168.40.0/24 | sensor1 (.10), camera1 (.11), iot1 (.12) |

Each subnet's gateway is its `.1` address on router1. All four subnets are
directly connected to that router, so no additional static routes are needed.

## Switch ports and trunks

| Switch | Access ports (in host order above) | Access VLAN | Router trunk | Router VLAN interface / gateway |
| --- | --- | --- | --- | --- |
| s1 | 1–6 | 10 | s1-eth24, allows 10 | router1-eth0.10 / 192.168.10.1/24 |
| s2 | 1–4 | 20 | s2-eth24, allows 20 | router1-eth1.20 / 192.168.20.1/24 |
| s3 | 1–2 | 30 | s3-eth24, allows 30 | router1-eth2.30 / 192.168.30.1/24 |
| s4 | 1–3 | 40 | s4-eth24, allows 40 | router1-eth3.40 / 192.168.40.1/24 |

Port numbers identify Mininet switch ports; unused numbers do not create extra
interfaces. Each trunk currently allows only its segment's VLAN, with no native
untagged VLAN. The router has four separate physical links. For example, s2's
port 24 is the trunk port, while its ports 1–4 are access ports.

`links.json` specifies `node1_port` / `node2_port` and explicit interface names.
On a switch endpoint, `node2_switch_port` sets `mode` to `access` with a `vlan`,
or `trunk` with `allowed_vlans`. On a router endpoint,
`node1_vlan_interfaces` lists VLAN IDs and gateway IPs. The builder applies
these settings after starting Open vSwitch and before opening the CLI.
Older configurations without these fields still use their original behavior.

The gateway addresses belong to router VLAN subinterfaces; the underlying
router interfaces have no IPv4 addresses. Hosts send ordinary untagged frames,
and the switch adds/removes VLAN tags on the path to/from its trunk.
See the [Open vSwitch VLAN guide](https://docs.openvswitch.org/en/latest/howto/vlan/).

To inspect the configuration from the Mininet CLI:

```text
sh ovs-vsctl --columns=name,vlan_mode,tag,trunks list Port
router1 ip -d link show router1-eth1.20
router1 ip -4 address show
client1 ping -c 2 192.168.10.1
admin1 ping -c 2 192.168.20.10
```

VLANs separate Layer 2 traffic. The builder now applies IPv4 inter-VLAN
firewall rules inside router1 using iptables and connection tracking.

## Services

`network.json` adds descriptive `role` and `services` fields to hosts. The
existing builder ignores these fields; start services explicitly as shown below.
All services use Python's standard library.

| Host | Protocol / port | Service |
| --- | --- | --- |
| web1 | TCP 80 | HTTP test server |
| api1 | TCP 8080 | HTTP placeholder for an API |
| files1 | TCP 8000 | HTTP file browsing |
| echo1 | TCP 9000 | Echoes one message of up to 4096 bytes per connection |
| monitor1 | TCP 9090 | HTTP placeholder for monitoring |
| sensor1 | UDP 9999 | Echoes received datagrams |
| camera1 | TCP 8081 | HTTP placeholder for a camera interface |

The HTTP services serve the config directory. The API, monitoring, and camera
roles are test placeholders, not implementations of those applications.

## Build and start services

From the repository root, with Mininet, Open vSwitch, and iptables installed:

```bash
cd "config/large network"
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

## Try different traffic

For an all-pairs check of the 15 endpoint hosts, use:

```text
py net.ping(hosts=[h for h in net.hosts if h.name != 'router1'], timeout='2')
```

Some cross-VLAN pings now fail by design: management can initiate ICMP to
other VLANs, but clients cannot initiate ICMP to servers. Do not expect zero
loss from an all-pairs ping test with this policy enabled. Same-VLAN traffic
continues to work directly through the switches.

Plain `pingall` also includes router1, whose default parent interface has no
IP address. This causes additional `ping: None` errors when targeting the
router; its gateway addresses are on Linux VLAN subinterfaces.
Test the router's gateways explicitly instead:

```text
client1 ping -c 2 192.168.10.1
web1 ping -c 2 192.168.20.1
admin1 ping -c 2 192.168.30.1
iot1 ping -c 2 192.168.40.1
```

At the Mininet CLI:

```text
admin1 ping -c 2 192.168.20.10
client1 curl --max-time 3 http://192.168.20.10/
client2 curl --max-time 3 http://192.168.20.11:8080/
client3 curl --max-time 3 http://192.168.20.12:8000/
admin1 curl --max-time 3 http://192.168.30.11:9090/
monitor1 curl --max-time 3 http://192.168.40.11:8081/
client1 python3 -c "import socket; s=socket.create_connection(('192.168.20.13',9000),3); s.sendall(b'hello'); print(s.recv(4096)); s.close()"
iot1 python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b'temperature=22',('192.168.40.10',9999)); print(s.recvfrom(4096)); s.close()"
```

The HTTP examples require curl in the Mininet environment.

## Enforced IPv4 policy

`policies.json` enables enforcement with `inter_vlan_default_action: "deny"`.
The builder compiles the policy before building the network and installs an
iptables `NETFISH_VLAN` chain in router1 before opening the CLI. Restart the
network after editing policy; edits do not update a running network.

New connections are evaluated in this order:

1. Host-specific `policies`, in file order (first match wins).
2. `vlan_policies`, in file order (first match wins).
3. `inter_vlan_default_action` for unmatched inter-VLAN traffic.

Established connections and related replies are accepted before these rules;
invalid tracked packets are dropped. Rules use destination ports. Supported
protocols are `tcp`, `udp`, `icmp`, and `any`; TCP/UDP can specify a single
`port` or a nonempty `ports` list. Existing connections retain their access
until they expire or the network is restarted.

| New traffic | Result |
| --- | --- |
| VLAN 10 → VLAN 20, TCP 80/8080/8000 | Allow |
| VLAN 30 → VLAN 10/20/40 | Allow |
| client1 → echo1, TCP 9000 | Allow, host-specific exception |
| IoT → files1, TCP 8000 | Deny |
| camera1 or client1 → monitor1, TCP 9090 | Deny |
| Clients → servers, ICMP | Deny |
| Other unmatched inter-VLAN traffic | Deny |

After starting the services, compare allowed and blocked paths:

```text
client1 curl --max-time 3 http://192.168.20.12:8000/
iot1 curl --max-time 3 http://192.168.20.12:8000/
admin1 ping -c 2 -W 2 192.168.20.10
client1 ping -c 2 -W 2 192.168.20.10
router1 iptables -L NETFISH_VLAN -n -v
```

The first curl and management ping should succeed; the IoT curl and client
ping should time out. Use fresh connections for directional policy tests.

Enforcement is limited to IPv4 forwarded between the configured VLAN
interfaces on a single router. Same-VLAN traffic bypasses the router, and
traffic addressed to the router itself is outside these forwarding rules.
IPv6 policies are not implemented. Host-specific rules identify hosts by
their configured IPv4 addresses. The original small example keeps its previous
behavior because its policy file does not opt in with
`inter_vlan_default_action`. For mutation testing, keep an independent copy of
the intended policy when modifying the enforced configuration.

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

## Automated policy checks

From the repository root:

```bash
python3 -B -m unittest discover -s examples/mutation-setup-test -p 'test_*.py' -v
```

The tests use this configuration to check policy compilation and rule behavior
without starting Mininet. Live forwarding and service checks are described
above. For the shared builder and compiler, see the
[example guide](../../examples/mutation-setup-test/README.md).

This topology provides targets for later switch-attachment, subnet-mask,
gateway, router-interface, and TCP/UDP reachability mutations.
