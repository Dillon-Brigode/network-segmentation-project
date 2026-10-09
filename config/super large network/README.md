# Multi-site 1,000-host segmentation lab

This example adds **1,000 endpoint hosts across 10 sites**, with five VLANs
per site and 20 hosts per VLAN. It has **1,062 devices** (1,000 hosts,
61 switches, one router), **1,061 links**, and **50 routed /24 subnets**.
It uses the existing JSON builder, VLAN policy compiler, and permutation engine.

The sites represent logical campus or branch segments. A central Linux router
routes all 50 VLANs; this example does not emulate WAN delays or independent
branch routers. One core switch feeds 10 distribution switches, each feeding
five access switches. The switching topology is a tree with no redundant paths.

```text
                       r1 (50 VLAN gateways + stateful firewall)
                        |
                       s0 (core; all 50 VLANs)
                        |
          +-------------+------------------- ... --------+
          |                                              |
        s100 (site 1)                                 s1000 (site 10)
          |                                              |
    +-----+-----+-----+-----+                       five access switches
    |     |     |     |     |                             |
   s101  s102  s103  s104  s105                        100 site hosts
    |     |     |     |     |
   20    20    20    20    20 hosts
 users servers mgmt  IoT  guests
```

## Addressing and names

For site `S` (1–10) and zone `Z` (1–5):

| Zone | Z | VLAN | Subnet | Gateway |
| --- | --- | --- | --- | --- |
| Users | 1 | S × 10 + 1 | 10.S.1.0/24 | 10.S.1.1 |
| Servers | 2 | S × 10 + 2 | 10.S.2.0/24 | 10.S.2.1 |
| Management | 3 | S × 10 + 3 | 10.S.3.0/24 | 10.S.3.1 |
| IoT | 4 | S × 10 + 4 | 10.S.4.0/24 | 10.S.4.1 |
| Guests | 5 | S × 10 + 5 | 10.S.5.0/24 | 10.S.5.1 |

Hosts use `.10` through `.29`, leaving addresses available for observer workers.
Names follow `hSSSZHHH`: three-digit site, one-digit zone, three-digit host
ordinal. For example, `h0011001` is site 1's first user (`10.1.1.10`),
`h0012001` is its first server (`10.1.2.10`), and `h0103001` is site 10's
first management host (`10.10.3.10`).

Distribution switches are `s(S × 100)` and access switches are
`s(S × 100 + Z)`. Host ports are 1–20; access uplinks use port 21.
Distribution port 1 faces the core and ports 2–6 face access switches.
Core port 1 faces r1; ports 2–11 face sites 1–10.
All interface names, including router VLAN subinterfaces, fit Linux's
15-character limit.

## Enforced policy

New IPv4 traffic between different VLANs is denied by default:

| Source → destination | New traffic allowed |
| --- | --- |
| Users → servers at the same site | TCP 8080 |
| Management → every other VLAN, including other sites | Any IPv4 protocol |
| First IoT host → first server at the same site | TCP 8080, named-host exception |
| Guests → other VLANs | None |
| Users → servers at another site | None |
| Remaining inter-VLAN paths | None |

Established/related replies are accepted. Same-VLAN traffic traverses switches
directly and traffic to the router itself is outside this forwarding policy.
IPv6 filtering is not implemented. These are the existing compiler's semantics;
see [the large-network policy guide](../large%20network/README.md).

## Run

Use a Linux Mininet environment with Open vSwitch, iproute2, iptables, ping,
Python 3, and curl for HTTP probes. See the
[Mininet walkthrough](https://mininet.org/walkthrough/) for the standard environment.
From the repository root:

```bash
cd "config/super large network"
sudo python3 ../../examples/mutation-setup-test/build_network.py
```

The full lab creates 1,000 host namespaces and thousands of virtual interfaces.
Startup includes 2,450 inter-VLAN forwarding hooks plus policy-chain rules,
so allow for substantial setup time. Capacity depends on the Linux machine;
the 1,000-host runtime has not been measured here. Start with the smaller
generated lab below to check your environment before running the full one.

The first server in each site declares an HTTP test service on TCP 8080.
The builder treats services as metadata; start only the server needed for
these checks at the Mininet CLI:

```text
py import subprocess
py web = net['h0012001'].popen(['python3', '-m', 'http.server', '8080', '--bind', '10.1.2.10', '--directory', '.'], stdout=subprocess.DEVNULL)
py web.poll()
```

`None` means the service process is still running. After it starts, try:

```text
h0011001 curl --max-time 3 http://10.1.2.10:8080/
h0014001 curl --max-time 3 http://10.1.2.10:8080/
h0014002 curl --max-time 3 http://10.1.2.10:8080/
h0015001 curl --max-time 3 http://10.1.2.10:8080/
h0021001 curl --max-time 3 http://10.1.2.10:8080/
h0103001 ping -c 2 -W 2 10.1.2.10
h0011001 ping -c 2 -W 2 10.1.2.10
h0011001 ping -c 2 -W 2 10.1.1.11
```

Expected: the first two HTTP requests succeed; the next three time out.
The management ping across sites succeeds, the user-to-server ping fails,
and the same-VLAN ping succeeds. Live results depend on service readiness
and a correctly running Linux lab.

Avoid `pingall` at this size: 1,000 endpoints alone have 999,000 directed pairs,
many blocked intentionally. The router also has no parent-interface IP.
Use representative checks or bounded scanner runs.

Stop the server before ending the CLI:

```text
py web.terminate()
py web.wait(timeout=5)
exit
```

The builder stops the network on exit. If a crash leaves resources, use
`sudo mn -c` after confirming no other Mininet experiment needs those resources.

## Generate other sizes

The checked-in JSON is deterministic and can be reproduced in a new directory:

```bash
python3 examples/generate_super_large_network.py --output /tmp/netseg-1000
```

A lighter 100-host lab uses two sites and ten hosts per zone:

```bash
python3 examples/generate_super_large_network.py \
  --sites 2 --hosts-per-zone 10 --output /tmp/netseg-100
cd /tmp/netseg-100
sudo python3 /absolute/path/to/repo/examples/mutation-setup-test/build_network.py
```

The generator accepts 1–200 sites and 1–245 hosts per zone, with total hosts
equal to `sites × 5 × hosts_per_zone`. These are addressing/schema limits,
not measured runtime capacity. Use a new output directory to preserve baselines.

## Scanner and mutations

The current scanner caps each plan at 32 VLANs and 256 target hosts. Scan the
full lab by selecting small VLAN groups; selecting all 50 VLANs is unsupported.
For a 100-host, five-VLAN site-1 plan, from the repository root:

```bash
python3 scanner_1.0/scanner.py plan "config/super large network" \
  --vlans 11,12,13,14,15 --observer-switch s0 -o /tmp/netseg-site1-plan.json
```

Run the same bounded scope on Linux, using a new output directory:

```bash
sudo python3 scanner_1.0/scanner.py lab "config/super large network" \
  --vlans 11,12,13,14,15 --observer-switch s0 --ports 8080 \
  -o /tmp/netseg-site1-results
```

The lab command still builds all 1,000 hosts; it limits observation scope.
Repeat with VLANs 21–25 for site 2, through 101–105 for site 10. For cross-site
checks, select groups such as `11,12,13,21,22,23` (120 targets). The scanner's
dedicated observer addresses do not cover named-host exceptions such as the
first IoT host's allow; use the manual checks above for those.

Generate a bounded mutation manifest without starting Mininet:

```bash
python3 -m permutation_engine generate "config/super large network" \
  --max-per-rule 2 -o /tmp/netseg-1000-mutations.json
```

Keep the baseline policy as intent when running mutated configurations.

## Offline validation

From the repository root:

```bash
python3 -B -m unittest discover -s examples/mutation-setup-test -p 'test_*.py' -v
```

Tests validate this topology's addresses, port assignments, VLAN paths to the
router, compiled firewall behavior, reproducibility, and bounded scanner plans.
They do not verify live forwarding or establish a runtime capacity benchmark.
