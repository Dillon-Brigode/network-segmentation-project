# Mutation Setup Test

This directory contains the initial **Mininet proof-of-concept** for the network segmentation verification project.

The purpose of this test is to confirm that a network can be:

- Defined using JSON configuration files
- Built automatically in Mininet
- Mutated by changing the configuration
- Probed to observe changes in reachability
- Cleanly torn down between runs

---

## Topology

The baseline network consists of two client hosts, a router, and a server separated across two subnets.

```text
client1 ----\
             s1 ---- router1 ---- s2 ---- server1
client2 ----/
```

### IP Addressing

| Node / Interface | IP Address |
| --- | --- |
| `client1` | `192.168.10.10/24` |
| `client2` | `192.168.10.11/24` |
| `router1-eth0` | `192.168.10.1/24` |
| `router1-eth1` | `192.168.20.1/24` |
| `server1` | `192.168.20.10/24` |

The router forwards traffic between:

- `192.168.10.0/24` — Client network
- `192.168.20.0/24` — Server network

---

## Files

The example includes the shared builder, policy compiler, and tests:

```text
mutation-setup-test/
├── build_network.py
├── network_policy.py
├── test_network_policy.py
├── links.json
├── network.json
├── policies.json
└── README.md
```

### `network.json`

Defines the network nodes, node types, IP addresses, and default routes.

### `links.json`

Defines the physical/logical connections between hosts, switches, and the router.

### `policies.json`

Contains the initial example intended reachability policy. This small example
does not set `inter_vlan_default_action`, so its policy is not enforced. Its
TCP 80 policy is separate from the manual TCP 8000 HTTP probe below.

### `build_network.py`

Parses the JSON configuration files and dynamically instantiates the network in Mininet.

The builder reads configuration from the current working directory. It also
supports explicit link port numbers, switch access/trunk VLAN settings, router
VLAN subinterfaces, and optional firewall enforcement. These are used by the
[large-network example](../../config/large%20network/README.md); this small
example retains its original untagged links and routed connectivity.

### `network_policy.py`

Compiles opt-in policy into iptables commands for one router. Set
`inter_vlan_default_action` to `allow` or `deny` in `policies.json` to enable
enforcement; at least two router VLAN interfaces must be defined in `links.json`.
Adding `vlan_policies` without the default action is an error.

For new connections, host-specific `policies` take precedence over
`vlan_policies`, then the default action applies. Within each list, the first
matching rule wins. Established/related traffic is accepted and invalid tracked
traffic is dropped before evaluating those lists. Enforcement covers IPv4
forwarding between distinct configured VLAN interfaces, not same-VLAN traffic
or traffic to the router itself. See the large example for policy details.

### `test_network_policy.py`

Tests policy compilation, host/VLAN precedence, stateful replies, invalid rules,
and opt-in behavior using the large configuration as a fixture. From the
repository root, run:

```bash
python3 -B -m unittest discover -s examples/mutation-setup-test -p 'test_*.py' -v
```

These tests need only Python's standard library. They do not start Mininet or
verify live firewall behavior.

---

# Running the Baseline Test

## 1. Start the Network

Use Linux with Python 3, Mininet, Open vSwitch, iproute2, and ping installed.
The application examples additionally use curl and optionally Nmap. VLAN policy
enforcement in the large example also requires iptables.

From the `mutation-setup-test` directory, run:

```bash
sudo python3 build_network.py
```

The script will build the topology and open the Mininet CLI.

You should eventually see:

```text
mininet>
```

---

## 2. Verify the Topology

Inside Mininet, run:

```text
mininet> net
```

The topology should contain:

```text
client1 -> s1
client2 -> s1

s1 -> router1

router1 -> s2

s2 -> server1
```

The complete logical path between `client1` and `server1` should therefore be:

```text
client1
   |
   v
  s1
   |
   v
router1
   |
   v
  s2
   |
   v
server1
```

---

## 3. Verify End-to-End Connectivity

From `client1`, ping `server1`:

```text
mininet> client1 ping -c 3 192.168.20.10
```

The baseline configuration should successfully reach the server.

A successful test should report:

```text
0% packet loss
```

You can also test from `client2`:

```text
mininet> client2 ping -c 3 192.168.20.10
```

This should also succeed.

---

# Application-Level Reachability Test

ICMP connectivity confirms that routing works, but the network can also be tested using actual application traffic.

## 1. Start an HTTP Server

Inside Mininet, start a Python HTTP server on `server1`:

```text
mininet> py http_service = net['server1'].popen(['python3', '-m', 'http.server', '8000', '--bind', '192.168.20.10'])
```

This starts an HTTP service listening on:

```text
192.168.20.10:8000
```

---

## 2. Connect From Client1

Run:

```text
mininet> client1 curl http://192.168.20.10:8000
```

The request should succeed and return the HTTP server's directory listing.

This demonstrates that actual TCP application traffic can traverse the simulated network.

---

## 3. Verify the Service With Nmap

The service can also be detected using an active network probe:

```text
mininet> client1 nmap -Pn -n -p 8000 192.168.20.10
```

The expected result should include:

```text
PORT      STATE   SERVICE
8000/tcp  open    http-alt
```

This demonstrates that Mininet hosts can run real network-security tools such as Nmap against other simulated hosts.

---

# Mutation Test

The initial mutation test demonstrates that the network can be intentionally misconfigured by modifying its declarative JSON configuration.

No changes to `build_network.py` are required.

## Baseline Configuration

In the baseline topology:

```text
server1 -> s2
```

This correctly places `server1` on the server-side network.

The logical topology is:

```text
client1 ----\
             s1 ---- router1 ---- s2 ---- server1
client2 ----/
```

---

## Inject the Mutation

Modify `links.json` so that `server1` connects to `s1` instead of `s2`.

Change:

```text
server1 -> s2
```

to:

```text
server1 -> s1
```

**Do not change the IP address of `server1`.**

It should remain:

```text
192.168.20.10/24
```

The resulting topology is intentionally incorrect:

```text
client1 ----\
             s1 ---- router1 ---- s2
client2 ----/ |
              |
           server1
       192.168.20.10/24
```

The server is now physically/logically attached to the wrong portion of the network while retaining its original Layer 3 configuration.

---

## Run the Mutated Network

Start the network again:

```bash
sudo python3 build_network.py
```

Then test the same path:

```text
mininet> client1 ping -c 3 192.168.20.10
```

The connection should now **fail**.

The test procedure has not changed.

Only the network configuration has changed.

---

## Restore the Baseline

Restore the `server1` link in `links.json`:

```text
server1 -> s2
```

Run the network again:

```bash
sudo python3 build_network.py
```

Then repeat:

```text
mininet> client1 ping -c 3 192.168.20.10
```

Connectivity should return.

---

# Mutation Workflow

This proof-of-concept demonstrates the basic workflow intended for the automated mutation-testing system:

```text
Baseline Network Configuration
            |
            v
     Apply Mutation
            |
            v
   Build Mininet Network
            |
            v
     Active Probing
            |
            v
   Observed Reachability
            |
            v
Compare With Intended Policy
            |
            v
     Detection Result
```

The important distinction is that the **same generic network builder** is used for every test.

The network itself is described declaratively.

Future mutations can therefore modify the network model rather than requiring custom Mininet code for every test case.

---

# Exit and Cleanup

If you started the HTTP service above, stop it first:

```text
mininet> py http_service.terminate()
mininet> py http_service.wait(timeout=5)
```

Exit Mininet normally with:

```text
mininet> exit
```

`build_network.py` should automatically stop and remove the Mininet topology.

If the program crashes or Mininet leaves stale interfaces, switches, or namespaces behind, run:

```bash
sudo mn -c
```

This performs a full Mininet cleanup. It affects Mininet resources system-wide;
do not run it while another experiment needs to stay running.

---

# What This Test Proves

This proof-of-concept validates several important assumptions for the larger project.

### Declarative Network Construction

Network topology and addressing can be stored separately from the Mininet implementation using JSON configuration files.

### Repeatable Network Generation

The same Python builder can repeatedly generate the baseline network from those configuration files.

### Configuration-Based Mutation

A network fault can be introduced by modifying configuration data without modifying the network-building code.

### Observable Behavioral Changes

The injected mutation produces a measurable change in network reachability.

### Real Active Probing

Simulated hosts can run real networking tools such as:

- `ping`
- `curl`
- `nmap`

This allows the eventual verifier to observe network behavior rather than relying exclusively on configuration analysis.

### Automated Mutation Testing

Because the topology is declarative, future mutation classes can automatically generate large numbers of modified configurations.

---

# Future Architecture

This proof-of-concept provides the foundation for the larger verification system:

```text
Network Configuration
        |
        v
 Intended Policy
        |
        +-------------------+
        |                   |
        v                   v
Mutation Generator      Expected
        |              Reachability
        v                   |
  Mininet Testbed           |
        |                   |
        v                   |
  Active Prober             |
        |                   |
        v                   |
Observed Reachability       |
        |                   |
        +---------+---------+
                  |
                  v
          Differencing Engine
                  |
                  v
          Detection Result
```

Future development can extend this architecture to support:

- Automated Layer 2–4 mutation generation
- VLAN and switch-port mutations
- Routing and gateway mutations
- Firewall and ACL mutations
- mDNS reflection
- UPnP pinholes
- IGMP leakage
- Hairpin NAT
- Standardized probe devices
- Multiple standardized network configurations
- Sequential batch execution
- Detection-rate measurement
- False-positive measurement
- Time-to-detect measurement

The final evaluation is intended to apply multiple classes of realistic Layer 2–4 network misconfigurations across standardized Mininet testbeds and determine whether the verifier correctly identifies the resulting differences between **intended** and **observed** network reachability.
