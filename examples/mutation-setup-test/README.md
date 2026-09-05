Mutation Setup Test

This directory contains the initial Mininet proof-of-concept for the network segmentation verification project.

The purpose of this test is to confirm that a network can be:

* Defined using JSON configuration files
* Built automatically in Mininet
* Mutated by changing the configuration
* Probed to observe changes in reachability
* Cleanly torn down between runs

Topology

Baseline topology:

client1 ----\
             s1 ---- router1 ---- s2 ---- server1
client2 ----/

IP addressing:

client1:            192.168.10.10/24
client2:            192.168.10.11/24
router1-eth0:       192.168.10.1/24
router1-eth1:       192.168.20.1/24
server1:            192.168.20.10/24

The router forwards traffic between the 192.168.10.0/24 and 192.168.20.0/24 networks.

Files

build_network.py
network.json
links.json
policies.json

network.json defines the nodes and IP addressing.

links.json defines how nodes are connected.

policies.json contains the initial example reachability policy.

build_network.py reads the JSON files and creates the Mininet network.

Run the Baseline Network

From this directory, run:

sudo python3 build_network.py

This will build the topology and open the Mininet CLI.

Check the generated topology:

mininet> net

Test basic end-to-end connectivity:

mininet> client1 ping -c 3 192.168.20.10

The baseline network should successfully reach server1.

You can also test from client2:

mininet> client2 ping -c 3 192.168.20.10

Run an Application-Level Test

Start a simple HTTP server on server1:

mininet> server1 python3 -m http.server 8000 &

Then access it from client1:

mininet> client1 curl http://192.168.20.10:8000

The request should succeed and return the HTTP server’s directory listing.

You can also verify the port using Nmap:

mininet> client1 nmap -Pn -n -p 8000 192.168.20.10

Expected result:

8000/tcp open

Test a Mutation

The initial mutation test changes the connection for server1 in links.json.

Baseline:

server1 -> s2

Mutation:

server1 -> s1

Leave the server IP address as:

192.168.20.10/24

This intentionally places the server on the wrong side of the topology while keeping its original Layer 3 configuration.

Run the network again:

sudo python3 build_network.py

Then test connectivity:

mininet> client1 ping -c 3 192.168.20.10

The connection should now fail.

Restore server1 to s2, rebuild the network, and the connection should work again.

This demonstrates the core mutation workflow:

Baseline configuration
        |
        v
Apply configuration mutation
        |
        v
Build network with the same Mininet builder
        |
        v
Probe network behavior
        |
        v
Observe changed reachability

Exit and Cleanup

Exit Mininet normally with:

mininet> exit

The Python script should stop and remove the network automatically.

If Mininet leaves behind stale interfaces, switches, or namespaces after a crash, run:

sudo mn -c

What This Test Proves

This proof-of-concept shows that network behavior can be changed entirely through declarative configuration without modifying the Mininet builder itself.

That allows future mutation classes to automatically modify Layer 2-4 network configuration, rebuild the testbed, probe the resulting network, compare observed behavior against intended policy, and record whether the mutation was detected.
