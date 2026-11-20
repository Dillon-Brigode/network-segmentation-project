# UniFi home-lab validation

The November 20, 2026 run brought up all nine routed LAN VLANs and checked
72 directed TCP paths. Netfish recorded 53 passes, 17 unexpected connection
timeouts, and two inconclusive policy expectations. All nine local listener
controls passed. The run summary is `20261120-133857/summary.json` in the
private Netfish evidence directory on DevVM.

## Default to IoT on TCP 47880

The imported policy predicted an allow through `Allow All Traffic`. A focused
rerun used the original export and the same two test endpoint addresses.
Two packet captures on the VM's lab interface recorded the TCP headers for
the native Default network and tagged VLAN 2. Source ports below identify
the two independent TCP attempts.

| Local time (EST) | Where observed | Packet |
| --- | --- | --- |
| 13:53:14.896683 | Default, toward gateway | Client port 53513 sends SYN to IoT TCP 47880. |
| 13:53:14.897340 | IoT VLAN 2, from gateway | The same SYN reaches IoT. |
| 13:53:14.897355 | IoT VLAN 2, toward gateway | IoT TCP 47880 sends the matching SYN-ACK. |
| 13:53:15.903985 | Default, toward gateway | Default retransmits its SYN. The capture shows the IoT reply again on VLAN 2. |

The matching SYN-ACK never appeared on Default at the capture point. This
confirms that the test connection timed out despite successful delivery of
its initial SYN and a response from the healthy IoT endpoint. A separate
connection initiated by IoT used source port 37925 and also timed out. Its SYNs
are distinct from the SYN-ACKs sent by the IoT listener.

UniFi Flows recorded `Block IoT → Trusted` for the separate IoT-initiated
connection from TCP source port 37925 to destination port 47880. This confirms
the expected deny for a new connection from IoT to Default. The reply under
investigation used source port 47880 and destination port 53513.

The finding is a limitation of the test's policy expectation. Netfish labels
the full TCP connection using the rule for the initial SYN. UniFi evaluates
replies using connection state, rule order, and any applicable return-only
rules. A fresh connection in the reverse direction tests a different policy
decision from a reply belonging to an existing connection. The capture
validates where the handshake stopped from DevVM's perspective. The effective
gateway rule and the exact drop location remain unverified.

## Live protocol checks

Run `20261120-142109` advertised the temporary `_ipp._tcp` instance
`netfish-b7aa2bde3e16` on Default (VLAN 1). The local publisher control passed,
and clients on each of VLANs 2 through 9 discovered the same instance within
the observation window. The mDNS scanner reported no cleanup errors.

| Feature | Outcome |
| --- | --- |
| mDNS | One local control and eight successful cross-VLAN discovery observations for the Default VLAN publisher. The export did not establish effective service filters. |
| IGMP snooping | Skipped with all nine VLANs reporting it disabled. |
| IGMP proxy | Skipped. The export reported one disabled uplink and left the other unknown. |
| UPnP | Skipped. Seven VLANs reported disabled and VLANs 1 and 7 had no exported setting. |

The saved evidence is `20261120-142109/protocols/summary.json` under the private
Netfish run directory on DevVM. The run's TCP summary again recorded 53 passes,
17 mismatches, and two inconclusive paths.
