# Project Progress Update

**Names:** Elliott Simpson, Ian Stanton, and Dillon Brigode  
**Working title:** Netfish — Differential Verification of Network Segmentation Policy  
**Course / date:** CSE 5472 · October 4, 2026

## Milestones — accomplished since the last update

- **Testbeds and fault generation:** We now have small, medium, and large JSON-defined Mininet configurations and a permutation engine with 22 mutation rule families covering VLANs, addressing, and firewall policy. It generates 128, 192, and 581 individual mutations, respectively, while preserving the baseline. These are test cases, not distinct fault classes.
- **Scanner prototype:** We implemented `scanner_1.0` with inventory mode for local ARP discovery and TCP service checks, and segmentation mode for cross-VLAN TCP measurements. The lab integration creates one trunk-connected observer with an isolated network namespace per VLAN, managed TCP test listeners, readiness checks, and cleanup.
- **Initial comparison and reporting:** The CLI can preserve original policy separately from a mutated configuration using `--intent`. JSON reports distinguish unexpected connectivity, unexpected unreachability, results consistent with denial, and inconclusive measurements. Missing local service-health evidence prevents unsuccessful probes from being treated as confirmed isolation.
- **Verification:** All 36 automated tests pass: 27 scanner, six permutation-engine, and three policy-compiler tests. These include a real loopback TCP check and mocked lab/ARP tests; they do not establish live inter-VLAN forwarding correctness.

## Open problems and questions for guidance

- A complete baseline-versus-mutation demonstration still needs validation on a Linux environment with privileged Mininet/Open vSwitch networking. We must confirm that segmentation probes traverse the intended router/firewall path.
- The observer requires one switch with Layer 2 access to every selected VLAN. The medium and large configurations have separate segments. Dedicated observer IPs also do not exercise host-specific policy exceptions.
- Current measurements cover IPv4 ARP/TCP. Real-device configuration parsing, UDP and advanced runtime faults, batch evaluation, and home-lab findings remain outstanding.
- **Guidance requested:** Would a smaller, thoroughly evaluated set of fault classes be acceptable instead of the proposed 30? Which advanced behavior, such as mDNS reflection or UPnP pinholes, should receive priority after the core demonstration?

## Action items — proposed owners for the next two weeks

- **Elliott Simpson:** Review expected-policy evaluation against the baseline rules; define allowed/denied test cases and choose one real configuration format for a limited parser.
- **Ian Stanton:** Validate observer namespaces, routing paths, ARP discovery, TCP listeners, and cleanup in the small live testbed; document the approach for additional switch segments.
- **Dillon Brigode:** Connect selected generated mutations to repeated scanner runs; preserve baseline intent and collect discrepancy results, detection timing, and clean-baseline false positives.
- **Team milestone:** Demonstrate a clean baseline followed by a known firewall mutation that produces the expected reported discrepancy; retain commands and results for reproduction.

*New implementation examples are provided separately in the code appendix.*
