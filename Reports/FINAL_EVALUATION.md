# Netfish

Differential verification of network segmentation policy

**Final evaluation report | CSE 5472 Information Security Projects**

Elliott Simpson · Ian Stanton · Dillon Brigode | November 20, 2026

## System

Netfish is a command-line verifier that compares configuration-derived reachability with live observations from VLAN endpoints. Its UniFi and pfSense importers translate supported firewall and VLAN settings into a common model. The scanner probes declared services from named endpoints, checks local listener health, and records the evidence for each connection. The verifier compares the observed and expected results for each source, destination, and service. It flags disagreements and reports inconclusive results when controls or policy interpretation are insufficient. Isolated Mininet fixtures also exercise mDNS reflection, UPnP mapping policy, IGMP multicast behavior, and hairpin NAT. [Scanner and deployment documentation](../netfish/scanner/README.md)

## Evaluation methodology

**Mutation detection and clean controls.** We selected 2,500 distinct mutations from the small, medium, and large Mininet topologies, spanning 30 Layer 2–4 fault classes. Each trial applied one mutation to a frozen baseline and tested the baseline’s desired behavior. Before probing, we derived the expected changed checks from a forwarding model for TCP and declared fixture roles for protocol cases. Detection required the predicted verdict on the same check. We ran clean baselines to measure false alerts and retained cases with no predicted observable effect, incomplete evidence, or mismatched predictions. An exact-input retest recovered 12 original setup failures. [Mutation campaign](README.md)

**Time to detect.** We selected one representative fault per class and obtained five qualifying repetitions for each. Each repetition checked a clean baseline, activated the fault in the running lab, published a verified alert from a fresh probe, and restored and rechecked the baseline. We bracketed activation between the start of applying the change and confirmation that it was active. Subtracting those timestamps from alert publication gives upper and lower latency bounds. These measurements include probe scheduling and verification. [Timing procedure](../docs/TIMING_CAMPAIGN.md#read-the-results)

**Physical UniFi study.** We collected the site configuration using a local read-only account. An Ubuntu VM on a Hyper-V trunk used one controlled endpoint per VLAN and tested TCP 47880 in both directions between VLANs. Each endpoint had a local listener control. A focused packet capture traced one timed-out connection, and UniFi Flows independently confirmed the expected deny for a separate reverse-direction probe. A follow-up run advertised a temporary mDNS service on Default and checked its visibility from the other VLANs. [Live study evidence](LIVE_NETWORK_FINDINGS.md)

## Mininet results

After reconciliation, Netfish matched **1,387 of 1,387 predicted observable cases (100%)**. Of these, **1,175 (84.7%)** had complete evidence for the scored checks. The other 212 had the expected finding alongside additional inconclusive checks. Among 1,113 cases with no predicted observable effect, 1,106 showed no effect, six were inconclusive, and one produced an unexplained alert. We observed **zero false alerts in 38 clean baseline runs** covering 2,154 checks. [Campaign results](README.md#campaign-results)

| Testbed | Selected mutations | Matches | Complete matches | Clean runs | Clean checks |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small | 745 | 475 | 423 | 12 | 328 |
| Medium | 864 | 564 | 455 | 12 | 520 |
| Large | 891 | 348 | 297 | 14 | 1,306 |
| Total | 2,500 | 1,387 | 1,175 | 38 | 2,154 |

The timing campaign retained **150 qualifying measurements across all 30 classes**. A targeted retry contributed 45 measurements after the first run retained 105. The class table reports matched observable cases in the broader campaign and the median lower and upper timing bounds for the representative fault. [First timing run](timing-all-20261120-140042/latency_by_class.csv) · [Timing retry](timing-retry-20261120-143012/latency_by_class.csv)

| Mutation class | Matched | Median (s) | Mutation class | Matched | Median (s) |
| --- | ---: | ---: | --- | ---: | ---: |
| `ACCESS_VLAN_REASSIGN` | 165/165 | 2.090–2.108 | `POLICY_PROTOCOL_SWAP` | 65/65 | 2.091–2.095 |
| `TRUNK_VLAN_REMOVE` | 56/56 | 2.091–2.104 | `POLICY_PORT_REPLACE` | 33/33 | 0.088–0.091 |
| `TRUNK_VLAN_ADD` | — | 0.510–0.515 | `POLICY_PORT_RESTRICTION_REMOVE` | 28/28 | 2.091–2.094 |
| `TRUNK_VLAN_REPLACE` | 108/108 | 2.091–2.109 | `POLICY_PORT_LIST_REMOVE` | 32/32 | 2.090–2.093 |
| `TRUNK_TO_ACCESS` | 88/88 | 2.091–2.104 | `POLICY_PORT_LIST_ADD` | 24/24 | 0.088–0.092 |
| `HOST_GATEWAY_WRONG` | 145/145 | 2.091–2.100 | `POLICY_ORDER_SWAP` | 6/6 | 0.089–0.093 |
| `HOST_PREFIX_CHANGE` | 21/21 | 2.091–2.103 | `FIREWALL_DISABLE` | 24/24 | 0.088–0.091 |
| `ROUTER_GATEWAY_CHANGE` | 88/88 | 2.091–2.107 | `MDNS_REFLECTOR_SCOPE_LEAK` | 3/3 | 12.132–14.137 |
| `ROUTER_PREFIX_CHANGE` | — | 0.087–0.091 | `MDNS_SERVICE_FILTER_LEAK` | 3/3 | 12.094–14.099 |
| `POLICY_ACTION_FLIP` | 125/125 | 0.589–0.591 | `UPNP_UNTRUSTED_CLIENT_MAPPING` | 3/3 | 1.410–2.419 |
| `DEFAULT_ACTION_FLIP` | 24/24 | 0.090–0.093 | `UPNP_THIRD_PARTY_MAPPING` | 3/3 | 1.410–2.419 |
| `POLICY_DELETE` | 80/80 | 2.091–2.095 | `IGMP_NONMEMBER_FLOOD` | 3/3 | 5.256–6.259 |
| `POLICY_DIRECTION_REVERSE` | 78/78 | 2.090–2.093 | `IGMP_INTERVLAN_FORWARD_LEAK` | 3/3 | 5.212–6.416 |
| `POLICY_HOST_ENDPOINT_REPLACE` | 73/73 | 0.089–0.092 | `HAIRPIN_SOURCE_SCOPE_BYPASS` | 3/3 | 0.172–1.214 |
| `POLICY_VLAN_ENDPOINT_REPLACE` | 100/100 | 0.089–0.093 | `HAIRPIN_WRONG_BACKEND` | 3/3 | 0.131–1.175 |

The broader campaign observed effects in 28 classes. `TRUNK_VLAN_ADD` and `ROUTER_PREFIX_CHANGE` had no predicted effect in that campaign’s selected checks. Dedicated timing fixtures made both observable. The fastest class median interval was 0.087–0.091 s for router prefix changes. The mDNS reflection-scope case took 12.132–14.137 s. Observation windows and verification contribute to this difference, and the results apply to the selected fixture for each class.

## Live UniFi results and conclusions

All nine VLANs became ready, and all nine local TCP listener controls passed. Of 72 directed paths, **53 passed** (45 expected denies and eight expected allows), **17 timed out despite an allow prediction**, and **two expectations were inconclusive** because the rules matched source ports. The follow-up mDNS run observed one `_ipp._tcp` publisher locally and from all eight other VLANs. IGMP and UPnP had no confirmed enabled scope for live probes. [Live study and protocol results](LIVE_NETWORK_FINDINGS.md)

**What the capture established.** Default’s SYN reached IoT, and IoT sent a SYN-ACK toward the gateway. DevVM captured no matching reply on Default. UniFi Flows independently recorded `Block IoT → Trusted` for IoT’s separate attempt to start a connection. That log validates the expected deny for a fresh reverse connection. The capture reproduced a real mismatch with Netfish’s allow prediction. Netfish evaluates the policy for the initiating SYN, and this case shows why the reachability expectation also needs UniFi’s stateful return rules. The gateway’s effective rule for the missing reply and the point of loss remain unverified. [Focused packet evidence](LIVE_NETWORK_FINDINGS.md#default-to-iot-on-tcp-47880)

**What the evaluation supports.** Netfish found every labeled effect that was observable in the selected Mininet checks, including the targeted protocol fixtures. The clean runs support a low observed false-alert rate under the tested conditions. Shared baselines, deliberately placed witnesses, and incomplete supplemental evidence constrain generalization. The UniFi deployment demonstrates usable real-device collection and probing for the declared scope. It also shows why a timeout requires corroboration before it can be attributed to a firewall rule.

**Original proposal coverage.** The CLI, written report, 30-class mutation exercise across three testbeds, clean-control measurements, and per-class timing are delivered. The available evidence documents one team home lab. It establishes a live prediction mismatch and a limitation in the evaluator. A discrepancy against the gateway’s fully evaluated policy remains open. Automatic attribution was a stretch goal and remains partial. Completion of the proposed early comparison with an existing verifier is undocumented in the materials reviewed. The strongest next validation would compare the SYN-ACK at the UniFi gateway’s ingress and egress against the effective return policy. [Original proposal](InfoSec%20Proposal.pdf)

The project artifact includes the CLI, synthetic inputs, structured results, and reproduction instructions. [Campaign evidence index](README.md#inspect-or-reproduce-the-reports) · [UniFi quickstart](../docs/UNIFI_LAB.md)
