# Netfish

Differential verification of network segmentation policy

Dillon Brigode · Elliott Simpson · Ian Stanton | November 20, 2026

**Final evaluation report | CSE 5472 Information Security Projects**

> PDF copy submitted for grading: [Netfish-Final-Evaluation.pdf](Netfish-Final-Evaluation.pdf)

## System

Netfish is a command-line verifier that compares configuration-derived reachability with live observations from VLAN endpoints. Its UniFi and pfSense importers translate supported firewall and VLAN settings into a common model. We evaluated the UniFi importer on a live network and tested the pfSense importer only against a sample export. The scanner probes declared services from named endpoints and saves the evidence. The verifier compares observed and expected results for each source, destination, and service, flags disagreements, and marks a check inconclusive when its controls fail or the policy cannot be interpreted. Isolated Mininet fixtures also exercise mDNS reflection, UPnP mapping, IGMP multicast, and hairpin NAT. Below, a **check** is one probe of one service between two endpoints (its **witnesses**), a **control** is a local listener test that must pass before a failed connection counts against the network, and **complete evidence** means every scored check was conclusive. [[Scanner and deployment documentation](../netfish/scanner/README.md)]

## Evaluation methodology

**Mutation detection and clean controls.** Our permutation engine generated 7,522 distinct mutated configurations across the small, medium, and large Mininet topologies, covering 30 Layer 2–4 fault classes. A deterministic selection took 2,500, first covering the 30 fixed-recipe anchors and then cycling through class and topology groups, so class sizes (3 to 165) follow how many distinct candidates each class produced. Each trial built a fresh lab from one mutant and tested the baseline’s desired behavior. Before probing, the verifier predicted which checks would change, using a forwarding model for TCP and declared fixture roles for protocol cases. Detection required the predicted verdict on the predicted check, and every case stayed in the results. Twelve cases failed during fixture setup, before any scanning; after a fix, we reran them with byte-identical inputs. [[Mutation campaign](README.md)]

**Time to detect.** For each class we timed one representative fault from the detected campaign cases (three classes used dedicated fixtures). Each repetition checked a clean baseline, activated the fault in the running lab, waited for a verified alert from a probe started after activation, then restored and rechecked the baseline. Subtracting the start and the confirmation of activation from the alert time gives upper and lower latency bounds, which include probe time and verification. A repetition qualified only if all three phases verified and cleanup completed. [[Timing procedure](../docs/TIMING_CAMPAIGN.md#read-the-results)]

**Physical UniFi study.** We exported the site configuration with a local read-only account. An Ubuntu VM on a Hyper-V trunk placed one endpoint, with a local listener control, in each of nine VLANs and tested TCP 47880 between every pair in both directions (72 directed paths). We captured packets for one timed-out connection and checked UniFi Flows for a reverse-direction attempt. A follow-up run advertised a temporary mDNS service on Default and checked whether the other VLANs could discover it. [[Live study evidence](LIVE_NETWORK_FINDINGS.md)]

## Mininet results

The original run matched 1,375 of the 1,387 cases with a predicted observable effect (99.1%); the other 12 were the setup failures. With the rerun, Netfish matched **1,387 of 1,387 (100%)**, with none missed or partially detected. This is recall on cases our own model predicted to be observable, not on every possible fault. **1,175 (84.7%)** had complete evidence; the other 212 matched while other scored checks were inconclusive. Of 1,113 cases with no predicted effect, 1,106 showed none and six were inconclusive because a route was unusable. One produced an unpredicted alert: in a large-topology POLICY_PORT_REPLACE case, client6 timed out reaching api1 on TCP 8080 although its controls passed. Its cause is unresolved. Clean baselines produced **zero false alerts in 38 runs covering 2,154 checks**. Because these checks share topologies and fixtures, we report a count rather than a rate. [[Campaign results](README.md#campaign-results) · [Failures and retest](README.md#failures-and-retest)]

| Testbed | Selected | Detected | Complete detections | No predicted effect | Clean runs | Clean checks |
|---------|----------|----------|---------------------|---------------------|------------|--------------|
| Small   | 745      | 475      | 423                 | 270                 | 12         | 328          |
| Medium  | 864      | 564      | 455                 | 300                 | 12         | 520          |
| Large   | 891      | 348      | 297                 | 543                 | 14         | 1,306        |
| Total   | 2,500    | 1,387    | 1,175               | 1,113               | 38         | 2,154        |

Only 39% of large-topology mutations were observable (348 of 891, versus 64% on small) because more of them changed rules or links that no planned check crossed; for example, 47 of 54 large POLICY_PROTOCOL_SWAP mutations had no predicted effect, versus 23 of 54 on small. TRUNK_VLAN_ADD and ROUTER_PREFIX_CHANGE had no predicted effect in any selected case. No predicted effect does not mean harmless, only outside the planned checks.

The timing campaign kept **150 measurements, five for each of the 30 classes**. The first run qualified 105 trials in 21 classes. It excluded 25 trials in five TCP classes because the harness could not confirm the connection reached the designated test listener, and it was stopped before finishing the last four protocol classes. A retry of those nine classes qualified all 45 trials. [[First timing run](timing-all-20261120-140042/latency_by_class.csv) · [Timing retry](timing-retry-20261120-143012/latency_by_class.csv)]

| Mutation class                  | Matched | Latency (s) | Mutation class                 | Matched | Latency (s)   |
|---------------------------------|---------|-------------|--------------------------------|---------|---------------|
| ACCESS_VLAN_REASSIGN            | 165/165 | 2.090–2.108 | POLICY_PROTOCOL_SWAP           | 65/65   | 2.091–2.095   |
| TRUNK_VLAN_REMOVE               | 56/56   | 2.091–2.104 | POLICY_PORT_REPLACE            | 33/33   | 0.088–0.091   |
| TRUNK_VLAN_ADD                  | —       | 0.510–0.515 | POLICY_PORT_RESTRICTION_REMOVE | 28/28   | 2.091–2.094   |
| TRUNK_VLAN_REPLACE              | 108/108 | 2.091–2.109 | POLICY_PORT_LIST_REMOVE        | 32/32   | 2.090–2.093   |
| TRUNK_TO_ACCESS                 | 88/88   | 2.091–2.104 | POLICY_PORT_LIST_ADD \*        | 24/24   | 0.088–0.092   |
| HOST_GATEWAY_WRONG              | 145/145 | 2.091–2.100 | POLICY_ORDER_SWAP              | 6/6     | 0.089–0.093   |
| HOST_PREFIX_CHANGE              | 21/21   | 2.091–2.103 | FIREWALL_DISABLE \*            | 24/24   | 0.088–0.091   |
| ROUTER_GATEWAY_CHANGE           | 88/88   | 2.091–2.107 | MDNS_REFLECTOR_SCOPE_LEAK      | 3/3     | 12.132–14.137 |
| ROUTER_PREFIX_CHANGE            | —       | 0.087–0.091 | MDNS_SERVICE_FILTER_LEAK       | 3/3     | 12.094–14.099 |
| POLICY_ACTION_FLIP              | 125/125 | 0.589–0.591 | UPNP_UNTRUSTED_CLIENT_MAPPING  | 3/3     | 1.410–2.419   |
| DEFAULT_ACTION_FLIP \*          | 24/24   | 0.090–0.093 | UPNP_THIRD_PARTY_MAPPING       | 3/3     | 1.410–2.419   |
| POLICY_DELETE                   | 80/80   | 2.091–2.095 | IGMP_NONMEMBER_FLOOD \*        | 3/3     | 5.256–6.259   |
| POLICY_DIRECTION_REVERSE        | 78/78   | 2.090–2.093 | IGMP_INTERVLAN_FORWARD_LEAK \* | 3/3     | 5.212–6.416   |
| POLICY_HOST_ENDPOINT_REPLACE \* | 73/73   | 0.089–0.092 | HAIRPIN_SOURCE_SCOPE_BYPASS \* | 3/3     | 0.172–1.214   |
| POLICY_VLAN_ENDPOINT_REPLACE \* | 100/100 | 0.089–0.093 | HAIRPIN_WRONG_BACKEND \*       | 3/3     | 0.131–1.175   |

Matched: matched/observable cases in the 2,500-case campaign (— = none predicted observable). Latency: median lower–upper bound over five repetitions of one representative fault. \* Measured in the retry.

Most medians sit near 0.09 s or 2.09 s, and the split reflects how a fault is confirmed, not how hard it is to detect. A fault that opens a path is confirmed once a connection succeeds (about 0.09 s); one that closes a path is confirmed only when the probe’s 2-second connect timeout expires. Two exceptions fit this pattern: ROUTER_PREFIX_CHANGE failed at once with “network unreachable,” and the POLICY_ACTION_FLIP pilot fixture used a 0.5-second timeout. TRUNK_VLAN_ADD does not: its connection succeeded, but each probe took about 0.46 s to complete after the trunk change, a delay we did not isolate. Protocol fixtures take one to two seconds to activate, which widens their brackets, and the mDNS cases also wait out observation windows. These figures mostly reflect probe settings for one fixture per class, not general detection speeds.

## Physical UniFi results

All nine VLANs came up, and all nine listener controls passed. Of the 72 directed paths, Netfish predicted 45 denies and 25 allows; it could not decide two because their rules filter on source port, which the probe does not control. All 45 denies held, but only eight of the 25 predicted allows connected and **17 timed out**. A second run gave identical counts. This is the evaluation’s weakest result: on real hardware, about two-thirds of the allow predictions were not borne out. [[Live study results](LIVE_NETWORK_FINDINGS.md)]

**What the capture showed.** We captured one timeout: Default (VLAN 1, in UniFi’s Trusted zone) to IoT (VLAN 2) on TCP 47880, which the imported policy allowed through Allow All Traffic. Default’s SYN reached IoT, and the IoT listener sent a SYN-ACK toward the gateway, but the SYN-ACK never appeared on Default. Separately, UniFi Flows logged Block IoT → Trusted for a new connection started by IoT, confirming the expected deny in that direction. Our explanation is that Netfish labels a connection by the rule matching its initial SYN, while UniFi also applies connection state and return-traffic rules to the reply. The gateway’s effective rule for that reply and the drop point remain unverified, and because we did not capture the other 16 timeouts, we cannot yet say how many share this cause. [[Packet evidence](LIVE_NETWORK_FINDINGS.md#default-to-iot-on-tcp-47880)]

**Protocol checks.** A temporary \_ipp.\_tcp service advertised on Default was discovered from all eight other VLANs. We record this as an observation, not a pass or failure, because the export did not establish which mDNS filters were in effect. IGMP snooping was disabled on all nine VLANs and UPnP was disabled or unset on every VLAN, so neither was probed live. [[Protocol results](LIVE_NETWORK_FINDINGS.md#live-protocol-checks)]

## Discussion and conclusions

**What the evaluation supports.** In Mininet, Netfish detected every effect our model predicted to be observable across 28 classes, including all 24 observable protocol-class cases, with no false alerts in clean runs. Three caveats limit generalization. We wrote the mutations, the prediction model, and the verifier, so a blind spot they share would not appear as a miss. Detection depends on witness placement, since a mutation no planned check crosses counts as having no predicted effect. And the clean baselines share topologies and fixtures. On real hardware, collection and probing worked, but the stateless policy model produced 17 allow predictions the network did not honor, and a timeout needs corroboration before it can be blamed on a firewall rule.

**Proposal coverage and next steps.** We delivered the CLI, this report, the 30-class campaign on three testbeds, clean controls, per-class timing, and a live run on one team home lab. The proposal asked for at least one real live finding; the live run produced a reproducible mismatch, but it traces to a limitation in Netfish rather than a confirmed misconfiguration. Automatic attribution, a stretch goal, remains partial. We did not complete the planned early Batfish reproduction, so there is no direct comparison with an existing static verifier. The most useful next step is to model UniFi’s stateful return rules, check the SYN-ACK at the gateway’s ingress and egress against the effective return policy, and capture the other 16 timeouts. [[Original proposal](InfoSec%20Proposal.pdf)]

Overall, differential verification caught every predicted observable segmentation fault in our controlled campaign without false alerts. The physical deployment showed that its expectations are only as good as the policy model: stateful behavior must be modeled, and a live mismatch needs corroboration before it is reported as a network fault. The artifact includes the CLI, synthetic inputs, structured results, and reproduction instructions. [[Campaign evidence index](README.md#inspect-or-reproduce-the-reports) · [UniFi quickstart](../docs/UNIFI_LAB.md)]
