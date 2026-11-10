# Campaign evaluation: v3-campaign-2500-20261109

Generated 2026-11-10T18:49:23.509910+00:00 from `/home/dev/info-sec-netfish/Reports/v3-campaign-2500-20261109` (v3_mutation_campaign). Scope: Configuration-labeled actual-endpoint TCP and fixed v3 protocol checks.

## Clean controls

| Configuration | Runs | Clean runs | Runs with false alerts | Incomplete runs | Evaluated probes | False alerts | Probe false-alert rate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| large | 1 | 1 | 0 | 0 | 95 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 95 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 93 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 91 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 91 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 91 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 95 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 94 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 94 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 94 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 94 | 0 | 0.000 |
| large | 1 | 1 | 0 | 0 | 94 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 45 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 43 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 41 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 41 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 45 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 44 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 44 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 44 | 0 | 0.000 |

## Detection by class (all configurations)

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ACCESS_VLAN_REASSIGN | 98 | 98 | 74 | 98 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_REMOVE | 24 | 24 | 12 | 24 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_ADD | 78 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 78 | 0 | n/a |
| TRUNK_VLAN_REPLACE | 95 | 95 | 58 | 95 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_TO_ACCESS | 56 | 56 | 32 | 56 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HOST_GATEWAY_WRONG | 105 | 96 | 87 | 96 | 0 | 0 | 4 | 0 | 0 | 9 | 0 | 1.000 |
| HOST_PREFIX_CHANGE | 96 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 91 | 0 | 1.000 |
| ROUTER_GATEWAY_CHANGE | 56 | 56 | 25 | 51 | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 1.000 |
| ROUTER_PREFIX_CHANGE | 95 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 95 | 0 | n/a |
| POLICY_ACTION_FLIP | 105 | 83 | 83 | 83 | 0 | 0 | 0 | 0 | 0 | 22 | 0 | 1.000 |
| DEFAULT_ACTION_FLIP | 15 | 15 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_DELETE | 101 | 36 | 36 | 36 | 0 | 0 | 0 | 0 | 0 | 65 | 0 | 1.000 |
| POLICY_DIRECTION_REVERSE | 102 | 36 | 36 | 36 | 0 | 0 | 0 | 0 | 0 | 66 | 0 | 1.000 |
| POLICY_HOST_ENDPOINT_REPLACE | 104 | 40 | 40 | 40 | 0 | 0 | 0 | 0 | 0 | 64 | 0 | 1.000 |
| POLICY_VLAN_ENDPOINT_REPLACE | 97 | 52 | 52 | 52 | 0 | 0 | 0 | 0 | 0 | 45 | 0 | 1.000 |
| POLICY_PROTOCOL_SWAP | 91 | 26 | 26 | 26 | 0 | 0 | 0 | 0 | 0 | 65 | 0 | 1.000 |
| POLICY_PORT_REPLACE | 61 | 21 | 21 | 21 | 0 | 0 | 0 | 1 | 0 | 40 | 0 | 1.000 |
| POLICY_PORT_RESTRICTION_REMOVE | 96 | 13 | 13 | 13 | 0 | 0 | 0 | 0 | 0 | 83 | 0 | 1.000 |
| POLICY_PORT_LIST_REMOVE | 38 | 14 | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 24 | 0 | 1.000 |
| POLICY_PORT_LIST_ADD | 25 | 15 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 10 | 0 | 1.000 |
| POLICY_ORDER_SWAP | 4 | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| FIREWALL_DISABLE | 15 | 15 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_REFLECTOR_SCOPE_LEAK | 8 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 6 | 0 | 1.000 |
| MDNS_SERVICE_FILTER_LEAK | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_UNTRUSTED_CLIENT_MAPPING | 3 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| UPNP_THIRD_PARTY_MAPPING | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_NONMEMBER_FLOOD | 12 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 10 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 4 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 6 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

### large

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ACCESS_VLAN_REASSIGN | 55 | 55 | 41 | 55 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_ADD | 54 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 54 | 0 | n/a |
| TRUNK_VLAN_REPLACE | 54 | 54 | 39 | 54 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_TO_ACCESS | 32 | 32 | 22 | 32 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HOST_GATEWAY_WRONG | 55 | 46 | 44 | 46 | 0 | 0 | 4 | 0 | 0 | 9 | 0 | 1.000 |
| HOST_PREFIX_CHANGE | 55 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 55 | 0 | n/a |
| ROUTER_GATEWAY_CHANGE | 32 | 32 | 19 | 28 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 1.000 |
| ROUTER_PREFIX_CHANGE | 54 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 54 | 0 | n/a |
| POLICY_ACTION_FLIP | 55 | 43 | 43 | 43 | 0 | 0 | 0 | 0 | 0 | 12 | 0 | 1.000 |
| DEFAULT_ACTION_FLIP | 8 | 8 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_DELETE | 54 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 49 | 0 | 1.000 |
| POLICY_DIRECTION_REVERSE | 54 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 49 | 0 | 1.000 |
| POLICY_HOST_ENDPOINT_REPLACE | 54 | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 50 | 0 | 1.000 |
| POLICY_VLAN_ENDPOINT_REPLACE | 54 | 19 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 35 | 0 | 1.000 |
| POLICY_PROTOCOL_SWAP | 54 | 7 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 47 | 0 | 1.000 |
| POLICY_PORT_REPLACE | 45 | 7 | 7 | 7 | 0 | 0 | 0 | 1 | 0 | 38 | 0 | 1.000 |
| POLICY_PORT_RESTRICTION_REMOVE | 54 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 49 | 0 | 1.000 |
| POLICY_PORT_LIST_REMOVE | 24 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 24 | 0 | n/a |
| POLICY_PORT_LIST_ADD | 13 | 8 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 1.000 |
| POLICY_ORDER_SWAP | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| FIREWALL_DISABLE | 8 | 8 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_REFLECTOR_SCOPE_LEAK | 4 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 1.000 |
| MDNS_SERVICE_FILTER_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_UNTRUSTED_CLIENT_MAPPING | 3 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| UPNP_THIRD_PARTY_MAPPING | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_NONMEMBER_FLOOD | 6 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 2 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 3 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

### medium

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ACCESS_VLAN_REASSIGN | 43 | 43 | 33 | 43 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_REMOVE | 24 | 24 | 12 | 24 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_ADD | 24 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 24 | 0 | n/a |
| TRUNK_VLAN_REPLACE | 41 | 41 | 19 | 41 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_TO_ACCESS | 24 | 24 | 10 | 24 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HOST_GATEWAY_WRONG | 50 | 50 | 43 | 50 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HOST_PREFIX_CHANGE | 41 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 36 | 0 | 1.000 |
| ROUTER_GATEWAY_CHANGE | 24 | 24 | 6 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1.000 |
| ROUTER_PREFIX_CHANGE | 41 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 41 | 0 | n/a |
| POLICY_ACTION_FLIP | 50 | 40 | 40 | 40 | 0 | 0 | 0 | 0 | 0 | 10 | 0 | 1.000 |
| DEFAULT_ACTION_FLIP | 7 | 7 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_DELETE | 47 | 31 | 31 | 31 | 0 | 0 | 0 | 0 | 0 | 16 | 0 | 1.000 |
| POLICY_DIRECTION_REVERSE | 48 | 31 | 31 | 31 | 0 | 0 | 0 | 0 | 0 | 17 | 0 | 1.000 |
| POLICY_HOST_ENDPOINT_REPLACE | 50 | 36 | 36 | 36 | 0 | 0 | 0 | 0 | 0 | 14 | 0 | 1.000 |
| POLICY_VLAN_ENDPOINT_REPLACE | 43 | 33 | 33 | 33 | 0 | 0 | 0 | 0 | 0 | 10 | 0 | 1.000 |
| POLICY_PROTOCOL_SWAP | 37 | 19 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 18 | 0 | 1.000 |
| POLICY_PORT_REPLACE | 16 | 14 | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| POLICY_PORT_RESTRICTION_REMOVE | 42 | 8 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 34 | 0 | 1.000 |
| POLICY_PORT_LIST_REMOVE | 14 | 14 | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_PORT_LIST_ADD | 12 | 7 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 1.000 |
| POLICY_ORDER_SWAP | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| FIREWALL_DISABLE | 7 | 7 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_REFLECTOR_SCOPE_LEAK | 4 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 1.000 |
| MDNS_SERVICE_FILTER_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_NONMEMBER_FLOOD | 6 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 2 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 3 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

### small

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |

## Mutation case outcomes

| Outcome | Cases |
| --- | --- |
| detected | 809 |
| evidence_missing | 5 |
| inconclusive | 4 |
| no_effect_confirmed | 776 |
| not_run | 905 |
| unexpected_findings | 1 |

## Reading these tables

- Detection rate = detected / observable cases with complete evidence; the second denominator (observable attempted) is in `classes.csv`.
- Observable: the expected-effect label predicts at least one changed verdict in the scanned scope.
- Control-loss only: the label predicts only a lost local service control (reported inconclusive).
- Unobservable: no planned cell changes; the case is a true negative for this scope, not a miss.
- Unexpected: violations outside the predicted cells; investigate the label and the run.

## Limitations

- Detection means the saved report contains exactly the violation cells predicted for the injected mutation in the dedicated-observer TCP scope; it is not root-cause attribution.
- Expected effects are model predictions from configuration (see label basis); a disagreement between a label and a live run is evidence to investigate on both sides.
- Unobservable mutations produce no planned-cell change and are reported separately; they are neither detections nor misses.
- Elapsed seconds include lab setup, probing, verification, and teardown; they are not time-to-detect.
- One clean baseline per batch is an observation of zero false alerts in that run, not a general false-positive rate; repeat clean controls to estimate one.
- These labels use actual named endpoints, not the older dedicated-observer scope.
- Pending cases remain in cases.csv as not_run and are excluded from attempted-class denominators.
- TCP evidence is independently reclassified; protocol scoring uses the scanner's protocol interpretation.
- Expected protocol effects apply to fixed probe roles; mutations of unprobed roles are unobservable.
- Readiness-to-alert timestamps are not fault-injection-to-alert latency.
