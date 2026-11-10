# Campaign evaluation: v3-campaign-2500-20261109

Generated 2026-11-10T19:44:32.611096+00:00 from `/home/dev/info-sec-netfish/Reports/v3-campaign-2500-20261109` (v3_mutation_campaign). Scope: Configuration-labeled actual-endpoint TCP and fixed v3 protocol checks.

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
| medium | 1 | 1 | 0 | 0 | 44 | 0 | 0.000 |
| medium | 1 | 1 | 0 | 0 | 44 | 0 | 0.000 |
| small | 1 | 1 | 0 | 0 | 29 | 0 | 0.000 |
| small | 1 | 1 | 0 | 0 | 27 | 0 | 0.000 |
| small | 1 | 1 | 0 | 0 | 25 | 0 | 0.000 |

## Detection by class (all configurations)

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ACCESS_VLAN_REASSIGN | 120 | 120 | 93 | 120 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_REMOVE | 35 | 35 | 18 | 35 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_ADD | 86 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 86 | 0 | n/a |
| TRUNK_VLAN_REPLACE | 108 | 108 | 63 | 108 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_TO_ACCESS | 67 | 67 | 34 | 67 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HOST_GATEWAY_WRONG | 123 | 111 | 102 | 111 | 0 | 0 | 4 | 0 | 0 | 12 | 0 | 1.000 |
| HOST_PREFIX_CHANGE | 126 | 10 | 9 | 10 | 0 | 0 | 0 | 0 | 0 | 116 | 0 | 1.000 |
| ROUTER_GATEWAY_CHANGE | 67 | 67 | 27 | 59 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 1.000 |
| ROUTER_PREFIX_CHANGE | 114 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 114 | 0 | n/a |
| POLICY_ACTION_FLIP | 123 | 96 | 96 | 96 | 0 | 0 | 0 | 0 | 0 | 27 | 0 | 1.000 |
| DEFAULT_ACTION_FLIP | 18 | 18 | 18 | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_DELETE | 121 | 50 | 50 | 50 | 0 | 0 | 0 | 0 | 0 | 71 | 0 | 1.000 |
| POLICY_DIRECTION_REVERSE | 118 | 48 | 48 | 48 | 0 | 0 | 0 | 0 | 0 | 70 | 0 | 1.000 |
| POLICY_HOST_ENDPOINT_REPLACE | 118 | 50 | 50 | 50 | 0 | 0 | 0 | 0 | 0 | 68 | 0 | 1.000 |
| POLICY_VLAN_ENDPOINT_REPLACE | 114 | 64 | 64 | 64 | 0 | 0 | 0 | 0 | 0 | 50 | 0 | 1.000 |
| POLICY_PROTOCOL_SWAP | 112 | 36 | 36 | 36 | 0 | 0 | 0 | 0 | 0 | 76 | 0 | 1.000 |
| POLICY_PORT_REPLACE | 63 | 23 | 23 | 23 | 0 | 0 | 0 | 1 | 0 | 40 | 0 | 1.000 |
| POLICY_PORT_RESTRICTION_REMOVE | 120 | 18 | 18 | 18 | 0 | 0 | 0 | 0 | 0 | 102 | 0 | 1.000 |
| POLICY_PORT_LIST_REMOVE | 44 | 20 | 20 | 20 | 0 | 0 | 0 | 0 | 0 | 24 | 0 | 1.000 |
| POLICY_PORT_LIST_ADD | 30 | 18 | 18 | 18 | 0 | 0 | 0 | 0 | 0 | 12 | 0 | 1.000 |
| POLICY_ORDER_SWAP | 4 | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| FIREWALL_DISABLE | 18 | 18 | 18 | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_REFLECTOR_SCOPE_LEAK | 8 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 6 | 0 | 1.000 |
| MDNS_SERVICE_FILTER_LEAK | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_UNTRUSTED_CLIENT_MAPPING | 6 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 1.000 |
| UPNP_THIRD_PARTY_MAPPING | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_NONMEMBER_FLOOD | 12 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 10 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 5 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 8 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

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
| ACCESS_VLAN_REASSIGN | 55 | 55 | 42 | 55 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_REMOVE | 32 | 32 | 16 | 32 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_ADD | 32 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 32 | 0 | n/a |
| TRUNK_VLAN_REPLACE | 54 | 54 | 24 | 54 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_TO_ACCESS | 32 | 32 | 12 | 32 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HOST_GATEWAY_WRONG | 55 | 54 | 47 | 54 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1.000 |
| HOST_PREFIX_CHANGE | 55 | 7 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 48 | 0 | 1.000 |
| ROUTER_GATEWAY_CHANGE | 32 | 32 | 7 | 28 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 1.000 |
| ROUTER_PREFIX_CHANGE | 54 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 54 | 0 | n/a |
| POLICY_ACTION_FLIP | 55 | 44 | 44 | 44 | 0 | 0 | 0 | 0 | 0 | 11 | 0 | 1.000 |
| DEFAULT_ACTION_FLIP | 8 | 8 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_DELETE | 54 | 36 | 36 | 36 | 0 | 0 | 0 | 0 | 0 | 18 | 0 | 1.000 |
| POLICY_DIRECTION_REVERSE | 54 | 36 | 36 | 36 | 0 | 0 | 0 | 0 | 0 | 18 | 0 | 1.000 |
| POLICY_HOST_ENDPOINT_REPLACE | 54 | 39 | 39 | 39 | 0 | 0 | 0 | 0 | 0 | 15 | 0 | 1.000 |
| POLICY_VLAN_ENDPOINT_REPLACE | 54 | 41 | 41 | 41 | 0 | 0 | 0 | 0 | 0 | 13 | 0 | 1.000 |
| POLICY_PROTOCOL_SWAP | 54 | 27 | 27 | 27 | 0 | 0 | 0 | 0 | 0 | 27 | 0 | 1.000 |
| POLICY_PORT_REPLACE | 16 | 14 | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| POLICY_PORT_RESTRICTION_REMOVE | 54 | 11 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 43 | 0 | 1.000 |
| POLICY_PORT_LIST_REMOVE | 16 | 16 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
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

### small

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ACCESS_VLAN_REASSIGN | 10 | 10 | 10 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_VLAN_REMOVE | 3 | 3 | 2 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| TRUNK_TO_ACCESS | 3 | 3 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | n/a |
| HOST_GATEWAY_WRONG | 13 | 11 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| HOST_PREFIX_CHANGE | 16 | 3 | 2 | 3 | 0 | 0 | 0 | 0 | 0 | 13 | 0 | 1.000 |
| ROUTER_GATEWAY_CHANGE | 3 | 3 | 1 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| ROUTER_PREFIX_CHANGE | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 6 | 0 | n/a |
| POLICY_ACTION_FLIP | 13 | 9 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 1.000 |
| DEFAULT_ACTION_FLIP | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_DELETE | 13 | 9 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 1.000 |
| POLICY_DIRECTION_REVERSE | 10 | 7 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 1.000 |
| POLICY_HOST_ENDPOINT_REPLACE | 10 | 7 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 1.000 |
| POLICY_VLAN_ENDPOINT_REPLACE | 6 | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| POLICY_PROTOCOL_SWAP | 4 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| POLICY_PORT_REPLACE | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_PORT_RESTRICTION_REMOVE | 12 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 10 | 0 | 1.000 |
| POLICY_PORT_LIST_REMOVE | 4 | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_PORT_LIST_ADD | 4 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 1.000 |
| FIREWALL_DISABLE | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 2 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

## Mutation case outcomes

| Outcome | Cases |
| --- | --- |
| detected | 992 |
| evidence_missing | 8 |
| inconclusive | 4 |
| no_effect_confirmed | 890 |
| not_run | 605 |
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
