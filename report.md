# Netfish cloud batch: small

State: **completed**
Run: https://github.com/Dillon-Brigode/network-segmentation-project/actions/runs/40401172047
Source: `96e5e280008461723b2f590d4a429b2a268768e9`

Batch phase: `completed`

| Case | Rule | Status | Evaluated | Inconclusive | Security | Availability | Elapsed s |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| baseline | baseline | clean | 6 | 0 | 0 | 0 | 4.461 |
| access-vlan-reassign-bf7a6006faab | ACCESS_VLAN_REASSIGN | no_mismatch_observed | 6 | 0 | 0 | 0 | 6.563 |
| trunk-vlan-remove-66e780dcd5d3 | TRUNK_VLAN_REMOVE | detected | 6 | 0 | 0 | 3 | 6.634 |
| trunk-to-access-f780ddd67fb9 | TRUNK_TO_ACCESS | detected | 6 | 0 | 0 | 4 | 7.321 |
| host-gateway-wrong-d6a5af075b39 | HOST_GATEWAY_WRONG | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.311 |
| host-prefix-change-6ebfb5517583 | HOST_PREFIX_CHANGE | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.213 |
| router-gateway-change-1209182907b6 | ROUTER_GATEWAY_CHANGE | detected | 6 | 0 | 0 | 3 | 6.482 |
| router-prefix-change-e814753a768d | ROUTER_PREFIX_CHANGE | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.258 |
| policy-action-flip-4cc472e3d282 | POLICY_ACTION_FLIP | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.447 |
| default-action-flip-5a1a3e02e781 | DEFAULT_ACTION_FLIP | detected | 6 | 0 | 2 | 0 | 2.745 |
| policy-delete-bf73265abf6c | POLICY_DELETE | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.225 |
| policy-direction-reverse-246a3dd3a840 | POLICY_DIRECTION_REVERSE | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.257 |
| policy-host-endpoint-replace-78ca53b5f5e4 | POLICY_HOST_ENDPOINT_REPLACE | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.275 |
| policy-vlan-endpoint-replace-25d8c11a4a8d | POLICY_VLAN_ENDPOINT_REPLACE | detected | 6 | 0 | 1 | 2 | 5.057 |
| policy-protocol-swap-3da359927e62 | POLICY_PROTOCOL_SWAP | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.242 |
| policy-port-restriction-remove-bc3179497717 | POLICY_PORT_RESTRICTION_REMOVE | no_mismatch_observed | 6 | 0 | 0 | 0 | 4.277 |
| policy-port-list-remove-72afc3ff7e1e | POLICY_PORT_LIST_REMOVE | detected | 6 | 0 | 0 | 1 | 5.087 |
| policy-port-list-add-0fae5bb903f6 | POLICY_PORT_LIST_ADD | detected | 6 | 0 | 1 | 0 | 3.547 |
| firewall-disable-897556d5f092 | FIREWALL_DISABLE | detected | 6 | 0 | 2 | 0 | 2.732 |

Scope: declared IPv4 TCP services from dedicated VLAN observers.
Mutation IDs/classes/patches are retained. Mismatch counts are not detection rates.
Elapsed time includes construction and teardown; time-to-detect is not measured.
A failed or resource-limited run does not establish correct forwarding.
