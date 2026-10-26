# Netfish cloud batch: medium

State: **completed**
Run: https://github.com/Dillon-Brigode/network-segmentation-project/actions/runs/40401172047
Source: `96e5e280008461723b2f590d4a429b2a268768e9`

Batch phase: `completed`

| Case | Rule | Status | Evaluated | Inconclusive | Security | Availability | Elapsed s |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| baseline | baseline | clean | 12 | 0 | 0 | 0 | 9.21 |
| access-vlan-reassign-232e14d8f197 | ACCESS_VLAN_REASSIGN | no_mismatch_observed | 12 | 0 | 0 | 0 | 11.901 |
| trunk-vlan-remove-dd986ffb5171 | TRUNK_VLAN_REMOVE | detected | 12 | 0 | 0 | 4 | 11.896 |
| trunk-vlan-add-c5acfd8140a2 | TRUNK_VLAN_ADD | no_mismatch_observed | 12 | 0 | 0 | 0 | 8.991 |
| trunk-vlan-replace-8aa64e8fcc3f | TRUNK_VLAN_REPLACE | detected | 12 | 0 | 0 | 4 | 11.914 |
| trunk-to-access-476c72ce9bb8 | TRUNK_TO_ACCESS | detected | 12 | 0 | 0 | 6 | 13.413 |
| host-gateway-wrong-f4a8ed64fc68 | HOST_GATEWAY_WRONG | no_mismatch_observed | 12 | 0 | 0 | 0 | 9.029 |
| host-prefix-change-726c398bea69 | HOST_PREFIX_CHANGE | no_mismatch_observed | 12 | 0 | 0 | 0 | 9.015 |
| router-gateway-change-75c1524f7f86 | ROUTER_GATEWAY_CHANGE | detected | 12 | 0 | 0 | 4 | 11.923 |
| router-prefix-change-7e8cd3ca7269 | ROUTER_PREFIX_CHANGE | no_mismatch_observed | 12 | 0 | 0 | 0 | 8.976 |
| policy-action-flip-8193651a74bf | POLICY_ACTION_FLIP | no_mismatch_observed | 12 | 0 | 0 | 0 | 9.013 |
| default-action-flip-879f0f95c3dc | DEFAULT_ACTION_FLIP | detected | 12 | 0 | 6 | 0 | 4.505 |
| policy-delete-d1ad2493ef20 | POLICY_DELETE | no_mismatch_observed | 12 | 0 | 0 | 0 | 8.988 |
| policy-direction-reverse-66b7b5e8b53c | POLICY_DIRECTION_REVERSE | no_mismatch_observed | 12 | 0 | 0 | 0 | 9.004 |
| policy-host-endpoint-replace-cc78352f08e1 | POLICY_HOST_ENDPOINT_REPLACE | no_mismatch_observed | 12 | 0 | 0 | 0 | 9.08 |
| policy-vlan-endpoint-replace-943fc865f1c1 | POLICY_VLAN_ENDPOINT_REPLACE | detected | 12 | 0 | 3 | 3 | 9.003 |
| policy-protocol-swap-63b7f2e8f2a0 | POLICY_PROTOCOL_SWAP | no_mismatch_observed | 12 | 0 | 0 | 0 | 9.033 |
| policy-port-restriction-remove-63fef204c9ea | POLICY_PORT_RESTRICTION_REMOVE | no_mismatch_observed | 12 | 0 | 0 | 0 | 8.992 |
| policy-port-list-remove-250d0519c9c7 | POLICY_PORT_LIST_REMOVE | detected | 12 | 0 | 0 | 1 | 9.728 |
| policy-port-list-add-7da57d50d08f | POLICY_PORT_LIST_ADD | detected | 12 | 0 | 1 | 0 | 8.324 |
| firewall-disable-ced223c8a228 | FIREWALL_DISABLE | detected | 12 | 0 | 6 | 0 | 4.461 |

Scope: declared IPv4 TCP services from dedicated VLAN observers.
Mutation IDs/classes/patches are retained. Mismatch counts are not detection rates.
Elapsed time includes construction and teardown; time-to-detect is not measured.
A failed or resource-limited run does not establish correct forwarding.
