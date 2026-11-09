# Campaign evaluation: v3-scanner-standard-001

Generated 2026-11-09T18:43:13.965927+00:00 from `Reports/v3-scanner-standard-001` (v3_suite). Scope: explicit-intent protocol fixtures (scanner v3).

## Clean controls

| Configuration | Runs | Clean runs | Runs with false alerts | Incomplete runs | Evaluated probes | False alerts | Probe false-alert rate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| small | 20 | 20 | 0 | 0 | 70 | 0 | 0.000 |
| medium | 20 | 20 | 0 | 0 | 70 | 0 | 0.000 |
| large | 20 | 20 | 0 | 0 | 70 | 0 | 0.000 |

## Detection by class (all configurations)

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| POLICY_PORT_REPLACE | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_ORDER_SWAP | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_REFLECTOR_SCOPE_LEAK | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_SERVICE_FILTER_LEAK | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_UNTRUSTED_CLIENT_MAPPING | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_THIRD_PARTY_MAPPING | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_NONMEMBER_FLOOD | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

### small

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| POLICY_PORT_REPLACE | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_ORDER_SWAP | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_REFLECTOR_SCOPE_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_SERVICE_FILTER_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_UNTRUSTED_CLIENT_MAPPING | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_THIRD_PARTY_MAPPING | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_NONMEMBER_FLOOD | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

### medium

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| POLICY_PORT_REPLACE | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_ORDER_SWAP | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_REFLECTOR_SCOPE_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_SERVICE_FILTER_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_UNTRUSTED_CLIENT_MAPPING | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_THIRD_PARTY_MAPPING | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_NONMEMBER_FLOOD | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

### large

| Class | Attempted | Observable | Observable w/ complete evidence | Detected | Partial | Missed | Inconclusive | Unexpected | Control-loss only | Unobservable | Evidence missing | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| POLICY_PORT_REPLACE | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| POLICY_ORDER_SWAP | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_REFLECTOR_SCOPE_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| MDNS_SERVICE_FILTER_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_UNTRUSTED_CLIENT_MAPPING | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| UPNP_THIRD_PARTY_MAPPING | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_NONMEMBER_FLOOD | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| IGMP_INTERVLAN_FORWARD_LEAK | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_SOURCE_SCOPE_BYPASS | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |
| HAIRPIN_WRONG_BACKEND | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1.000 |

## Mutation case outcomes

| Outcome | Cases |
| --- | --- |
| detected | 30 |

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
- v3 detection counts class-tagged scanner violations in the fault phase; expected cells are fixed by the recipe rather than labeled per cell.
- Ten recipes on three configurations are not thirty distinct classes.
