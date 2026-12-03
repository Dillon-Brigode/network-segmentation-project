# Scanner v3 live validation

November 1, 2026. The saved `--scan` run validates scanner v3 against all ten
v3 recipes on small, medium and large: **30 configuration/recipe pairs, 90
scanner phase runs, and 30 clean lab teardowns**.

The [suite summary](../../Reports/v3-scanner-standard-001/summary.json) records
`completed` with `{'passed': 30}`. The [audited evidence index](live_validation.json)
links every phase result, raw check, fixture assertion and lifecycle record,
with file hashes. Its audit inspected these records directly, including expected
finding IDs and protocol cleanup; it did not rely only on the suite pass count.

| Configuration | Fault cases detected | Clean baselines | Clean restorations | Clean teardowns |
| --- | ---: | ---: | ---: | ---: |
| Small | 10/10 | 10/10 | 10/10 | 10/10 |
| Medium | 10/10 | 10/10 | 10/10 | 10/10 |
| Large | 10/10 | 10/10 | 10/10 | 10/10 |
| Total | 30/30 | 30/30 | 30/30 | 30/30 |

Every case produced scanner exits **0 baseline → 1 fault → 0 restored**, and
all original fixture assertions also passed. Across 315 individual scanner
checks, the retained evidence contains:

| Phase | Passing checks | Violation checks | Inconclusive checks |
| --- | ---: | ---: | ---: |
| Baseline | 105 | 0 | 0 |
| Injected fault | 69 | 36 | 0 |
| Restored | 105 | 0 | 0 |

The 36 violation checks correspond to 30 injected fault cases: port replacement
and mDNS reflector-scope cases each have two expected discrepancy checks. They
are not 36 independent fault injections. This is ten distinct recipes on three
configurations, not thirty distinct new classes.

## Evidence checks

- Each fault's finding IDs match its expected behavioral deviations, with no
  extra findings. Baseline and restored phases have no scanner discrepancies.
- All required positive controls pass. No scanner checks are missing, unfinished,
  inconclusive, resource-exhausted, or marked with pending mapping cleanup.
- Every scanner result is complete with empty cleanup errors and zero active
  permits. Shared runtime resource records also have zero active probes and no
  resource errors; admitted operations completed.
- Both UPnP recipes have confirmed mapping removal and absent API state in every
  phase. Installed mappings were matched by nonce, internal address and port;
  recorded post-removal forwarding checks are closed.
- Multicast streams have passing sender/member controls. Excluded delivery is
  present only during faults. Nonmember capture records confirm the trial group
  is absent from interface membership before and after observation.
- Connected identity witnesses echo the current observation nonce. Wrong-backend
  trials produce the expected backend mismatch rather than a generic TCP failure.
- Desired intent is unchanged across each case after normalizing only the fresh
  phase-specific mDNS publisher prefix. Source namespaces, desired allow/deny,
  ports, protocol scope, controls and expected backend identities remain fixed.
- All helpers report the same scanner implementation hash as the controller and
  the ready-to-copy [bundle](../dist/netfish-scanner-v3.pyz). All 30 lifecycle
  records end at `stopped` with empty errors.

Scanner version: `3.0.0`.

Implementation SHA-256:
`6a05f3d2b017d96a48a782549c7e8062ed968a5ff4cd0050935c0a0e648d8f30`.

The run lasted approximately 13 minutes 4 seconds, from 1:44:33 p.m. to
1:57:38 p.m. EST (18:44:33–18:57:38 UTC). This is whole-suite elapsed time,
not fault-activation-to-alert latency.

## Scope and remaining validation

This establishes live Mininet namespace scanner behavior for these fixed
protocol fixtures. The source trees, original intent, all raw reports and the
older fixture-only evidence remain preserved. No additional rerun is needed for
this scanner fixture milestone.

The 30-class registry also includes the other 20 legacy classes. This run does
not demonstrate scanner detection of those other classes or provide a general
30-class mutation-engine/verifier campaign. Physical equipment, SSH transport in
an actual lab, vendor compatibility, independently sampled campaign rates and
fault-to-alert latency still require their own evidence.

Local automated validation remains **207 passing tests**, including 33 scanner
v3 tests, 27 original v3 tests and 147 existing regressions. See the
[local validation record](../../Reports/v3-scanner-local-20261101/validation-final.json)
and [resume checkpoint](../../docs/SCANNER_HANDOFF.md).
