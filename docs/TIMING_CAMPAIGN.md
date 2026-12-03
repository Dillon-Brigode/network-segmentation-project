# Mininet fault-to-alert timing campaign

Use `--campaign` to time one representative fault from each of the 30 mutation
classes. The runner verifies the frozen inputs and selects a previously
detected case with complete evidence for each class outside the three fixed
fixtures below. The selected cases use the small, medium, and large testbeds.
Each case records a verified alert for one preselected witness and its controls.
[Broader campaign results](../Reports/README.md#results-by-mutation-class)

The three fixed fixtures also support a standalone pilot. Two cover classes
with no observable cases in the broader campaign.

| Mutation | Before the change | Verified finding during the fault |
| --- | --- | --- |
| `TRUNK_VLAN_ADD` | Two test endpoints on the same synthetic VLAN are separated by a trunk that omits that VLAN. | The added VLAN permits the test connection. |
| `ROUTER_PREFIX_CHANGE` | The router's original prefix covers a healthy test listener. | The narrowed prefix excludes that listener and the expected connection fails. |
| `POLICY_ACTION_FLIP` | An explicit allow rule permits a connection to a healthy test listener. | The deny rule blocks the expected connection. |

## Run it

Use the Linux Mininet VM with Open vSwitch and the repository checkout. Run
from the repository root with a fresh output directory and a VM free of other
Mininet jobs. [VM runbook](CAMPAIGN.md)

To generate and inspect all 30 timed inputs as a regular user:

```bash
python3 -B -m netfish.timing_campaign plan \
  --campaign Reports/v3-campaign-2500-20261109 \
  -o "Reports/timing-plan-$(date +%Y%m%d-%H%M%S)"
```

To run five repetitions of each class, for 150 planned trials:

```bash
sudo /usr/bin/python3 -u -B -m netfish.timing_campaign run \
  --campaign Reports/v3-campaign-2500-20261109 \
  --repetitions 5 -o "Reports/timing-all-$(date +%Y%m%d-%H%M%S)"
```

Omit `--campaign` to run the three fixed pilot fixtures.
Use `--rule TRUNK_VLAN_ADD` to run one class or repeat `--rule` to choose several.
`--attempts` caps the number of scans in each phase, with a default of five.
`--interval-seconds` sets the delay between attempts, with a default of 0.2
seconds.

### Stop a run

Press `Ctrl+C` once in the runner terminal. The command prints a stop message,
lets Mininet stop its switches and host shells, then reports whether cleanup
finished. The active trial is listed in `summary.json`. Its
`runtime/lifecycle.json` records the shutdown stage. A `stopped` stage with an
empty `errors` list confirms cleanup. If the process is stuck inside a VM
kernel operation, a terminal interrupt can remain pending until that operation
returns. Wait for confirmation before running another experiment. If the VM
remains stuck, save your work and restart the VM before retrying in a new
output directory.

## Read the results

Each repetition collects a clean baseline, applies the mutation, and restores
the original state within the same live lab. The scanner evaluates each phase
against the frozen baseline. The verifier checks the selected TCP or protocol
witness and its prerequisite controls for the expected discrepancy. Topology
and address transitions clear neighbor state on the isolated fixture hosts and
router. The activation interval includes those operations.

The runner records two monotonic timestamps around each activation. One marks
the start of applying the change and the other marks confirmation that the
change is active. The first matching verified alert comes from a probe started
after confirmation, and its timestamp marks the point when verification
evidence is saved. Subtracting confirmation from the alert gives the lower
latency bound. Subtracting apply-start from the alert gives the upper bound.
This interval covers uncertainty about when the change took effect, and the
measurement includes probe scheduling, verification, and evidence writing.

| Evidence | Contents |
| --- | --- |
| `manifest.json` and `fixtures/` | Expected effects, hashes, baseline and mutant bundles, and generated mutations. |
| `trials/` | Per-repetition scanner and verifier evidence for the baseline, fault, and restored phases. |
| `summary.json` | Campaign outcomes and per-repetition timing or failure details. |
| `latency_by_class.csv` | Timing bounds summarized by class for qualifying trials. |

Start with `summary.json` and check which repetitions verified the expected
change and restored the baseline. A class with no qualifying trial has no
measured latency. State the class, sample count, and latency bounds together
when reporting results.

The class table reports latency for qualifying repetitions of the chosen
representative. Use the manifest to identify the mutation and testbed for each
entry. This campaign measures activation-to-alert time in Mininet. The physical
UniFi study has separate evidence. [InfoSec proposal](../Reports/InfoSec%20Proposal.pdf) · [UniFi study](../Reports/LIVE_NETWORK_FINDINGS.md)
