# Permutation engine

The permutation engine generates realistic network configuration mutations from an arbitrary valid Netfish configuration. It does not contain host names, VLAN IDs, subnets, or ports from the three example networks. It discovers those values from the input configuration and uses them as mutation candidates.

The engine operates on the existing Netfish configuration format:

- `network.json` defines nodes, host IPv4 configuration, roles, and services.
- `links.json` defines links, switch access/trunk configuration, and router VLAN interfaces.
- `policies.json` defines optional host and VLAN firewall policy.

The input directory must contain `network.json` and `links.json`. `policies.json` is optional.

## Design

The engine separates mutation generation from mutation execution. It produces mutation patches first. A runner can later apply one patch to the baseline configuration immediately before starting Mininet.

The intended workflow is:

```text
baseline config
  -> semantic discovery
  -> mutation rules
  -> mutation manifest
  -> select one mutation
  -> apply patch to a fresh baseline copy
  -> validate mutated config
  -> run Mininet/probes
  -> record result
```

The engine does not modify the baseline files.

### Semantic generation

Rules operate on discovered network objects instead of JSON array positions or example-specific values. The semantic model discovers:

- hosts, switches, and routers
- access ports and their VLANs
- trunks and their allowed VLANs
- router VLAN interfaces
- VLAN membership for directly attached hosts
- declared TCP/UDP service ports
- host and VLAN firewall policies

For example, `ACCESS_VLAN_REASSIGN` means "move an access port to another VLAN already present in this configuration." It does not assume that VLANs are numbered 10, 20, 30, or 40.

### Patch representation

Each mutation is stored as a small structured patch against the original configuration. A mutation contains:

- a stable mutation ID
- the rule name and category
- a description
- the baseline SHA-256 hash
- one or more patch operations
- rule-specific metadata

Example:

```json
{
  "id": "access-vlan-reassign-232e14d8f197",
  "rule": "ACCESS_VLAN_REASSIGN",
  "category": "layer2",
  "description": "change s1 access port for laptop1 from vlan 10 to vlan 20",
  "baseline_hash": "c1f1109a13f225b45e7bf0ae7dfb9573fcfadae7522dd9610ef557c01a6bd6e7",
  "operations": [
    {
      "file": "links.json",
      "op": "replace",
      "path": "/links/0/node2_switch_port/vlan",
      "expect": 10,
      "value": 20
    }
  ],
  "metadata": {
    "switch": "s1",
    "peer": "laptop1",
    "from_vlan": 10,
    "to_vlan": 20
  }
}
```

Rules choose targets semantically. The final patch uses a structural path because the patch is tied to one exact baseline. The baseline hash prevents the patch from being applied to a different configuration version. Each `replace` and `remove` operation also includes an `expect` value. This fails the patch if the expected original value is no longer present.

This is intentionally different from a textual diff. Reformatting JSON does not change the patch target or baseline hash because the hash is computed from canonical JSON data.

### One mutation per generated test case

Each generated mutation represents one fault class applied once. The engine does not currently combine independent mutations into compound test cases.

A test runner should always apply a mutation to a fresh copy of the baseline:

```text
baseline + mutation A
baseline + mutation B
baseline + mutation C
```

It should not apply mutation B on top of mutation A.

This keeps individual experiments attributable to one injected fault and avoids state leaking between tests.

### Validation

The engine validates the baseline before generation and validates every generated mutant before accepting it into the manifest.

Validation checks the existing builder requirements, including:

- node names and node types
- link endpoint references
- duplicate interface and port assignments
- access VLAN IDs
- nonempty trunk VLAN lists
- router VLAN interfaces and IPv4 addresses
- Linux VLAN subinterface name length
- compatibility with the existing `network_policy.py` compiler

A candidate mutation that produces a configuration rejected by these checks is not emitted. The manifest records the number of rejected candidates.

Validation means that the mutated JSON is compatible with the current builder and policy compiler. It does not prove that Mininet will start successfully on every host environment or that the mutation will change observed reachability.

## Mutation rules

The current rules are listed below. A rule is only applied when the input configuration contains the objects required by that rule.

### Layer 2

`ACCESS_VLAN_REASSIGN`

Changes an access port to another VLAN already discovered in the configuration.

`TRUNK_VLAN_REMOVE`

Removes one VLAN from a trunk when the trunk contains at least two VLANs. The engine does not create an empty trunk because the current builder rejects it.

`TRUNK_VLAN_ADD`

Adds another discovered VLAN to a trunk.

`TRUNK_VLAN_REPLACE`

Replaces one allowed VLAN on a trunk with another discovered VLAN.

`TRUNK_TO_ACCESS`

Changes a trunk into an access port using one of the VLANs that the trunk originally allowed.

### Layer 3

`HOST_GATEWAY_WRONG`

Changes a host default gateway to another IPv4 address that is still on-link. Candidate addresses come from configured addresses in the same subnet plus one unused address when available. This avoids generating an invalid Linux next hop.

`HOST_PREFIX_CHANGE`

Changes a host prefix length by one bit when the configured gateway remains inside the resulting subnet.

`ROUTER_GATEWAY_CHANGE`

Changes a router VLAN interface address to another unused address in the same subnet while preserving the prefix length.

`ROUTER_PREFIX_CHANGE`

Changes a router VLAN interface prefix length by one bit.

### Firewall policy

Firewall mutations are generated only when `inter_vlan_default_action` is present, because that field enables policy enforcement in the current compiler.

`POLICY_ACTION_FLIP`

Changes `allow` to `deny` or `deny` to `allow` for one host or VLAN rule.

`DEFAULT_ACTION_FLIP`

Changes the inter-VLAN default action between `allow` and `deny`.

`POLICY_DELETE`

Deletes one host or VLAN policy rule.

`POLICY_DIRECTION_REVERSE`

Swaps the source and destination of one host or VLAN rule.

`POLICY_HOST_ENDPOINT_REPLACE`

Replaces one host rule endpoint with another configured host. The engine prefers candidates in the same VLAN as the endpoint being replaced. If VLAN membership is not known, it falls back to other configured hosts.

`POLICY_VLAN_ENDPOINT_REPLACE`

Replaces one VLAN rule endpoint with another routed VLAN while keeping source and destination distinct.

`POLICY_PROTOCOL_SWAP`

Changes a rule protocol using the protocols supported by the current policy compiler. Rules with destination ports are limited to TCP and UDP because the compiler does not permit ports with ICMP or `any`.

`POLICY_PORT_REPLACE`

Changes a single destination port to another service port declared in the destination host or destination VLAN.

`POLICY_PORT_RESTRICTION_REMOVE`

Removes a `port` or `ports` field so the rule applies to all destination ports for its protocol.

`POLICY_PORT_LIST_REMOVE`

Removes one port from a multi-port rule while keeping at least one port.

`POLICY_PORT_LIST_ADD`

Adds a declared destination service port to a multi-port rule.

`POLICY_ORDER_SWAP`

Swaps two rules only when they have the same host/VLAN scope, their protocol and port matches overlap, and their actions differ. This limits order mutations to cases where first-match policy evaluation can change behavior.

`FIREWALL_DISABLE`

Removes the fields that opt into inter-VLAN firewall enforcement. `vlan_policies` is also removed because the current compiler rejects VLAN policy rules when `inter_vlan_default_action` is absent.

## Usage

Run commands from the repository root.

### List available rules

```bash
python3 -m permutation_engine rules
```

### Generate all applicable mutations

```bash
python3 -m permutation_engine generate \
  "config/medium network" \
  -o /tmp/medium-mutations.json
```

The command prints the baseline hash, accepted mutation count, rejected candidate count, and output path.

For the current repository version, generating all rules produces 128 mutations for the small network, 192 for the medium network, and 581 for the large network. These counts are expected to change when configuration files or rules change.

### Generate selected rules

Use `--rule` more than once to select specific rules:

```bash
python3 -m permutation_engine generate \
  "config/medium network" \
  --rule ACCESS_VLAN_REASSIGN \
  --rule TRUNK_VLAN_REMOVE \
  --rule POLICY_ACTION_FLIP \
  -o /tmp/selected-mutations.json
```

### Limit generated mutations per rule

For development or smoke tests:

```bash
python3 -m permutation_engine generate \
  "config/large network" \
  --max-per-rule 5 \
  -o /tmp/sample-mutations.json
```

The limit is applied after validation. It is intended to reduce test size, not to provide random sampling. Generation order is deterministic.

### Inspect one mutation

Get an ID from the manifest, then run:

```bash
python3 -m permutation_engine show \
  /tmp/medium-mutations.json \
  access-vlan-reassign-232e14d8f197
```

### Materialize one mutated configuration

```bash
python3 -m permutation_engine apply \
  "config/medium network" \
  /tmp/medium-mutations.json \
  access-vlan-reassign-232e14d8f197 \
  -o /tmp/netfish-mutant
```

The output directory contains:

```text
network.json
links.json
policies.json
mutation.json
```

`policies.json` is omitted when the baseline did not contain it. The CLI refuses to use the baseline configuration directory as the output directory.

The output can be used with the existing builder:

```bash
cd /tmp/netfish-mutant
sudo python3 /path/to/network-segmentation-project-main/examples/mutation-setup-test/build_network.py
```

### Use from Python

```python
from permutation_engine import PermutationEngine

engine = PermutationEngine.from_directory("config/medium network")
manifest = engine.generate()

for mutation in manifest.mutations:
    mutated = engine.apply(mutation)
    print(mutation.id, mutation.rule)
```

A future automated runner can use this API without writing temporary JSON files. It can apply one mutation in memory, build the network, run probes, record results, stop the network, and continue with the next mutation.

## Manifest format

The generated manifest has this structure:

```json
{
  "format_version": 1,
  "baseline_hash": "...",
  "source_name": "thirteen-device-home-lab",
  "mutation_count": 192,
  "rejected_candidates": 0,
  "mutations": [
    {
      "id": "...",
      "rule": "...",
      "category": "...",
      "description": "...",
      "baseline_hash": "...",
      "operations": [],
      "metadata": {}
    }
  ]
}
```

No generated timestamp is stored. Given identical input JSON and engine code, generation is deterministic and the manifest content is reproducible.

## Adding a rule

Rules are defined in `rules.py` as `RuleDefinition` objects. A generator receives a `SemanticModel` and yields `MutationDraft` objects.

A rule should:

1. Discover targets from the semantic model.
2. Derive candidate replacement values from the input configuration when possible.
3. Generate one fault per `MutationDraft`.
4. Include `expect` values for replace/remove operations.
5. Avoid hardcoded example host names, VLAN IDs, IP addresses, or service ports.
6. Allow the engine validator to reject candidates that are not compatible with the current config schema or policy compiler.

The engine converts accepted drafts into final mutations and assigns stable IDs scoped to the exact baseline hash.

## Tests

Run the permutation engine tests from the repository root:

```bash
python3 -B -m unittest discover -s permutation_engine/tests -p 'test_*.py' -v
```

The tests verify:

- all three repository configurations generate valid mutations
- mutations do not modify the baseline
- manifests can be serialized and loaded
- patches can be reapplied
- baseline hash checks reject stale patches
- semantic discovery works with different host names and VLAN IDs

The tests do not start Mininet.

Run the existing policy compiler tests separately:

```bash
python3 -B -m unittest discover -s examples/mutation-setup-test -p 'test_*.py' -v
```

## Current scope

The current engine mutates configuration that the existing builder and policy compiler already understand. It does not yet generate mutations for:

- mDNS reflection
- UPnP-created pinholes
- IGMP leakage
- hairpin NAT
- state changes made by a running network component
- arbitrary physical cable swaps
- compound mutations containing several independent faults

Those cases require either additional configuration schema support, runtime fault injection, or both. They should be added as separate mutation backends rather than encoded as example-specific JSON edits.
