# Configuration parsers

Turn a real platform's configuration export into the Netfish bundle every
other tool reads (`network.json`, `links.json`, `policies.json`), plus an
`import_report.json` that accounts for everything mapped and skipped. This is
the proposal's parser stage: the bundle's policy is the intended-reachability
matrix that the scanners and verifier compare against the live network.

| Format | Input | Firewall models |
| --- | --- | --- |
| `unifi` | Directory of saved UniFi Network API responses | Classic rulesets, zone-based policies |
| `pfsense` | `config.xml` backup, or a directory with it and an optional DHCP lease file | pf interface, interface-group and floating rules |

```bash
python3 -m parsers import examples/pfsense-sample-export \
  --deployment examples/pfsense-sample-export/deployment.json -o /tmp/pfsense-site
python3 -m parsers import examples/unifi-sample-export/classic \
  --deployment examples/unifi-sample-export/deployment.json -o /tmp/unifi-site
python3 -m parsers detect examples/pfsense-sample-export
python3 -m parsers formats
python3 -m parsers collect-unifi --url https://192.168.1.1 --username readonly --insecure -o my-site-export
python3 -m parsers check-unifi my-site-export
```

The platform is detected from the files; `--format unifi|pfsense` forces it.
`python3 -m verifier import-unifi` remains as an alias for the UniFi format.
The output directory must be new or empty. Exit codes are 0 for a complete
import, 1 for a partial bundle written with `--allow-partial`, and 2 when the
bundle was refused or the export is unusable.

## Shared rules

Both backends reduce an export to routed networks, hosts on switch ports, and
one ordered rule list, then share the rest (`common.py`):

- **Nothing is guessed.** A construct that could change a modeled decision and
  cannot be expressed is listed under `unsupported`, and the bundle is not
  written unless `--allow-partial` is given. Constructs that cannot affect
  inter-VLAN TCP/UDP/ICMP forwarding (WAN and firewall-local rules, IPv6,
  disabled rules, protocols such as ESP or IGMP) are listed under
  `skipped_rules` with a reason and do not block the import.
- **Host rules precede network rules in Netfish.** A rule that names an address
  on one side and a network on the other expands to host pairs among modeled
  hosts. If such a rule is ordered after an overlapping network rule with the
  opposite action, the order cannot be expressed and the import is refused.
- **Only NEW connections are modeled.** Return traffic is accepted by state.
- **Port ranges expand to lists**, up to 1024 ports per rule.
- **The report is the audit trail.** Every rule carries its origin in the
  export. The `decisions` table gives the expected action for each declared
  TCP service from an observer in every other VLAN and from every modeled
  host. Check those rows against the device before relying on the import.

### Deployment manifest

An export does not say which services to verify or how to name hosts:

```json
{
  "format_version": 1,
  "name": "sample-home",
  "clients": "all",
  "services": {"NAS": [{"name": "http", "protocol": "tcp", "port": 8000}]},
  "names": {"pfSense": "fw"},
  "hosts": [{"name": "printer", "ip": "192.168.1.40", "services": []}],
  "vlan_ids": {"LAN": 10}
}
```

`services` keys are host names, MAC addresses, or IP addresses. `clients` may
list the same identifiers to import only some clients. `names` overrides
generated node names (router 5, switch 8, host 10 characters, because Linux
interface names hold 15). `hosts` and `vlan_ids` apply to pfSense only.

## UniFi

Input files, how to collect them, and the sample site are in the
[UniFi sample export](../examples/unifi-sample-export/README.md). `collect-unifi`
logs in to a console or self-hosted controller with a read-only local account
and saves the export with secrets redacted; `check-unifi` reports fields and
values in a real export that the parser does not expect.

- Routed `corporate` and `guest` networks with an IPv4 subnet become VLANs
  (the untagged default network becomes VLAN 1); WAN, VLAN-only, and VPN
  networks are skipped and listed.
- The single gateway becomes the router, with an internal switch standing in
  for its LAN ports; UniFi switches become switches; access points become
  switches whose wireless clients attach as access ports in their VLAN.
  A device that reports `is_access_point: true` counts as an AP even when
  its model can act as a gateway. Uplinks come from each device's `uplink`
  record or LLDP neighbours. A reported wireless uplink uses logical ports
  and records its VLAN carriage as a modeling assumption.
- Port profiles and exported per-port settings determine tagging. Native-only
  ports are access ports, and `All` and customized ports can be trunks.
  Disabled ports are excluded. The topology model treats missing profiles
  as `All`.
- Clients with an IPv4 address inside a modeled network and a modeled switch
  port or access point become hosts; the rest are skipped with a reason.
  When a wired client's uplink points to another client on a confirmed physical
  port, the two hosts connect through a modeled bridge on that port.
- Classic firewall: enabled `LAN_IN` and `GUEST_IN` rules in `rule_index`
  order with network, address, and group endpoints and the implicit final
  accept. Guest and isolated networks receive deny rules toward every other
  VLAN at the predefined position (index 3000).
- Zone-based firewall: enabled policies in `index` order with zone, network,
  and IP targets; traffic matching no policy is blocked.
- Unsupported: egress rulesets, source ports, MAC and IPsec matching, negated
  matches, schedules, and application, region, and web targets.

## pfSense

Input files and the sample site are in the
[pfSense sample export](../examples/pfsense-sample-export/README.md).

- Each enabled interface with a static IPv4 address and no upstream gateway
  becomes a network. A VLAN interface keeps its 802.1Q tag. An interface
  assigned directly to a port is untagged on the wire and receives a synthetic
  VLAN id: the lowest unused, or the manifest's `vlan_ids` entry. Interfaces
  addressed by DHCP or PPPoE, with a gateway, on VPN ports, or disabled are
  skipped and listed. Bridged interfaces are unsupported.
- A backup does not describe switches. Each router port becomes one modeled
  switch joined by a trunk carrying that port's VLANs, and every host sits on
  an access port of its network's VLAN.
- Hosts are DHCP static mappings, active leases from an optional
  `dhcpd.leases` (ISC) or `dhcp4.leases` (Kea) file, and manifest `hosts`.
- Rules apply where traffic enters, first match wins, and unmatched traffic is
  blocked. The order is quick floating rules, interface-group rules, interface
  rules, then floating rules without quick, among which the last match wins.
  Floating rules honour `in`, `out`, and `any` direction.
- A rule's source is limited to addresses of the interface it is evaluated on.
  Interface networks, host and network aliases (nested), literal addresses and
  CIDRs, and port aliases are resolved. A CIDR that contains whole modeled
  networks, such as an RFC 1918 alias, expands to those networks; addresses
  outside every modeled network are WAN-side and dropped. A negated network
  (`not`) expands to every other modeled network.
- Unsupported: schedules, packet tags, OS matching, source ports, stateless
  rules, hostnames and address ranges, URL-table aliases, negated host
  matches, a CIDR covering part of a network, and an address inside a modeled
  network that is not a modeled host (declare it under manifest `hosts`).
- Policy routing (`gateway`) and ICMP types produce warnings, not refusals.

### Protocol services

pfSense settings that correspond to the lab's optional `protocol_services`
section are mapped so an import can receive the engine's protocol mutations:

| pfSense setting | Section | Mapped when |
| --- | --- | --- |
| UPnP & NAT-PMP (miniupnpd) | `upnp` | Enabled; every user permission applies to all clients or exactly one modeled network. "Default deny" becomes a final deny line. |
| IGMP proxy | `igmp_proxy` | The upstream interface and at least one downstream are modeled networks. |
| Avahi with reflection | `mdns_reflector` | At least two modeled networks are not in the deny list. |
| Port forward with NAT reflection | `nat_reflection` | Single TCP/UDP port, the target is a modeled host, and the manifest declares the target's service. |

Anything else is listed under `protocol_services.skipped` with a reason and
left out of the bundle. The UniFi backend does not map protocol services yet.

## Validation status

Both backends have synthetic export tests. The pfSense sample and the UniFi
zone-based sample describe the same site and produce identical decision
matrices. The UniFi collector also retrieved an export from Network 11.0.99
that exercised AP role detection, wireless uplinks, and client attachments
behind a virtual switch. The importer assembled its topology and reported
unsupported policy rules for review.

Use `check-unifi` to compare fields on a new controller, then verify
representative entries in `decisions` against actual forwarding before
relying on a new import.

## Python API

```python
from parsers import parse_config, detect_format, decision_matrix, write_import

bundle, report = parse_config("examples/pfsense-sample-export",
                              {"services": {"NAS": [{"protocol": "tcp", "port": 8000}]}})
write_import(bundle, report, "/tmp/pfsense-site")
```

`parsers.unifi.import_unifi` and `parsers.pfsense.import_pfsense` call one
backend directly. A new platform is a `ConfigImporter` subclass that fills
`networks`, calls `add_host`, builds `Rule` records, and registers itself in
`registry.FORMATS`.

## Tests

```bash
python3 -B -m unittest discover -s parsers/tests -t . -p 'test_*.py' -v
```
