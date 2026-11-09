# pfSense sample export

A synthetic pfSense backup used by the parser tests and as a template for a
real one. It was written by hand from the configuration format, not captured
from a firewall. It describes the same site as the
[UniFi sample export](../unifi-sample-export/README.md), and the parser tests
check that both produce the same expected decisions.

The modeled firewall has a WAN on `vtnet0` and one LAN port, `vtnet1`, carrying
LAN untagged (modeled as VLAN 1) and the tagged VLANs IOT (20), CAMERAS (30),
and GUEST (40). Clients are DHCP static mappings (NAS, Laptop, TV, two
cameras) and two active leases in `dhcpd.leases` (thermostat, guest phone).
Several entries exist only to exercise skip paths: a disabled interface, a VPN
interface, WAN rules, an IPv6 rule, a rule to the firewall itself, an IGMP
rule, a disabled rule, a static mapping without an address, an expired lease,
and a port forward whose target declares no service. The backup also enables
UPnP, the IGMP proxy, Avahi reflection, and a reflected port forward.

## Collecting a real export

1. In the pfSense web interface open Diagnostics > Backup & Restore, leave
   the backup area on "All", leave encryption off, and download `config.xml`.
2. Optionally copy the DHCP lease file so dynamic clients become hosts:
   `/var/dhcpd/var/db/dhcpd.leases` (ISC DHCP) or `/var/lib/kea/dhcp4.leases`
   (Kea). Save it beside `config.xml` under that file name.
3. Remove password hashes, keys, certificates, and anything personal before
   sharing the backup. The parser reads only interfaces, VLANs, interface
   groups, aliases, filter and NAT rules, DHCP static mappings, the IGMP
   proxy, and the UPnP and Avahi package settings.

## Importing

```bash
python3 -m parsers import examples/pfsense-sample-export \
  --deployment examples/pfsense-sample-export/deployment.json -o /tmp/pfsense-site
```

The output directory receives `network.json`, `links.json`, `policies.json`,
and `import_report.json`. Compare the report's `decisions` table with the
firewall before trusting labels or verification results derived from the
import. See the [parser README](../../parsers/README.md) for the mapping
rules, the deployment manifest, and what is reported as unsupported.
