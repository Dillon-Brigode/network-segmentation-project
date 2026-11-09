# UniFi sample export

Synthetic UniFi Network API responses shaped like the controller's endpoints,
used by the verifier tests and as a template for a real export. The `classic/`
directory models a site with the classic ruleset firewall (`firewallrule`);
`zone-based/` models the same site with the zone-based firewall introduced in
UniFi Network 9. Both share `deployment.json`. These files were written by
hand from the API data model, not captured from a controller.

The modeled site has a Dream Machine gateway, an office switch, a garage switch
behind it on a customized trunk that excludes the guest VLAN, one access point,
and four routed networks: Default (untagged, modeled as VLAN 1), IoT (20),
Cameras (30, network isolation enabled), and Guest (40). Clients include a NAS,
a laptop on a gateway port, two cameras, a thermostat and a guest phone on the
access point, and a TV. Several entries exist only to exercise skip paths: a
printer on a disabled port, a client without an address, a second client behind
the NAS port, a known client with a fixed IP but no switch port, an access point
with an unknown uplink, a WAN network, and a VLAN-only network.

## Collecting a real export

Save each endpoint's JSON response under the file name the importer expects.
The envelope `{"meta": ..., "data": [...]}` or the bare list both work. On a
UniFi OS console (UDM, UCG, UDR) the Network application is reached through
`/proxy/network`; on a self-hosted controller the prefix is absent and the port
is usually 8443. Log in once and reuse the cookie jar:

```bash
CONSOLE=https://192.168.1.1
SITE=default
curl -sk -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"username":"readonly","password":"..."}' "$CONSOLE/api/auth/login" > /dev/null
for name in networkconf portconf firewallrule firewallgroup user; do
  curl -sk -b cookies.txt "$CONSOLE/proxy/network/api/s/$SITE/rest/$name" > "$name.json"
done
curl -sk -b cookies.txt "$CONSOLE/proxy/network/api/s/$SITE/stat/device" > device.json
curl -sk -b cookies.txt "$CONSOLE/proxy/network/api/s/$SITE/stat/sta" > sta.json
```

Sites that use the zone-based firewall also need the zone and policy lists.
Their paths come from the Network application's own web client (observe the
requests the firewall page makes in the browser's developer tools; on recent
releases they are `v2/api/site/$SITE/firewall/zones` and
`v2/api/site/$SITE/firewall-policies`). Save them as `firewall_zone.json` and
`firewall_policy.json`. A read-only local account is sufficient for every
request above. Remove credentials and anything personal before sharing an
export.

## Deployment manifest

The export does not say which services to verify or how to name hosts, so a
small manifest supplies that:

```json
{
  "format_version": 1,
  "name": "unifi-sample-home",
  "clients": "all",
  "services": {"NAS": [{"name": "http", "protocol": "tcp", "port": 8000}]},
  "names": {"Dream Machine": "udm"}
}
```

`services` keys are client names, MAC addresses, or IP addresses; `clients`
may list the same identifiers to import only some clients; `names` overrides
the generated Netfish node names (ten characters, letters, digits, `-`, `_`).

## Importing

```bash
python3 -m verifier import-unifi examples/unifi-sample-export/classic \
  --deployment examples/unifi-sample-export/deployment.json -o /tmp/unifi-classic
```

The output directory receives `network.json`, `links.json`, `policies.json`,
and `import_report.json`. Compare the report's `decisions` table with the
controller before trusting labels or verification results derived from the
import; the mapping follows the API data model and has only been exercised on
these synthetic files. See the [verifier README](../../verifier/README.md) for
the mapping rules, assumptions, and what is reported as unsupported.
