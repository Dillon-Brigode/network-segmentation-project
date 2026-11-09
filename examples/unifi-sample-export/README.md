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

One command logs in, saves every file the parser reads, and logs out. It only
sends read requests after the login, so a read-only local account is enough.
Accounts that require two-factor authentication cannot be used; create a
local-only viewer account on the console instead.

```bash
export UNIFI_PASSWORD='...'
python3 -m parsers collect-unifi --url https://192.168.1.1 --username readonly \
  --insecure -o my-site-export
python3 -m parsers check-unifi my-site-export
```

Use the console address for a UniFi OS device (UDM, UCG, UDR, Cloud Key) or
`https://host:8443` for a self-hosted Network application; the collector
detects which it is. `--insecure` accepts the self-signed certificate most
controllers present. `--site` selects a site other than `default`. The
zone-based firewall files are saved when the controller offers them.

Passphrases, keys, and password hashes (every `x_` field) are replaced with
`<redacted>` before anything is written, and `collection.json` records what
was fetched without credentials. Client names, MAC addresses, and IP
addresses are kept because the parser needs them, so review an export before
sharing it.

`check-unifi` then compares the export's field names and enumerated values
with what the parser reads. Run it first on any controller the parser has not
seen. No findings means the fields line up, not that the mapped policy is
right; the import report's `decisions` table is the check for that.

The same files can be saved by hand: each endpoint's JSON response under the
file name in the table at the top of `parsers/unifi.py`, as the API envelope
`{"meta": ..., "data": [...]}` or a bare list.

### Checking against a hardware-free controller

The Network application runs without Ubiquiti hardware, which is enough to
confirm the network, port-profile, and firewall field names:

```bash
docker run -d --name netfish-unifi-test -p 127.0.0.1:8443:8443 jacobalberty/unifi:latest
```

Open `https://localhost:8443`, finish the setup wizard with a local account
(skip the cloud sign-in), create a few networks, firewall groups, and rules,
then run the two commands above with `--url https://localhost:8443`. With no
adopted gateway the export cannot be imported, so this checks fields only.
Remove it afterwards with `docker rm -f netfish-unifi-test`.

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
python3 -m parsers import examples/unifi-sample-export/classic \
  --deployment examples/unifi-sample-export/deployment.json -o /tmp/unifi-classic
```

The output directory receives `network.json`, `links.json`, `policies.json`,
and `import_report.json`. Compare the report's `decisions` table with the
controller before trusting labels or verification results derived from the
import; the mapping follows the API data model and has only been exercised on
these synthetic files. See the [parser README](../../parsers/README.md) for
the mapping rules, assumptions, and what is reported as unsupported.
