# UniFi segmentation verification on an Ubuntu VM

Run the UniFi collector, policy import, and scanner v3 on an Ubuntu VM with
Python 3.10 or later and a UniFi gateway using zone-based firewall rules. The
VM uses its management adapter to reach the console and a dedicated test
adapter to reach the VLANs you select. The physical lab was tested on Ubuntu
22.04 LTS. The runner gives each test VLAN its own Linux network namespace, IPv4 address,
and TCP test listener. Each namespace routes to its other test endpoints via
the configured UniFi gateway. The native VLAN uses an untagged IPvlan interface
that shares the test adapter's MAC address. Other selected VLANs use tagged
interfaces. [Linux IPvlan documentation](https://docs.kernel.org/6.0/networking/ipvlan.html)

Each result compares the imported policy for two test addresses with their
observed TCP reachability. With nine configured and available VLANs, there are
72 directed cross-VLAN paths on one TCP port. Device-specific policies depend
on the selected device's identity. The lab's test addresses exercise the rules
that apply to those addresses. [Scanner v3](../netfish/scanner/README.md)

## Set up the VM

Create a **Generation 2** VM in Hyper-V and install Ubuntu Server 24.04 LTS from
the ISO. A starting allocation is two vCPUs, 2 GB RAM, and a 25 GB virtual disk.
In the VM's Security settings, select the **Microsoft UEFI Certificate
Authority** Secure Boot template. [Ubuntu's Hyper-V installation guide](https://ubuntu.com/server/docs/how-to/virtualisation/ubuntu-on-hyper-v/)

Connect two virtual adapters to an external Hyper-V switch on the wired UniFi
path. Name the adapters `Management` and `Lab trunk` in Hyper-V so you can
identify them. Keep the management adapter on the network that carries the
VM's existing IP and SSH connection. On the test adapter, configure trunk mode
with the native VLAN and an explicit list of the
VLANs you intend to test. Configure the physical switch path to carry that same
traffic. [Microsoft external switch guide](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/create-a-virtual-switch-for-hyper-v-virtual-machines)

For example, on the Windows Hyper-V host, run the following in administrator
PowerShell after creating the VM and its adapters. Replace the VM name and the
test adapter name with the names you assigned. This example assumes the UniFi
uplink carries Default (VLAN 1) untagged and VLAN 8 tagged. In the tested
configuration, Hyper-V uses native ID `0` to pass untagged frames to Linux.
Netfish uses `--native-vlan 1` to identify the corresponding UniFi network.
Expand the allowed list to cover the VLANs selected for the run.
[Microsoft trunk configuration reference](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmnetworkadaptervlan?view=windowsserver2022-ps)

```powershell
Set-VMNetworkAdapterVlan -VMName 'Netfish Ubuntu' -VMNetworkAdapterName 'Lab trunk' `
  -Trunk -NativeVlanId 0 -AllowedVlanIdList '1,8'
Get-VMNetworkAdapterVlan -VMName 'Netfish Ubuntu'
```

In Ubuntu, identify the test adapter and check the management default route.
If you're working over SSH, open the Hyper-V console before changing the VM's
network settings. Run the route check below in the SSH session and confirm the
reply uses the management interface. Adding an adapter with DHCP can create a
direct route to the SSH client through the test interface. Verify a second SSH
session through the management network before disabling IP assignment on the
test interface.

```bash
read -r ssh_peer _ ssh_local _ <<< "$SSH_CONNECTION"
ip route get "$ssh_peer" from "$ssh_local"
```

Keep the test adapter free of IP addresses and routes in the VM's main network
namespace. If Netplan manages the test adapter, configure `dhcp4: false`,
`dhcp6: false`, `accept-ra: false`, and `link-local: []` for that adapter in its
Netplan configuration. On an Ubuntu Server VM using `systemd-networkd`,
`activation-mode: manual` lets you bring up the test NIC explicitly. The runner
expects the NIC to be up with virtual carrier before it starts.
[Netplan configuration reference](https://netplan.readthedocs.io/en/stable/netplan-yaml/)

If NetworkManager manages the test adapter, find its active profile with
`nmcli -f NAME,DEVICE connection show --active`. Substitute the test profile
and interface in these commands and run them from the Hyper-V console.

```bash
sudo nmcli connection modify 'Lab profile' ipv4.method disabled ipv6.method disabled
sudo nmcli connection up 'Lab profile' ifname eth1
```

```bash
ip -br link
ip -br address
ip route show default
sudo ip link set dev eth1 up
sudo apt update
sudo apt install python3 iproute2 iputils-arping
```

Replace `eth1` with the test adapter name. Use the `iputils-arping` package for
the runner's ARP checks. [Ubuntu package reference](https://packages.ubuntu.com/noble/iputils-arping)

Open your Cloud Gateway's local HTTPS address from the VM and verify that your
local UniFi account has **View Only** access to Network. Use that local account
for the collector's username and password prompts.
[UniFi local management](https://help.ui.com/hc/en-us/articles/28457353760919-UniFi-Local-Management) · [Collector guide](../examples/unifi-sample-export/README.md#collecting-a-real-export)

## Choose which VLANs to test

Use `--all-vlans` to discover the site's routed IPv4 LAN VLANs from a zone-based
UniFi export. The runner finds candidates outside each VLAN's DHCP pool and
excludes addresses shown in the exported device, client, and reservation records.
It tries up to three candidates per VLAN with ARP duplicate detection, then
checks that the VLAN can reach its gateway. VLANs with missing DHCP or client
data, address conflicts, or failed gateway checks appear in `summary.json`.
The run tests the VLANs that become ready and reports incomplete coverage.

For a narrower run or to supply a reserved address explicitly, use a config file.

Copy the [two-VLAN template](../netfish/unifi-lab.example.json) to `unifi-lab.json` in the
repository root. Replace `eth1` with the Ubuntu name of the dedicated trunk
adapter and replace the two example addresses with addresses assigned for the
VM's test endpoints. Use one unused, reserved IPv4 address in each selected
network, outside its dynamic DHCP pool. The exported configuration supplies
the subnet and gateway. The test address for the native VLAN is separate from
the VM's management address. The runner checks for an address conflict and a
gateway ARP response before starting the test listener.

```bash
cp netfish/unifi-lab.example.json unifi-lab.json
```

```json
{
  "trunk_interface": "eth1",
  "native_vlan": 1,
  "tcp_port": 47880,
  "vlans": {
    "1": "192.0.2.11",
    "8": "198.51.100.11"
  }
}
```

Use `null` in place of a literal test address to select one automatically for
that VLAN. You can also combine `--all-vlans` with `--config` to discover the
whole site and override individual addresses. Confirm that the Hyper-V trunk
and the physical switch path carry the selected VLANs. A blocked tag or inactive
gateway is a setup result. The runner supplies TCP listeners on its own test
addresses.

## Run the lab

From the repository root, run one command. This example tests all discovered
VLANs through `eth1`, with Netfish treating UniFi Default (VLAN 1) as untagged.
The runner prompts for the gateway's local HTTPS URL, local viewer username,
and password. It needs `sudo` for Linux namespace and interface setup. Give
each run a new output directory.

```bash
sudo /usr/bin/python3 -B -m netfish.unifi_lab run \
  --all-vlans --trunk-interface eth1 --native-vlan 1 \
  -o "$HOME/netfish-runs/$(date +%Y%m%d-%H%M%S)"
```

To run a config's selected VLANs, replace the three VLAN and interface options
with `--config unifi-lab.json`.

### Protocol checks

The live command checks the exported feature settings after TCP collection.
Each selected VLAN is recorded as enabled, disabled, or unknown. A missing
setting stays unknown. Use `--tcp-only` to keep the run to TCP.

| Feature | Live evidence |
| --- | --- |
| mDNS | When at least two enabled VLANs are ready, a private Avahi publisher advertises one temporary `_ipp._tcp` test instance on the native VLAN if available. Netfish checks local visibility and queries the other ready, enabled VLANs. Missing visibility is an observation because the export does not establish the effective service filters. Install `avahi-daemon` if the report lists it as missing. |
| IGMP snooping | With `--igmp-plan`, run declared multicast checks only on enabled VLANs where the client export verifies three distinct physical ports on one switch. The single VM trunk is one physical port, so the automatic run records which enabled VLANs need independent witnesses. |
| IGMP proxy | With `--igmp-plan`, run declared multicast checks when an enabled upstream has an exported IPv4 subnet containing the test sender, and the member and excluded witnesses are on separate selected LANs. |
| UPnP | On each enabled, ready VLAN, discover the declared gateway's IGD service and read up to 16 mappings when the gateway exposes its inventory. The live runner uses read-only requests. |

An IGMP plan uses the [scanner v3 intent schema](../netfish/scanner/README.md) with
standalone `multicast` checks, a group in `239.0.0.0/8`, and explicitly owned
witness endpoints. Set `nonmember` to `true` for snooping and `false` for proxy.
The plan declares the expected visibility for its test group and endpoints.
Netfish caps these checks at five test packets per second.

The protocol results are kept under `protocols/` and summarized in
`summary.json`. The TCP verification report retains its original scope.

Use `--url`, `--username`, or `--site` to supply the gateway URL, viewer name,
or UniFi site. For a confirmed local console with a self-signed certificate,
`--insecure` skips certificate verification for that run. To reuse an existing
snapshot in a live run, add `--export /path/to/export`. Keep the export and
result directories private because the reports include addresses and policy
details.

To check a saved export and generate a plan before touching the test adapter,
run the offline command. It runs as your regular Ubuntu user.

```bash
python3 -B -m netfish.unifi_lab plan \
  --config unifi-lab.json \
  --export /path/to/export \
  -o "$HOME/netfish-runs/plan-$(date +%Y%m%d-%H%M%S)"
```

## Read the results

The live report is root-owned. Substitute the path printed by the runner to
view it on the VM.

```bash
sudo python3 -m json.tool /path/to/run/summary.json | less
```

| Evidence | What to look for |
| --- | --- |
| `summary.json` | Stage results, VLAN setup failures, and verified cross-VLAN outcome counts. |
| `export/` | UniFi snapshots saved by the collector on a fresh run. |
| `export_check.json` | Schema findings from Dillon's UniFi export checker. |
| `import/import_report.json` | Dillon's import evidence and unsupported settings. The strict import rules apply to the general Netfish bundle. |
| `plan.json` | Test VLANs, automatic address candidates and selected addresses, expected TCP decisions, and paths where policy could not be determined. |
| `trunk.json` and `runtime/` | VM test NIC details and test listener logs. The VLAN entries in the summary record the gateway ARP checks. |
| `scanner/intent.json` | Executed scanner plan with ready namespaces, known policy decisions, and local listener health controls. |
| `scanner/results.json` and `scanner/checks/` | Observed results and raw per-check evidence. |
| `verification.json` | The verifier's independent classification of raw TCP evidence against the frozen intent, including local health checks and the scanner's original verdicts. |
| `protocols/summary.json` | Feature eligibility, mDNS visibility, IGMP observations or missing witnesses, and the UPnP inventory offered by the gateway. |

The live command runs [the verifier](../verifier/unifi_lab.py)
after the scanner saves its evidence. It checks the intent hash and uses the
saved socket outcomes and nonce-matched listener observations to score the
checks. Offline planning uses the first automatic candidate for each VLAN and
ends after computing expected actions. Live decisions use the addresses that
passed duplicate detection.

A **pass** means the observed connection agrees with the policy for that path.
A **violation** means a connection succeeded when it was expected to be blocked,
or an expected path failed while its destination listener was healthy.
**Inconclusive** means available policy, endpoint, or probe evidence was
insufficient. The TCP expectation uses the policy for a new connection. A
timeout can reflect a reply that failed to reach the initiator. Use a scoped
packet capture or the gateway's flow logs to investigate a particular path.
The pipeline records unknown decisions for test paths affected by unsupported
rules. A general import can report unsupported settings alongside
known decisions for these scoped test paths. An unavailable VLAN or a failed
import step is a setup finding. Review the associated reason before drawing
conclusions about the firewall.
[Scanner verdicts and evidence](../netfish/scanner/README.md#evidence-limits-and-tests)

The live command exits `0` when all scoped checks pass, `1` for violations
with complete evidence, `2` for incomplete evidence or setup errors, and `130`
if interrupted. The offline command exits `2` if any planned path has an
undetermined expectation. Both commands retain available evidence in the
output directory.

A trunk configuration describes which VLANs should be carried. A live result
shows what happened to the specific test connection. For a failed VLAN setup,
check the physical switch's tagged VLANs, the Hyper-V adapter's allowed list and
native VLAN, and the reserved address and gateway for that VLAN. For an
unexpected path result with healthy test listeners, match the source, target,
port, and timestamp against UniFi's flow or policy logs when available.
[UniFi traffic flows and logging](https://help.ui.com/hc/en-us/articles/32201256219799-Traffic-Flows-and-Traffic-Logging-in-UniFi-Network)

## Validation

The runner was exercised in an isolated Linux network with one native VLAN and
one tagged VLAN. A matching firewall produced two passes. Opening the test path
that the fixture expected to be denied produced a violation. Selecting a VLAN
with no gateway response produced an incomplete report with the unaffected
paths still tested. Each run removed its test namespaces. A physical UniFi run
on Hyper-V brought up nine VLANs and checked 72 directed TCP paths. The mDNS
test service advertised on Default was discovered from the other eight VLANs.
[Live study](../Reports/LIVE_NETWORK_FINDINGS.md)

```bash
python3 -B -m unittest parsers.tests.test_unifi parsers.tests.test_unifi_lab \
  netfish.tests.test_unifi_lab netfish.tests.test_unifi_protocols verifier.tests.test_unifi_lab
```
