"""Fixed baseline/fault/recovery experiments over real protocol implementations."""
import json
from pathlib import Path
import socket
import sys
import time

from permutation_engine import ConfigBundle
from permutation_engine.model import PROTOCOL_SERVICES_KEY
from .catalog import (ADMIN_PORT, APP_PORT, CONTROL_PORT, EXTERNAL_PORT, MCAST_GROUP,
                      MCAST_PORT, WAN_CLIENT, WAN_ROUTER)
from .fixtures import write_json
from .runtime import SetupError, stop_process
from .templates import (avahi_config, avahi_service, igmpproxy_config, mdns_reflector_settings,
                        miniupnp_config, nat_reflection_rules, section, snooping_flood_settings)


class Scenario:
    def __init__(self, runtime, folder, spec, window=3, settle=1):
        self.runtime, self.folder, self.spec = runtime, Path(folder), spec
        self.roles, self.recipe = spec["roles"], spec["recipe"]
        self.window, self.settle = window, settle
        self.trial = "nf3-" + spec["experiment_hash"][:8]
        self.phase_processes = []
        self.checks = []

    def agent(self, role):
        return self.runtime.agent(self.roles[role]["name"])

    def helper_gateway(self, role):
        """Local bind address for helpers in the fixed, baseline-built lab."""
        return self.roles[role]["gateway"]

    def router(self, command, allow_failure=False):
        return self.runtime.command(self.runtime.router, command, allow_failure)

    def iptables(self, *arguments):
        return self.router(["iptables", "-w", *arguments])

    def check(self, label, actual, expected, evidence):
        self.checks.append({"check": label, "actual": actual, "expected": expected,
                            "passed": actual == expected, "evidence": evidence,
                            "observed_monotonic": time.monotonic()})
        write_json(self.folder / self.stage / "observations.json", self.checks)

    def tcp(self, source, target, port=APP_PORT, expected=True, identity=None, label=None):
        source_role = self.roles[source]
        result = self.agent(source).call({"op": "tcp", "source": source_role["ip"],
            "host": self.roles[target]["ip"], "port": port, "nonce": self.nonce, "timeout": 2})
        self.check(label or f"{source}->{target}:{port}", result["connected"], expected, result)
        if expected and result["connected"]:
            self.check(f"{label or target}: backend identity", result["backend"]["identity"], identity or target, result)
        return result

    def prepare(self):
        family = self.recipe["family"]
        if family != "multicast":
            witnesses = {"server": [APP_PORT, ADMIN_PORT]}
            if family == "nat":
                witnesses["alternate"] = [APP_PORT]
            elif family == "upnp":
                witnesses.update(client=[APP_PORT], peer=[APP_PORT], restricted=[APP_PORT])
            for role, ports in witnesses.items():
                self.runtime.serve(self.roles[role], ports, role)
        if family in ("nat", "upnp"):
            self.iptables("-N", "NFV3_F")
            self.iptables("-I", "FORWARD", "1", "-p", "tcp", "-m", "multiport",
                          "--dports", f"{APP_PORT},{ADMIN_PORT}", "-j", "NFV3_F")
        if family == "nat":
            self.iptables("-t", "nat", "-N", "NFV3_N")
            self.iptables("-t", "nat", "-I", "PREROUTING", "1", "-d", WAN_ROUTER,
                          "-p", "tcp", "--dport", str(EXTERNAL_PORT), "-j", "NFV3_N")
            self.iptables("-t", "nat", "-A", "POSTROUTING", "-o", self.roles["server"]["router_interface"],
                          "-p", "tcp", "--dport", str(APP_PORT), "-m", "conntrack", "--ctstate", "DNAT",
                          "-j", "SNAT", "--to-source", self.roles["server"]["gateway"])
        if family == "upnp":
            for table, chain in (("filter", "NFV3_UPNP_F"), ("nat", "NFV3_UPNP_N"), ("nat", "NFV3_UPNP_P")):
                self.iptables("-t", table, "-N", chain)
            self.iptables("-t", "nat", "-I", "PREROUTING", "1", "-i", "v3-wan0", "-j", "NFV3_UPNP_N")
            self.iptables("-t", "nat", "-A", "POSTROUTING", "-j", "NFV3_UPNP_P")
        if self.recipe["id"] == "IGMP_NONMEMBER_FLOOD":
            for node in self.runtime.nodes.values():
                if node.name in {role["switch"] for role in self.roles.values()}:
                    self.runtime.command(node.name, ["ovs-vsctl", "set", "Bridge", node.name,
                                                    "mcast_snooping_enable=true"])
            self.runtime.agent(self.runtime.router).call({"op": "multicast_start", "key": "querier", "kind": "querier",
                "source": self.helper_gateway("client")})
            self.agent("peer").call(self.stream_job("receiver", "peer", "receiver"))
            self.agent("nonmember").call(self.stream_job("raw", "nonmember", "raw"))
            self.agent("client").call(self.stream_job("sender", "client", "sender"))
        if self.recipe["id"] == "IGMP_INTERVLAN_FORWARD_LEAK":
            self.iptables("-I", "FORWARD", "1", "-d", MCAST_GROUP, "-p", "udp",
                          "--dport", str(MCAST_PORT), "-j", "ACCEPT")
            for role in ("client", "restricted"):
                item = self.roles[role]
                self.runtime.command(item["name"], ["sysctl", "-w",
                    f"net.ipv4.conf.{item['interface']}.force_igmp_version=2"])
            self.agent("server").call(self.stream_job("sender", "server", "sender"))

    def stream_job(self, kind, role, key):
        item = self.roles[role]
        return {"op": "multicast_start", "kind": kind, "key": key, "source": item["ip"],
                "interface": item["interface"], "group": MCAST_GROUP, "port": MCAST_PORT, "nonce": self.trial}

    def stop_phase_services(self):
        for process in reversed(self.phase_processes):
            stop_process(process)
        self.phase_processes.clear()

    def start_avahi(self, role, folder, interfaces, reflector=False, filters=None):
        name = self.runtime.router if role == "router" else self.roles[role]["name"]
        services, run = folder / f"{role}-services", folder / f"{role}-run"
        services.mkdir(parents=True)
        (run / "avahi-daemon").mkdir(parents=True)
        config = folder / f"{role}-avahi.conf"
        config.write_text(avahi_config(f"{self.nonce}-{role}", interfaces, reflector, filters))
        if role == "server":
            for label, service_type, port in (("public", "_ipp._tcp", APP_PORT), ("private", "_ssh._tcp", ADMIN_PORT)):
                (services / f"{label}.service").write_text(avahi_service(f"{self.nonce}-{label}", service_type, port, self.nonce))
        wrapper = Path(__file__).with_name("namespace_daemon.py")
        process = self.runtime.start(name, ["unshare", "--mount", "--propagation", "private", sys.executable,
            "-B", wrapper, run, services, "avahi-daemon", "--no-drop-root", "--no-chroot", "--no-rlimits",
            "--debug", "--file", config], f"{self.stage}-{role}-avahi")
        self.phase_processes.append(process)
        return process

    def bundle(self, stage):
        """The configuration for a stage: the engine mutant during the fault, else the fixture."""
        return ConfigBundle.load(self.folder / ("mutant" if stage == "fault" else "fixture"))

    def configure(self, stage):
        self.stop_phase_services()
        family = self.recipe["family"]
        folder = self.folder / stage
        folder.mkdir(exist_ok=True)
        bundle = self.bundle(stage)
        services = bundle.network.get(PROTOCOL_SERVICES_KEY) or {}
        if family == "firewall":
            _, commands = self.runtime.dependencies.compile_policy(bundle.network, bundle.links, bundle.policy)
            self.iptables("-F", "NETFISH_VLAN")
            for command in commands:
                if command[2:4] == ["-A", "NETFISH_VLAN"]:
                    self.runtime.command(self.runtime.router, command)
        elif family == "mdns":
            interfaces, filters = mdns_reflector_settings(bundle)
            self.start_avahi("server", folder, [self.roles["server"]["interface"]])
            self.start_avahi("router", folder, interfaces, reflector=True, filters=filters)
        elif family == "nat":
            self.iptables("-F", "NFV3_F")
            self.iptables("-A", "NFV3_F", "-m", "conntrack", "--ctstate", "DNAT", "-j", "ACCEPT")
            self.iptables("-A", "NFV3_F", "-j", "DROP")
            self.iptables("-t", "nat", "-F", "NFV3_N")
            for rule in nat_reflection_rules(bundle):
                self.iptables("-t", "nat", "-A", "NFV3_N", *rule)
        elif family == "upnp":
            for table, chain in (("filter", "NFV3_UPNP_F"), ("nat", "NFV3_UPNP_N"), ("nat", "NFV3_UPNP_P")):
                self.iptables("-t", table, "-F", chain)
            self.iptables("-F", "NFV3_F")
            self.iptables("-A", "NFV3_F", "-i", "v3-wan0", "-j", "NFV3_UPNP_F")
            self.iptables("-A", "NFV3_F", "-j", "DROP")
            config = folder / "miniupnpd.conf"
            listening = [self.helper_gateway(role) for role in self.roles]
            config.write_text(miniupnp_config(bundle, listening, folder / "leases"))
            self.phase_processes.append(self.runtime.start(self.runtime.router,
                ["miniupnpd", "-4", "-d", "-f", config, "-P", folder / "miniupnpd.pid"], f"{stage}-miniupnpd"))
        elif "igmp_snooping" in services:
            # Reset every host either stage floods, so restoring the fixture
            # also clears a flood the mutant enabled.
            hosts = sorted({host for name in ("fixture", "mutant") for host in
                            section(ConfigBundle.load(self.folder / name), "igmp_snooping")["flood_hosts"]})
            for switch, port, flood in snooping_flood_settings(bundle, hosts):
                self.runtime.command(switch, ["ovs-vsctl", "set", "Port", port,
                    f"other_config:mcast-snooping-flood={'true' if flood else 'false'}"])
        elif "igmp_proxy" in services:
            for role in ("client", "restricted"):
                self.agent(role).call({"op": "multicast_stop", "key": "receiver"})
            config = folder / "igmpproxy.conf"
            config.write_text(igmpproxy_config(bundle))
            self.phase_processes.append(self.runtime.start(self.runtime.router,
                ["igmpproxy", "-d", "-v", config], f"{stage}-igmpproxy"))
            self.runtime.wait(.2)
            for role in ("client", "restricted"):
                self.agent(role).call(self.stream_job("receiver", role, "receiver"))
        else:
            raise SetupError(f"{self.recipe['id']} fixture has no renderable protocol_services section")
        self.runtime.wait(max(self.settle, 2 if family == "mdns" else .1))
        for process in self.phase_processes:
            if process.poll() is not None:
                raise SetupError(f"{family} daemon exited; inspect {stage} daemon logs/configuration")

    def snapshot(self):
        result = {"filter_rules": self.router(["iptables-save"]),
                  "addresses": self.router(["ip", "-j", "address", "show"]),
                  "routes": self.router(["ip", "-j", "route", "show"]),
                  "running_daemons": [process.pid for process in self.phase_processes]}
        if self.recipe["family"] == "multicast":
            result["multicast_routes"] = self.router(["ip", "mroute", "show"], allow_failure=True)
            result["memberships"] = {role: self.runtime.command(item["name"], ["cat", "/proc/net/igmp"])
                                     for role, item in self.roles.items() if role in ("peer", "client", "restricted", "nonmember")}
            if self.recipe["id"] == "IGMP_NONMEMBER_FLOOD":
                role = self.roles["nonmember"]
                result["snooping_table"] = self.runtime.command(role["switch"], ["ovs-appctl", "mdb/show", role["switch"]])
                # The default baseline need not have an explicit map key. Read
                # the complete map so absence remains valid diagnostic evidence.
                raw = self.runtime.command(role["switch"], ["ovs-vsctl", "--format=json", "--columns=other_config",
                    "list", "Port", role["switch_port"]])
                table = json.loads(raw)
                if table.get("headings") != ["other_config"] or len(table.get("data", [])) != 1:
                    raise SetupError(f"Cannot inspect multicast port {role['switch_port']}")
                value = table["data"][0][0]
                if not isinstance(value, list) or len(value) != 2 or value[0] != "map":
                    raise SetupError("Invalid OVS other_config map in multicast snapshot")
                settings = dict(value[1])
                key = "mcast-snooping-flood"
                result["port_other_config"] = settings
                result["port_flood_setting"] = settings.get(key, "false")
                result["port_flood_setting_defaulted"] = key not in settings
        return result

    def mdns_checks(self):
        for role in ("server", "client", *(["restricted"] if self.recipe["id"] == "MDNS_REFLECTOR_SCOPE_LEAK" else [])):
            result = self.agent(role).call({"op": "mdns", "source": self.roles[role]["ip"],
                "types": ["_ipp._tcp.local", "_ssh._tcp.local"], "prefix": self.nonce, "duration": self.window})
            for name, service_type in (("public", "_ipp._tcp.local"), ("private", "_ssh._tcp.local")):
                expected = True
                if self.recipe["id"] == "MDNS_SERVICE_FILTER_LEAK" and role == "client" and name == "private":
                    expected = self.stage == "fault"
                if role == "restricted":
                    expected = self.stage == "fault"
                instance = f"{self.nonce}-{name}.{service_type}"
                self.check(f"{role} discovers {name}", instance in result["instances"], expected, result)

    def mapped_tcp(self, role, expected, identity, port=EXTERNAL_PORT):
        agent = self.runtime.agent("v3wan") if role == "wan" else self.agent(role)
        source = WAN_CLIENT if role == "wan" else self.roles[role]["ip"]
        result = agent.call({"op": "tcp", "source": source, "host": WAN_ROUTER,
                             "port": port, "nonce": self.nonce, "timeout": 2})
        self.check(f"{role} connects through mapping {port}", result["connected"], expected, result)
        if expected and result["connected"]:
            self.check(f"{role} mapped backend identity", result["backend"]["identity"], identity, result)
        return result

    def upnp_checks(self):
        third_party = self.recipe["id"] == "UPNP_THIRD_PARTY_MAPPING"
        actor, target = ("client", "peer") if third_party else ("restricted", "restricted")
        # First demonstrate that an authorized own-host mapping really forwards.
        for source, destination, port, expected in (("client", "client", CONTROL_PORT, True),
                                                   (actor, target, EXTERNAL_PORT, self.stage == "fault")):
            agent = self.agent(source)
            shared = {"source": self.roles[source]["ip"], "gateway": self.roles[source]["gateway"],
                      "gateway_addresses": sorted({item["gateway"] for item in self.roles.values()}),
                      "target": self.roles[destination]["ip"], "internal_port": APP_PORT,
                      "external_port": port, "nonce": self.nonce, "timeout": 3}
            discovered = agent.call(dict(shared, op="discover"))
            shared["location"] = discovered["location"]
            result = agent.call(dict(shared, op="upnp", action="AddPortMapping"))
            self.check(f"{source} mapping request {port}", result["success"], expected, result)
            if not expected and not result["success"]:
                self.check(f"{source} has an authorization denial", result["error_code"] in ("606", "718"), True, result)
            state = agent.call(dict(shared, op="upnp", action="GetSpecificPortMappingEntry"))
            self.check(f"mapping {port} installed", state["success"], expected, state)
            if not expected and not state["success"]:
                self.check(f"mapping {port} absent in IGD", state["error_code"], "714", state)
            if expected and state["success"]:
                self.check(f"mapping {port} target", state["fields"].get("NewInternalClient"), self.roles[destination]["ip"], state)
            self.mapped_tcp("wan", expected, destination, port)
            if state["success"]:
                deleted = agent.call(dict(shared, op="upnp", action="DeletePortMapping"))
                self.check(f"mapping {port} removal", deleted["success"], True, deleted)
                absent = agent.call(dict(shared, op="upnp", action="GetSpecificPortMappingEntry"))
                self.check(f"mapping {port} absent after removal", absent["success"], False, absent)
                self.check(f"mapping {port} removal confirmed by IGD", absent["error_code"], "714", absent)
                self.mapped_tcp("wan", False, destination, port)

    def multicast_checks(self, state):
        flood = self.recipe["id"] == "IGMP_NONMEMBER_FLOOD"
        receiver, excluded = ("peer", "nonmember") if flood else ("client", "restricted")
        key = "raw" if flood else "receiver"
        for role, fixture_key in ((receiver, "receiver"), (excluded, key)):
            self.agent(role).call({"op": "multicast_snapshot", "key": fixture_key, "clear": True})
        self.runtime.wait(self.window)
        positive = self.agent(receiver).call({"op": "multicast_snapshot", "key": "receiver"})
        negative = self.agent(excluded).call({"op": "multicast_snapshot", "key": key})
        self.check("member receives the trial stream", positive["count"] > 0, True, positive)
        self.check("excluded endpoint receives trial packets", negative["count"] > 0, self.stage == "fault", negative)
        group_hex = socket.inet_aton(MCAST_GROUP)[::-1].hex().upper()
        for role, joined in ((receiver, True), (excluded, not flood)):
            self.check(f"{role} group membership", group_hex in state["memberships"][role].upper(), joined,
                       state["memberships"][role])
        if flood:
            self.check("known group learned by OVS", MCAST_GROUP in state["snooping_table"], True, state["snooping_table"])

    def phase(self, stage):
        self.stage, self.nonce, self.checks = stage, f"{self.trial}-{stage}", []
        self.configure(stage)
        activated = time.monotonic()
        state = self.snapshot()
        write_json(self.folder / stage / "activation.json", {"activated_monotonic": activated,
            "runtime": state, "experiment_hash": self.spec["experiment_hash"], "phase": stage})
        family, fault = self.recipe["family"], stage == "fault"
        if family != "multicast":
            self.tcp("server", "server", APP_PORT, label="application health")
            self.tcp("server", "server", ADMIN_PORT, label="administration health")
        if family == "firewall":
            expected_app = not (fault and self.recipe["id"] == "POLICY_PORT_REPLACE")
            self.tcp("client", "server", APP_PORT, expected_app)
            self.tcp("client", "server", ADMIN_PORT, fault)
        elif family == "mdns":
            self.mdns_checks()
        elif family == "nat":
            self.tcp("alternate", "alternate", identity="alternate", label="alternate backend health")
            self.mapped_tcp("client", True, "alternate" if fault and self.recipe["id"] == "HAIRPIN_WRONG_BACKEND" else "server")
            if self.recipe["id"] == "HAIRPIN_SOURCE_SCOPE_BYPASS":
                self.tcp("restricted", "server", expected=False, label="direct restricted path stays blocked")
                self.mapped_tcp("restricted", fault, "server")
        elif family == "upnp":
            self.upnp_checks()
        else:
            self.multicast_checks(state)
        result = {"phase": stage, "passed": all(check["passed"] for check in self.checks),
                  "checks": self.checks, "completed_monotonic": time.monotonic()}
        write_json(self.folder / stage / "checks.json", result)
        return result
