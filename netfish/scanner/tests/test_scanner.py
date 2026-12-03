"""Behavioral scanner checks; local sockets are not physical VLAN/NAT validation."""
import asyncio
import copy
from contextlib import asynccontextmanager
import errno
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch
import xml.etree.ElementTree as ET

from netfish.scanner.agent import Endpoint
from netfish.scanner.catalog import CLASS_KINDS, LEGACY_CLASSES
from netfish.scanner.cli import bundle
from netfish.scanner.engine import evaluate, exit_code, owns_mapping, run, upnp
from netfish.scanner.fixture import fixture_plan
from netfish.scanner.importer import expected, from_config
from netfish.scanner.model import validate
from netfish.scanner.transport import Budget, Session, helper_command

ROOT = Path(__file__).resolve().parents[3]


def plan(checks):
    return {"schema": "netfish.scanner/v3", "endpoints": {"local": {"ip": "127.0.0.1", "transport": {"kind": "local"}}},
            "settings": {"max_new_connections_per_second": 10000, "min_free_mib": 0}, "checks": checks}


def tcp_check(name, port, expect=True, **kwargs):
    return dict(id=name, kind="tcp", source="local", host="127.0.0.1", port=port, expect=expect, timeout=.2, **kwargs)


class ModelTests(unittest.TestCase):
    def test_class_registry_matches_legacy_engine_and_adds_eight(self):
        from permutation_engine.rules import RULES
        from netfish.scanner.catalog import PROTOCOL_CLASSES
        # The engine now generates the eight protocol classes too; together
        # they must match the scanner's registry exactly.
        self.assertEqual(set(LEGACY_CLASSES) | set(PROTOCOL_CLASSES), {rule.name for rule in RULES})
        self.assertEqual(len(CLASS_KINDS), 30)

    def test_all_thirty_fixture_scopes_have_tagged_checks(self):
        from netfish.catalog import RECIPES
        from netfish.fixtures import make_fixture
        for config in ("small", "medium", "large"):
            for recipe in RECIPES:
                with self.subTest(config=config, recipe=recipe.id):
                    spec = make_fixture(config, recipe)[-1]
                    transports = {role: {"kind": "pid", "pid": 123} for role in (*spec["roles"], "wan")}
                    first = fixture_plan(spec, transports, "publisher")
                    altered = copy.deepcopy(spec)
                    altered["expected_fault_effect"] = {"class": "unrelated", "changes_desired_intent": True}
                    second = fixture_plan(altered, transports, "publisher")
                    self.assertEqual(first, second)
                    self.assertTrue(any(recipe.id in c["classes"] for c in first["checks"]))
                    self.assertTrue(all(c["expect"] is False for c in first["checks"] if c["kind"] in ("multicast",)))
                    if recipe.family == "upnp":
                        # Match the existing MiniUPnPd fixture's narrow ACL. The
                        # harness has deleted these mappings before the scan.
                        self.assertEqual({c["external_port"] for c in first["checks"] if c["kind"] == "upnp"}, {48080, 48081})

    def test_rejects_invalid_controls_ids_types_and_resource_limits(self):
        baseline = plan([tcp_check("health", 45678), tcp_check("blocked", 45679, False, controls=["health"])])
        cases = []
        for key, value in (("id", "../escape"), ("expect", "false"), ("host", "example.com"),
                           ("port", True), ("timeout", float("nan")), ("classes", ["unknown"]),
                           ("controls", []), ("controls", ["absent"])):
            modified = copy.deepcopy(baseline)
            modified["checks"][1][key] = value
            cases.append(modified)
        modified = copy.deepcopy(baseline)
        modified["settings"]["workers"] = 500
        cases.append(modified)
        for raw in cases:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                validate(raw)

    def test_rejects_control_cycles_and_duplicate_ids(self):
        for checks in ([tcp_check("one", 40000, controls=["two"]), tcp_check("two", 40001, controls=["one"])],
                       [tcp_check("same", 40000), tcp_check("same", 40001)]):
            with self.assertRaises(ValueError):
                validate(plan(checks))

    def test_ssh_transport_uses_quoted_fixed_command_and_batch_mode(self):
        endpoint = {"transport": {"kind": "ssh", "host": "user@lab", "bundle": "/opt/lab path/scanner.pyz"}}
        command = helper_command(endpoint)
        self.assertIn("BatchMode=yes", command)
        self.assertEqual(command[-1], "python3 -u -B '/opt/lab path/scanner.pyz' agent")
        bad = plan([tcp_check("one", 40000)])
        bad["endpoints"]["local"]["transport"] = dict(endpoint["transport"], host="-oProxyCommand=evil")
        with self.assertRaises(ValueError):
            validate(bad)

    def test_importer_honors_named_host_precedence_and_udp_opt_in(self):
        directory = ROOT / "networks" / "small"
        network = json.loads((directory / "network.json").read_text())
        inventory = {n["name"]: {"kind": "local"} for n in network["nodes"] if n["type"] == "host"}
        converted = from_config(directory, inventory, udp_echo=True)
        lookup = {check["id"]: check for check in converted["checks"]}
        self.assertFalse(lookup["guest1-printer1-tcp-9100"]["expect"])
        self.assertTrue(lookup["camera1-printer1-tcp-9100"]["expect"])
        self.assertTrue(lookup["camera1-nas1-tcp-8000"]["expect"])
        self.assertTrue(lookup["laptop1-sensor1-udp-9999"]["expect"])
        self.assertEqual(lookup["laptop1-sensor1-udp-9999"]["controls"], ["health-sensor1-udp-9999"])
        omitted = from_config(directory, inventory)["origin"]["omitted_services"]
        self.assertEqual(len(omitted), 1)

    def test_evaluation_does_not_treat_missing_health_or_route_as_isolation(self):
        check = validate(plan([tcp_check("health", 40000), tcp_check("blocked", 40001, False, controls=["health"])]))["checks"][1]
        self.assertEqual(evaluate(check, {"connected": False, "outcome": "timeout"}, False)[0], "inconclusive")
        self.assertEqual(evaluate(check, {"connected": False, "outcome": "network_unreachable"}, True)[0], "inconclusive")
        self.assertEqual(evaluate(check, {"connected": True}, False)[0], "violation")
        self.assertEqual(evaluate(check, {"connected": False, "outcome": "refused"}, True)[0], "pass")

    def test_mdns_exact_instance_and_truncated_absence(self):
        check = {"kind": "mdns", "expect": False, "instance": "owned._ssh._tcp.local", "controls": ["health"]}
        self.assertEqual(evaluate(check, {"instances": ["unrelated._ssh._tcp.local"]}, True)[0], "pass")
        self.assertEqual(evaluate(check, {"instances": ["Owned._ssh._tcp.local."]}, True)[0], "violation")
        self.assertEqual(evaluate(check, {"instances": [], "truncated": True}, True)[0], "inconclusive")

    def test_multicast_requires_positive_delivery_and_uses_excluded_count(self):
        check = {"kind": "multicast", "expect": False}
        data = {"sender": {"count": 5}, "member": {"count": 0}, "excluded": {"count": 0}}
        self.assertEqual(evaluate(check, data, True)[0], "inconclusive")
        data["member"]["count"] = 4
        self.assertEqual(evaluate(check, data, True)[0], "pass")
        data["excluded"]["count"] = 1
        self.assertEqual(evaluate(check, data, True)[0], "violation")


class SocketTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.servers = []
        self.clients = set()

    async def asyncTearDown(self):
        for server in self.servers:
            server.close()
            await server.wait_closed()
        for task in list(self.clients):
            task.cancel()
        await asyncio.gather(*self.clients, return_exceptions=True)

    async def server(self, identity="server", wrong_nonce=False, stall=False):
        async def handle(reader, writer):
            task = asyncio.current_task()
            self.clients.add(task)
            try:
                request = json.loads(await reader.readline())
                if stall:
                    await reader.read()
                    return
                response = {"nonce": "other" if wrong_nonce else request["nonce"], "identity": identity}
                writer.write(json.dumps(response).encode() + b"\n")
                await writer.drain()
            except (ValueError, ConnectionError):
                pass
            finally:
                writer.close()
                await writer.wait_closed()
                self.clients.discard(task)
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    async def test_real_tcp_scan_reports_pass_denial_wrong_backend_and_missing_controls(self):
        port = await self.server()
        with tempfile.TemporaryDirectory() as temporary, socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            blocked = reserved.getsockname()[1]
            checks = [tcp_check("health", port, identity="server"),
                tcp_check("denied", blocked, False, identity="server", controls=["health"], classes=["POLICY_ORDER_SWAP"]),
                tcp_check("leak", port, False, controls=["health"], classes=["POLICY_PORT_REPLACE"]),
                tcp_check("missing-allow", blocked, controls=["health"]),
                tcp_check("wrong-backend", port, identity="alternate", controls=["health"], classes=["HAIRPIN_WRONG_BACKEND"])]
            result = await run(plan(checks), Path(temporary) / "scan")
            self.assertEqual(result["counts"], {"pass": 2, "violation": 3})
            self.assertEqual(exit_code(result), 1)
            self.assertEqual(result["resources"]["active_probes"], 0)
            self.assertFalse(result["cleanup_errors"])
            self.assertEqual(result["class_coverage"]["MDNS_SERVICE_FILTER_LEAK"]["status"], "not_configured")
            self.assertEqual(json.loads((Path(temporary) / "scan/results.json").read_text())["intent_hash"], result["intent_hash"])

    async def test_bad_nonce_is_inconclusive_but_forbidden_connection_still_violates(self):
        port = await self.server(wrong_nonce=True)
        with tempfile.TemporaryDirectory() as temporary:
            result = await run(plan([tcp_check("bad-health", port, identity="server"),
                tcp_check("leak", port, False, identity="server", controls=["bad-health"])]), Path(temporary) / "scan")
            self.assertEqual(result["counts"], {"inconclusive": 1, "violation": 1})
            self.assertEqual(exit_code(result), 2)

    async def test_persistent_agents_are_reused_and_reaped(self):
        with tempfile.TemporaryDirectory() as temporary:
            session = Session(validate(plan([tcp_check("one", 45678)])), temporary)
            try:
                agent = await session.agent("local")
                for _ in range(3):
                    self.assertIs(await session.agent("local"), agent)
                    self.assertTrue((await session.call("local", {"op": "ping"}))["ready"])
            finally:
                await session.close()
            self.assertIsNotNone(agent.process.returncode)
            self.assertFalse(session.cleanup_errors)

    async def test_real_udp_nonce_echo_and_identity(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport
            def datagram_received(self, data, address):
                value = json.loads(data)
                value["identity"] = "sensor"
                self.transport.sendto(json.dumps(value).encode(), address)
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Echo, local_addr=("127.0.0.1", 0))
        try:
            port = transport.get_extra_info("sockname")[1]
            checks = [dict(tcp_check("health", port, identity="sensor"), kind="udp"),
                      dict(tcp_check("echo", port, echo=True), kind="udp")]
            with tempfile.TemporaryDirectory() as temporary:
                result = await run(plan(checks), Path(temporary) / "scan")
            self.assertEqual(result["counts"], {"pass": 2})
        finally:
            transport.close()

    async def test_cancelled_scan_saves_interruption_and_releases_processes(self):
        port = await self.server(stall=True)
        with tempfile.TemporaryDirectory() as temporary:
            task = asyncio.create_task(run(plan([tcp_check("one", port, identity="server")]), Path(temporary) / "scan"))
            await asyncio.sleep(.15)
            task.cancel()
            result = await asyncio.wait_for(task, 5)
            self.assertEqual(result["status"], "interrupted")
            self.assertEqual(result["resources"]["active_probes"], 0)
            self.assertEqual(exit_code(result), 130)
            self.assertTrue((Path(temporary) / "scan/results.json").is_file())

    async def test_zipapp_runs_outside_repo_and_propagates_violation_exit(self):
        port = await self.server()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = bundle(root / "scanner.pyz")
            intent = root / "intent.json"
            intent.write_text(json.dumps(plan([tcp_check("health", port), tcp_check("leak", port, False, controls=["health"])])))
            process = await asyncio.create_subprocess_exec(sys.executable, "-B", archive, "scan", intent,
                "-o", root / "scan", cwd=root, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(process.communicate(), 10)
            self.assertEqual(process.returncode, 1, (stdout, stderr))
            self.assertTrue((root / "scan/results.json").is_file())

    async def test_output_evidence_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "keep").write_text("original")
            with self.assertRaises(ValueError):
                await run(plan([tcp_check("one", 40000)]), root)
            self.assertEqual((root / "keep").read_text(), "original")


class BudgetTests(unittest.IsolatedAsyncioTestCase):
    async def test_global_limit_and_paced_admission(self):
        budget = Budget(2, 50, 0)
        starts = []
        async def probe():
            lease = await budget.acquire()
            starts.append(time.monotonic())
            await asyncio.sleep(.025)
            budget.release(lease)
        await asyncio.gather(*(probe() for _ in range(8)))
        self.assertLessEqual(budget.peak, 2)
        self.assertTrue(all(b - a >= .018 for a, b in zip(starts, starts[1:])))
        self.assertEqual(budget.active, 0)

    async def test_cancelled_waiter_does_not_release_another_probe(self):
        budget = Budget(1, 10000, 0)
        lease = await budget.acquire()
        task = asyncio.create_task(budget.acquire())
        await asyncio.sleep(.02)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(budget.active, 1)
        budget.release(lease)
        self.assertEqual(budget.active, 0)

    async def test_low_memory_aborts_before_network_admission(self):
        budget = Budget(1, 10000, 0)
        with patch.object(budget, "guard", side_effect=RuntimeError("low memory")):
            with self.assertRaisesRegex(RuntimeError, "low memory"):
                await budget.acquire()
        self.assertEqual(budget.active, 0)

    async def test_three_stream_permits_are_reserved_atomically(self):
        budget = Budget(3, 10000, 0)
        first = await budget.acquire(3)
        second = asyncio.create_task(budget.acquire(3))
        await asyncio.sleep(.02)
        self.assertFalse(second.done())
        budget.release(first)
        budget.release(await second)
        self.assertEqual(budget.peak, 3)
        self.assertEqual(budget.active, 0)


class UpnpTests(unittest.IsolatedAsyncioTestCase):
    def session(self, accepted=True, occupied=False):
        state = {"mapping": None, "actions": []}
        if occupied:
            state["mapping"] = {"NewInternalClient": "192.0.2.2", "NewInternalPort": "47080", "NewPortMappingDescription": "someone-else"}
        async def call(source, job):
            op = job["op"]
            if op == "discover":
                return {"location": "http://192.0.2.1/root.xml"}
            if op == "tcp":
                value = state["mapping"]
                return {"connected": value is not None, "backend": {"identity": "server"} if value else None,
                        "outcome": "connected" if value else "refused"}
            action = job["action"]
            state["actions"].append(action)
            if action == "AddPortMapping":
                if not accepted:
                    return {"success": False, "error_code": "606", "fields": {}}
                state["mapping"] = {"NewInternalClient": job["target"], "NewInternalPort": str(job["internal_port"]), "NewPortMappingDescription": job["nonce"]}
            if action == "DeletePortMapping":
                state["mapping"] = None
                return {"success": True, "error_code": None, "fields": {}}
            return {"success": state["mapping"] is not None, "error_code": None if state["mapping"] else "714", "fields": state["mapping"] or {}}
        return Mock(call=AsyncMock(side_effect=call), upnp_lock=asyncio.Lock(), cleanup_errors=[]), state

    def check(self):
        return {"kind": "upnp", "source": "actor", "witness": "wan", "gateway": "192.0.2.1", "gateway_addresses": ["192.0.2.1"],
            "target": "192.0.2.2", "internal_port": 47080, "external_port": 48180, "timeout": .1,
            "external_host": "192.0.2.1", "identity": "server", "expect": False, "controls": ["health"]}

    async def test_forbidden_mapping_is_observed_and_owned_mapping_removed(self):
        session, state = self.session()
        checkpoints = []
        evidence = await upnp(session, self.check(), "nonce", checkpoints.append)
        evidence["nonce"] = "nonce"
        self.assertEqual(evaluate(self.check(), evidence, True)[0], "violation")
        self.assertIsNone(state["mapping"])
        self.assertIn("DeletePortMapping", state["actions"])
        self.assertTrue(evidence["cleanup_confirmed"])
        self.assertIsNone(checkpoints[-1]["pending_mapping"])

    async def test_denied_mapping_does_not_delete_anything(self):
        session, state = self.session(accepted=False)
        evidence = await upnp(session, self.check(), "nonce", lambda value: None)
        self.assertEqual(evaluate(self.check(), evidence, True)[0], "pass")
        self.assertNotIn("DeletePortMapping", state["actions"])

    async def test_preexisting_mapping_is_not_replaced_or_deleted(self):
        session, state = self.session(occupied=True)
        with self.assertRaisesRegex(RuntimeError, "occupied"):
            await upnp(session, self.check(), "nonce", lambda value: None)
        self.assertEqual(state["actions"], ["GetSpecificPortMappingEntry"])
        self.assertEqual(state["mapping"]["NewPortMappingDescription"], "someone-else")

    async def test_changed_mapping_ownership_prevents_deletion(self):
        session, state = self.session()
        count = 0
        async def call(source, job):
            nonlocal count
            result = await original(source, job)
            if job.get("action") == "GetSpecificPortMappingEntry" and state["mapping"]:
                count += 1
                if count >= 2:
                    state["mapping"]["NewPortMappingDescription"] = "another-owner"
            return result
        original = session.call.side_effect
        session.call.side_effect = call
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            await upnp(session, self.check(), "nonce", lambda value: None)
        self.assertNotIn("DeletePortMapping", state["actions"])
        self.assertTrue(session.cleanup_errors)

    async def test_agent_eof_cleanup_removes_only_nonce_owned_mappings(self):
        reader = Mock(readline=AsyncMock(return_value=b'{"grant": true}\n'))
        endpoint = Endpoint(reader)
        job = dict(self.check(), nonce="nonce")
        endpoint.pending_mappings[(job["gateway"], job["external_port"])] = job
        endpoint.upnp = AsyncMock(side_effect=[
            {"success": True, "fields": {"NewInternalClient": job["target"], "NewInternalPort": str(job["internal_port"]), "NewPortMappingDescription": "nonce"}},
            {"success": True}, {"success": False, "error_code": "714"}])
        await endpoint.close()
        self.assertEqual([call.args[0]["action"] for call in endpoint.upnp.call_args_list],
                         ["GetSpecificPortMappingEntry", "DeletePortMapping", "GetSpecificPortMappingEntry"])

    async def test_real_chunked_soap_fault_is_not_success(self):
        responses = []
        async def handle(reader, writer):
            header = await reader.readuntil(b"\r\n\r\n")
            length = next((int(line.split(b":", 1)[1]) for line in header.split(b"\r\n") if line.lower().startswith(b"content-length:")), 0)
            if length:
                await reader.readexactly(length)
            if header.startswith(b"GET"):
                body = b'<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/control</controlURL></service></root>'
            else:
                body = b'<Envelope><Body><Fault><errorCode>714</errorCode></Fault></Body></Envelope>'
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        endpoint = Endpoint(Mock(readline=AsyncMock(return_value=b'{"grant": true}\n')))
        try:
            job = dict(self.check(), gateway="127.0.0.1", gateway_addresses=["127.0.0.1"], source="127.0.0.1", nonce="nonce",
                       action="GetSpecificPortMappingEntry", location=f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/root")
            with patch("netfish.scanner.agent.emit"):
                result = await endpoint.upnp(job)
            self.assertFalse(result["success"])
            self.assertEqual(result["error_code"], "714")
        finally:
            server.close()
            await server.wait_closed()


class FixtureBridgeTests(unittest.TestCase):
    def test_scanner_fault_detection_and_restoration_are_required(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from netfish.catalog import BY_ID
        from netfish.cli import execute_case
        from netfish.fixtures import prepare_case
        for codes in ((0, 1, 0), (0, 0, 0), (0, 1, 2), (2, 1, 0)):
            with self.subTest(codes=codes), tempfile.TemporaryDirectory() as temporary:
                folder, _ = prepare_case(temporary, "small", BY_ID["HAIRPIN_WRONG_BACKEND"])
                args = SimpleNamespace(scan=True, min_free_mib=1, max_concurrent_probes=5,
                    max_new_connections_per_second=100, window_seconds=1, settle_seconds=0)
                @contextmanager
                def fake_lab(*args, **kwargs):
                    yield object()
                case = {"directory": str(folder), "family": "nat"}
                with patch("netfish.cli.lab_session", fake_lab), patch("netfish.cli.Scenario") as scenario, \
                     patch("netfish.scanner.fixture.scan_scenario", side_effect=[{"exit_code": code} for code in codes]):
                    scenario.return_value.phase.return_value = {"passed": True}
                    execute_case(case, args)
                self.assertEqual(case["status"], "passed" if codes == (0, 1, 0) else "baseline_failed" if codes[0] != 0 else "failed")

    def test_shared_fixture_budget_is_used_and_released(self):
        import sys
        sys.path.insert(0, str(ROOT / "scanner_v2"))
        from budget_v2 import ProbeBudget
        shared = ProbeBudget(3, 10000)
        async def collect():
            budget = Budget(3, 10000, 0, shared)
            lease = await budget.acquire(3)
            self.assertEqual(shared.active, 3)
            budget.release(lease)
            self.assertEqual(shared.active, 0)
            self.assertEqual(shared.completed, 3)
        asyncio.run(collect())


class EndpointProtocolTests(unittest.IsolatedAsyncioTestCase):
    def endpoint(self):
        return Endpoint(Mock(readline=AsyncMock(return_value=b'{"grant": true}\n')))

    async def test_mdns_filters_goodbyes_and_unqueried_types_on_real_udp(self):
        import struct
        def name(value):
            return b"".join(bytes([len(part)]) + part.encode() for part in value.split(".")) + b"\0"
        records = []
        for service, instance, ttl in (("_ipp._tcp.local", "live._ipp._tcp.local", 120),
                                       ("_ipp._tcp.local", "gone._ipp._tcp.local", 0),
                                       ("_ssh._tcp.local", "other._ssh._tcp.local", 120)):
            target = name(instance)
            records.append(name(service) + struct.pack("!HHIH", 12, 1, ttl, len(target)) + target)
        packet = struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)
        with patch("netfish.scanner.agent.emit"):
            task = asyncio.create_task(self.endpoint().mdns({"source": "127.0.0.1", "duration": .15, "types": ["_ipp._tcp.local"]}))
            await asyncio.sleep(.03)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(packet, ("127.0.0.1", 5353))
            result = await task
        self.assertEqual(result["instances"], ["live._ipp._tcp.local"])

    async def test_multicast_receiver_matches_nonce_and_closes_membership_socket(self):
        endpoint = self.endpoint()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
            source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("127.0.0.1"))
            source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
                reserved.bind(("127.0.0.1", 0))
                port = reserved.getsockname()[1]
            try:
                await endpoint.multicast_start({"key": "receiver", "kind": "receiver", "source": "127.0.0.1",
                    "group": "239.252.3.1", "port": port, "nonce": "owned"})
                source.sendto(b'{"nonce":"other","sequence":0}', ("239.252.3.1", port))
                source.sendto(b'{"nonce":"owned","sequence":1}', ("239.252.3.1", port))
                for _ in range(50):
                    if endpoint.fixtures["receiver"]["count"]:
                        break
                    await asyncio.sleep(.01)
                result = await endpoint.perform({"op": "multicast_snapshot", "key": "receiver"})
                self.assertEqual(result["count"], 1)
                self.assertEqual(result["samples"][0]["sequence"], 1)
            finally:
                await endpoint.close()
            self.assertFalse(endpoint.fixtures)

    async def test_socket_resource_failure_never_becomes_negative_observation(self):
        with patch("asyncio.open_connection", side_effect=OSError(errno.EMFILE, "files exhausted")), \
                patch("netfish.scanner.agent.emit") as emit:
            with self.assertRaises(OSError):
                await self.endpoint().tcp({"source": "127.0.0.1", "host": "127.0.0.1", "port": 40000})
        completion = [call.args[0] for call in emit.call_args_list if call.args[0]["event"] == "complete"]
        self.assertTrue(completion[0]["row"]["resource_exhaustion"])
        self.assertEqual(completion[0]["row"]["outcome"], "probe_error")

    async def test_nonmember_capture_uses_socket_scoped_allmulti_without_igmp_join(self):
        endpoint = self.endpoint()
        sock = Mock()
        sock.fileno.return_value = 17
        with patch("netfish.scanner.agent.socket.socket", return_value=sock), \
             patch("netfish.scanner.agent.socket.if_nametoindex", return_value=2):
            await endpoint.multicast_start({"key": "raw", "kind": "raw", "interface": "eth0", "source": "192.0.2.2",
                "group": "239.252.3.1", "port": 47001, "nonce": "nonce"})
            await endpoint.close()
        self.assertEqual(sock.setsockopt.call_args.args[:2], (263, 1))
        self.assertEqual(sock.setsockopt.call_count, 1)
        sock.close.assert_called_once()


class HandshakeTests(unittest.IsolatedAsyncioTestCase):
    async def test_mismatched_remote_code_is_closed_and_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as temporary:
            session = Session(validate(plan([tcp_check("one", 40000)])), temporary)
            agent = Mock(closed=False, cleanup_error=None)
            agent.call = AsyncMock(return_value={"ready": True, "version": "3.0.0", "implementation_hash": "outdated"})
            async def close():
                agent.closed = True
            agent.close = AsyncMock(side_effect=close)
            with patch("netfish.scanner.transport.Agent.start", AsyncMock(return_value=agent)):
                with self.assertRaisesRegex(RuntimeError, "hash mismatch"):
                    await session.agent("local")
                with self.assertRaisesRegex(RuntimeError, "has stopped"):
                    await session.agent("local")
            self.assertEqual(agent.call.call_count, 1)
            await session.close()
