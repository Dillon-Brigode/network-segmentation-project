"""Real loopback wire checks; these do not claim privileged VLAN/NAT support."""
import asyncio
from contextlib import contextmanager
import errno
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch
import xml.etree.ElementTree as ET

from netfish.endpoint import Endpoint
from netfish.runtime import Agent, Runtime, stop_process


class LocalNode:
    def popen(self, command, **kwargs):
        return subprocess.Popen(command, **kwargs)


class PersistentAgentTests(unittest.TestCase):
    def test_real_nonce_identity_probes_reuse_one_process_and_release_fds(self):
        before = len(list(Path("/proc/self/fd").iterdir()))
        with tempfile.TemporaryDirectory() as temporary, socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            with socket.socket() as reserved:
                reserved.bind(("127.0.0.1", 0))
                port = reserved.getsockname()[1]
            runtime = Runtime({"local": LocalNode()}, Mock(), temporary, [], [], rate=10000)
            try:
                runtime.serve({"name": "local", "ip": "127.0.0.1"}, [port], "witness")
                agent = runtime.agent("local")
                pid = agent.process.pid
                for index in range(12):
                    nonce = f"trial-{index}"
                    result = agent.call({"op": "tcp", "source": "127.0.0.1", "host": "127.0.0.1",
                                         "port": port, "nonce": nonce, "timeout": .5})
                    self.assertTrue(result["connected"])
                    self.assertEqual(result["backend"]["identity"], "witness")
                    self.assertEqual(result["backend"]["nonce"], nonce)
                    self.assertEqual(agent.process.pid, pid)
                result = agent.call({"op": "tcp", "source": "127.0.0.1", "host": "127.0.0.1",
                                     "port": unused.getsockname()[1], "nonce": "refused", "timeout": .5})
                self.assertFalse(result["connected"])
                self.assertEqual(result["outcome"], "refused")
                self.assertEqual(len(runtime.processes), 2)
                self.assertEqual(runtime.budget.completed, 13)
            finally:
                runtime.close_agents()
                for process in runtime.processes:
                    stop_process(process)
                for stream in runtime.logs:
                    stream.close()
            self.assertEqual(runtime.budget.active, 0)
            self.assertTrue(agent.process.stdout.closed)
        self.assertLessEqual(len(list(Path("/proc/self/fd").iterdir())), before)

    def test_failed_collection_reaps_agent_before_releasing_its_lease(self):
        class StalledNode:
            def popen(self, command, **kwargs):
                program = ('import json,sys,time; sys.stdin.readline(); '
                           'print(json.dumps({"event":"request"}),flush=True); '
                           'sys.stdin.readline(); time.sleep(60)')
                return subprocess.Popen([sys.executable, "-u", "-c", program], **kwargs)
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime({"local": StalledNode()}, Mock(), temporary, [], [], rate=10000)
            agent = Agent(runtime, "local")
            def guard(*args):
                if runtime.budget.active:
                    raise RuntimeError("memory reserve")
            runtime.guard.check.side_effect = guard
            try:
                with self.assertRaisesRegex(RuntimeError, "memory reserve"):
                    agent.call({"op": "test"})
                self.assertIsNotNone(agent.process.poll())
                self.assertEqual(runtime.budget.active, 0)
                self.assertFalse(runtime.budget.waiting)
            finally:
                agent.close()
                for stream in runtime.logs:
                    stream.close()


class EndpointTests(unittest.IsolatedAsyncioTestCase):
    def endpoint(self):
        reader = Mock()
        reader.readline = AsyncMock(return_value=b'{"grant": true}\n')
        return Endpoint(reader)

    async def test_timeout_and_cancellation_close_real_connections(self):
        for cancel in (False, True):
            closed = asyncio.Event()
            async def handle(reader, writer):
                try:
                    await reader.readline()
                    await reader.read()
                finally:
                    writer.close()
                    await writer.wait_closed()
                    closed.set()
            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            try:
                with patch("netfish.endpoint.emit"):
                    task = asyncio.create_task(self.endpoint().tcp({"host": "127.0.0.1",
                        "source": "127.0.0.1", "port": server.sockets[0].getsockname()[1], "nonce": "trial", "timeout": .04}))
                    await asyncio.sleep(.01)
                    if cancel:
                        task.cancel()
                        with self.assertRaises(asyncio.CancelledError):
                            await task
                    else:
                        self.assertEqual((await task)["outcome"], "timeout")
                    await asyncio.wait_for(closed.wait(), 1)
            finally:
                server.close()
                await server.wait_closed()

    async def test_resource_failure_is_evidence_error_not_a_denied_connection(self):
        with patch("asyncio.open_connection", side_effect=OSError(errno.EMFILE, "files exhausted")), \
                patch("netfish.endpoint.emit") as emit:
            with self.assertRaises(OSError):
                await self.endpoint().tcp({"host": "127.0.0.1", "source": "127.0.0.1", "port": 50000, "nonce": "trial"})
        complete = [call.args[0] for call in emit.call_args_list if call.args[0]["event"] == "complete"]
        self.assertEqual(len(complete), 1)
        self.assertTrue(complete[0]["row"]["resource_exhaustion"])
        self.assertEqual(complete[0]["row"]["outcome"], "probe_error")

    async def test_failed_raw_capture_bind_closes_socket_without_joining_group(self):
        sock = Mock()
        sock.bind.side_effect = PermissionError("not allowed")
        with patch("netfish.endpoint.socket.socket", return_value=sock):
            with self.assertRaises(PermissionError):
                await self.endpoint().multicast_start({"key": "raw", "kind": "raw", "interface": "none"})
        sock.close.assert_called_once()
        sock.setsockopt.assert_not_called()

    async def test_multicast_receiver_counts_real_trial_datagrams_and_stops(self):
        endpoint = self.endpoint()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
            source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("127.0.0.1"))
            source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
                reserved.bind(("127.0.0.1", 0))
                port = reserved.getsockname()[1]
            try:
                await endpoint.multicast_start({"key": "receiver", "kind": "receiver", "source": "127.0.0.1",
                    "group": "239.252.3.1", "port": port, "nonce": "wanted"})
                source.sendto(b'{"nonce":"other","sequence":0}', ("239.252.3.1", port))
                source.sendto(b'{"nonce":"wanted","sequence":1}', ("239.252.3.1", port))
                for _ in range(30):
                    if endpoint.fixtures["receiver"]["count"]:
                        break
                    await asyncio.sleep(.01)
                result = await endpoint.perform({"op": "multicast_snapshot", "key": "receiver", "clear": True})
                self.assertEqual(result["count"], 1)
                self.assertEqual(result["samples"][0]["sequence"], 1)
                self.assertEqual(endpoint.fixtures["receiver"]["count"], 0)
            finally:
                await endpoint.close()
            self.assertFalse(endpoint.fixtures)

    async def test_mdns_collects_actual_udp_records_for_current_trial_only(self):
        def dns_name(value):
            return b"".join(bytes([len(part)]) + part.encode() for part in value.split(".")) + b"\0"
        target = dns_name("trial-printer._ipp._tcp.local")
        packet = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + dns_name("_ipp._tcp.local")
        packet += struct.pack("!HHIH", 12, 1, 120, len(target)) + target
        with patch("netfish.endpoint.emit"):
            task = asyncio.create_task(self.endpoint().mdns({"source": "127.0.0.1", "duration": .15,
                "types": ["_ipp._tcp.local"], "prefix": "trial-"}))
            await asyncio.sleep(.03)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(packet, ("127.0.0.1", 5353))
            result = await task
        self.assertEqual(result["instances"], ["trial-printer._ipp._tcp.local"])

    async def test_fixed_rate_sender_remains_running_on_python310(self):
        endpoint = self.endpoint()
        try:
            await endpoint.multicast_start({"key": "sender", "kind": "sender", "source": "127.0.0.1",
                "group": "239.252.3.1", "port": 47001, "nonce": "trial"})
            await asyncio.sleep(.11)
            state = await endpoint.perform({"op": "multicast_snapshot", "key": "sender"})
            self.assertGreaterEqual(state["count"], 2)
            self.assertLessEqual(state["count"], 4)
        finally:
            await endpoint.close()

    async def test_ssdp_discovers_only_the_expected_gateway(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as responder:
            responder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            responder.bind(("", 1900))
            responder.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                socket.inet_aton("239.255.255.250") + socket.inet_aton("127.0.0.1"))
            responder.setblocking(False)
            async def respond():
                from netfish.endpoint import receive_datagram, send_datagram
                message, address = await receive_datagram(responder)
                self.assertIn(b"M-SEARCH", message)
                await send_datagram(responder, b"HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:5555/rootDesc.xml\r\n\r\n", address)
            task = asyncio.create_task(respond())
            try:
                with patch("netfish.endpoint.emit"):
                    result = await self.endpoint().discover({"source": "127.0.0.1", "gateway": "127.0.0.1", "timeout": 1})
                self.assertEqual(result["location"], "http://127.0.0.1:5555/rootDesc.xml")
                await task
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_real_http_soap_round_trip_and_mapping_state_parsing(self):
        mappings = {}
        async def handle(reader, writer):
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                content_length = next((int(line.split(b":", 1)[1]) for line in header.splitlines()
                                       if line.lower().startswith(b"content-length:")), 0)
                body = await reader.readexactly(content_length)
                status = 200
                if header.startswith(b"GET"):
                    response = ('<root><device><serviceList><service><serviceType>'
                                'urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>'
                                '<controlURL>/control</controlURL></service></serviceList></device></root>').encode()
                else:
                    root = ET.fromstring(body)
                    request = list(list(root)[0])[0]
                    action = request.tag.rsplit("}", 1)[-1]
                    fields = {child.tag: child.text for child in request}
                    port = fields["NewExternalPort"]
                    if action == "AddPortMapping":
                        if fields["NewInternalClient"] != "127.0.0.1":
                            status, response = 500, b"<Fault><errorCode>606</errorCode></Fault>"
                        else:
                            mappings[port] = fields["NewInternalClient"]
                            response = b"<AddPortMappingResponse/>"
                    elif action == "DeletePortMapping":
                        mappings.pop(port, None)
                        response = b"<DeletePortMappingResponse/>"
                    elif port in mappings:
                        response = f"<Response><NewInternalClient>{mappings[port]}</NewInternalClient></Response>".encode()
                    else:
                        status, response = 500, b"<Fault><errorCode>714</errorCode></Fault>"
                writer.write(f"HTTP/1.1 {status} Test\r\nContent-Length: {len(response)}\r\nConnection: close\r\n\r\n".encode() + response)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        endpoint = self.endpoint()
        base = {"source": "127.0.0.1", "gateway": "127.0.0.1", "location": f"http://127.0.0.1:{port}/rootDesc.xml",
                "target": "127.0.0.1", "internal_port": 47080, "external_port": 48080, "nonce": "trial"}
        try:
            with patch("netfish.endpoint.emit"):
                denied = await endpoint.upnp(dict(base, action="AddPortMapping", target="127.0.0.2"))
                self.assertFalse(denied["success"])
                self.assertEqual(denied["error_code"], "606")
                self.assertTrue((await endpoint.upnp(dict(base, action="AddPortMapping")))["success"])
                state = await endpoint.upnp(dict(base, action="GetSpecificPortMappingEntry"))
                self.assertEqual(state["fields"]["NewInternalClient"], "127.0.0.1")
                self.assertTrue((await endpoint.upnp(dict(base, action="DeletePortMapping")))["success"])
                self.assertEqual((await endpoint.upnp(dict(base, action="GetSpecificPortMappingEntry")))["error_code"], "714")
                with self.assertRaisesRegex(ValueError, "fixture's gateway"):
                    await endpoint.http(base, "http://192.0.2.100/outside-fixture")
        finally:
            server.close()
            await server.wait_closed()
