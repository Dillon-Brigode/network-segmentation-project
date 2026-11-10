#!/usr/bin/env python3
"""Persistent scanner endpoint RPC over stdin/stdout; no listening control port."""
import argparse
import asyncio
from contextlib import asynccontextmanager
import errno
import ipaddress
import json
from pathlib import Path
import socket
import struct
import sys
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

from .wire import checksum, dns_query, dns_records, multicast_frame

RESOURCE_ERRORS = {errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.ENOBUFS, errno.EADDRNOTAVAIL}


async def socket_ready(sock, write=False):
    """Datagram socket helpers also work on the target VM's Python 3.10."""
    loop = asyncio.get_running_loop()
    future = loop.create_future()
    def ready():
        if not future.done():
            future.set_result(None)
    register, remove = (loop.add_writer, loop.remove_writer) if write else (loop.add_reader, loop.remove_reader)
    register(sock.fileno(), ready)
    try:
        await future
    finally:
        remove(sock.fileno())


async def send_datagram(sock, data, destination):
    while True:
        try:
            return sock.sendto(data, destination)
        except (BlockingIOError, InterruptedError):
            await socket_ready(sock, write=True)


async def receive_datagram(sock, size=65535):
    while True:
        try:
            return sock.recvfrom(size)
        except (BlockingIOError, InterruptedError):
            await socket_ready(sock)


def emit(value):
    print(json.dumps(value, allow_nan=False), flush=True)


class Endpoint:
    def __init__(self, reader):
        self.reader = reader
        self.fixtures = {}
        self.pending_mappings = {}
        self.closing = False

    @asynccontextmanager
    async def admission(self):
        if self.closing:
            yield {"outcome": "cleanup"}
            return
        emit({"event": "request"})
        line = await self.reader.readline()
        if not line or json.loads(line) != {"grant": True}:
            raise RuntimeError("Fixture controller closed admission stream")
        row = {"outcome": "probe_error"}
        try:
            yield row
        except OSError as exc:
            row["resource_exhaustion"] = exc.errno in RESOURCE_ERRORS
            raise
        finally:
            emit({"event": "complete", "row": row})

    async def tcp(self, job):
        writer = None
        connected = False
        async with self.admission() as row:
            try:
                async def exchange():
                    nonlocal writer, connected
                    reader, writer = await asyncio.open_connection(job["host"], job["port"],
                        local_addr=(job["source"], 0), limit=65536)
                    connected = True
                    if not job.get("identity"):
                        return None
                    writer.write(json.dumps({"nonce": job["nonce"]}).encode() + b"\n")
                    await writer.drain()
                    response = json.loads(await reader.readline())
                    if not isinstance(response, dict) or response.get("nonce") != job["nonce"]:
                        raise ValueError("Backend did not echo the observation nonce")
                    return response
                response = await asyncio.wait_for(exchange(), job.get("timeout", 2))
                row["outcome"] = "connected"
                return {"connected": True, "backend": response, "outcome": "connected"}
            except (OSError, asyncio.TimeoutError, ValueError) as exc:
                number = getattr(exc, "errno", None)
                if number in RESOURCE_ERRORS:
                    row["resource_exhaustion"] = True
                    raise
                if connected:
                    row["outcome"] = "connected"
                    return {"connected": True, "backend": None, "identity_error": str(exc), "outcome": "connected"}
                if number == errno.ECONNREFUSED:
                    outcome = "refused"
                elif isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
                    outcome = "timeout"
                elif number in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                    outcome = "network_unreachable"
                else:
                    raise
                row["outcome"] = outcome
                return {"connected": False, "outcome": outcome, "error": str(exc)}
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await asyncio.wait_for(writer.wait_closed(), 1)
                    except (OSError, asyncio.TimeoutError):
                        pass

    async def udp(self, job):
        async with self.admission() as row:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((job["source"], 0))
                sock.connect((job["host"], job["port"]))
                sock.setblocking(False)
                async def exchange():
                    loop = asyncio.get_running_loop()
                    await loop.sock_sendall(sock, json.dumps({"nonce": job["nonce"]}).encode())
                    while True:
                        data = await loop.sock_recv(sock, 65535)
                        try:
                            value = json.loads(data)
                        except (ValueError, UnicodeDecodeError):
                            continue
                        if isinstance(value, dict) and value.get("nonce") == job["nonce"]:
                            return value
                try:
                    backend = await asyncio.wait_for(exchange(), job.get("timeout", 2))
                    row["outcome"] = "connected"
                    return {"connected": True, "backend": backend, "outcome": "connected"}
                except (asyncio.TimeoutError, ConnectionRefusedError) as exc:
                    row["outcome"] = "refused" if isinstance(exc, ConnectionRefusedError) else "timeout"
                    return {"connected": False, "outcome": row["outcome"]}

    async def mdns(self, job):
        async with self.admission() as row:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("", 5353))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(job["source"]))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                socket.inet_aton("224.0.0.251") + socket.inet_aton(job["source"]))
                sock.setsockopt(socket.IPPROTO_IP, 49, 0)  # Linux IP_MULTICAST_ALL
                sock.setblocking(False)
                loop, records, malformed, truncated = asyncio.get_running_loop(), [], 0, False
                deadline, next_send = loop.time() + job.get("duration", 3), 0
                while loop.time() < deadline:
                    if loop.time() >= next_send:
                        await send_datagram(sock, dns_query(job["types"]), ("224.0.0.251", 5353))
                        next_send = loop.time() + .5
                    try:
                        packet = await asyncio.wait_for(loop.sock_recv(sock, 65535),
                            min(.2, max(.001, deadline - loop.time())))
                    except asyncio.TimeoutError:
                        continue
                    try:
                        for record in dns_records(packet):
                            if record not in records:
                                if len(records) < 256:
                                    records.append(record)
                                else:
                                    truncated = True
                    except ValueError:
                        malformed += 1
                instances = sorted({record["target"] for record in records if record["type"] == 12 and record["ttl"] > 0 and
                                    record["name"].lower().rstrip(".") in {t.lower().rstrip(".") for t in job["types"]} and
                                    record.get("target", "").startswith(job.get("prefix", ""))})
                row["outcome"] = "connected" if instances else "timeout"
                return {"instances": instances, "records": records, "malformed_packets": malformed, "truncated": truncated}

    async def http(self, job, url, body=None, soap_action=None):
        parsed = urlsplit(url)
        if parsed.scheme != "http" or parsed.hostname not in job.get("gateway_addresses", [job["gateway"]]):
            raise ValueError("IGD URL must refer to the declared gateway over HTTP")
        writer = None
        async with self.admission() as row:
            try:
                async def exchange():
                    nonlocal writer
                    reader, writer = await asyncio.open_connection(parsed.hostname, parsed.port or 80,
                        local_addr=(job["source"], 0), limit=65536)
                    payload = body or b""
                    headers = [f"{'POST' if body is not None else 'GET'} {(parsed.path or '/') + ('?' + parsed.query if parsed.query else '')} HTTP/1.1",
                               f"Host: {parsed.netloc}", "Connection: close", f"Content-Length: {len(payload)}"]
                    if soap_action:
                        headers += ['Content-Type: text/xml; charset="utf-8"', f'SOAPAction: "{soap_action}"']
                    writer.write(("\r\n".join(headers) + "\r\n\r\n").encode() + payload)
                    await writer.drain()
                    raw = await reader.readuntil(b"\r\n\r\n")
                    status = int(raw.split(b" ", 2)[1])
                    fields = {}
                    for line in raw.split(b"\r\n")[1:]:
                        key, separator, value = line.partition(b":")
                        if separator:
                            fields[key.lower()] = value.strip()
                    if fields.get(b"transfer-encoding", b"").lower() == b"chunked":
                        chunks, size = [], 0
                        while True:
                            length = int((await reader.readline()).split(b";", 1)[0], 16)
                            if length == 0:
                                break
                            size += length
                            if length < 0 or size > 1_000_000:
                                raise ValueError("Oversized IGD body")
                            chunks.append(await reader.readexactly(length))
                            if await reader.readexactly(2) != b"\r\n":
                                raise ValueError("Invalid HTTP chunk")
                        return status, b"".join(chunks)
                    if b"transfer-encoding" in fields:
                        raise ValueError("Unsupported HTTP transfer encoding")
                    if b"content-length" in fields:
                        length = int(fields[b"content-length"])
                        if not 0 < length <= 1_000_000:
                            raise ValueError("Oversized or empty IGD body")
                        return status, await reader.readexactly(length)
                    chunks, size = [], 0
                    while True:
                        chunk = await reader.read(min(65536, 1_000_001 - size))
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > 1_000_000:
                            raise ValueError("Oversized IGD body")
                        chunks.append(chunk)
                    return status, b"".join(chunks)
                result = await asyncio.wait_for(exchange(), job.get("timeout", 3))
                row["outcome"] = "connected"
                return result
            finally:
                if writer is not None:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), 2)

    async def discover(self, job):
        async with self.admission() as row:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((job["source"], 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(job["source"]))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
                sock.setblocking(False)
                message = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                           'MAN: "ssdp:discover"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n').encode()
                loop = asyncio.get_running_loop()
                await send_datagram(sock, message, ("239.255.255.250", 1900))
                deadline = loop.time() + job.get("timeout", 3)
                while loop.time() < deadline:
                    try:
                        packet, address = await asyncio.wait_for(receive_datagram(sock),
                                                               max(.001, deadline - loop.time()))
                    except asyncio.TimeoutError:
                        break
                    if address[0] not in job.get("gateway_addresses", [job["gateway"]]):
                        continue
                    for line in packet.decode(errors="replace").splitlines():
                        key, _, value = line.partition(":")
                        if key.lower() == "location":
                            location = value.strip()
                            parsed = urlsplit(location)
                            if parsed.scheme == "http" and parsed.hostname in job.get("gateway_addresses", [job["gateway"]]):
                                row["outcome"] = "connected"
                                return {"location": location}
                row["outcome"] = "timeout"
                raise RuntimeError("No SSDP response from the declared gateway")

    async def upnp(self, job):
        status, data = await self.http(job, job["location"])
        if status != 200:
            raise RuntimeError(f"IGD description returned HTTP {status}")
        root = ET.fromstring(data)
        service = next((element for element in root.iter() if element.tag.rsplit("}", 1)[-1] == "service" and
                        any(any(name in (child.text or "") for name in ("WANIPConnection:", "WANPPPConnection:")) for child in element)), None)
        if service is None:
            raise ValueError("Gateway has no WANIPConnection service")
        values = {element.tag.rsplit("}", 1)[-1]: element.text for element in service}
        service_type, control = values["serviceType"], values["controlURL"]
        from urllib.parse import urljoin
        base = next((element.text for element in root.iter() if element.tag.rsplit("}", 1)[-1] == "URLBase" and element.text), job["location"])
        url = urljoin(base, control)
        action = job["action"]
        fields = {"NewRemoteHost": "", "NewExternalPort": job["external_port"], "NewProtocol": "TCP"}
        if action == "AddPortMapping":
            fields.update(NewInternalPort=job["internal_port"], NewInternalClient=job["target"],
                          NewEnabled=1, NewPortMappingDescription=job["nonce"], NewLeaseDuration=60)
        elif action not in ("GetSpecificPortMappingEntry", "DeletePortMapping"):
            raise ValueError("Unsupported mapping action")
        envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope", {
            "{http://schemas.xmlsoap.org/soap/envelope/}encodingStyle": "http://schemas.xmlsoap.org/soap/encoding/"})
        node = ET.SubElement(ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body"),
                             f"{{{service_type}}}{action}")
        for key, value in fields.items():
            ET.SubElement(node, key).text = str(value)
        mapping_key = (job["gateway"], job["external_port"])
        if action == "AddPortMapping":
            self.pending_mappings[mapping_key] = dict(job)
        status, response = await self.http(job, url, ET.tostring(envelope), f"{service_type}#{action}")
        parsed = ET.fromstring(response)
        values = {element.tag.rsplit("}", 1)[-1]: element.text for element in parsed.iter() if len(element) == 0}
        if action == "GetSpecificPortMappingEntry" and values.get("errorCode") == "714":
            self.pending_mappings.pop(mapping_key, None)
        return {"success": status == 200 and "errorCode" not in values, "http_status": status, "fields": values,
                "error_code": values.get("errorCode")}

    async def multicast_start(self, job):
        key = job["key"]
        if key in self.fixtures:
            raise ValueError("Fixture socket is already active")
        state = {"count": 0, "samples": [], "kind": job["kind"]}
        kind, loop = job["kind"], asyncio.get_running_loop()
        if kind not in ("raw", "querier", "receiver", "sender"):
            raise ValueError("Unsupported multicast fixture kind")
        sock = socket.socket(socket.AF_PACKET if kind == "raw" else socket.AF_INET,
                             socket.SOCK_RAW if kind in ("raw", "querier") else socket.SOCK_DGRAM,
                             socket.htons(0x0003) if kind == "raw" else socket.IPPROTO_IGMP if kind == "querier" else 0)
        try:
            if kind == "raw":
                sock.bind((job["interface"], 0))
                # A physical NIC may otherwise discard multicast before AF_PACKET
                # sees it. Socket-scoped ALLMULTI does not send an IGMP join and
                # the kernel releases the receive-filter lease on socket close.
                membership = struct.pack("IHH8s", socket.if_nametoindex(job["interface"]), 2, 0, b"\0" * 8)
                sock.setsockopt(263, 1, membership)  # SOL_PACKET, PACKET_ADD_MEMBERSHIP
            elif kind == "querier":
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\x94\x04\0\0")
            if kind in ("sender", "querier"):
                sock.bind((job["source"], 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(job["source"]))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1 if kind == "querier" else 16)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
            elif kind == "receiver":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("", job["port"]))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                socket.inet_aton(job["group"]) + socket.inet_aton(job["source"]))
                sock.setsockopt(socket.IPPROTO_IP, 49, 0)
            sock.setblocking(False)
            async def work():
                sequence = 0
                while True:
                    if kind in ("sender", "querier"):
                        sequence += 1
                        if kind == "querier":
                            packet = struct.pack("!BBH4s", 0x11, 10, 0, b"\0" * 4)
                            packet = packet[:2] + struct.pack("!H", checksum(packet)) + packet[4:]
                            destination = ("224.0.0.1", 0)
                        else:
                            packet = json.dumps({"nonce": job["nonce"], "sequence": sequence}).encode()
                            destination = (job["group"], job["port"])
                        await send_datagram(sock, packet, destination)
                        state["count"] += 1
                        await asyncio.sleep(1 if kind == "querier" else 1 / job.get("packets_per_second", 25))
                        continue
                    data = await loop.sock_recv(sock, 65535)
                    if kind == "raw":
                        value = multicast_frame(data, job["group"], job["port"], job["nonce"])
                    else:
                        try:
                            value = json.loads(data)
                        except (ValueError, UnicodeDecodeError):
                            continue
                        if not isinstance(value, dict) or value.get("nonce") != job["nonce"]:
                            continue
                    if value is not None:
                        state["count"] += 1
                        if len(state["samples"]) < 64:
                            state["samples"].append(value)
            state.update(socket=sock, task=asyncio.create_task(work()))
            self.fixtures[key] = state
        except BaseException:
            sock.close()
            raise
        return {"key": key, "ready": True}

    async def multicast_stop(self, job):
        state = self.fixtures.pop(job["key"], None)
        if state:
            state["task"].cancel()
            await asyncio.gather(state["task"], return_exceptions=True)
            state["socket"].close()
        return {"stopped": True}

    async def perform(self, job):
        operation = job["op"]
        if operation == "ping":
            from .engine import implementation_hash
            return {"ready": True, "version": "3.0.0", "python": sys.version.split()[0],
                    "implementation_hash": implementation_hash()}
        if operation == "membership":
            lines = Path("/proc/net/igmp").read_text().splitlines()
            selected, groups = False, []
            for line in lines[1:]:
                if line and not line[0].isspace():
                    selected = line.split()[1] == job["interface"]
                elif selected and line.split():
                    groups.append(line.split()[0].upper())
            return {"interface": job["interface"], "groups": groups}
        if operation == "shutdown":
            await self.close()
            return {"closed": True}
        if operation == "multicast_snapshot":
            state = self.fixtures[job["key"]]
            if state["task"].done():
                state["task"].result()
                raise RuntimeError("Multicast fixture task stopped")
            result = {key: state[key] for key in ("count", "samples", "kind")}
            if job.get("clear"):
                state["count"], state["samples"] = 0, []
            return result
        methods = {"tcp": self.tcp, "udp": self.udp, "mdns": self.mdns, "discover": self.discover, "upnp": self.upnp,
                   "multicast_start": self.multicast_start, "multicast_stop": self.multicast_stop}
        if operation not in methods:
            raise ValueError("Unsupported fixture operation")
        return await methods[operation](job)

    async def close(self):
        self.closing = True
        for key in list(self.fixtures):
            await self.multicast_stop({"key": key})
        errors = []
        for key, job in list(self.pending_mappings.items()):
            try:
                state = await self.upnp(dict(job, action="GetSpecificPortMappingEntry"))
                fields = state["fields"]
                if not state["success"] and state["error_code"] == "714":
                    self.pending_mappings.pop(key, None)
                    continue
                owned = (fields.get("NewPortMappingDescription") == job["nonce"] and
                         fields.get("NewInternalClient") == job["target"] and
                         fields.get("NewInternalPort") == str(job["internal_port"]))
                if not owned:
                    raise RuntimeError("Mapping ownership cannot be confirmed")
                deleted = await self.upnp(dict(job, action="DeletePortMapping"))
                absent = await self.upnp(dict(job, action="GetSpecificPortMappingEntry"))
                if not deleted["success"] or absent["error_code"] != "714":
                    raise RuntimeError("Mapping removal unconfirmed")
            except Exception as exc:
                errors.append(str(exc))
        if errors:
            raise RuntimeError("UPnP cleanup failed: " + "; ".join(errors))


async def agent_main():
    reader = asyncio.StreamReader(limit=1_000_000)
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    endpoint = Endpoint(reader)
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            try:
                result = await endpoint.perform(json.loads(line))
                emit({"event": "result", "result": result})
            except Exception as exc:
                emit({"event": "result", "error": f"{type(exc).__name__}: {exc}"})
    finally:
        await endpoint.close()
        transport.close()


async def serve(args):
    async def handle(reader, writer):
        try:
            request = json.loads(await asyncio.wait_for(reader.readline(), 3))
            row = {"nonce": request["nonce"], "identity": args.identity,
                   "peer": writer.get_extra_info("peername"), "local": writer.get_extra_info("sockname")}
            writer.write(json.dumps(row).encode() + b"\n")
            await writer.drain()
            emit(row)
        except (ValueError, KeyError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()
    servers = []
    try:
        for port in args.ports:
            servers.append(await asyncio.start_server(handle, args.ip, port, limit=65536))
        if args.ready:
            Path(args.ready).write_text(json.dumps({"identity": args.identity, "ports": args.ports}))
        await asyncio.Future()
    finally:
        for server in servers:
            server.close()
            await server.wait_closed()


async def udp_serve(ip, ports, identity):
    class Witness(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport
        def datagram_received(self, data, address):
            try:
                value = json.loads(data)
                response = {"nonce": value["nonce"], "identity": identity}
                self.transport.sendto(json.dumps(response).encode(), address)
            except (ValueError, KeyError, TypeError):
                pass
    transports = []
    try:
        for port in ports:
            transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Witness, local_addr=(ip, port))
            transports.append(transport)
        await asyncio.Future()
    finally:
        for transport in transports:
            transport.close()
