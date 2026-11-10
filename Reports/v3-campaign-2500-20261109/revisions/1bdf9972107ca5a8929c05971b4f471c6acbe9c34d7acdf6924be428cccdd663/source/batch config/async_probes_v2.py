#!/usr/bin/env python3
"""Async TCP IO in an existing VLAN namespace, admitted by the coordinator.

    stdin: one job line, then one grant line per attempt
    stdout: request / complete events, then one result event

Only the coordinator owns the global budget. At most one admission request per
worker is pending; tasks are created only for granted probes, never for a job's
entire target list. No threads or subprocesses are created for individual probes.
"""
import asyncio
from collections import deque
import errno
import ipaddress
import json
from pathlib import Path
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scanner_1.0"))
from probes import local_inventory, timestamp, validate_job

RESOURCE_ERRNOS = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL}


async def tcp_probe(source, source_ip, target, port, timeout):
    record = {"source": source["name"], "source_vlan": source["vlan"],
              "destination": target["ip"], "destination_vlan": target["vlan"],
              "protocol": "tcp", "port": port, "observed_at": timestamp()}
    started = time.monotonic()
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        sock.bind((source_ip, 0))
        await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock, (target["ip"], port)), timeout)
        record["outcome"] = "connected"
    except (OSError, asyncio.TimeoutError) as exc:
        number = getattr(exc, "errno", None)
        if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) or number == errno.ETIMEDOUT:
            outcome = "timeout"
        elif number == errno.ECONNREFUSED:
            outcome = "refused"
        elif number in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN}:
            outcome = "network_unreachable"
        else:
            outcome = "probe_error"
        record.update(outcome=outcome, error=str(exc) or type(exc).__name__)
        if number in RESOURCE_ERRNOS:
            record["resource_exhaustion"] = True
    finally:
        if sock is not None:
            sock.close()
    record["duration_ms"] = round((time.monotonic() - started) * 1000, 3)
    return record


async def execute_job(job, acquire, complete):
    job = validate_job(job)
    if job["arp"] or job.get("discovery_cidr"):
        raise ValueError("Async v2 probes require fixed TCP inventory")
    maximum, retries = job["max_concurrent_probes"], job["retries"]
    if type(maximum) is not int or maximum < 1 or type(retries) is not int or not 0 <= retries <= 10:
        raise ValueError("Invalid concurrency or retries")
    result = {"mode": job["mode"], "source": job["source"], "started_at": timestamp(),
              "local": {}, "neighbors": [], "observations": [], "errors": []}
    # Only three read-only inventory commands, once per chunk, before any TCP IO.
    result["local"], result["errors"] = local_inventory(job["source"]["interface"])
    source_ip = str(ipaddress.ip_interface(job["source"]["address"]).ip)

    def candidates():
        seen = set()
        index = 0
        for target in job["targets"]:
            for port in target["tcp_ports"]:
                key = target["ip"], port
                if key not in seen:
                    seen.add(key)
                    yield index, target, port, 1
                    index += 1

    async def attempt(item):
        index, target, port, number = item
        row = await tcp_probe(job["source"], source_ip, target, port, job["timeout"])
        complete(row)
        row["attempts"] = number
        return item, row

    pending = iter(candidates())
    retry_queue, running, observations = deque(), set(), {}
    exhausted, next_start = False, 0
    try:
        while not exhausted or retry_queue or running:
            for task in list(running):
                if task.done():
                    running.remove(task)
                    item, row = task.result()
                    index, target, port, number = item
                    if number <= retries and row["outcome"] in {"timeout", "network_unreachable"}:
                        retry_queue.append((index, target, port, number + 1))
                    else:
                        observations[index] = row
            if len(running) >= maximum or (exhausted and not retry_queue):
                if running:
                    await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
                continue
            if retry_queue:
                item = retry_queue.popleft()
            else:
                item = next(pending, None)
                if item is None:
                    exhausted = True
                    continue
            if next_start > time.monotonic():
                await asyncio.sleep(next_start - time.monotonic())
            await acquire()
            next_start = time.monotonic() + job["interval"]
            running.add(asyncio.create_task(attempt(item)))
    finally:
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)
    result["observations"] = [observations[index] for index in sorted(observations)]
    result["finished_at"] = timestamp()
    return result


def emit(event):
    print(json.dumps(event), flush=True)


async def main():
    reader = asyncio.StreamReader(limit=1_000_001)
    protocol = asyncio.StreamReaderProtocol(reader)
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(lambda: protocol, sys.stdin)
    try:
        job = json.loads(await reader.readline())
        async def acquire():
            emit({"event": "request"})
            line = await reader.readline()
            if not line or json.loads(line) != {"grant": True}:
                raise RuntimeError("Coordinator closed the probe admission stream")
        result = await execute_job(job, acquire, lambda row: emit({"event": "complete", "row": row}))
        emit({"event": "result", "result": result})
    finally:
        transport.close()


if __name__ == "__main__":
    asyncio.run(main())
