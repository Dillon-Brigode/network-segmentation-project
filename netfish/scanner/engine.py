"""Collect observations independently of fault labels and score frozen intent."""
import asyncio
from collections import Counter
from datetime import datetime, timezone
import importlib.resources
import hashlib
from functools import lru_cache
from pathlib import Path
import socket
import time
import uuid

from . import __version__
from .catalog import CLASS_KINDS
from .model import digest, validate, write_json
from .transport import Session


def now():
    return datetime.now(timezone.utc).isoformat()


@lru_cache(maxsize=1)
def implementation_hash():
    files = importlib.resources.files("netfish.scanner")
    return digest({path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                   for path in files.iterdir() if path.name.endswith(".py")})


async def tcp(session, check, nonce):
    return await session.call(check["source"], {"op": check["kind"], "host": check["host"],
        "port": check["port"], "identity": check.get("identity"), "nonce": nonce, "timeout": check["timeout"]})


async def mdns(session, check, nonce):
    return await session.call(check["source"], {"op": "mdns", "types": check["types"],
        "prefix": "", "duration": check["duration"]})


async def multicast(session, check, nonce):
    streams, lease = [], None
    evidence = {}
    group_hex = socket.inet_aton(check["group"])[::-1].hex().upper()
    excluded = session.plan["endpoints"][check["excluded"]]
    async def membership():
        return await session.call(check["excluded"], {"op": "membership", "interface": excluded["interface"]})
    try:
        if check["nonmember"]:
            evidence["membership_before"] = await membership()
            if group_hex in evidence["membership_before"]["groups"]:
                raise RuntimeError("Excluded interface already belongs to the multicast group")
        # Three socket leases are held for the full observation, including warmup.
        lease = await session.budget.acquire(3)
        for role, kind in (("member", "receiver"), ("excluded", "raw" if check["nonmember"] else "receiver"), ("sender", "sender")):
            name = check[role]
            key = nonce + "-" + role
            job = {"op": "multicast_start", "key": key, "kind": kind, "group": check["group"],
                "port": check["port"], "nonce": nonce, "interface": session.plan["endpoints"][name].get("interface"),
                "packets_per_second": check["packets_per_second"]}
            # Track before dispatch so cancellation also stops uncertain starts.
            streams.append((name, key, role))
            await session.call(name, job)
        await asyncio.sleep(check["warmup"])
        for name, key, role in streams:
            await session.call(name, {"op": "multicast_snapshot", "key": key, "clear": True})
        await asyncio.sleep(check["duration"])
        for name, key, role in streams:
            evidence[role] = await session.call(name, {"op": "multicast_snapshot", "key": key})
        if check["nonmember"]:
            evidence["membership_after"] = await membership()
            if group_hex in evidence["membership_after"]["groups"]:
                raise RuntimeError("Excluded interface joined the group during observation")
        return evidence
    finally:
        errors = []
        for name, key, role in reversed(streams):
            try:
                await session.call(name, {"op": "multicast_stop", "key": key})
            except Exception as exc:
                errors.append(str(exc))
        if lease is not None:
            session.budget.release(lease)
        if errors:
            session.cleanup_errors.extend(errors)
            raise RuntimeError("Multicast socket cleanup failed: " + "; ".join(errors))


def owns_mapping(state, job):
    fields = state.get("fields", {})
    return (state.get("success") and fields.get("NewPortMappingDescription") == job["nonce"] and
            fields.get("NewInternalClient") == job["target"] and
            fields.get("NewInternalPort") == str(job["internal_port"]))


async def upnp(session, check, nonce, checkpoint):
    # Serial transactions avoid changing gateway state concurrently. TCP/discovery
    # elsewhere still share the same global budget.
    async with session.upnp_lock:
        source = check["source"]
        job = {key: check[key] for key in ("gateway", "gateway_addresses", "target", "internal_port", "external_port", "timeout")}
        job.update(op="upnp", nonce=nonce)
        evidence, attempted = {}, False
        async def action(name):
            return await session.call(source, dict(job, action=name))
        async def mapped():
            return await session.call(check["witness"], {"op": "tcp", "host": check["external_host"],
                "port": check["external_port"], "identity": check["identity"], "nonce": nonce, "timeout": check["timeout"]})
        try:
            evidence["discovery"] = await session.call(source, dict(job, op="discover"))
            job["location"] = evidence["discovery"]["location"]
            before = evidence["before"] = await action("GetSpecificPortMappingEntry")
            checkpoint({"evidence": evidence})
            if before["success"] or before["error_code"] != "714":
                raise RuntimeError("UPnP external port is occupied or absence cannot be confirmed; nothing was changed")
            evidence["wan_before"] = await mapped()
            if evidence["wan_before"]["connected"] or evidence["wan_before"]["outcome"] == "network_unreachable":
                raise RuntimeError("UPnP external path is already open or WAN witness is unreachable")
            attempted = True
            # Persist the proposed mapping and ownership nonce before sending Add.
            checkpoint({"pending_mapping": job, "evidence": evidence})
            evidence["add"] = await action("AddPortMapping")
            evidence["state"] = await action("GetSpecificPortMappingEntry")
            evidence["wan"] = await mapped()
            checkpoint({"pending_mapping": job, "evidence": evidence})
        finally:
            if attempted:
                try:
                    state = await action("GetSpecificPortMappingEntry")
                    if owns_mapping(state, job):
                        evidence["delete"] = await action("DeletePortMapping")
                        evidence["after"] = await action("GetSpecificPortMappingEntry")
                        evidence["wan_after"] = await mapped()
                        if not evidence["delete"]["success"] or evidence["after"]["error_code"] != "714" or evidence["wan_after"]["connected"]:
                            raise RuntimeError("UPnP removal did not close the owned mapping and forwarding path")
                    elif not state["success"] and state["error_code"] == "714":
                        evidence["after"] = state
                    else:
                        raise RuntimeError("UPnP mapping ownership changed or cannot be confirmed; mapping was not deleted")
                    evidence["cleanup_confirmed"] = True
                except Exception as exc:
                    evidence["cleanup_error"] = str(exc)
                    session.cleanup_errors.append(str(exc))
                    checkpoint({"pending_mapping": job, "evidence": evidence})
                    raise
                checkpoint({"pending_mapping": None, "evidence": evidence})
        return evidence


def evaluate(check, evidence, controls_ok):
    """Return status and reason; absent responses never hide local collection errors."""
    kind, expected = check["kind"], check["expect"]
    if kind in ("tcp", "udp"):
        actual = evidence["connected"]
        if not expected and actual:
            return "violation", "Restricted service is reachable"
        if evidence.get("outcome") == "network_unreachable":
            if expected and controls_ok and check["controls"]:
                return "violation", "Expected path has no usable route while destination health controls pass"
            return "inconclusive", "Source has no usable route to the destination"
        if expected and actual and check.get("identity"):
            backend = evidence.get("backend")
            if not backend or not isinstance(backend.get("identity"), str):
                return "inconclusive", "Connection opened but nonce-matched backend identity is unavailable"
            if backend["identity"] != check["identity"]:
                return "violation", "Connection reached a different backend"
        if actual != expected:
            if controls_ok and check["controls"]:
                return "violation", "Expected service is unreachable while health controls pass"
            return "inconclusive", "Expected service is unavailable; path and service failure cannot be separated"
    elif kind == "mdns":
        actual = check["instance"].lower().rstrip(".") in {name.lower().rstrip(".") for name in evidence["instances"]}
        if not actual and (evidence.get("truncated") or evidence.get("malformed_packets")):
            return "inconclusive", "Discovery collection was truncated or contained malformed replies"
        if actual != expected:
            if actual or (controls_ok and check["controls"]):
                return "violation", "DNS-SD discovery differs from declared service visibility"
            return "inconclusive", "Publisher health is unconfirmed"
    elif kind == "multicast":
        if evidence["sender"]["count"] < 1 or evidence["member"]["count"] < 1:
            return "inconclusive", "Multicast sender/member positive control did not receive the trial stream"
        if (evidence["excluded"]["count"] > 0) != expected:
            return "violation", "Multicast delivery differs from declared receiver scope"
    elif kind == "upnp":
        added, state, wan = evidence["add"], evidence["state"], evidence["wan"]
        if not expected and (added["success"] or state["success"] or wan["connected"]):
            return "violation", "Restricted UPnP request created a mapping or forwarding path"
        if not added["success"]:
            if expected:
                return "inconclusive", "Authorized mapping control was rejected"
            if added["error_code"] not in ("606", "718") or state["error_code"] != "714":
                return "inconclusive", "UPnP refusal was not a recognized authorization denial with absent mapping"
        elif expected:
            if not owns_mapping(state, dict(check, nonce=evidence["nonce"])):
                return "inconclusive", "Installed mapping does not match this scan's ownership nonce"
            if not wan["connected"] or not wan.get("backend"):
                return "inconclusive", "Mapping exists but external forwarding/identity control failed"
            if wan["backend"].get("identity") != check["identity"]:
                return "violation", "UPnP forwarding reached a different backend"
    if not controls_ok:
        return "inconclusive", "A required positive control did not pass"
    return "pass", "Observation agrees with declared intent within the observation window"


def report(plan, observations, session, started_at, status, intent_hash=None):
    counts = dict(Counter(row["status"] for row in observations))
    coverage = {}
    for name in CLASS_KINDS:
        configured = [c["id"] for c in plan["checks"] if name in c["classes"]]
        configured_ids = set(configured)
        results = [row for row in observations if row["id"] in configured_ids]
        coverage[name] = {"configured_checks": configured, "completed_checks": len(results),
            "counts": dict(Counter(row["status"] for row in results)),
            "status": "not_configured" if not configured else "incomplete" if len(results) != len(configured) else
                      "inconclusive" if any(r["status"] == "inconclusive" for r in results) else "observed"}
    return {"schema": "netfish.scanner-results/v3", "scanner_version": __version__,
        "implementation_hash": implementation_hash(), "intent_hash": intent_hash or digest(plan), "started_at": started_at,
        "updated_at": now(), "status": status, "counts": counts, "planned_checks": len(plan["checks"]),
        "completed_checks": len(observations), "observations": observations, "class_coverage": coverage,
        "resources": session.budget.snapshot(), "endpoint_helpers": dict(session.hellos), "cleanup_errors": list(session.cleanup_errors),
        "interpretation": "Class tags describe configured behavioral coverage, not diagnosed causes or measured detection rates."}


async def run(raw, output, shared_budget=None):
    plan = validate(raw)
    output = Path(output)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Use a new or empty scanner output directory")
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "intent.json", plan)
    session, observations, completed = Session(plan, output, shared_budget), [], {}
    started_at, status = now(), "running"
    intent_hash, last_saved = digest(plan), 0
    semaphore = asyncio.Semaphore(plan["settings"]["workers"])
    def save(force=True):
        nonlocal last_saved
        if not force and time.monotonic() - last_saved < 1:
            return None
        last_saved = time.monotonic()
        value = report(plan, observations, session, started_at, status, intent_hash)
        write_json(output / "results.json", value)
        return value
    save()
    async def collect(check):
        async with semaphore:
            row = {"id": check["id"], "kind": check["kind"], "classes": check["classes"],
                "expected": check["expect"], "started_at": now(), "started_monotonic": time.monotonic()}
            nonce = "nfscan-" + uuid.uuid4().hex
            def checkpoint(value):
                write_json(output / "checks" / (check["id"] + ".json"), dict(row, status="running", **value))
            checkpoint({"nonce": nonce})
            try:
                session.budget.guard()
                if check["kind"] in ("tcp", "udp"):
                    evidence = await tcp(session, check, nonce)
                elif check["kind"] == "mdns":
                    evidence = await mdns(session, check, nonce)
                elif check["kind"] == "multicast":
                    evidence = await multicast(session, check, nonce)
                else:
                    evidence = await upnp(session, check, nonce, checkpoint)
                evidence["nonce"] = nonce
                row["evidence"] = evidence
                controls_ok = all(completed[name]["status"] == "pass" for name in check["controls"])
                row["status"], row["reason"] = evaluate(check, evidence, controls_ok)
            except Exception as exc:
                row.update(status="inconclusive", error=f"{type(exc).__name__}: {exc}")
            row.update(completed_at=now(), completed_monotonic=time.monotonic())
            # Preserve any pending cleanup evidence if collection failed.
            path = output / "checks" / (check["id"] + ".json")
            import json
            partial = json.loads(path.read_text())
            if "evidence" not in row and "evidence" in partial:
                row["evidence"] = partial["evidence"]
            if partial.get("pending_mapping"):
                row["pending_mapping"] = partial["pending_mapping"]
            write_json(path, row)
            summary_row = {key: value for key, value in row.items() if key not in ("evidence", "pending_mapping")}
            summary_row["evidence_file"] = "checks/" + check["id"] + ".json"
            summary_row["cleanup_pending"] = bool(row.get("pending_mapping"))
            observations.append(summary_row)
            completed[check["id"]] = summary_row
            save(force=False)
    try:
        remaining = list(plan["checks"])
        while remaining:
            ready = [c for c in remaining if set(c["controls"]) <= completed.keys()]
            tasks = [asyncio.create_task(collect(check)) for check in ready]
            try:
                await asyncio.gather(*tasks)
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
            ready_ids = {c["id"] for c in ready}
            remaining = [c for c in remaining if c["id"] not in ready_ids]
            if session.cleanup_errors:
                break
        status = "completed" if len(observations) == len(plan["checks"]) else "incomplete"
    except asyncio.CancelledError:
        status = "interrupted"
    finally:
        await session.close()
        if session.cleanup_errors and status != "interrupted":
            status = "incomplete"
        result = save()
    return result


def exit_code(result):
    if result["status"] == "interrupted":
        return 130
    if result["status"] != "completed" or result["cleanup_errors"] or result["counts"].get("inconclusive"):
        return 2
    return 1 if result["counts"].get("violation") else 0
