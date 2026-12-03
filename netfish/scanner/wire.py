"""Small DNS/multicast decoders used by fixture witnesses, with no packet dependency."""
import ipaddress
import json
import struct


def dns_name(packet, offset):
    labels, seen, end = [], set(), None
    while True:
        if offset in seen or offset >= len(packet) or len(seen) > 128:
            raise ValueError("Invalid DNS name/compression pointer")
        seen.add(offset)
        size = packet[offset]
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS pointer")
            end = end if end is not None else offset + 2
            offset = ((size & 0x3F) << 8) | packet[offset + 1]
            continue
        if size & 0xC0 or size > 63 or offset + 1 + size > len(packet):
            raise ValueError("Invalid DNS label")
        offset += 1
        if not size:
            return ".".join(labels), end if end is not None else offset
        labels.append(packet[offset:offset + size].decode("utf-8", errors="replace"))
        offset += size


def dns_query(names):
    question = bytearray()
    for name in names:
        for label in name.rstrip(".").split("."):
            encoded = label.encode()
            if not 0 < len(encoded) <= 63:
                raise ValueError("Invalid DNS label length")
            question.extend(bytes([len(encoded)]) + encoded)
        question.extend(b"\0" + struct.pack("!HH", 12, 1))
    return struct.pack("!6H", 0, 0, len(names), 0, 0, 0) + question


def dns_records(packet):
    if len(packet) < 12:
        raise ValueError("Truncated DNS header")
    _, flags, questions, answers, authorities, additional = struct.unpack_from("!6H", packet)
    if not flags & 0x8000:
        return []
    if questions + answers + authorities + additional > 1024:
        raise ValueError("Oversized DNS record count")
    offset, records = 12, []
    for _ in range(questions):
        _, offset = dns_name(packet, offset)
        offset += 4
    for _ in range(answers + authorities + additional):
        name, offset = dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("Truncated DNS record")
        kind, rclass, ttl, length = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        if offset + length > len(packet):
            raise ValueError("Truncated DNS data")
        row = {"name": name, "type": kind, "class": rclass & 0x7FFF, "ttl": ttl}
        if kind == 12:
            row["target"], _ = dns_name(packet, offset)
        elif kind == 33:
            if length < 7:
                raise ValueError("Truncated SRV data")
            row["port"] = struct.unpack_from("!H", packet, offset + 4)[0]
            row["target"], _ = dns_name(packet, offset + 6)
        elif kind == 1 and length == 4:
            row["address"] = str(ipaddress.IPv4Address(packet[offset:offset + 4]))
        else:
            row["data_hex"] = packet[offset:offset + min(length, 256)].hex()
        records.append(row)
        offset += length
    return records


def multicast_frame(frame, group, port, nonce):
    """Decode an ingress Ethernet/IPv4/UDP witness without joining the group."""
    if len(frame) < 14:
        return None
    ethertype = int.from_bytes(frame[12:14], "big")
    offset = 14
    if ethertype in (0x8100, 0x88A8):
        if len(frame) < 18:
            return None
        ethertype, offset = int.from_bytes(frame[16:18], "big"), 18
    if ethertype != 0x0800 or len(frame) < offset + 20:
        return None
    if frame[offset] >> 4 != 4 or frame[offset + 9] != 17:
        return None
    ihl = (frame[offset] & 15) * 4
    total = int.from_bytes(frame[offset + 2:offset + 4], "big")
    if ihl < 20 or total < ihl + 8 or len(frame) < offset + total:
        return None
    if int.from_bytes(frame[offset + 6:offset + 8], "big") & 0x3FFF:
        return None
    destination = str(ipaddress.IPv4Address(frame[offset + 16:offset + 20]))
    source = str(ipaddress.IPv4Address(frame[offset + 12:offset + 16]))
    udp = offset + ihl
    _, destination_port, length, _ = struct.unpack_from("!4H", frame, udp)
    if destination != group or destination_port != port or length < 8 or udp + length > offset + total:
        return None
    try:
        value = json.loads(frame[udp + 8:udp + length])
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(value, dict) or value.get("nonce") != nonce:
        return None
    return dict(value, source_ip=source, destination=destination, port=destination_port)


def checksum(data):
    data += b"\0" if len(data) % 2 else b""
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535
