import ipaddress
import json
import struct
import unittest

from netfish.wire import checksum, dns_name, dns_query, dns_records, multicast_frame


def name(value):
    return b"".join(bytes([len(part)]) + part.encode() for part in value.split(".")) + b"\0"


def frame(nonce="trial", group="239.252.3.1", port=47001):
    body = json.dumps({"nonce": nonce, "sequence": 7}).encode()
    udp = struct.pack("!4H", 55000, port, 8 + len(body), 0) + body
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 16, 17, 0,
                     ipaddress.IPv4Address("192.168.1.1").packed, ipaddress.IPv4Address(group).packed)
    return bytes.fromhex("01005e7c03010200000000010800") + ip + udp


class WireTests(unittest.TestCase):
    def test_compressed_ptr_and_srv_records(self):
        service = "_ipp._tcp.local"
        question = name(service) + struct.pack("!HH", 12, 1)
        pointer = b"\xc0\x0c"
        target = name("trial-printer." + service)
        answer = pointer + struct.pack("!HHIH", 12, 1, 120, len(target)) + target
        packet = struct.pack("!6H", 0, 0x8400, 1, 1, 0, 0) + question + answer
        records = dns_records(packet)
        self.assertEqual(records[0]["target"], "trial-printer._ipp._tcp.local")
        self.assertEqual(records[0]["name"], service)
        query = dns_query([service])
        self.assertFalse(dns_records(query))
        self.assertEqual(dns_name(query, 12)[0], service)

    def test_invalid_compression_and_truncation_are_bounded(self):
        for packet in (b"\xc0\0", b"\xc0", b"\xff\xff", b"\x40wrong"):
            with self.subTest(packet=packet), self.assertRaises(ValueError):
                dns_name(packet, 0)
        with self.assertRaises(ValueError):
            dns_records(b"short")
        with self.assertRaises(ValueError):
            dns_query(["a" * 64 + ".local"])

    def test_nonmember_witness_filters_protocol_group_port_and_trial(self):
        packet = frame()
        self.assertEqual(multicast_frame(packet, "239.252.3.1", 47001, "trial")["sequence"], 7)
        for group, port, nonce in (("239.252.3.2", 47001, "trial"), ("239.252.3.1", 7, "trial"),
                                   ("239.252.3.1", 47001, "another")):
            self.assertIsNone(multicast_frame(packet, group, port, nonce))
        for end in range(len(packet)):
            self.assertIsNone(multicast_frame(packet[:end], "239.252.3.1", 47001, "trial"))

    def test_igmp_query_checksum_verifies(self):
        message = struct.pack("!BBH4s", 0x11, 10, 0, b"\0" * 4)
        packet = message[:2] + struct.pack("!H", checksum(message)) + message[4:]
        self.assertEqual(checksum(packet), 0)
