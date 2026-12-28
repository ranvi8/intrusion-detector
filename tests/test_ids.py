import struct
import unittest

from ids import ArpSpoofDetector, parse_arp


def arp(mac_end, ip=(192, 168, 56, 1)):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2,
                       bytes([2, 0, 0, 0, 0, mac_end]), bytes(ip), bytes(6), bytes(4))


class IdsTests(unittest.TestCase):
    def test_parse(self):
        msg = parse_arp(arp(1))
        self.assertEqual(msg["sender_ip"], "192.168.56.1")
        self.assertEqual(msg["sender_mac"], "02:00:00:00:00:01")

    def test_short(self):
        self.assertIsNone(parse_arp(b"abc"))

    def test_alert_only_on_change(self):
        detector = ArpSpoofDetector()
        self.assertIsNone(detector.check(parse_arp(arp(1))))
        self.assertIsNone(detector.check(parse_arp(arp(1))))
        self.assertIn("spoofing", detector.check(parse_arp(arp(2))))


if __name__ == "__main__":
    unittest.main()
