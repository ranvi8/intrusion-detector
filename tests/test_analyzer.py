import os
import struct
import tempfile
import unittest

from analyzer import parse_ethernet, read_pcap

FRAME = bytes.fromhex("ffffffffffff" "020000000001" "0806") + bytes(28)


class AnalyzerTests(unittest.TestCase):
    def test_parse_ethernet(self):
        eth = parse_ethernet(FRAME)
        self.assertEqual(eth["dst"], "ff:ff:ff:ff:ff:ff")
        self.assertEqual(eth["src"], "02:00:00:00:00:01")
        self.assertEqual(eth["type"], "ARP")
        self.assertEqual(len(eth["payload"]), 28)

    def test_short_frame(self):
        with self.assertRaises(ValueError):
            parse_ethernet(b"abc")

    def test_read_pcap(self):
        data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        data += struct.pack("<IIII", 0, 0, len(FRAME), len(FRAME)) + FRAME
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "t.pcap")
            with open(path, "wb") as f:
                f.write(data)
            self.assertEqual(list(read_pcap(path)), [FRAME])


if __name__ == "__main__":
    unittest.main()
