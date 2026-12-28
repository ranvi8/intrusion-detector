import unittest

from portscan import PortScanDetector


class PortScanTests(unittest.TestCase):
    def test_alerts_once(self):
        d = PortScanDetector(window=10, threshold=3)
        results = [d.check(t, "a", "b", t) for t in range(5)]
        self.assertEqual([bool(r) for r in results], [False, False, True, False, False])

    def test_slow_traffic_ignored(self):
        d = PortScanDetector(window=10, threshold=3)
        self.assertFalse(any(d.check(p * 20, "a", "b", p) for p in range(5)))


if __name__ == "__main__":
    unittest.main()
