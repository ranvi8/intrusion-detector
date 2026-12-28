"""Intrusion detection, rule 2: one source sending SYNs to many ports on one host."""
import struct
import sys

from analyzer import parse_ethernet, read_pcap_times

WINDOW = 10      # seconds
THRESHOLD = 15   # different ports


def parse_tcp_syn(payload):
    """Return (src_ip, dst_ip, dst_port) for a new TCP connection attempt, else None."""
    if len(payload) < 20 or payload[0] >> 4 != 4:
        return None
    header = (payload[0] & 0x0F) * 4  # IPv4 header length in bytes
    fragment_offset = struct.unpack("!H", payload[6:8])[0] & 0x1FFF
    if header < 20 or payload[9] != 6 or fragment_offset:  # 6 = TCP
        return None
    tcp = payload[header:]
    if len(tcp) < 14 or tcp[13] & 0x12 != 0x02:  # SYN set, ACK clear
        return None
    src = ".".join(map(str, payload[12:16]))
    dst = ".".join(map(str, payload[16:20]))
    return src, dst, struct.unpack("!H", tcp[2:4])[0]


class PortScanDetector:
    def __init__(self, window=WINDOW, threshold=THRESHOLD):
        self.window = window
        self.threshold = threshold
        self.seen = {}  # (src, dst) -> {port: last time seen}
        self.alerted = set()

    def check(self, time, src, dst, port):
        ports = self.seen.setdefault((src, dst), {})
        ports[port] = time
        for old in [p for p, t in ports.items() if time - t > self.window]:
            del ports[old]
        if len(ports) >= self.threshold and (src, dst) not in self.alerted:
            self.alerted.add((src, dst))
            return (f"ALERT possible port scan: {src} tried {len(ports)} ports "
                    f"on {dst} within {self.window}s")
        return None


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python portscan.py capture.pcap")
    detector = PortScanDetector()
    alerts = 0
    for number, (time, frame) in enumerate(read_pcap_times(sys.argv[1]), start=1):
        if len(frame) < 14:
            continue
        eth = parse_ethernet(frame)
        if eth["type"] != "IPv4":
            continue
        syn = parse_tcp_syn(eth["payload"])
        alert = syn and detector.check(time, *syn)
        if alert:
            alerts += 1
            print(f"packet {number}: {alert}")
    print(f"{alerts} alert(s)")


if __name__ == "__main__":
    main()
