"""Intrusion detection, rule 1: an IP address that changes MAC (possible ARP spoofing)."""
import struct
import sys

from analyzer import format_mac, parse_ethernet, read_pcap


def parse_arp(payload):
    """Decode an IPv4-over-Ethernet ARP message. Return None if it is anything else."""
    if len(payload) < 28:
        return None
    htype, ptype, hlen, plen, op, smac, sip, tmac, tip = struct.unpack(
        "!HHBBH6s4s6s4s", payload[:28])
    if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4):
        return None
    return {
        "op": op,  # 1 = request, 2 = reply
        "sender_mac": format_mac(smac),
        "sender_ip": ".".join(map(str, sip)),
        "target_mac": format_mac(tmac),
        "target_ip": ".".join(map(str, tip)),
    }


class ArpSpoofDetector:
    def __init__(self):
        self.table = {}  # IP -> last MAC seen

    def check(self, arp):
        """Return an alert string if the sender's IP moved to a new MAC."""
        ip, mac = arp["sender_ip"], arp["sender_mac"]
        if ip == "0.0.0.0":  # address probe, claims no IP
            return None
        old = self.table.get(ip)
        self.table[ip] = mac
        if old and old != mac:
            return f"ALERT possible ARP spoofing: {ip} changed from {old} to {mac}"
        return None


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python ids.py capture.pcap")
    detector = ArpSpoofDetector()
    alerts = 0
    for number, frame in enumerate(read_pcap(sys.argv[1]), start=1):
        if len(frame) < 14:
            continue
        eth = parse_ethernet(frame)
        if eth["type"] != "ARP":
            continue
        arp = parse_arp(eth["payload"])
        alert = arp and detector.check(arp)
        if alert:
            alerts += 1
            print(f"packet {number}: {alert}")
    print(f"{alerts} alert(s)")


if __name__ == "__main__":
    main()
