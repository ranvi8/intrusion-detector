"""Milestone 1: read a classic .pcap file and decode Ethernet headers."""
import struct
import sys

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}


def read_pcap(path):
    """Yield the raw bytes of each frame in a classic pcap file."""
    for _, frame in read_pcap_times(path):
        yield frame


def read_pcap_times(path):
    """Yield (timestamp in seconds, frame bytes) for each record."""
    with open(path, "rb") as f:
        header = f.read(24)
        magic = header[:4]
        if len(header) == 24 and magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            order = "<"
        elif len(header) == 24 and magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            order = ">"
        else:
            raise ValueError("not a classic pcap file (pcapng is not supported)")
        if struct.unpack(order + "I", header[20:])[0] != 1:
            raise ValueError("only Ethernet captures are supported")
        while True:
            record = f.read(16)
            if len(record) < 16:
                return
            seconds, fraction, length, _ = struct.unpack(order + "IIII", record)
            frame = f.read(length)
            if len(frame) < length:
                return
            scale = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
            yield seconds + fraction / scale, frame


def format_mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def parse_ethernet(frame):
    """Split a frame into destination MAC, source MAC, type and payload."""
    if len(frame) < 14:
        raise ValueError("frame too short for Ethernet")
    dst, src, ethertype = struct.unpack("!6s6sH", frame[:14])
    return {
        "dst": format_mac(dst),
        "src": format_mac(src),
        "type": "802.3" if ethertype <= 1500 else ETHERTYPES.get(ethertype, f"0x{ethertype:04x}"),
        "payload": frame[14:],
    }


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python analyzer.py capture.pcap")
    for number, frame in enumerate(read_pcap(sys.argv[1]), start=1):
        if len(frame) < 14:
            print(f"{number}: truncated frame")
            continue
        eth = parse_ethernet(frame)
        print(f"{number}: {eth['src']} -> {eth['dst']}  {eth['type']}  {len(frame)} bytes")


if __name__ == "__main__":
    main()
