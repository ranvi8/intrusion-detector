"""Write scan_demo.pcap, a fake port scan. Nothing is sent on the network."""
import struct

data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
for port in range(20, 40):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0,
                     bytes([192, 168, 56, 10]), bytes([192, 168, 56, 20]))
    tcp = struct.pack("!HHIIBBHHH", 40000, port, 0, 0, 0x50, 0x02, 1024, 0, 0)
    frame = bytes(12) + b"\x08\x00" + ip + tcp
    data += struct.pack("<IIII", 0, port * 1000, len(frame), len(frame)) + frame
with open("scan_demo.pcap", "wb") as f:
    f.write(data)
print("wrote scan_demo.pcap")
