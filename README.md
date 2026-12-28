# Intrusion Detector

A Python tool that reads pcap captures and flags suspicious network activity. No outside libraries.

## Detections
- **ARP spoofing:** an IP address moves to a new MAC address.
- **Port scans:** one host sends TCP SYNs to 15+ ports on another within 10 seconds.

## Usage
```
python3 analyzer.py capture.pcap    # list frames
python3 ids.py capture.pcap         # ARP spoofing
python3 portscan.py capture.pcap    # port scans
python3 make_scan_demo.py           # writes scan_demo.pcap
python3 -m unittest discover -s tests -t .
```

## Limitations
Reads classic pcap (not pcapng) over Ethernet, and checks IPv4 only for port scans. Alerts can be false positives.
