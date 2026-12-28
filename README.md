# Packet Analyzer

Run: `python analyzer.py capture.pcap`
Test: `python -m unittest discover -s tests -t .`

Detect ARP spoofing: `python ids.py capture.pcap`

Detect port scans: `python portscan.py capture.pcap`
