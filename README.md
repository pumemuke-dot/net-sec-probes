net-sec-probes

Lightweight, zero-dependency C and Python network and application security probes for L2/L3 packet inspection, passive OS fingerprinting, SYN scan/flood detection, and concurrent webhook replay / race-condition testing.

Included Probes


1. syn_fingerprint.c — Passive TCP SYN OS Fingerprinter (L2/L3 C)

• Inspects incoming TCP SYN packets at the raw socket layer without emitting probe traffic.
• Analyzes IPv4 TTL, TCP Window Size, MSS, Window Scale, and TCP option layouts to infer remote host operating systems cleanly and passively.

2. syn_scan_guard.c — Passive TCP SYN Scan & Flood Probe (AF_PACKET C)

• Binds directly to a Linux network interface via AF_PACKET (SOCK_RAW).
• Parses Ethernet (ethhdr), IPv4 (iphdr), and TCP (tcphdr) frames in user space, verifies IPv4 header checksums, and tracks per-source SYN/sec rates in a fixed-memory hash table to alert on port scans and half-open floods.

3. webhook_race_fuzzer.py — Concurrent Webhook Replay & Race-Condition Tester (Python)

• Dispatches synchronized concurrent HTTP webhook payloads to uncover TOCTOU (Time-of-Check to Time-of-Use) race conditions, missing idempotency keys, and replay flaws in payment and event-driven APIs.

Build & Usage (Linux)


Compile the C probes

bash
make
Използвайте кода внимателно.

Run the L2/L3 SYN Scan & Flood Guard

bash
sudo ./syn_scan_guard eth0
Използвайте кода внимателно.

Run the Passive TCP SYN Fingerprinter

bash
sudo ./syn_fingerprint eth0
Използвайте кода внимателно.

Run the Webhook Race-Condition Fuzzer (Authorized Targets Only)

bash
python3 webhook_race_fuzzer.py --help
Използвайте кода внимателно.

Disclaimer

These tools are built for defensive monitoring, network diagnostics, and authorized security testing only. Always obtain explicit permission before testing external endpoints.



# net-sec-probes
Lightweight C and Python network/application security probes for passive TCP SYN OS fingerprinting and concurrent webhook replay/race-condition testing.
