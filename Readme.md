# Automated Reconnaissance & Vulnerability Scanner

A Python-based reconnaissance tool that takes a target IP or domain, checks if it's alive, scans for open ports, grabs service banners, identifies known vulnerabilities, and generates a JSON report — automating the first phase of any penetration test.

> **Legal Disclaimer:** Only run this against systems you own or have explicit written permission to scan. Unauthorized port scanning is illegal in most countries.

---

## What It Does

```
Enter target domain or IP
        ↓
Phase 1: Reconnaissance
    → DNS resolution (domain → IP)
    → Ping check (is the host alive?)
        ↓
Phase 2: Port Scanning
    → TCP connect scan across ports 1-1024
    → Banner grabbing (what software is running?)
        ↓
Phase 3: Vulnerability Analysis
    → Open ports matched against built-in vulnerability database
    → Known risks identified per service
        ↓
Phase 4: Report Generation
    → Full findings saved as scan_report.json
```

---

## Sample Output

```
==================================================
  Automated Reconnaissance & Vulnerability Scanner
  Only scan systems you own or have permission to scan
==================================================

[?] Enter target domain or IP: scanme.nmap.org
[*] Target resolved: scanme.nmap.org → 45.33.32.156
[*] Pinging 45.33.32.156...
[*] Host 45.33.32.156 is UP

[*] Scanning ports 1-1024 on 45.33.32.156...
[+] Port 22: OPEN
    └─ Banner: SSH-2.0-OpenSSH_6.6.1p1
[+] Port 80: OPEN
    └─ Banner: HTTP/1.1 200 OK

[*] Scan complete. 2 open port(s) found: [22, 80]

[*] Checking open ports against vulnerability database...
[!] VULNERABILITY: Port 22 — SSH — check for weak passwords and outdated versions
[!] VULNERABILITY: Port 80 — HTTP — check for outdated web server, directory listing

[*] Report saved to scan_report.json
[*] Summary: 2 open ports | 2 vulnerabilities found
```

---

## Sample Report (scan_report.json)

```json
{
    "scan_date": "2024-06-01 10:23:45",
    "target_domain": "scanme.nmap.org",
    "target_ip": "45.33.32.156",
    "open_ports": [22, 80],
    "port_banners": {
        "22": "SSH-2.0-OpenSSH_6.6.1p1",
        "80": "HTTP/1.1 200 OK"
    },
    "vulnerabilities": [
        "Port 22 — SSH — check for weak passwords and outdated versions",
        "Port 80 — HTTP — check for outdated web server, directory listing"
    ]
}
```

---

## Requirements

- Linux (Ubuntu/Debian/Kali recommended)
- Python 3.6+
- No third-party libraries — uses Python standard library only

---

## Installation & Usage

**1. Clone the repository**
```bash
git clone https://github.com/YOUR_USERNAME/recon-scanner.git
cd recon-scanner
```

**2. No dependencies to install — standard library only**

**3. Run the scanner**
```bash
python3 recon_scanner.py
```

**4. Enter your target when prompted**
```
[?] Enter target domain or IP: scanme.nmap.org
```

**5. Find your report** in the same folder: `scan_report.json`

---

## Legal Targets for Testing

- **Your own machine:** `127.0.0.1` or `localhost`
- **Your own VM:** any IP you assigned to a virtual machine
- **Nmap's official scan target:** `scanme.nmap.org` (explicitly authorized for scanning)

---

## Configuration

Edit the top of `recon_scanner.py`:

```python
TIMEOUT     = 1          # seconds per port — increase for slow networks
PORT_RANGE  = (1, 1024)  # change to (1, 65535) for full scan (slower)
REPORT_FILE = "scan_report.json"  # output file path
```

---

## How It Works (Technical)

| Component | Implementation |
|---|---|
| DNS resolution | `socket.gethostbyname()` — converts domain to IP |
| Host discovery | `subprocess` ping with `-c 1 -W 2` flags |
| Port scanning | `socket.connect_ex()` — returns 0 if port is open |
| Timeout handling | `socket.settimeout(TIMEOUT)` — prevents hanging on filtered ports |
| Banner grabbing | `sock.recv(1024)` after sending HTTP HEAD request |
| Vuln matching | Dict lookup: `if port in VULNERABILITY_DB` |
| Report output | `json.dump()` with indent=4 for readable output |

---

## Part of a Cybersecurity Project Series

This tool represents Phase 1 (Reconnaissance) of the penetration testing workflow. It pairs with my other projects:

- [Automated IPS Engine](https://github.com/Shafay02/network-defender) — detects and blocks brute-force attacks
- [Network Packet Analyzer](https://github.com/Shafay02/packet-analyzer) — captures and analyzes live traffic

Together they cover the full attack/defense cycle: reconnaissance, traffic analysis, and automated defense.

---

## Known Limitations

- TCP connect scan only — SYN scan requires root and raw sockets
- Vulnerability database is hardcoded — not automatically updated
- Single-threaded — scanning all 1024 ports takes ~17 minutes at 1s timeout (reduce `PORT_RANGE` or `TIMEOUT` for faster results)

---

## License

MIT License — free to use, modify, and distribute.