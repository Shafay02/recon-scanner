#!/usr/bin/env python3
"""
Automated Reconnaissance & Vulnerability Scanner
Takes a target IP or domain, scans for open ports, grabs service banners,
checks for known vulnerabilities, and generates a report.

WARNING: Only run this against systems you own or have explicit permission to scan.
Unauthorized scanning is illegal in most countries.
"""

# 1. What does this program DO in one sentence?
''' Ans 1: Takes an IP or domain, checks if it's alive, scans open ports, 
grabs service banners, checks for known vulnerabilities, 
and generates a report of findings.'''

# 2. What are the 2-3 responsibilities I can separate?
'''Ans 2: 1) check it the domain exists 2) scan porsts and grab banner
 3) check for known vulnarabilities, 4) generate a report'''

# 3. What data/state do I need to track?
'''
open_ports          = []              # list of open port numbers
port_banners        = {}              # dict: port → what software is running
vulnerabilities     = []              # list of findings
target_ip           = ""             # resolved IP of the target
target_domain       = ""             # original domain entered
report              = {}             # everything combined for output
'''

# 4. What does the main loop look like in plain English?
'''
Get target from user
        ↓
Phase 1: Recon     → DNS, ping
        ↓
Phase 2: Scan      → ports, banners
        ↓
Phase 3: Analyze   → match to vulnerability list
        ↓
Phase 4: Report    → save to file, print summary
        ↓
Exit
'''
# 5. What are 3 things that could go wrong?
'''
Needs sudo                    → run with sudo
Firewall blocks scanning      → set a TIMEOUT so it doesn't wait forever
Vulnerability database stale  → hardcode a basic one in the CONFIGURATION section
Target doesn't exist          → wrap in try/except and print error message
Port scan times out           → wrap in try/except and print error messagewrap in try/except and print error message
'''

# --- IMPORTS ---
import socket       # TCP connections, DNS resolution, banner grabbing
import sys          # exit the program cleanly on errors
import subprocess   # ping the target
import json         # save the report as a .json file
import datetime     # timestamp the report
# ---

# --- CONFIGURATION ---
TIMEOUT     = 1                   # seconds to wait per port before moving on
PORT_RANGE  = (1, 1024)           # scan ports 1 through 1024
REPORT_FILE = "scan_report.json"  # saved in the same folder as the script
# ---

# --- KNOWN VULNERABILITIES DATABASE ---
VULNERABILITY_DB = {
    21:   "FTP — check for anonymous login and cleartext credentials",
    22:   "SSH — check for weak passwords and outdated versions",
    23:   "Telnet — unencrypted protocol, highly insecure",
    25:   "SMTP — check for open relay vulnerability",
    53:   "DNS — check for zone transfer vulnerability",
    80:   "HTTP — check for outdated web server, directory listing",
    110:  "POP3 — cleartext email protocol",
    135:  "RPC — commonly exploited on Windows systems",
    139:  "NetBIOS — check for SMB vulnerabilities",
    143:  "IMAP — cleartext email protocol",
    443:  "HTTPS — check for outdated TLS versions and weak ciphers",
    445:  "SMB — check for EternalBlue (MS17-010) and ransomware vectors",
    3306: "MySQL — check for exposed database with default credentials",
    3389: "RDP — check for BlueKeep vulnerability and brute-force exposure",
    8080: "HTTP-Alt — check for exposed admin panels or dev servers",
}
# ---

# --- DATA TRACKING ---
open_ports      = []
port_banners    = {}
vulnerabilities = []
target_ip       = ""
target_domain   = ""
report          = {}
# ---


def resolve_target(target_domain):
    """Converts a domain name to an IP address using DNS resolution."""
    try:
        ip_address = socket.gethostbyname(target_domain)
        print(f"[*] Target resolved: {target_domain} → {ip_address}")
        return ip_address
    except:
        print("[!] Error: could not resolve target. Check the domain and try again.")
        sys.exit()


def ping_target(target_ip):
    """Pings the target once to check if it's alive. Returns True/False."""
    command = ['ping', '-c', '1', '-W', '2', target_ip]
    result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return result.returncode == 0


def scan_ports(target_ip):
    """Scans every port in PORT_RANGE, records open ones, and grabs service banners."""
    print(f"\n[*] Scanning ports {PORT_RANGE[0]}-{PORT_RANGE[1]} on {target_ip}...")

    for port in range(PORT_RANGE[0], PORT_RANGE[1] + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            result = sock.connect_ex((target_ip, port))

            if result == 0:
                open_ports.append(port)
                print(f"[+] Port {port}: OPEN")

                try:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                    port_banners[port] = banner
                    print(f"    └─ Banner: {banner[:80]}")
                except:
                    port_banners[port] = "No banner"

    print(f"\n[*] Scan complete. {len(open_ports)} open port(s) found: {open_ports}")


def analyze_vulnerabilities():
    """Matches open ports against the hardcoded vulnerability database."""
    print("\n[*] Checking open ports against vulnerability database...")
    for port in open_ports:
        if port in VULNERABILITY_DB:
            finding = f"Port {port} — {VULNERABILITY_DB[port]}"
            vulnerabilities.append(finding)
            print(f"[!] VULNERABILITY: {finding}")

    if not vulnerabilities:
        print("[*] No known vulnerabilities found for open ports.")


def generate_report():
    """Saves all findings to a JSON report file."""
    global report
    report = {
        "scan_date":       datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_domain":   target_domain,
        "target_ip":       target_ip,
        "open_ports":      open_ports,
        "port_banners":    port_banners,
        "vulnerabilities": vulnerabilities,
    }

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"\n[*] Report saved to {REPORT_FILE}")
    print(f"[*] Summary: {len(open_ports)} open ports | {len(vulnerabilities)} vulnerabilities found")


if __name__ == "__main__":
    print("=" * 50)
    print("  Automated Reconnaissance & Vulnerability Scanner")
    print("  Only scan systems you own or have permission to scan")
    print("=" * 50 + "\n")

    try:
        target_domain = input("[?] Enter target domain or IP: ").strip()

        # Phase 1: Recon
        target_ip = resolve_target(target_domain)

        print(f"[*] Pinging {target_ip}...")
        is_alive = ping_target(target_ip)
        if is_alive:
            print(f"[*] Host {target_ip} is UP")
        else:
            print(f"[!] Host {target_ip} appears DOWN (may be blocking pings)")
            choice = input("[?] Continue scan anyway? (y/n): ").strip().lower()
            if choice != "y":
                print("[*] Scan aborted.")
                sys.exit()

        # Phase 2: Port scan
        scan_ports(target_ip)

        # Phase 3: Vulnerability analysis
        analyze_vulnerabilities()

        # Phase 4: Report
        generate_report()

    except KeyboardInterrupt:
        print("\n[*] Scan interrupted by user.")
        sys.exit()