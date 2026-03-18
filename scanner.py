"""
Port Scanner
============
Scans a target IP address or hostname for open TCP ports.
Identifies the service typically associated with each open port.
Outputs results to the terminal and optionally saves to a CSV report.

Built to audit open services on the Axim Government Hospital network,
where unmonitored open ports represent potential security vulnerabilities
in clinical infrastructure.

Author: Rhema
Usage:  python scanner.py 192.168.1.10
        python scanner.py 192.168.1.10 --ports 1-1024 --output report.csv
        python scanner.py 192.168.1.10 --ports common
"""

import socket
import csv
import argparse
import os
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed


# ── Common ports and their typical services ──────────────────────────────────
COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80,
    110, 119, 123, 135, 137, 138, 139, 143, 161, 162,
    194, 443, 445, 465, 514, 515, 587, 631, 993, 995,
    1080, 1194, 1433, 1434, 1521, 1723, 2049, 2082, 2083,
    3306, 3389, 5900, 5985, 6379, 8080, 8443, 8888,
    9090, 9200, 27017
]

PORT_SERVICES = {
    20:    "FTP (data)",
    21:    "FTP (control)",
    22:    "SSH",
    23:    "Telnet",
    25:    "SMTP",
    53:    "DNS",
    67:    "DHCP (server)",
    68:    "DHCP (client)",
    69:    "TFTP",
    80:    "HTTP",
    110:   "POP3",
    123:   "NTP",
    135:   "MS RPC",
    137:   "NetBIOS Name",
    138:   "NetBIOS Datagram",
    139:   "NetBIOS Session",
    143:   "IMAP",
    161:   "SNMP",
    162:   "SNMP Trap",
    443:   "HTTPS",
    445:   "SMB / Windows File Sharing",
    465:   "SMTPS",
    514:   "Syslog",
    587:   "SMTP (submission)",
    631:   "IPP (printing)",
    993:   "IMAPS",
    995:   "POP3S",
    1433:  "Microsoft SQL Server",
    1521:  "Oracle DB",
    3306:  "MySQL / MariaDB",
    3389:  "RDP (Remote Desktop)",
    5900:  "VNC",
    5985:  "WinRM (HTTP)",
    6379:  "Redis",
    8080:  "HTTP (alternate)",
    8443:  "HTTPS (alternate)",
    9200:  "Elasticsearch",
    27017: "MongoDB",
}

# Ports that are high-risk if found open on a clinical network
HIGH_RISK_PORTS = {23, 135, 137, 138, 139, 445, 3389, 5900, 23}


def resolve_target(target):
    """Resolve hostname to IP. Returns (ip, hostname) or raises."""
    try:
        ip = socket.gethostbyname(target)
        hostname = socket.getfqdn(target)
        return ip, hostname
    except socket.gaierror:
        raise ValueError(f"Cannot resolve host: {target}")


def scan_port(ip, port, timeout=1.0):
    """
    Attempt a TCP connection to ip:port.
    Returns (port, is_open) — no exceptions raised.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            return port, result == 0
    except Exception:
        return port, False


def parse_port_range(port_arg):
    """
    Parse the --ports argument into a list of integers.
    Accepts:
      'common'   → predefined list of common ports
      '80'       → single port
      '1-1024'   → range
      '22,80,443' → comma-separated list
    """
    if port_arg == "common":
        return sorted(COMMON_PORTS)

    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def run_scan(ip, ports, timeout=1.0, threads=50):
    """
    Scan all ports concurrently using a thread pool.
    Returns a list of open port numbers, sorted.
    """
    open_ports = []
    total = len(ports)
    done = 0

    print(f"\n  Scanning {total} port(s) on {ip} ...\n")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, ip, p, timeout): p for p in ports}
        for future in as_completed(futures):
            port, is_open = future.result()
            if is_open:
                open_ports.append(port)
            done += 1
            # Progress indicator every 100 ports
            if done % 100 == 0 or done == total:
                bar_filled = int((done / total) * 30)
                bar = "#" * bar_filled + "-" * (30 - bar_filled)
                print(f"\r  [{bar}] {done}/{total}", end="", flush=True)

    print()  # newline after progress bar
    return sorted(open_ports)


def print_results(target, ip, hostname, open_ports, scan_time):
    """Print a formatted scan report to the terminal."""
    print("\n" + "=" * 65)
    print(f"  Port Scan Report")
    print(f"  Target   : {target}")
    print(f"  IP       : {ip}")
    print(f"  Hostname : {hostname}")
    print(f"  Scanned  : {scan_time}")
    print("=" * 65)

    if not open_ports:
        print("  No open ports found.")
    else:
        print(f"  {'Port':<8} {'Service':<35} {'Risk'}")
        print("  " + "-" * 60)
        for port in open_ports:
            service = PORT_SERVICES.get(port, "Unknown service")
            risk = "  HIGH RISK" if port in HIGH_RISK_PORTS else ""
            print(f"  {port:<8} {service:<35}{risk}")

    print("=" * 65)
    print(f"  Open ports: {len(open_ports)} found\n")

    # Security advisory for high-risk findings
    flagged = [p for p in open_ports if p in HIGH_RISK_PORTS]
    if flagged:
        print("  [SECURITY ADVISORY]")
        print("  The following open ports may represent security risks")
        print("  on a clinical network and should be reviewed:\n")
        for p in flagged:
            service = PORT_SERVICES.get(p, "Unknown")
            print(f"    Port {p} ({service})")
            if p == 23:
                print("      Telnet transmits data in plaintext including passwords.")
                print("      Replace with SSH (port 22).")
            elif p in {135, 137, 138, 139, 445}:
                print("      Windows file sharing ports. Should not be exposed")
                print("      on clinical devices unless explicitly required.")
            elif p == 3389:
                print("      Remote Desktop Protocol. If not in use, disable it.")
                print("      If required, restrict to specific admin IPs only.")
            elif p == 5900:
                print("      VNC remote access. Ensure strong password is set.")
        print()


def write_csv(target, ip, hostname, open_ports, scan_time, output_file):
    """Save scan results to a CSV file."""
    file_exists = os.path.exists(output_file)
    fieldnames = ["scan_time", "target", "ip", "hostname",
                  "port", "service", "risk_level"]

    with open(output_file, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()

        if not open_ports:
            writer.writerow({
                "scan_time": scan_time, "target": target,
                "ip": ip, "hostname": hostname,
                "port": "none", "service": "no open ports found",
                "risk_level": "n/a"
            })
        else:
            for port in open_ports:
                writer.writerow({
                    "scan_time": scan_time,
                    "target": target,
                    "ip": ip,
                    "hostname": hostname,
                    "port": port,
                    "service": PORT_SERVICES.get(port, "Unknown"),
                    "risk_level": "HIGH" if port in HIGH_RISK_PORTS else "normal"
                })

    print(f"  Report saved to: {output_file}\n")


def main():
    parser = argparse.ArgumentParser(
        description="TCP port scanner for network security auditing."
    )
    parser.add_argument(
        "target",
        help="IP address or hostname to scan (e.g. 192.168.1.10)"
    )
    parser.add_argument(
        "--ports",
        default="common",
        help=(
            "Ports to scan. Options:\n"
            "  'common'     → scan well-known ports (default)\n"
            "  '1-1024'     → scan a range\n"
            "  '22,80,443'  → scan specific ports\n"
            "  '1-65535'    → full scan (slow)"
        )
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds per port (default: 1.0)"
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=50,
        help="Number of concurrent threads (default: 50)"
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Save results to a CSV file (e.g. report.csv)"
    )
    args = parser.parse_args()

    print(f"\n  Port Scanner — Axim Hospital Network Security Tool")
    print(f"  Target : {args.target}")
    print(f"  Ports  : {args.ports}")

    # Resolve target
    try:
        ip, hostname = resolve_target(args.target)
    except ValueError as e:
        print(f"\n  [ERROR] {e}")
        return

    if ip != args.target:
        print(f"  Resolved to: {ip} ({hostname})")

    # Parse ports
    try:
        ports = parse_port_range(args.ports)
    except ValueError:
        print("\n  [ERROR] Invalid port specification.")
        print("  Examples: 'common', '1-1024', '22,80,443'")
        return

    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Run scan
    open_ports = run_scan(ip, ports, timeout=args.timeout, threads=args.threads)

    # Output
    print_results(args.target, ip, hostname, open_ports, scan_time)

    if args.output:
        write_csv(args.target, ip, hostname, open_ports, scan_time, args.output)


if __name__ == "__main__":
    main()
