# Port Scanner

A Python TCP port scanner for network security auditing.
Scans a target device for open ports, identifies the service on each port,
and flags high-risk findings with a security advisory.

Built to audit open services on clinical devices at **Axim Government Hospital**,
where unmonitored open ports on EHR terminals and lab systems represent
potential attack vectors in a resource-constrained network environment.

---

## What it does

- Scans common ports or any custom range you specify
- Identifies the service typically associated with each open port
- Flags high-risk ports (Telnet, RDP, VNC, SMB) with specific advisories
- Uses multithreading for fast scanning
- Saves results to a CSV report for audit records

## Sample output

```
=================================================================
  Port Scan Report
  Target   : 192.168.1.22
  IP       : 192.168.1.22
  Hostname : ehr-terminal-warda.local
  Scanned  : 2026-03-18 07:02:14
=================================================================
  Port     Service                             Risk
  ------------------------------------------------------------
  22       SSH
  80       HTTP
  3389     RDP (Remote Desktop)                  HIGH RISK
  445      SMB / Windows File Sharing            HIGH RISK
=================================================================
  Open ports: 4 found

  [SECURITY ADVISORY]
  The following open ports may represent security risks
  on a clinical network and should be reviewed:

    Port 3389 (RDP (Remote Desktop))
      Remote Desktop Protocol. If not in use, disable it.
      If required, restrict to specific admin IPs only.

    Port 445 (SMB / Windows File Sharing)
      Windows file sharing ports. Should not be exposed
      on clinical devices unless explicitly required.
```

---

## Installation

No external packages required. Uses Python standard library only.

```bash
git clone https://github.com/your-username/port-scanner.git
cd port-scanner
```

Python 3.6+ required. Works on Windows, macOS, and Linux.

> **Note:** Only scan devices you own or have explicit permission to scan.
> Scanning without permission may be illegal in your jurisdiction.

---

## Usage

**Scan common ports on a device:**
```bash
python scanner.py 192.168.1.10
```

**Scan ports 1–1024:**
```bash
python scanner.py 192.168.1.10 --ports 1-1024
```

**Scan specific ports:**
```bash
python scanner.py 192.168.1.10 --ports 22,80,443,3389
```

**Full scan and save to CSV:**
```bash
python scanner.py 192.168.1.10 --ports 1-65535 --output audit_report.csv
```

### All options

| Flag | Default | Description |
|------|---------|-------------|
| `target` | required | IP address or hostname to scan |
| `--ports` | `common` | Port range: `common`, `1-1024`, `22,80,443` |
| `--timeout` | `1.0` | Seconds to wait per port connection |
| `--threads` | `50` | Concurrent threads for faster scanning |
| `--output` | none | Save results to CSV file |

---

## CSV report format

```
scan_time,target,ip,hostname,port,service,risk_level
2026-03-18 07:02:14,192.168.1.22,192.168.1.22,ehr-terminal,22,SSH,normal
2026-03-18 07:02:14,192.168.1.22,192.168.1.22,ehr-terminal,3389,RDP,HIGH
```

---

## Project context

This is **Project 2** in a portfolio of network security tools built as
part of preparation for a PhD in network engineering, focused on
AI-driven network security for healthcare infrastructure in
resource-constrained environments.

**Portfolio:**
- Project 1: [Network Device Monitor](../network-device-monitor)
- Project 2: Port Scanner ← you are here
- Project 3: [Log File Analyser](../log-analyser) *(coming soon)*

---

## Author

**Rhema** — IT Manager, Axim Government Hospital | PhD applicant
Ghana's Western Region | University of Wyoming
[github.com/your-username](https://github.com/your-username)
