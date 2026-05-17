# 🛡️ SOC SIEM Analyst Toolkit

**A hands-on SOC Level 1 toolkit for log analysis, threat detection, and incident response — built with PowerShell and Bash.**

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Level](https://img.shields.io/badge/SOC%20Level-1%20%28Entry%29-green.svg)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue?logo=powershell)
![Bash](https://img.shields.io/badge/Bash-4.0%2B-brightgreen?logo=gnu-bash)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-red.svg)

---

## 📋 Overview

This project gives entry-level SOC analysts practical, runnable tools to:

- **Parse and analyze** Windows Event Logs, syslog, and web access logs
- **Detect threats** using 10+ built-in detection rules mapped to MITRE ATT&CK
- **Check IOCs** (IPs, domains, file hashes) against local and public threat intel
- **Run guided IR playbooks** for common incidents (brute force, malware, unauthorized access)
- **Generate HTML dashboards** and CSV reports for shift handoff and documentation

> ⚠️ **For authorized use only.** Always obtain proper authorization before running on any system.

---

## 🗂️ Project Structure

```
soc-siem-toolkit/
├── scripts/
│   ├── Invoke-SIEMAnalyzer.ps1   # Windows PowerShell SIEM analyzer
│   ├── siem_analyzer.sh          # Linux/macOS Bash SIEM analyzer
│   ├── ioc_checker.sh            # IOC reputation checker
│   └── ir_playbook.sh            # Interactive IR playbook runner
├── logs/
│   └── samples/
│       └── sample_syslog.log     # Realistic sample log for testing
├── config/
│   └── known_bad_iocs.txt        # Local IOC blocklist (editable)
├── reports/                      # Auto-generated reports go here
└── docs/
    └── MITRE_MAPPINGS.md         # Detection rule → ATT&CK mappings
```

---

## 🚀 Quick Start

### Prerequisites

| Tool | Minimum Version | Purpose |
|------|----------------|---------|
| PowerShell | 5.1+ (or PowerShell 7+) | Windows log analysis |
| Bash | 4.0+ | Linux/macOS log analysis |
| curl | any | IOC lookups |
| dig (bind-utils) | any | DNS-based IOC checks |

---

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/soc-siem-toolkit.git
cd soc-siem-toolkit
```

### 2. Make scripts executable (Linux/macOS)

```bash
chmod +x scripts/*.sh
```

---

## 🖥️ Usage

### PowerShell SIEM Analyzer (Windows)

```powershell
# Run with demo data (no admin rights needed)
.\scripts\Invoke-SIEMAnalyzer.ps1

# Analyze Windows Event Logs (last 24 hours, requires admin)
.\scripts\Invoke-SIEMAnalyzer.ps1 -LogSource WindowsEvent -HoursBack 24 -GenerateHTML

# Analyze a syslog file
.\scripts\Invoke-SIEMAnalyzer.ps1 -LogSource Syslog -LogPath "C:\logs\syslog.log"

# Show only HIGH and CRITICAL alerts
.\scripts\Invoke-SIEMAnalyzer.ps1 -AlertOnly

# Specify custom output directory
.\scripts\Invoke-SIEMAnalyzer.ps1 -OutputDir "C:\SOC\Reports"
```

**Parameters:**

| Parameter | Default | Description |
|-----------|---------|-------------|
| `-LogSource` | `All` | `WindowsEvent`, `Syslog`, `CSV`, `All` |
| `-LogPath` | `""` | Path to a custom log file |
| `-OutputDir` | `../reports` | Where reports are saved |
| `-HoursBack` | `24` | How far back to scan events |
| `-GenerateHTML` | `$false` | Generate HTML dashboard |
| `-AlertOnly` | `$false` | Show only HIGH/CRITICAL alerts |

---

### Bash SIEM Analyzer (Linux/macOS)

```bash
# Run demo mode (no real logs required)
./scripts/siem_analyzer.sh --demo

# Analyze all standard log locations
./scripts/siem_analyzer.sh --source all

# Analyze auth log only
./scripts/siem_analyzer.sh --source auth --auth /var/log/auth.log

# Analyze Nginx web logs
./scripts/siem_analyzer.sh --source web --weblog /var/log/nginx/access.log

# Show high-priority alerts only
./scripts/siem_analyzer.sh --source all --alert-only

# Use sample log included in repo
./scripts/siem_analyzer.sh --source syslog --syslog logs/samples/sample_syslog.log
```

---

### IOC Checker

```bash
# Check an IP address
./scripts/ioc_checker.sh --ip 185.220.101.1

# Check a domain
./scripts/ioc_checker.sh --domain evil-domain.ru

# Check a file hash (MD5/SHA1/SHA256)
./scripts/ioc_checker.sh --hash 44d88612fea8a8f36de82e1278abb02f

# Scan a log file for known IOCs
./scripts/ioc_checker.sh --file /var/log/auth.log

# Run demo checks
./scripts/ioc_checker.sh --demo
```

**Optional API keys (set as environment variables):**

```bash
export ABUSEIPDB_KEY="your_key_here"   # https://www.abuseipdb.com/
export VT_API_KEY="your_key_here"      # https://www.virustotal.com/
```

---

### Incident Response Playbooks

```bash
./scripts/ir_playbook.sh
```

Interactive menu — select your playbook:

| # | Playbook | MITRE TTPs |
|---|----------|-----------|
| 1 | Brute Force / Account Lockout | T1110, T1110.001 |
| 2 | Malware / Suspicious Process | T1204, T1059 |
| 3 | Unauthorized Access | T1078, T1021 |

Each playbook:
- Guides you step-by-step through containment and investigation
- Generates a timestamped Markdown incident report (in `reports/`)
- References exact CLI commands for each action

---

## 🔍 Detection Rules

All rules are mapped to the [MITRE ATT&CK Framework](https://attack.mitre.org/).

| Rule ID | Name | Event ID | Severity | MITRE |
|---------|------|----------|----------|-------|
| R001 | Brute Force — Multiple Failed Logins | 4625 | HIGH | T1110 |
| R002 | Account Lockout | 4740 | MEDIUM | T1110.001 |
| R003 | Privilege Escalation — Admin Granted | 4672 | HIGH | T1078.002 |
| R004 | New User Account Created | 4720 | MEDIUM | T1136.001 |
| R005 | User Account Deleted | 4726 | MEDIUM | T1531 |
| R006 | Security Log Cleared | 1102 | **CRITICAL** | T1070.001 |
| R007 | Audit Policy Changed | 4719 | HIGH | T1562.002 |
| R008 | RDP Login | 4624 | MEDIUM | T1021.001 |
| R009 | New Service Installed | 7045 | HIGH | T1543.003 |
| R010 | Suspicious Process Created | 4688 | MEDIUM | T1059 |

---

## 📊 Sample Output

```
  ╔══════════════════════════════════════════════════════════╗
  ║        SOC SIEM LOG ANALYZER  v1.0.0                     ║
  ╚══════════════════════════════════════════════════════════╝

  ┌─ Syslog Analysis ──────────────────────────────────────
  [2025-05-14 08:01:35] [HIGH]     SSH Brute Force: 7 failed login attempts | MITRE: T1110
  [2025-05-14 08:05:00] [MEDIUM]   Sudo Command Executed: 2 occurrence(s) | MITRE: T1548.003
  [2025-05-14 08:12:00] [MEDIUM]   User/Group Modification: 3 occurrence(s) | MITRE: T1136
  [2025-05-14 11:00:00] [CRITICAL] Malware Keyword Detected: 1 hit | MITRE: T1204

  ┌─ Alert Summary ─────────────────────────────────────────
  CRITICAL   ████  (1)
  HIGH       ████  (1)
  MEDIUM     ██████  (3)
  LOW        ██  (1)

  Total Alerts  : 6
  Critical+High : 2 — ⚠ Immediate investigation required
```

---

## 🛠️ Customization

### Add custom IOCs
Edit `config/known_bad_iocs.txt` — one IP, domain, or hash per line.

### Add detection rules (PowerShell)
Edit the `$script:ThreatRules` array in `Invoke-SIEMAnalyzer.ps1`:

```powershell
@{ ID="R011"; Name="My Custom Rule"; EventID=1234; Threshold=1; Window=300; Severity="HIGH"; MITRE="T1XXX" }
```

### Add detection patterns (Bash)
Edit the `$patterns` array in `siem_analyzer.sh`:

```bash
@{ Pattern = "your_regex_pattern"; Severity = "HIGH"; Name = "Custom Alert"; MITRE = "T1XXX" }
```

---

## 📚 Learning Resources

| Resource | URL |
|----------|-----|
| MITRE ATT&CK Framework | https://attack.mitre.org |
| Windows Security Event IDs | https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/ |
| SANS SOC Cheat Sheets | https://www.sans.org/blog/the-ultimate-list-of-sans-cheat-sheets/ |
| AbuseIPDB | https://www.abuseipdb.com |
| VirusTotal | https://www.virustotal.com |
| Splunk Free Training | https://www.splunk.com/en_us/training.html |

---

## 🤝 Contributing

Pull requests welcome! Please:
1. Fork the repo
2. Create a feature branch (`git checkout -b feature/new-playbook`)
3. Add/update tests or sample data where applicable
4. Submit a PR with a clear description

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## ⚠️ Disclaimer

This toolkit is intended for **authorized security monitoring** on systems you own or have explicit permission to test. Unauthorized use against systems without permission is illegal and unethical. The authors assume no liability for misuse.
