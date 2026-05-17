# MITRE ATT&CK Mappings

This document maps each detection rule in the SOC SIEM Toolkit to the MITRE ATT&CK framework.

## Detection Rules

| Rule ID | Detection Name | Tactic | Technique | Sub-technique | Reference |
|---------|---------------|--------|-----------|---------------|-----------|
| R001 | Brute Force — Multiple Failed Logins | Credential Access | T1110 — Brute Force | — | [Link](https://attack.mitre.org/techniques/T1110/) |
| R002 | Account Lockout | Credential Access | T1110 — Brute Force | T1110.001 Password Guessing | [Link](https://attack.mitre.org/techniques/T1110/001/) |
| R003 | Privilege Escalation — Admin Granted | Privilege Escalation | T1078 — Valid Accounts | T1078.002 Domain Accounts | [Link](https://attack.mitre.org/techniques/T1078/002/) |
| R004 | New User Account Created | Persistence | T1136 — Create Account | T1136.001 Local Account | [Link](https://attack.mitre.org/techniques/T1136/001/) |
| R005 | User Account Deleted | Impact | T1531 — Account Access Removal | — | [Link](https://attack.mitre.org/techniques/T1531/) |
| R006 | Security Log Cleared | Defense Evasion | T1070 — Indicator Removal | T1070.001 Clear Windows Event Logs | [Link](https://attack.mitre.org/techniques/T1070/001/) |
| R007 | Audit Policy Changed | Defense Evasion | T1562 — Impair Defenses | T1562.002 Disable Windows Event Logging | [Link](https://attack.mitre.org/techniques/T1562/002/) |
| R008 | RDP Login | Lateral Movement | T1021 — Remote Services | T1021.001 Remote Desktop Protocol | [Link](https://attack.mitre.org/techniques/T1021/001/) |
| R009 | New Service Installed | Persistence | T1543 — Create or Modify System Process | T1543.003 Windows Service | [Link](https://attack.mitre.org/techniques/T1543/003/) |
| R010 | Suspicious Process Created | Execution | T1059 — Command and Scripting Interpreter | — | [Link](https://attack.mitre.org/techniques/T1059/) |

## Syslog / Linux Detections

| Detection Name | Tactic | Technique | Reference |
|---------------|--------|-----------|-----------|
| SSH Brute Force | Credential Access | T1110 | [Link](https://attack.mitre.org/techniques/T1110/) |
| Sudo Command Executed | Privilege Escalation | T1548.003 | [Link](https://attack.mitre.org/techniques/T1548/003/) |
| Firewall Block Event | Command and Control | T1071 | [Link](https://attack.mitre.org/techniques/T1071/) |
| Scheduled Task (Cron) | Persistence | T1053.003 | [Link](https://attack.mitre.org/techniques/T1053/003/) |
| User/Group Modification | Persistence | T1136 | [Link](https://attack.mitre.org/techniques/T1136/) |
| Malware Keyword Detected | Execution | T1204 | [Link](https://attack.mitre.org/techniques/T1204/) |
| System OOM / Stability | Impact | T1499 — Endpoint Denial of Service | [Link](https://attack.mitre.org/techniques/T1499/) |

## Web Log Detections

| Detection Name | Tactic | Technique | Reference |
|---------------|--------|-----------|-----------|
| SQL Injection Attempts | Initial Access | T1190 — Exploit Public-Facing Application | [Link](https://attack.mitre.org/techniques/T1190/) |
| XSS Attempt Patterns | Execution | T1059.007 — JavaScript | [Link](https://attack.mitre.org/techniques/T1059/007/) |
| Directory Traversal | Discovery | T1083 — File and Directory Discovery | [Link](https://attack.mitre.org/techniques/T1083/) |
| High Error Rate (Scanning) | Reconnaissance | T1595 — Active Scanning | [Link](https://attack.mitre.org/techniques/T1595/) |

---

## MITRE ATT&CK Tactics Overview

| Tactic | ID | Description |
|--------|----|-------------|
| Reconnaissance | TA0043 | Gathering information about the target |
| Initial Access | TA0001 | Gaining entry to the network |
| Execution | TA0002 | Running malicious code |
| Persistence | TA0003 | Maintaining foothold |
| Privilege Escalation | TA0004 | Gaining higher-level permissions |
| Defense Evasion | TA0005 | Avoiding detection |
| Credential Access | TA0006 | Stealing credentials |
| Discovery | TA0007 | Figuring out the environment |
| Lateral Movement | TA0008 | Moving through the network |
| Collection | TA0009 | Gathering data of interest |
| Command and Control | TA0011 | Communicating with compromised systems |
| Exfiltration | TA0010 | Stealing data |
| Impact | TA0040 | Disrupting operations |
