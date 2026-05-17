# 📝 Project Writeup — Why I Built This

## Who I Am

I'm an aspiring SOC analyst with a CompTIA Security+ certification and hands-on experience building and breaking things inside VirtualBox and VMware environments. I've spent time spinning up virtual machines, simulating attacks, and watching how systems behave under pressure — and that's exactly what pushed me to build this toolkit.

---

## Why I Built This

When I started studying for Security+, I kept running into the same frustration: most learning material tells you *what* a SIEM does, but nothing actually shows you *how* to build the detection logic behind it.

I wanted to change that for myself.

So I built this toolkit from scratch — not to replace enterprise tools like Splunk or Microsoft Sentinel, but to deeply understand what they're doing under the hood. Writing the detection rules myself, mapping each one to MITRE ATT&CK, and building the IR playbooks step by step made everything click in a way that reading never did.

---

## What I Learned Building This

**Windows Event IDs are a goldmine — if you know where to look.**
Before this project, I knew Event ID 4625 meant a failed login. After building the analyzer, I understood *why* 47 failed logins in 5 minutes from the same IP is a brute force, and *why* Event ID 1102 (Security Log Cleared) is almost always malicious. That context changes everything.

**MITRE ATT&CK is not just a framework — it's a language.**
Mapping every detection rule to a MITRE technique forced me to think like an attacker first, then build the detection second. That shift in mindset — from defender to adversary and back — is something I want to carry into every SOC role I work in.

**Logs tell a story if you ask the right questions.**
Looking at raw syslog lines, it's noise. But when you grep for `Failed password` + same IP + timestamps within seconds of each other, a story emerges. Someone is trying to get in. Building that logic manually made me a better log analyst than any dashboard ever could.

---

## My Take on the Future of Cybersecurity

I genuinely believe that in the coming years, AI will become the backbone of in-depth cybersecurity defense. The volume of logs, alerts, and threats that modern SOC teams face is already beyond what humans can triage manually at scale.

But here's what I also believe: **AI is only as good as the analyst who understands what it's looking for.**

Tools like this — hand-written detection rules, manual IOC checks, guided IR playbooks — are how I'm building that foundation. So that when AI handles the noise, I can handle what matters.

---

## How I Tested This

- Built and ran the Bash analyzer against a custom syslog I generated inside an **Ubuntu VM on VirtualBox**
- Simulated failed SSH logins to validate the brute force detection rule
- Ran the IOC checker against known-bad IPs from public threat intel feeds
- Walked through all three IR playbooks end-to-end to validate the incident report output

---

## What's Next

- Add continuous monitoring mode (real-time log tailing)
- Integrate with a free threat intel API (AlienVault OTX)
- Build a home lab writeup showing this toolkit catching a simulated attack
- Study toward **CompTIA CySA+** to deepen my detection engineering skills

---

## Connect With Me

If you're a fellow SOC analyst, a hiring manager, or just someone who shares this obsession with blue team work — I'd love to connect.

> *"The best SIEM is the one you understand completely."*

