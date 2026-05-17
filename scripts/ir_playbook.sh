#!/usr/bin/env bash
# ==============================================================================
# ir_playbook.sh
# SOC Level 1 — Incident Response Playbook Runner
# Interactive guided playbooks for common security incidents
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'; GRN='\033[0;32m'; YEL='\033[1;33m'; BLU='\033[0;34m'
CYN='\033[0;36m'; MAG='\033[0;35m'; WHT='\033[1;37m'; DIM='\033[2m'; NC='\033[0m'
BOLD='\033[1m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_DIR="${SCRIPT_DIR}/../reports"
mkdir -p "$REPORT_DIR"

INCIDENT_ID="INC-$(date +%Y%m%d-%H%M%S)"
TICKET_FILE="${REPORT_DIR}/${INCIDENT_ID}.md"

banner() {
cat << 'EOF'

  ╔══════════════════════════════════════════════════════════╗
  ║        INCIDENT RESPONSE PLAYBOOK RUNNER v1.0.0          ║
  ║        SOC Level 1 — Guided IR Procedures                ║
  ╚══════════════════════════════════════════════════════════╝

EOF
}

section() { echo -e "\n  ${YEL}━━━ $1 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"; }

step()  { echo -e "  ${CYN}[ ]${NC} ${WHT}$1${NC}"; }
done_step() { echo -e "  ${GRN}[✓]${NC} ${DIM}$1${NC}"; }
warn()  { echo -e "  ${YEL}[!]${NC} ${YEL}$1${NC}"; }
crit()  { echo -e "  ${RED}[!!! CRITICAL !!!]${NC} ${RED}$1${NC}"; }
info()  { echo -e "  ${DIM}[i] $1${NC}"; }
ask()   { echo -e "  ${MAG}[?]${NC} ${WHT}$1${NC}"; read -rp "      → " ANSWER; }

log_to_ticket() {
    echo "$1" >> "$TICKET_FILE"
}

init_ticket() {
    cat >> "$TICKET_FILE" << EOF
# Incident Report: $INCIDENT_ID
**Date:** $(date '+%Y-%m-%d %H:%M:%S')
**Analyst:** ${ANALYST_NAME:-SOC Analyst}
**Playbook:** $PLAYBOOK_NAME
**Severity:** $SEVERITY

---

## Timeline

EOF
    echo -e "  ${GRN}Incident ticket created: $TICKET_FILE${NC}"
}

# ── PLAYBOOK 1: Brute Force / Account Lockout ─────────────────────────────────
playbook_brute_force() {
    PLAYBOOK_NAME="Brute Force / Account Lockout"
    section "Playbook: $PLAYBOOK_NAME"
    echo -e "  ${DIM}MITRE ATT&CK: T1110 — Brute Force${NC}"
    echo ""

    ask "Enter the targeted username (or 'unknown'):"
    local user="$ANSWER"

    ask "Enter the source IP address (or 'unknown'):"
    local src_ip="$ANSWER"

    ask "Severity? (1=Low, 2=Medium, 3=High, 4=Critical):"
    SEVERITY="${ANSWER}"
    init_ticket
    log_to_ticket "| Time | Action | Analyst |"
    log_to_ticket "|------|--------|---------|"

    echo ""
    section "Containment Steps"

    step "Identify the scope — check if other accounts were targeted"
    info "Run: grep 'Failed password' /var/log/auth.log | awk '{print \$9}' | sort | uniq -c"
    read -rp "      Press ENTER when done... "
    done_step "Scope identified"
    log_to_ticket "| $(date '+%H:%M:%S') | Scope identification completed | ${ANALYST_NAME:-Analyst} |"

    step "Block source IP at the firewall"
    info "Linux:   sudo ufw deny from $src_ip"
    info "Windows: New-NetFirewallRule -RemoteAddress $src_ip -Direction Inbound -Action Block"
    ask "Was the IP blocked? (y/n):"
    [[ "$ANSWER" == "y" ]] && done_step "IP $src_ip blocked" || warn "IP not blocked — escalate!"
    log_to_ticket "| $(date '+%H:%M:%S') | IP block: $src_ip — ${ANSWER} | ${ANALYST_NAME:-Analyst} |"

    step "Force password reset for affected user: $user"
    info "Active Directory: Set-ADUser $user -ChangePasswordAtLogon \$true"
    info "Linux:            sudo passwd --expire $user"
    read -rp "      Press ENTER when done... "
    done_step "Password reset initiated"
    log_to_ticket "| $(date '+%H:%M:%S') | Password reset: $user | ${ANALYST_NAME:-Analyst} |"

    step "Check for successful logins from attacker IP before block"
    info "Run: grep '$src_ip' /var/log/auth.log | grep 'Accepted'"
    ask "Were any successful logins found? (y/n):"
    if [[ "$ANSWER" == "y" ]]; then
        crit "Successful login detected! Escalate to Tier 2 immediately."
        log_to_ticket "| $(date '+%H:%M:%S') | ⚠ ESCALATED — successful login from $src_ip detected | ${ANALYST_NAME:-Analyst} |"
    else
        done_step "No successful logins from attacker IP"
    fi

    section "Documentation & Closure"
    step "Review 30-day login history for $user"
    step "File ticket in ITSM system referencing $INCIDENT_ID"
    step "Notify user $user of the lockout"
    step "Add $src_ip to permanent threat intel blocklist"

    echo ""
    echo -e "  ${GRN}Playbook complete. Ticket: $TICKET_FILE${NC}"
}

# ── PLAYBOOK 2: Malware / Suspicious Process ──────────────────────────────────
playbook_malware() {
    PLAYBOOK_NAME="Malware / Suspicious Process"
    section "Playbook: $PLAYBOOK_NAME"
    echo -e "  ${DIM}MITRE ATT&CK: T1204 — User Execution / T1059 — Command Interpreter${NC}"
    echo ""

    ask "Enter the affected hostname:"
    local host="$ANSWER"

    ask "Enter the suspicious process name or hash:"
    local proc="$ANSWER"

    ask "Severity? (1=Low, 2=Medium, 3=High, 4=Critical):"
    SEVERITY="$ANSWER"
    init_ticket

    section "Identification"
    step "Capture running processes"
    info "Linux:   ps auxf > /tmp/process_snapshot.txt"
    info "Windows: Get-Process | Export-Csv processes.csv"
    read -rp "      Press ENTER when done... "
    done_step "Process snapshot captured"

    step "Check network connections from suspicious process"
    info "Linux:   ss -tulnp | grep $proc"
    info "Windows: netstat -ano | findstr <PID>"
    read -rp "      Press ENTER when done... "
    done_step "Network connections reviewed"

    section "Containment"

    step "Isolate host from network (if confirmed malicious)"
    warn "This will disrupt services. Confirm with supervisor if production host."
    ask "Isolate host $host? (y/n):"
    if [[ "$ANSWER" == "y" ]]; then
        info "Windows: Disable-NetAdapter -Name '*' (or use EDR isolation)"
        info "Linux:   sudo iptables -I INPUT -j DROP; sudo iptables -I OUTPUT -j DROP"
        log_to_ticket "| $(date '+%H:%M:%S') | Host $host ISOLATED from network | ${ANALYST_NAME:-Analyst} |"
        done_step "Host isolated"
    else
        warn "Host NOT isolated — monitor closely"
    fi

    step "Terminate suspicious process"
    info "Linux:   sudo kill -9 \$(pgrep $proc)"
    info "Windows: Stop-Process -Name '$proc' -Force"
    read -rp "      Press ENTER when done... "
    done_step "Process termination attempted"

    step "Hash the suspicious file for threat intel lookup"
    info "Linux:   sha256sum /path/to/$proc"
    info "Windows: Get-FileHash '$proc' -Algorithm SHA256"
    ask "File hash (or 'skip'):"
    [[ "$ANSWER" != "skip" ]] && info "VirusTotal: https://virustotal.com/gui/file/$ANSWER"
    log_to_ticket "| $(date '+%H:%M:%S') | File hash checked: $ANSWER | ${ANALYST_NAME:-Analyst} |"

    section "Evidence Collection"
    step "Capture memory dump (if possible)"
    info "Linux:   sudo avml /tmp/memory.lime"
    info "Windows: Use WinPmem or Magnet RAM Capture"

    step "Preserve logs before they rotate"
    info "sudo cp /var/log/auth.log /tmp/ir-${INCIDENT_ID}-auth.log"

    step "Document all IOCs: file paths, hashes, IPs, domains"

    section "Escalation"
    crit "Escalate to Tier 2 / Forensics team with $INCIDENT_ID"
    echo -e "  ${GRN}Playbook complete. Ticket: $TICKET_FILE${NC}"
}

# ── PLAYBOOK 3: Unauthorized Access ───────────────────────────────────────────
playbook_unauth_access() {
    PLAYBOOK_NAME="Unauthorized Access"
    section "Playbook: $PLAYBOOK_NAME"
    echo -e "  ${DIM}MITRE ATT&CK: T1078 — Valid Accounts / T1021 — Remote Services${NC}"
    echo ""

    ask "Enter the compromised account name:"
    local account="$ANSWER"
    ask "Enter source IP of unauthorized access:"
    local src_ip="$ANSWER"
    ask "Severity? (1=Low, 2=Medium, 3=High, 4=Critical):"
    SEVERITY="$ANSWER"
    init_ticket

    section "Immediate Actions"

    step "Disable compromised account IMMEDIATELY"
    info "AD:    Disable-ADAccount -Identity $account"
    info "Linux: sudo usermod -L $account"
    read -rp "      Press ENTER when done... "
    done_step "Account $account disabled"
    log_to_ticket "| $(date '+%H:%M:%S') | Account $account disabled | ${ANALYST_NAME:-Analyst} |"

    step "Kill all active sessions for $account"
    info "Linux:   sudo pkill -KILL -u $account"
    info "Windows: query session /server:<host> → logoff <ID>"
    read -rp "      Press ENTER when done... "
    done_step "Sessions terminated"

    step "Block source IP at perimeter"
    info "Firewall rule or WAF block: $src_ip"
    read -rp "      Press ENTER when done... "

    section "Investigation"
    step "Review all activity by $account in the past 24-72 hours"
    step "Check for lateral movement from $account"
    step "Review files accessed, commands run, data exfiltrated"
    step "Check for persistence mechanisms (cron, startup, services)"

    info "MITRE reference: https://attack.mitre.org/techniques/T1078/"
    echo -e "  ${GRN}Playbook complete. Ticket: $TICKET_FILE${NC}"
}

# ── Main menu ──────────────────────────────────────────────────────────────────
banner

ask "Analyst name:"
ANALYST_NAME="$ANSWER"
SEVERITY="UNKNOWN"

echo ""
echo -e "  ${WHT}Select an Incident Response Playbook:${NC}"
echo ""
echo -e "  ${CYN}[1]${NC} Brute Force / Account Lockout    ${DIM}(T1110)${NC}"
echo -e "  ${CYN}[2]${NC} Malware / Suspicious Process     ${DIM}(T1204, T1059)${NC}"
echo -e "  ${CYN}[3]${NC} Unauthorized Access              ${DIM}(T1078, T1021)${NC}"
echo -e "  ${CYN}[q]${NC} Quit"
echo ""
read -rp "  Choice: " CHOICE

case "$CHOICE" in
    1) playbook_brute_force    ;;
    2) playbook_malware        ;;
    3) playbook_unauth_access  ;;
    q) echo -e "\n  ${DIM}Exiting.${NC}\n"; exit 0 ;;
    *) echo -e "\n  ${RED}Invalid choice.${NC}\n"; exit 1 ;;
esac

echo ""
echo -e "  ${GRN}✔ Incident $INCIDENT_ID documented.${NC}"
echo -e "  ${DIM}Report: $TICKET_FILE${NC}\n"
