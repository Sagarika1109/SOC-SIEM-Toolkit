#!/usr/bin/env bash
# ==============================================================================
# siem_analyzer.sh
# SOC Level 1 - Linux/macOS SIEM Log Analyzer
# Author: SOC Toolkit Project
# Version: 1.0.0
# ==============================================================================

set -euo pipefail

# ── Colors ─────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; LRED='\033[1;31m'; YEL='\033[1;33m'; CYN='\033[0;36m'
GRN='\033[0;32m'; MAG='\033[0;35m'; WHT='\033[1;37m'; DIM='\033[2m'; NC='\033[0m'

# ── Config ─────────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
LOG_DIR="${PROJECT_DIR}/logs"
REPORT_DIR="${PROJECT_DIR}/reports"
HOURS_BACK=24
LOG_SOURCE="all"
ALERT_ONLY=false
DEMO_MODE=false

# ── Counters ───────────────────────────────────────────────────────────────────
declare -A SEVERITY_COUNT=([CRITICAL]=0 [HIGH]=0 [MEDIUM]=0 [LOW]=0)
TOTAL_ALERTS=0
ALERT_LOG="${REPORT_DIR}/alerts_$(date +%Y%m%d_%H%M%S).log"

mkdir -p "$REPORT_DIR"

# ── Helper functions ───────────────────────────────────────────────────────────
banner() {
cat << 'EOF'

  ╔══════════════════════════════════════════════════════════╗
  ║        SOC SIEM LOG ANALYZER  v1.0.0                     ║
  ║        Level 1 Analyst Toolkit  |  Bash Edition          ║
  ╚══════════════════════════════════════════════════════════╝

EOF
}

section() { echo -e "\n${YEL}  ┌─ $1 $(printf '─%.0s' $(seq 1 $((52 - ${#1}))))${NC}"; }

log_alert() {
    local level="$1" msg="$2" mitre="${3:-N/A}" source="${4:-unknown}"
    local ts; ts="$(date '+%Y-%m-%d %H:%M:%S')"
    local color
    case "$level" in
        CRITICAL) color="$LRED"  ;;
        HIGH)     color="$MAG"   ;;
        MEDIUM)   color="$YEL"   ;;
        LOW)      color="$CYN"   ;;
        *)        color="$DIM"   ;;
    esac

    echo -e "  ${DIM}[$ts]${NC} ${color}[$level]${NC} ${WHT}$msg${NC}"
    echo "[$ts] [$level] [$mitre] [$source] $msg" >> "$ALERT_LOG"

    if [[ "$level" =~ ^(CRITICAL|HIGH|MEDIUM|LOW)$ ]]; then
        SEVERITY_COUNT[$level]=$(( ${SEVERITY_COUNT[$level]} + 1 ))
        TOTAL_ALERTS=$(( TOTAL_ALERTS + 1 ))
    fi
}

# ── Auth Log Analysis ──────────────────────────────────────────────────────────
analyze_auth_log() {
    local logfile="$1"
    section "Auth Log Analysis"

    if [[ ! -f "$logfile" ]]; then
        log_alert "INFO" "Auth log not found at $logfile" "N/A" "N/A"
        return
    fi

    log_alert "INFO" "Scanning: $logfile" "N/A" "system"

    # Brute force: failed SSH logins
    local failed_count
    failed_count=$(grep -cE "Failed password|authentication failure|Invalid user" "$logfile" 2>/dev/null || echo 0)
    if [[ $failed_count -ge 5 ]]; then
        log_alert "HIGH" "SSH Brute Force: $failed_count failed login attempts" "T1110" "auth.log"
        # Top attacking IPs
        grep -oE 'from [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$logfile" 2>/dev/null \
            | sort | uniq -c | sort -rn | head -5 \
            | while read -r count ip; do
                log_alert "HIGH" "  Attacker IP: $ip — $count attempts" "T1110" "auth.log"
              done
    fi

    # Root login attempts
    local root_logins
    root_logins=$(grep -cE "session opened for user root" "$logfile" 2>/dev/null || echo 0)
    if [[ $root_logins -gt 0 ]]; then
        log_alert "CRITICAL" "Root login sessions detected: $root_logins" "T1078.003" "auth.log"
    fi

    # Sudo usage
    local sudo_count
    sudo_count=$(grep -cE "sudo:.*COMMAND" "$logfile" 2>/dev/null || echo 0)
    if [[ $sudo_count -gt 0 ]]; then
        log_alert "MEDIUM" "Sudo commands executed: $sudo_count" "T1548.003" "auth.log"
    fi

    # New users
    local new_users
    new_users=$(grep -cE "useradd|new user:" "$logfile" 2>/dev/null || echo 0)
    if [[ $new_users -gt 0 ]]; then
        log_alert "MEDIUM" "New user account(s) created: $new_users" "T1136" "auth.log"
    fi
}

# ── Syslog Analysis ────────────────────────────────────────────────────────────
analyze_syslog() {
    local logfile="$1"
    section "Syslog Analysis"

    if [[ ! -f "$logfile" ]]; then
        log_alert "INFO" "Syslog not found at $logfile" "N/A" "N/A"
        return
    fi

    # Kernel / system anomalies
    local segfaults; segfaults=$(grep -cE "segfault|kernel panic" "$logfile" 2>/dev/null || echo 0)
    [[ $segfaults -gt 0 ]] && log_alert "MEDIUM" "Kernel/segfault events: $segfaults" "T1499" "syslog"

    # Firewall blocks
    local fw_blocks; fw_blocks=$(grep -cE "UFW BLOCK|iptables.*DROP|REJECT" "$logfile" 2>/dev/null || echo 0)
    [[ $fw_blocks -gt 0 ]] && log_alert "LOW" "Firewall block events: $fw_blocks" "T1071" "syslog"

    # Cron jobs
    local cron_runs; cron_runs=$(grep -cE "CRON\[.*\].*CMD" "$logfile" 2>/dev/null || echo 0)
    [[ $cron_runs -gt 50 ]] && log_alert "MEDIUM" "High cron activity: $cron_runs executions" "T1053.003" "syslog"

    # Malware keywords
    local malware_hits; malware_hits=$(grep -icE "malware|trojan|rootkit|ransomware|c2|beacon" "$logfile" 2>/dev/null || echo 0)
    [[ $malware_hits -gt 0 ]] && log_alert "CRITICAL" "Malware keywords in syslog: $malware_hits hits" "T1204" "syslog"

    # OOM killer
    local oom; oom=$(grep -cE "Out of memory|oom_kill" "$logfile" 2>/dev/null || echo 0)
    [[ $oom -gt 0 ]] && log_alert "MEDIUM" "OOM killer events: $oom (possible DoS)" "T1499" "syslog"
}

# ── Apache/Nginx Web Log Analysis ─────────────────────────────────────────────
analyze_web_log() {
    local logfile="$1"
    section "Web Server Log Analysis"

    if [[ ! -f "$logfile" ]]; then
        log_alert "INFO" "Web access log not found: $logfile" "N/A" "N/A"
        return
    fi

    # 4xx/5xx spike
    local err4xx; err4xx=$(awk '$9 ~ /^4/ {count++} END{print count+0}' "$logfile" 2>/dev/null)
    local err5xx; err5xx=$(awk '$9 ~ /^5/ {count++} END{print count+0}' "$logfile" 2>/dev/null)
    (( err4xx > 100 )) && log_alert "MEDIUM" "High 4xx errors: $err4xx (possible scanning)" "T1595" "access.log"
    (( err5xx > 10 ))  && log_alert "HIGH"   "High 5xx errors: $err5xx (possible exploitation)" "T1190" "access.log"

    # SQL injection patterns
    local sqli; sqli=$(grep -icE "union.*select|'.*or.*'.*=|drop.*table|xp_cmdshell|1=1" "$logfile" 2>/dev/null || echo 0)
    [[ $sqli -gt 0 ]] && log_alert "CRITICAL" "SQL Injection attempts: $sqli" "T1190" "access.log"

    # XSS patterns
    local xss; xss=$(grep -icE "<script>|javascript:|onerror=|alert\(|document\.cookie" "$logfile" 2>/dev/null || echo 0)
    [[ $xss -gt 0 ]] && log_alert "HIGH" "XSS attempt patterns: $xss" "T1059.007" "access.log"

    # Directory traversal
    local traversal; traversal=$(grep -cE "\.\./|%2e%2e|%252e" "$logfile" 2>/dev/null || echo 0)
    [[ $traversal -gt 0 ]] && log_alert "HIGH" "Directory traversal attempts: $traversal" "T1083" "access.log"

    # Top requesting IPs
    section "Top 5 Requesting IPs"
    awk '{print $1}' "$logfile" | sort | uniq -c | sort -rn | head -5 \
        | while read -r count ip; do
            echo -e "  ${DIM}$ip${NC} — ${WHT}$count requests${NC}"
          done
}

# ── Demo mode (no real log files needed) ──────────────────────────────────────
run_demo() {
    section "DEMO MODE — Synthetic Alert Feed"
    log_alert "INFO"     "Demo mode active. No real log files required." "N/A" "demo"
    log_alert "CRITICAL" "Security Log Cleared on DC-01"                 "T1070.001" "DEMO"
    log_alert "HIGH"     "SSH Brute Force: 92 failed attempts from 10.0.0.55" "T1110"    "DEMO"
    log_alert "HIGH"     "Privilege Escalation — admin rights granted"   "T1078.002" "DEMO"
    log_alert "HIGH"     "New Service Installed: svchost32.exe"          "T1543.003" "DEMO"
    log_alert "MEDIUM"   "New user created: temp_user99"                 "T1136.001" "DEMO"
    log_alert "MEDIUM"   "Account lockout: jsmith (5 times)"             "T1110.001" "DEMO"
    log_alert "MEDIUM"   "Suspicious cron job added"                     "T1053.003" "DEMO"
    log_alert "LOW"      "Firewall block: 120 events on port 22"         "T1071"     "DEMO"
}

# ── Summary ────────────────────────────────────────────────────────────────────
print_summary() {
    section "Alert Summary"
    local critical=${SEVERITY_COUNT[CRITICAL]}
    local high=${SEVERITY_COUNT[HIGH]}
    local medium=${SEVERITY_COUNT[MEDIUM]}
    local low=${SEVERITY_COUNT[LOW]}

    echo -e "  ${LRED}CRITICAL${NC}  $(printf '█%.0s' $(seq 1 $((critical*2+1))))  (${critical})"
    echo -e "  ${MAG}HIGH    ${NC}  $(printf '█%.0s' $(seq 1 $((high*2+1))))  (${high})"
    echo -e "  ${YEL}MEDIUM  ${NC}  $(printf '█%.0s' $(seq 1 $((medium*2+1))))  (${medium})"
    echo -e "  ${CYN}LOW     ${NC}  $(printf '█%.0s' $(seq 1 $((low*2+1))))  (${low})"
    echo ""
    echo -e "  Total Alerts  : ${WHT}${TOTAL_ALERTS}${NC}"
    local crit_high=$(( critical + high ))
    if [[ $crit_high -gt 0 ]]; then
        echo -e "  Critical+High : ${LRED}${crit_high}${NC} — ${RED}⚠ Immediate investigation required${NC}"
    else
        echo -e "  Critical+High : ${GRN}0 — No high-priority alerts${NC}"
    fi
    echo ""
    echo -e "  Alert log saved: ${DIM}${ALERT_LOG}${NC}"
}

# ── Usage ──────────────────────────────────────────────────────────────────────
usage() {
cat << EOF
Usage: $0 [OPTIONS]

Options:
  -s, --source    Log source: auth|syslog|web|all|demo (default: all)
  -a, --auth      Path to auth log  (default: /var/log/auth.log)
  -y, --syslog    Path to syslog    (default: /var/log/syslog)
  -w, --weblog    Path to web log   (default: /var/log/apache2/access.log)
  -o, --output    Output directory  (default: ../reports)
  --alert-only    Show only HIGH/CRITICAL alerts
  --demo          Run with synthetic demo data
  -h, --help      Show this help

Examples:
  $0 --demo
  $0 --source auth --auth /var/log/auth.log
  $0 --source all
  $0 --source web --weblog /var/log/nginx/access.log --alert-only
EOF
}

# ── Argument parsing ───────────────────────────────────────────────────────────
AUTH_LOG="/var/log/auth.log"
SYSLOG_PATH="/var/log/syslog"
WEB_LOG="/var/log/apache2/access.log"

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--source)    LOG_SOURCE="$2";    shift 2 ;;
        -a|--auth)      AUTH_LOG="$2";      shift 2 ;;
        -y|--syslog)    SYSLOG_PATH="$2";   shift 2 ;;
        -w|--weblog)    WEB_LOG="$2";       shift 2 ;;
        -o|--output)    REPORT_DIR="$2";    shift 2 ;;
        --alert-only)   ALERT_ONLY=true;    shift   ;;
        --demo)         DEMO_MODE=true;     shift   ;;
        -h|--help)      usage; exit 0       ;;
        *)              echo "Unknown option: $1"; usage; exit 1 ;;
    esac
done

# ── Main ───────────────────────────────────────────────────────────────────────
banner

if $DEMO_MODE || [[ "$LOG_SOURCE" == "demo" ]]; then
    run_demo
else
    case "$LOG_SOURCE" in
        auth)   analyze_auth_log "$AUTH_LOG" ;;
        syslog) analyze_syslog "$SYSLOG_PATH" ;;
        web)    analyze_web_log "$WEB_LOG" ;;
        all)
            analyze_auth_log "$AUTH_LOG"
            analyze_syslog "$SYSLOG_PATH"
            analyze_web_log "$WEB_LOG"
            ;;
        *)
            echo -e "${RED}Unknown log source: $LOG_SOURCE${NC}"
            usage; exit 1 ;;
    esac
fi

print_summary
echo -e "\n  ${GRN}✔ Analysis complete.${NC}\n"
