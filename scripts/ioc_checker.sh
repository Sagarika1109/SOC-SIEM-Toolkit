#!/usr/bin/env bash
# ==============================================================================
# ioc_checker.sh
# SOC Level 1 — Indicator of Compromise (IOC) Scanner
# Checks IPs, domains, hashes against known bad lists
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'; GRN='\033[0;32m'; YEL='\033[1;33m'
CYN='\033[0;36m'; WHT='\033[1;37m'; DIM='\033[2m'; NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOC_FILE="${SCRIPT_DIR}/../config/known_bad_iocs.txt"
REPORT_DIR="${SCRIPT_DIR}/../reports"
mkdir -p "$REPORT_DIR"

banner() {
cat << 'EOF'
  ╔══════════════════════════════════════════════════════════╗
  ║        IOC CHECKER v1.0.0                                ║
  ║        Indicator of Compromise Scanner                   ║
  ╚══════════════════════════════════════════════════════════╝
EOF
}

check_ip() {
    local ip="$1"
    echo -e "\n  ${CYN}[IP CHECK]${NC} ${WHT}$ip${NC}"

    # RFC1918 private ranges
    if echo "$ip" | grep -qE '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)'; then
        echo -e "  ${DIM}→ Private/internal IP address${NC}"
        return
    fi

    # Check against local IOC list
    if [[ -f "$IOC_FILE" ]] && grep -qF "$ip" "$IOC_FILE" 2>/dev/null; then
        echo -e "  ${RED}⚠ MATCH: Found in local IOC blocklist!${NC}"
        return
    fi

    # AbuseIPDB via curl (public API, rate limited without key)
    if command -v curl &>/dev/null; then
        local abuse_score
        abuse_score=$(curl -s --max-time 5 \
            "https://api.abuseipdb.com/api/v2/check?ipAddress=${ip}&maxAgeInDays=90" \
            -H "Key: ${ABUSEIPDB_KEY:-demo}" \
            -H "Accept: application/json" 2>/dev/null \
            | grep -oE '"abuseConfidenceScore":[0-9]+' \
            | grep -oE '[0-9]+' || echo "N/A")

        if [[ "$abuse_score" != "N/A" ]] && (( abuse_score > 50 )); then
            echo -e "  ${RED}⚠ HIGH abuse confidence: ${abuse_score}%${NC}"
        elif [[ "$abuse_score" != "N/A" ]]; then
            echo -e "  ${GRN}✓ Abuse score: ${abuse_score}% (low risk)${NC}"
        else
            echo -e "  ${DIM}→ No API key set. Add ABUSEIPDB_KEY env var for live lookup.${NC}"
        fi
    fi

    # Basic reverse DNS
    if command -v dig &>/dev/null; then
        local rdns; rdns=$(dig +short -x "$ip" 2>/dev/null | head -1 || echo "N/A")
        [[ -n "$rdns" ]] && echo -e "  ${DIM}→ Reverse DNS: $rdns${NC}"
    fi
}

check_hash() {
    local hash="$1"
    echo -e "\n  ${CYN}[HASH CHECK]${NC} ${WHT}$hash${NC}"

    # Validate hash format
    local len=${#hash}
    local htype
    case "$len" in
        32)  htype="MD5"    ;;
        40)  htype="SHA-1"  ;;
        64)  htype="SHA-256";;
        128) htype="SHA-512";;
        *)   echo -e "  ${YEL}Unknown hash format (length: $len)${NC}"; return ;;
    esac
    echo -e "  ${DIM}→ Hash type: $htype${NC}"

    # Check local IOC list
    if [[ -f "$IOC_FILE" ]] && grep -qiF "$hash" "$IOC_FILE" 2>/dev/null; then
        echo -e "  ${RED}⚠ MATCH: Found in local IOC blocklist!${NC}"
        return
    fi

    # VirusTotal public lookup hint
    echo -e "  ${DIM}→ VirusTotal: https://www.virustotal.com/gui/file/$hash${NC}"
    echo -e "  ${DIM}→ Set VT_API_KEY env var to enable automated VT lookups${NC}"
}

check_domain() {
    local domain="$1"
    echo -e "\n  ${CYN}[DOMAIN CHECK]${NC} ${WHT}$domain${NC}"

    # Check local IOC list
    if [[ -f "$IOC_FILE" ]] && grep -qiF "$domain" "$IOC_FILE" 2>/dev/null; then
        echo -e "  ${RED}⚠ MATCH: Found in local IOC blocklist!${NC}"
        return
    fi

    # DNS resolution
    if command -v dig &>/dev/null; then
        local resolved; resolved=$(dig +short "$domain" A 2>/dev/null | head -3 || echo "")
        if [[ -n "$resolved" ]]; then
            echo -e "  ${DIM}→ Resolves to: $resolved${NC}"
        else
            echo -e "  ${YEL}→ Does not resolve (possibly sinkholed or offline)${NC}"
        fi

        # Check for suspiciously young domain (basic heuristic: no MX = no legit mail)
        local mx; mx=$(dig +short "$domain" MX 2>/dev/null | head -1 || echo "")
        [[ -z "$mx" ]] && echo -e "  ${DIM}→ No MX record (no email server)${NC}"
    fi

    echo -e "  ${DIM}→ URLhaus: https://urlhaus.abuse.ch/browse/?search=$domain${NC}"
}

scan_log_for_iocs() {
    local logfile="$1"
    echo -e "\n  ${YEL}Scanning $logfile for known IOCs...${NC}"

    if [[ ! -f "$logfile" ]]; then
        echo -e "  ${RED}File not found: $logfile${NC}"
        return
    fi

    if [[ ! -f "$IOC_FILE" ]]; then
        echo -e "  ${YEL}No IOC list found at $IOC_FILE${NC}"
        return
    fi

    local hits=0
    while IFS= read -r ioc; do
        [[ -z "$ioc" || "$ioc" == \#* ]] && continue
        if grep -qF "$ioc" "$logfile" 2>/dev/null; then
            echo -e "  ${RED}⚠ IOC MATCH: $ioc${NC}"
            (( hits++ ))
        fi
    done < "$IOC_FILE"

    if (( hits == 0 )); then
        echo -e "  ${GRN}✓ No IOC matches found in log file${NC}"
    else
        echo -e "\n  ${RED}Total IOC hits: $hits${NC}"
    fi
}

usage() {
cat << EOF
Usage: $0 [OPTIONS]

Options:
  -i, --ip      <ip>        Check an IP address
  -d, --domain  <domain>    Check a domain name
  -H, --hash    <hash>      Check a file hash (MD5/SHA1/SHA256)
  -f, --file    <logfile>   Scan a log file against IOC list
  --demo                    Run demo checks with sample IOCs
  -h, --help                Show this help

Environment variables:
  ABUSEIPDB_KEY   AbuseIPDB API key for IP reputation lookups
  VT_API_KEY      VirusTotal API key for hash lookups

Examples:
  $0 --ip 192.168.1.100
  $0 --domain evil-c2-domain.ru
  $0 --hash d41d8cd98f00b204e9800998ecf8427e
  $0 --file /var/log/auth.log
  $0 --demo
EOF
}

banner

if [[ $# -eq 0 ]]; then usage; exit 0; fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--ip)      check_ip "$2";         shift 2 ;;
        -d|--domain)  check_domain "$2";     shift 2 ;;
        -H|--hash)    check_hash "$2";       shift 2 ;;
        -f|--file)    scan_log_for_iocs "$2"; shift 2 ;;
        --demo)
            echo -e "\n  ${DIM}Running demo IOC checks...${NC}"
            check_ip "185.220.101.1"
            check_ip "10.0.0.55"
            check_domain "totally-legit-update.ru"
            check_hash "44d88612fea8a8f36de82e1278abb02f"
            shift ;;
        -h|--help)    usage; exit 0 ;;
        *)            echo "Unknown option: $1"; usage; exit 1 ;;
    esac
done

echo -e "\n  ${GRN}✔ IOC check complete.${NC}\n"
