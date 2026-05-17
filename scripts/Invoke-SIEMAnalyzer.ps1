# ==============================================================================
# Invoke-SIEMAnalyzer.ps1
# SOC Level 1 - SIEM Log Analyzer & Dashboard
# Author: SOC Toolkit Project
# Version: 1.0.0
# Description: Parses Windows Event Logs, Syslog, and custom log formats.
#              Detects common threats and generates HTML reports.
# ==============================================================================

#Requires -Version 5.1

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false)]
    [ValidateSet("WindowsEvent", "Syslog", "CSV", "All")]
    [string]$LogSource = "All",

    [Parameter(Mandatory = $false)]
    [string]$LogPath = "",

    [Parameter(Mandatory = $false)]
    [string]$OutputDir = "$PSScriptRoot\..\reports",

    [Parameter(Mandatory = $false)]
    [int]$HoursBack = 24,

    [Parameter(Mandatory = $false)]
    [switch]$GenerateHTML,

    [Parameter(Mandatory = $false)]
    [switch]$AlertOnly
)

# ── Color helpers ──────────────────────────────────────────────────────────────
function Write-Banner {
    $banner = @"

  ╔══════════════════════════════════════════════════════════╗
  ║        SOC SIEM LOG ANALYZER  v1.0.0                     ║
  ║        Level 1 Analyst Toolkit  |  PowerShell Edition    ║
  ╚══════════════════════════════════════════════════════════╝

"@
    Write-Host $banner -ForegroundColor Cyan
}

function Write-SectionHeader([string]$Title) {
    Write-Host "`n  ┌─ $Title " -ForegroundColor Yellow -NoNewline
    Write-Host ("─" * (55 - $Title.Length)) -ForegroundColor DarkGray
}

function Write-Alert([string]$Level, [string]$Message) {
    $colors = @{ "CRITICAL" = "Red"; "HIGH" = "Magenta"; "MEDIUM" = "Yellow"; "LOW" = "Cyan"; "INFO" = "Gray" }
    $color  = $colors[$Level.ToUpper()] ?? "White"
    $ts     = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Host "  [$ts] " -ForegroundColor DarkGray -NoNewline
    Write-Host "[$Level]" -ForegroundColor $color -NoNewline
    Write-Host " $Message" -ForegroundColor White
}

# ── Threat Detection Rules ─────────────────────────────────────────────────────
$script:ThreatRules = @(
    @{ ID="R001"; Name="Brute Force - Multiple Failed Logins";  EventID=4625; Threshold=5;   Window=300;  Severity="HIGH";     MITRE="T1110" }
    @{ ID="R002"; Name="Account Lockout Detected";              EventID=4740; Threshold=1;   Window=60;   Severity="MEDIUM";   MITRE="T1110.001" }
    @{ ID="R003"; Name="Privilege Escalation - Admin Granted";  EventID=4672; Threshold=1;   Window=60;   Severity="HIGH";     MITRE="T1078.002" }
    @{ ID="R004"; Name="New User Account Created";              EventID=4720; Threshold=1;   Window=3600; Severity="MEDIUM";   MITRE="T1136.001" }
    @{ ID="R005"; Name="User Account Deleted";                  EventID=4726; Threshold=1;   Window=3600; Severity="MEDIUM";   MITRE="T1531" }
    @{ ID="R006"; Name="Security Log Cleared";                  EventID=1102; Threshold=1;   Window=60;   Severity="CRITICAL"; MITRE="T1070.001" }
    @{ ID="R007"; Name="Audit Policy Changed";                  EventID=4719; Threshold=1;   Window=60;   Severity="HIGH";     MITRE="T1562.002" }
    @{ ID="R008"; Name="RDP Login from New Source";             EventID=4624; Threshold=1;   Window=60;   Severity="MEDIUM";   MITRE="T1021.001" }
    @{ ID="R009"; Name="Service Installed";                     EventID=7045; Threshold=1;   Window=300;  Severity="HIGH";     MITRE="T1543.003" }
    @{ ID="R010"; Name="Process Created - Suspicious Parent";   EventID=4688; Threshold=1;   Window=60;   Severity="MEDIUM";   MITRE="T1059" }
)

# ── Windows Event Log Collection ───────────────────────────────────────────────
function Get-WindowsEventAlerts {
    param([int]$HoursBack = 24)

    Write-SectionHeader "Windows Event Log Analysis"
    $startTime  = (Get-Date).AddHours(-$HoursBack)
    $alerts     = [System.Collections.Generic.List[PSCustomObject]]::new()
    $eventCounts = @{}

    # Collect relevant event IDs
    $targetIDs = $script:ThreatRules | Select-Object -ExpandProperty EventID -Unique

    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = 'Security', 'System', 'Application'
            Id        = $targetIDs
            StartTime = $startTime
        } -ErrorAction SilentlyContinue

        if (-not $events) {
            Write-Alert "INFO" "No matching events found in the last $HoursBack hours."
            return $alerts
        }

        # Count occurrences per EventID + Source IP
        foreach ($evt in $events) {
            $key = "$($evt.Id)|$($evt.MachineName)"
            $eventCounts[$key] = ($eventCounts[$key] ?? 0) + 1
        }

        # Apply rules
        foreach ($rule in $script:ThreatRules) {
            $matchingEvents = $events | Where-Object { $_.Id -eq $rule.EventID }
            if ($matchingEvents.Count -ge $rule.Threshold) {
                $alert = [PSCustomObject]@{
                    Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                    RuleID    = $rule.ID
                    RuleName  = $rule.Name
                    Severity  = $rule.Severity
                    MITRE     = $rule.MITRE
                    EventID   = $rule.EventID
                    Count     = $matchingEvents.Count
                    Source    = ($matchingEvents | Select-Object -First 1).MachineName
                    Details   = ($matchingEvents | Select-Object -First 1).Message -replace "`n"," " | 
                                Select-Object -First 200
                }
                $alerts.Add($alert)
                Write-Alert $rule.Severity "[$($rule.ID)] $($rule.Name) — $($matchingEvents.Count) occurrence(s) | MITRE: $($rule.MITRE)"
            }
        }

        Write-Alert "INFO" "Scanned $($events.Count) events. Found $($alerts.Count) alert(s)."
    }
    catch {
        Write-Alert "INFO" "Could not read Windows Event Logs. Run as Administrator or use -LogSource Syslog."
        Write-Alert "INFO" "Generating demo alert data for testing purposes..."
        $alerts = Get-DemoAlerts
    }

    return $alerts
}

# ── Syslog / Text Log Parser ───────────────────────────────────────────────────
function Get-SyslogAlerts {
    param([string]$LogFilePath)

    Write-SectionHeader "Syslog / Text Log Analysis"
    $alerts = [System.Collections.Generic.List[PSCustomObject]]::new()

    if (-not (Test-Path $LogFilePath)) {
        Write-Alert "INFO" "No log file at $LogFilePath — loading sample log..."
        $LogFilePath = "$PSScriptRoot\..\logs\samples\sample_syslog.log"
    }

    if (-not (Test-Path $LogFilePath)) {
        Write-Alert "INFO" "Sample log not found. Generating demo alerts."
        return Get-DemoAlerts
    }

    $patterns = @(
        @{ Pattern = "Failed password|authentication failure|Invalid user"; Severity = "HIGH";     Name = "SSH Brute Force Attempt";    MITRE = "T1110" }
        @{ Pattern = "sudo:.*COMMAND";                                       Severity = "MEDIUM";   Name = "Sudo Command Executed";       MITRE = "T1548.003" }
        @{ Pattern = "segfault|kernel panic|OOM killer";                     Severity = "MEDIUM";   Name = "System Stability Event";      MITRE = "T1499" }
        @{ Pattern = "POSSIBLE BREAK-IN ATTEMPT|ILLEGAL USER";               Severity = "HIGH";     Name = "Intrusion Attempt Detected";  MITRE = "T1190" }
        @{ Pattern = "UFW BLOCK|iptables.*DROP";                             Severity = "LOW";      Name = "Firewall Block Event";        MITRE = "T1071" }
        @{ Pattern = "cron\[.*\].*CMD";                                      Severity = "LOW";      Name = "Scheduled Task Executed";     MITRE = "T1053.003" }
        @{ Pattern = "useradd|groupadd|passwd";                              Severity = "MEDIUM";   Name = "User/Group Modification";     MITRE = "T1136" }
        @{ Pattern = "malware|trojan|virus|ransomware";                      Severity = "CRITICAL"; Name = "Malware Keyword Detected";    MITRE = "T1204" }
    )

    $lines = Get-Content $LogFilePath -ErrorAction SilentlyContinue
    Write-Alert "INFO" "Loaded $($lines.Count) log lines from $LogFilePath"

    foreach ($rule in $patterns) {
        $matches = $lines | Select-String -Pattern $rule.Pattern -CaseSensitive:$false
        if ($matches.Count -gt 0) {
            $alert = [PSCustomObject]@{
                Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                RuleID    = "SYS-$(Get-Random -Maximum 999)"
                RuleName  = $rule.Name
                Severity  = $rule.Severity
                MITRE     = $rule.MITRE
                EventID   = "N/A"
                Count     = $matches.Count
                Source    = "Syslog"
                Details   = ($matches | Select-Object -First 1).Line
            }
            $alerts.Add($alert)
            Write-Alert $rule.Severity "$($rule.Name) — $($matches.Count) occurrence(s) | MITRE: $($rule.MITRE)"
        }
    }

    return $alerts
}

# ── Demo / Sample Alerts (when no real logs available) ────────────────────────
function Get-DemoAlerts {
    $demo = @(
        [PSCustomObject]@{ Timestamp="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"; RuleID="R001"; RuleName="Brute Force - Multiple Failed Logins";  Severity="HIGH";     MITRE="T1110";     EventID=4625; Count=47;  Source="WORKSTATION-01"; Details="Account: jdoe failed login from 192.168.1.45" }
        [PSCustomObject]@{ Timestamp="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"; RuleID="R006"; RuleName="Security Log Cleared";                  Severity="CRITICAL"; MITRE="T1070.001"; EventID=1102; Count=1;   Source="DC-01";          Details="The audit log was cleared. Subject: SYSTEM" }
        [PSCustomObject]@{ Timestamp="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"; RuleID="R003"; RuleName="Privilege Escalation - Admin Granted";  Severity="HIGH";     MITRE="T1078.002"; EventID=4672; Count=3;   Source="SERVER-02";      Details="Special privileges assigned to new logon: admin" }
        [PSCustomObject]@{ Timestamp="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"; RuleID="R009"; RuleName="Service Installed";                     Severity="HIGH";     MITRE="T1543.003"; EventID=7045; Count=1;   Source="WORKSTATION-03"; Details="A new service was installed: svchost32.exe" }
        [PSCustomObject]@{ Timestamp="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"; RuleID="R004"; RuleName="New User Account Created";              Severity="MEDIUM";   MITRE="T1136.001"; EventID=4720; Count=2;   Source="DC-01";          Details="New user account created: temp_user99" }
        [PSCustomObject]@{ Timestamp="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"; RuleID="R002"; RuleName="Account Lockout Detected";              Severity="MEDIUM";   MITRE="T1110.001"; EventID=4740; Count=5;   Source="DC-01";          Details="User account locked out: jsmith" }
        [PSCustomObject]@{ Timestamp="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"; RuleID="R007"; RuleName="Audit Policy Changed";                  Severity="HIGH";     MITRE="T1562.002"; EventID=4719; Count=1;   Source="SERVER-01";      Details="System audit policy was changed" }
        [PSCustomObject]@{ Timestamp="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"; RuleID="R010"; RuleName="Suspicious Process Spawned";            Severity="MEDIUM";   MITRE="T1059";     EventID=4688; Count=4;   Source="WORKSTATION-02"; Details="cmd.exe spawned from winword.exe" }
    )
    Write-Alert "INFO" "⚠  DEMO MODE: Showing synthetic sample alerts. Use real log paths for production."
    return $demo
}

# ── Statistics Summary ─────────────────────────────────────────────────────────
function Get-AlertSummary {
    param([array]$Alerts)

    Write-SectionHeader "Alert Summary"

    $bySeverity = $Alerts | Group-Object Severity | Sort-Object { 
        switch ($_.Name) { "CRITICAL"{0}"HIGH"{1}"MEDIUM"{2}"LOW"{3} default{4} }
    }

    foreach ($grp in $bySeverity) {
        $bar = "█" * [Math]::Min($grp.Count * 2, 30)
        $color = switch ($grp.Name) {
            "CRITICAL" { "Red" } "HIGH" { "Magenta" } "MEDIUM" { "Yellow" } "LOW" { "Cyan" } default { "Gray" }
        }
        Write-Host "  $($grp.Name.PadRight(10))" -ForegroundColor $color -NoNewline
        Write-Host " $bar " -ForegroundColor $color -NoNewline
        Write-Host "($($grp.Count))" -ForegroundColor White
    }

    Write-Host ""
    Write-Host "  Total Alerts  : " -NoNewline; Write-Host $Alerts.Count -ForegroundColor White
    Write-Host "  Critical+High : " -NoNewline
    $critical = ($Alerts | Where-Object { $_.Severity -in "CRITICAL","HIGH" }).Count
    Write-Host $critical -ForegroundColor $(if ($critical -gt 0) { "Red" } else { "Green" })

    $topMITRE = $Alerts | Group-Object MITRE | Sort-Object Count -Descending | Select-Object -First 3
    if ($topMITRE) {
        Write-Host "  Top MITRE TTPs: " -NoNewline
        Write-Host ($topMITRE | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ", " -ForegroundColor DarkYellow
    }
}

# ── CSV Export ─────────────────────────────────────────────────────────────────
function Export-AlertsCSV {
    param([array]$Alerts, [string]$OutputDir)

    if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
    $file = Join-Path $OutputDir "alerts_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    $Alerts | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
    Write-Alert "INFO" "CSV report saved: $file"
    return $file
}

# ── HTML Dashboard Report ──────────────────────────────────────────────────────
function Export-HTMLDashboard {
    param([array]$Alerts, [string]$OutputDir)

    if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
    $file     = Join-Path $OutputDir "dashboard_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
    $genTime  = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $critical = ($Alerts | Where-Object Severity -eq "CRITICAL").Count
    $high     = ($Alerts | Where-Object Severity -eq "HIGH").Count
    $medium   = ($Alerts | Where-Object Severity -eq "MEDIUM").Count
    $low      = ($Alerts | Where-Object Severity -eq "LOW").Count

    $rows = $Alerts | ForEach-Object {
        $sevClass = switch ($_.Severity) {
            "CRITICAL" { "sev-critical" } "HIGH" { "sev-high" } "MEDIUM" { "sev-medium" } default { "sev-low" }
        }
        $mitreURL = "https://attack.mitre.org/techniques/$($_.MITRE -replace '\.','/')"
        "<tr class='$sevClass'>
            <td>$($_.Timestamp)</td>
            <td><span class='badge badge-$($_.Severity.ToLower())'>$($_.Severity)</span></td>
            <td>$($_.RuleID)</td>
            <td>$($_.RuleName)</td>
            <td><a href='$mitreURL' target='_blank'>$($_.MITRE)</a></td>
            <td>$($_.EventID)</td>
            <td>$($_.Count)</td>
            <td>$($_.Source)</td>
        </tr>"
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SOC SIEM Dashboard</title>
<style>
  :root { --bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--dim:#8b949e;
          --critical:#ff4444;--high:#ff8800;--medium:#f0c040;--low:#58a6ff;--green:#3fb950; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { background:var(--bg); color:var(--text); font-family:'Courier New',monospace; padding:20px; }
  h1 { font-size:1.6rem; color:var(--low); border-bottom:1px solid var(--border); padding-bottom:10px; margin-bottom:20px; }
  .subtitle { color:var(--dim); font-size:.85rem; margin-top:4px; }
  .stat-grid { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:24px; }
  .stat-card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:16px; text-align:center; }
  .stat-card .num { font-size:2.2rem; font-weight:bold; }
  .stat-card .lbl { font-size:.75rem; color:var(--dim); text-transform:uppercase; letter-spacing:1px; margin-top:4px; }
  .c-critical .num { color:var(--critical); } .c-high .num { color:var(--high); }
  .c-medium .num { color:var(--medium); }   .c-low .num  { color:var(--low); }
  table { width:100%; border-collapse:collapse; background:var(--panel); border-radius:8px; overflow:hidden; font-size:.82rem; }
  th { background:#1c2128; color:var(--dim); text-align:left; padding:10px 12px; text-transform:uppercase; font-size:.72rem; letter-spacing:1px; }
  td { padding:9px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
  td a { color:var(--low); text-decoration:none; } td a:hover { text-decoration:underline; }
  tr:hover td { background:#1c2128; }
  .badge { padding:2px 8px; border-radius:4px; font-size:.72rem; font-weight:bold; }
  .badge-critical { background:rgba(255,68,68,.2); color:var(--critical); border:1px solid var(--critical); }
  .badge-high     { background:rgba(255,136,0,.2); color:var(--high);     border:1px solid var(--high); }
  .badge-medium   { background:rgba(240,192,64,.2); color:var(--medium);  border:1px solid var(--medium); }
  .badge-low      { background:rgba(88,166,255,.2); color:var(--low);     border:1px solid var(--low); }
  .footer { margin-top:20px; color:var(--dim); font-size:.75rem; text-align:center; }
</style>
</head>
<body>
<h1>⚡ SOC SIEM Dashboard</h1>
<p class="subtitle">Generated: $genTime &nbsp;|&nbsp; SOC Level 1 Analyst Toolkit v1.0.0</p>
<br>
<div class="stat-grid">
  <div class="stat-card c-critical"><div class="num">$critical</div><div class="lbl">Critical</div></div>
  <div class="stat-card c-high"><div class="num">$high</div><div class="lbl">High</div></div>
  <div class="stat-card c-medium"><div class="num">$medium</div><div class="lbl">Medium</div></div>
  <div class="stat-card c-low"><div class="num">$low</div><div class="lbl">Low</div></div>
</div>
<table>
<thead><tr><th>Timestamp</th><th>Severity</th><th>Rule ID</th><th>Alert Name</th><th>MITRE ATT&CK</th><th>Event ID</th><th>Count</th><th>Source</th></tr></thead>
<tbody>
$($rows -join "`n")
</tbody>
</table>
<div class="footer">SOC SIEM Toolkit &nbsp;|&nbsp; MITRE ATT&CK® Framework &nbsp;|&nbsp; For authorized use only</div>
</body>
</html>
"@

    $html | Out-File -FilePath $file -Encoding UTF8
    Write-Alert "INFO" "HTML dashboard saved: $file"
    return $file
}

# ── MAIN ───────────────────────────────────────────────────────────────────────
Write-Banner

$allAlerts = [System.Collections.Generic.List[PSCustomObject]]::new()

switch ($LogSource) {
    "WindowsEvent" {
        $allAlerts.AddRange((Get-WindowsEventAlerts -HoursBack $HoursBack))
    }
    "Syslog" {
        $allAlerts.AddRange((Get-SyslogAlerts -LogFilePath $LogPath))
    }
    "All" {
        $allAlerts.AddRange((Get-WindowsEventAlerts -HoursBack $HoursBack))
        if ($LogPath) { $allAlerts.AddRange((Get-SyslogAlerts -LogFilePath $LogPath)) }
    }
}

if ($AlertOnly) {
    $allAlerts = $allAlerts | Where-Object { $_.Severity -in "CRITICAL","HIGH" }
}

Get-AlertSummary -Alerts $allAlerts

$csvFile = Export-AlertsCSV -Alerts $allAlerts -OutputDir $OutputDir

if ($GenerateHTML -or $true) {
    $htmlFile = Export-HTMLDashboard -Alerts $allAlerts -OutputDir $OutputDir
    Write-Host "`n  Open the dashboard: " -ForegroundColor Green -NoNewline
    Write-Host $htmlFile -ForegroundColor White
}

Write-Host "`n  ✔ Analysis complete.`n" -ForegroundColor Green
