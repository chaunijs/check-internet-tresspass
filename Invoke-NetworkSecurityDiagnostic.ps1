<#
.SYNOPSIS
    Safe, read-only Windows network and endpoint security diagnostic tool.

.DESCRIPTION
    Performs non-destructive checks across 5 domains to distinguish ISP/router issues,
    unauthorized local network devices, suspicious local software/malware indicators,
    and DNS/proxy/MITM tampering. Saves timestamped .txt and .html reports to Desktop.

.PARAMETER Format
    Report output format: 'All' (default), 'Txt', or 'Html'.

.PARAMETER OutputDir
    Optional custom output directory. Defaults to the current user's Desktop.

.PARAMETER SkipWhois
    Skip external RDAP/ASN ownership lookups for remote IPs.

.PARAMETER MaxWhoisLookups
    Maximum number of unique external IPs to query via RDAP (default: 10).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-NetworkSecurityDiagnostic.ps1
#>

[CmdletBinding()]
param(
    [ValidateSet('All', 'Txt', 'Html')]
    [string]$Format = 'All',

    [string]$OutputDir = '',

    [switch]$SkipWhois,

    [int]$MaxWhoisLookups = 10
)

$ErrorActionPreference = 'Continue'
$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$modulesDir = Join-Path -Path $scriptRoot -ChildPath 'modules'

# Load modular components
. (Join-Path -Path $modulesDir -ChildPath 'Common.ps1')
. (Join-Path -Path $modulesDir -ChildPath 'Check-Connectivity.ps1')
. (Join-Path -Path $modulesDir -ChildPath 'Check-LocalNetwork.ps1')
. (Join-Path -Path $modulesDir -ChildPath 'Check-ConnectionsAndProcesses.ps1')
. (Join-Path -Path $modulesDir -ChildPath 'Check-DnsAndMitm.ps1')
. (Join-Path -Path $modulesDir -ChildPath 'Check-MalwareIndicators.ps1')
. (Join-Path -Path $modulesDir -ChildPath 'Report-Generator.ps1')

$isAdmin = Test-IsAdministrator
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host '  Windows Network & Endpoint Security Diagnostic (Read-Only)' -ForegroundColor Cyan
Write-Host '================================================================' -ForegroundColor Cyan
if (-not $isAdmin) {
    Write-Host '[INFO] Running without Administrator privileges. Some process paths and protected checks may be limited.' -ForegroundColor Yellow
}
else {
    Write-Host '[INFO] Running with Administrator privileges.' -ForegroundColor Green
}

$allFindings = New-Object System.Collections.Generic.List[object]
$telemetry   = @{}

# Module 1: ISP & Connectivity Health
Write-Host '[1/5] Checking ISP, gateway, latency, DNS, and traceroute...' -ForegroundColor Gray
$m1 = Invoke-SafeCheck -Category 'Connectivity' -CheckName 'Connectivity Health Check' -CauseBucket 'ISP_Router_Hardware' -ScriptBlock {
    Invoke-ConnectivityCheck
}
if ($m1 -and $m1.PSObject.Properties['Findings']) {
    $m1.Findings | ForEach-Object { $allFindings.Add($_) }
    $telemetry['Connectivity'] = $m1.Telemetry
}
elseif ($m1) {
    @($m1) | ForEach-Object { $allFindings.Add($_) }
}

# Module 2: Local Network (Wi-Fi / LAN)
Write-Host '[2/5] Inspecting local Wi-Fi security and ARP neighbor table...' -ForegroundColor Gray
$m2 = Invoke-SafeCheck -Category 'LocalNetwork' -CheckName 'Local Network Check' -CauseBucket 'Local_LAN_Device' -ScriptBlock {
    Invoke-LocalNetworkCheck
}
if ($m2 -and $m2.PSObject.Properties['Findings']) {
    $m2.Findings | ForEach-Object { $allFindings.Add($_) }
    $telemetry['LocalNetwork'] = $m2.Telemetry
}
elseif ($m2) {
    @($m2) | ForEach-Object { $allFindings.Add($_) }
}

# Module 3: Suspicious Connections & Processes
Write-Host '[3/5] Inspecting active TCP connections, listening ports, and binary signatures...' -ForegroundColor Gray
$m3 = Invoke-SafeCheck -Category 'Processes' -CheckName 'Connections & Process Check' -CauseBucket 'Local_Software_Malware' -ScriptBlock {
    Invoke-ConnectionsAndProcessesCheck -SkipWhois:$SkipWhois -MaxWhoisLookups $MaxWhoisLookups
}
if ($m3 -and $m3.PSObject.Properties['Findings']) {
    $m3.Findings | ForEach-Object { $allFindings.Add($_) }
    $telemetry['Processes'] = $m3.Telemetry
}
elseif ($m3) {
    @($m3) | ForEach-Object { $allFindings.Add($_) }
}

# Module 4: DNS Hijacking, Proxy & TLS MITM
Write-Host '[4/5] Checking DNS settings, hosts file, proxies, DoH parity, and TLS issuers...' -ForegroundColor Gray
$m4 = Invoke-SafeCheck -Category 'DnsMitm' -CheckName 'DNS & MITM Check' -CauseBucket 'DNS_Proxy_Tampering' -ScriptBlock {
    Invoke-DnsAndMitmCheck
}
if ($m4 -and $m4.PSObject.Properties['Findings']) {
    $m4.Findings | ForEach-Object { $allFindings.Add($_) }
    $telemetry['DnsMitm'] = $m4.Telemetry
}
elseif ($m4) {
    @($m4) | ForEach-Object { $allFindings.Add($_) }
}

# Module 5: Malware & Ransomware Early Indicators
Write-Host '[5/5] Checking persistence locations, disk-write activity, Defender, and Firewall...' -ForegroundColor Gray
$m5 = Invoke-SafeCheck -Category 'MalwareIndicators' -CheckName 'Malware Indicators Check' -CauseBucket 'Local_Software_Malware' -ScriptBlock {
    Invoke-MalwareIndicatorsCheck
}
if ($m5 -and $m5.PSObject.Properties['Findings']) {
    $m5.Findings | ForEach-Object { $allFindings.Add($_) }
    $telemetry['MalwareIndicators'] = $m5.Telemetry
}
elseif ($m5) {
    @($m5) | ForEach-Object { $allFindings.Add($_) }
}

# Summarize and write reports
$findingsArr  = $allFindings.ToArray()
$causeSummary = Get-ProbableCauseSummary -Findings $findingsArr

$metadata = @{
    GeneratedAt  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    ComputerName = $env:COMPUTERNAME
    UserName     = "$env:USERDOMAIN\$env:USERNAME"
    IsAdmin      = $isAdmin
    OkCount      = @($findingsArr | Where-Object { $_.Severity -eq 'OK' }).Count
    WarnCount    = @($findingsArr | Where-Object { $_.Severity -eq 'WARNING' }).Count
    InvCount     = @($findingsArr | Where-Object { $_.Severity -eq 'INVESTIGATE' }).Count
}

$targetDir = if ([string]::IsNullOrWhiteSpace($OutputDir)) { Get-DesktopPath } else { $OutputDir }
if (-not (Test-Path -LiteralPath $targetDir)) {
    New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
}

$stamp = (Get-Date).ToString('yyyyMMdd_HHmm')
$baseName = "network_security_report_$stamp"
$generatedFiles = @()

if ($Format -in @('All', 'Txt')) {
    $txtPath = Join-Path -Path $targetDir -ChildPath "$baseName.txt"
    Write-TextReport -FilePath $txtPath -Metadata $metadata -Findings $findingsArr -CauseSummary $causeSummary -Telemetry $telemetry
    $generatedFiles += $txtPath
}

if ($Format -in @('All', 'Html')) {
    $htmlPath = Join-Path -Path $targetDir -ChildPath "$baseName.html"
    Write-HtmlReport -FilePath $htmlPath -Metadata $metadata -Findings $findingsArr -CauseSummary $causeSummary -Telemetry $telemetry
    $generatedFiles += $htmlPath
}

Write-Host ''
Write-Host '=== PROBABLE CAUSE SUMMARY ===' -ForegroundColor Cyan
foreach ($c in $causeSummary) {
    $color = switch ($c.Status) {
        'OK'          { 'Green' }
        'WARNING'     { 'Yellow' }
        'INVESTIGATE' { 'Red' }
    }
    Write-Host "[$($c.Status)] $($c.Label) (Investigate: $($c.InvCount), Warning: $($c.WarnCount))" -ForegroundColor $color
}

Write-Host ''
Write-Host "Reports saved to:" -ForegroundColor Cyan
foreach ($f in $generatedFiles) {
    Write-Host "  $f" -ForegroundColor White
}
