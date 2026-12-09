# Report-Generator.ps1 - Generates timestamped .txt and .html diagnostic reports
# Strictly formats observed telemetry and findings without speculation.

function ConvertTo-HtmlEncoded {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function Get-ProbableCauseSummary {
    param([Parameter(Mandatory)][array]$Findings)

    $buckets = [ordered]@{
        'ISP_Router_Hardware'    = 'ISP / Router / Hardware issue'
        'Local_LAN_Device'       = 'Local Wi-Fi / LAN unauthorized device'
        'Local_Software_Malware' = 'Suspicious local software / Malware indicator'
        'DNS_Proxy_Tampering'    = 'DNS / Proxy / Network configuration tampering'
    }

    $summary = @()
    foreach ($key in $buckets.Keys) {
        $label = $buckets[$key]
        $items = @($Findings | Where-Object { $_.CauseBucket -eq $key -and $_.Severity -ne 'OK' })
        $invCount  = @($items | Where-Object { $_.Severity -eq 'INVESTIGATE' }).Count
        $warnCount = @($items | Where-Object { $_.Severity -eq 'WARNING' }).Count

        $status = if ($invCount -gt 0) {
            'INVESTIGATE'
        }
        elseif ($warnCount -gt 0) {
            'WARNING'
        }
        else {
            'OK'
        }

        $summary += [PSCustomObject]@{
            BucketKey  = $key
            Label      = $label
            Status     = $status
            InvCount   = $invCount
            WarnCount  = $warnCount
            Findings   = $items
        }
    }
    return $summary
}

function Write-TextReport {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][hashtable]$Metadata,
        [Parameter(Mandatory)][array]$Findings,
        [Parameter(Mandatory)][array]$CauseSummary,
        [Parameter(Mandatory)][hashtable]$Telemetry
    )

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('================================================================================')
    [void]$sb.AppendLine('  WINDOWS NETWORK & ENDPOINT SECURITY DIAGNOSTIC REPORT (READ-ONLY)')
    [void]$sb.AppendLine('================================================================================')
    [void]$sb.AppendLine("Generated At   : $($Metadata.GeneratedAt)")
    [void]$sb.AppendLine("Computer Name  : $($Metadata.ComputerName)")
    [void]$sb.AppendLine("User Context   : $($Metadata.UserName)")
    [void]$sb.AppendLine("Admin Rights   : $($Metadata.IsAdmin)")
    [void]$sb.AppendLine("Total Findings : OK=$($Metadata.OkCount) | WARNING=$($Metadata.WarnCount) | INVESTIGATE=$($Metadata.InvCount)")
    [void]$sb.AppendLine('')

    [void]$sb.AppendLine('--------------------------------------------------------------------------------')
    [void]$sb.AppendLine('  PROBABLE CAUSE SUMMARY (BASED STRICTLY ON OBSERVABLE EVIDENCE)')
    [void]$sb.AppendLine('--------------------------------------------------------------------------------')
    foreach ($c in $CauseSummary) {
        [void]$sb.AppendLine("[$($c.Status)] $($c.Label) (Investigate: $($c.InvCount), Warning: $($c.WarnCount))")
        if ($c.Findings.Count -eq 0) {
            [void]$sb.AppendLine('    - No adverse indicators observed.')
        }
        else {
            foreach ($f in $c.Findings) {
                [void]$sb.AppendLine("    - [$($f.Severity)] $($f.Title): $($f.Details)")
            }
        }
        [void]$sb.AppendLine('')
    }

    [void]$sb.AppendLine('--------------------------------------------------------------------------------')
    [void]$sb.AppendLine('  DETAILED DIAGNOSTIC FINDINGS')
    [void]$sb.AppendLine('--------------------------------------------------------------------------------')
    foreach ($f in $Findings) {
        [void]$sb.AppendLine("[$($f.Severity)] [$($f.Category)] $($f.Title)")
        [void]$sb.AppendLine("    Evidence : $($f.Details)")
        if (-not [string]::IsNullOrWhiteSpace($f.Recommendation)) {
            [void]$sb.AppendLine("    Action   : $($f.Recommendation)")
        }
        [void]$sb.AppendLine('')
    }

    # Telemetry Appendices
    if ($Telemetry.Connectivity -and $Telemetry.Connectivity.TracerouteHops.Count -gt 0) {
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine('  APPENDIX A: TRACEROUTE HOPS TO 1.1.1.1')
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        foreach ($h in $Telemetry.Connectivity.TracerouteHops) { [void]$sb.AppendLine("  $h") }
        [void]$sb.AppendLine('')
    }

    if ($Telemetry.LocalNetwork -and $Telemetry.LocalNetwork.ArpDevices.Count -gt 0) {
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine('  APPENDIX B: DETECTED LOCAL NETWORK DEVICES (ARP TABLE)')
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine(($Telemetry.LocalNetwork.ArpDevices | Format-Table -AutoSize | Out-String))
    }

    if ($Telemetry.Processes -and $Telemetry.Processes.ExternalIpWhois.Count -gt 0) {
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine('  APPENDIX C: EXTERNAL IP OWNERSHIP (RDAP / ASN LOOKUP)')
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine(($Telemetry.Processes.ExternalIpWhois | Format-Table -AutoSize | Out-String))
    }

    if ($Telemetry.Processes -and $Telemetry.Processes.EstablishedConnections.Count -gt 0) {
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine('  APPENDIX D: ACTIVE ESTABLISHED TCP CONNECTIONS')
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine(($Telemetry.Processes.EstablishedConnections |
            Select-Object PID, ProcessName, LocalAddress, LocalPort, RemoteAddress, RemotePort, Signature, ExecutablePath |
            Format-Table -AutoSize | Out-String))
    }

    if ($Telemetry.Processes -and $Telemetry.Processes.ListeningPorts.Count -gt 0) {
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine('  APPENDIX E: OPEN LISTENING TCP PORTS')
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine(($Telemetry.Processes.ListeningPorts |
            Select-Object PID, ProcessName, LocalAddress, LocalPort, Signature, ExecutablePath |
            Format-Table -AutoSize | Out-String))
    }

    if ($Telemetry.DnsMitm -and $Telemetry.DnsMitm.DnsComparison.Count -gt 0) {
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine('  APPENDIX F: DNS COMPARISON (LOCAL VS CLOUDFLARE DoH 1.1.1.1)')
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine(($Telemetry.DnsMitm.DnsComparison | Format-Table -AutoSize | Out-String))
    }

    if ($Telemetry.DnsMitm -and $Telemetry.DnsMitm.TlsCerts.Count -gt 0) {
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine('  APPENDIX G: TLS/SSL CERTIFICATE ISSUERS')
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine(($Telemetry.DnsMitm.TlsCerts | Select-Object Host, Success, Issuer, NotAfter | Format-Table -AutoSize | Out-String))
    }

    if ($Telemetry.MalwareIndicators -and $Telemetry.MalwareIndicators.TopDiskWriters.Count -gt 0) {
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine('  APPENDIX H: TOP DISK-WRITING PROCESSES')
        [void]$sb.AppendLine('--------------------------------------------------------------------------------')
        [void]$sb.AppendLine(($Telemetry.MalwareIndicators.TopDiskWriters | Format-Table -AutoSize | Out-String))
    }

    [System.IO.File]::WriteAllText($FilePath, $sb.ToString(), [System.Text.Encoding]::UTF8)
}

function ConvertTo-HtmlTable {
    param(
        [AllowNull()][AllowEmptyCollection()][array]$Items = @(),
        [Parameter(Mandatory)][string[]]$Columns
    )
    if (-not $Items -or $Items.Count -eq 0) {
        return '<p class="muted">No entries recorded.</p>'
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<table><thead><tr>')
    foreach ($col in $Columns) {
        [void]$sb.AppendLine("<th>$(ConvertTo-HtmlEncoded $col)</th>")
    }
    [void]$sb.AppendLine('</tr></thead><tbody>')
    foreach ($item in $Items) {
        [void]$sb.AppendLine('<tr>')
        foreach ($col in $Columns) {
            $val = [string]$item.$col
            [void]$sb.AppendLine("<td>$(ConvertTo-HtmlEncoded $val)</td>")
        }
        [void]$sb.AppendLine('</tr>')
    }
    [void]$sb.AppendLine('</tbody></table>')
    return $sb.ToString()
}

function Write-HtmlReport {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][hashtable]$Metadata,
        [Parameter(Mandatory)][array]$Findings,
        [Parameter(Mandatory)][array]$CauseSummary,
        [Parameter(Mandatory)][hashtable]$Telemetry
    )

    $causeCards = foreach ($c in $CauseSummary) {
        $badgeClass = "badge-$($c.Status.ToLower())"
        $listHtml = if ($c.Findings.Count -eq 0) {
            '<p class="muted">No adverse indicators observed.</p>'
        } else {
            $itemsHtml = ($c.Findings | ForEach-Object {
                "<li><span class='badge badge-$($_.Severity.ToLower())'>[$($_.Severity)]</span> <strong>$(ConvertTo-HtmlEncoded $_.Title)</strong>: $(ConvertTo-HtmlEncoded $_.Details)</li>"
            }) -join "`n"
            "<ul>$itemsHtml</ul>"
        }
        "<div class='card'><h3><span class='badge $badgeClass'>[$($c.Status)]</span> $(ConvertTo-HtmlEncoded $c.Label)</h3>$listHtml</div>"
    }

    $findingsRows = ($Findings | ForEach-Object {
        $cls = "badge-$($_.Severity.ToLower())"
        "<tr><td><span class='badge $cls'>[$($_.Severity)]</span></td><td>$(ConvertTo-HtmlEncoded $_.Category)</td><td><strong>$(ConvertTo-HtmlEncoded $_.Title)</strong></td><td>$(ConvertTo-HtmlEncoded $_.Details)</td><td>$(ConvertTo-HtmlEncoded $_.Recommendation)</td></tr>"
    }) -join "`n"

    $arpTable   = if ($Telemetry.LocalNetwork) { ConvertTo-HtmlTable -Items $Telemetry.LocalNetwork.ArpDevices -Columns @('IPAddress','MacAddress','State','Interface') } else { '' }
    $whoisTable = if ($Telemetry.Processes) { ConvertTo-HtmlTable -Items $Telemetry.Processes.ExternalIpWhois -Columns @('RemoteIP','Processes','OwnerAsn') } else { '' }
    $estTable   = if ($Telemetry.Processes) { ConvertTo-HtmlTable -Items $Telemetry.Processes.EstablishedConnections -Columns @('PID','ProcessName','LocalAddress','LocalPort','RemoteAddress','RemotePort','Signature','ExecutablePath') } else { '' }
    $lstTable   = if ($Telemetry.Processes) { ConvertTo-HtmlTable -Items $Telemetry.Processes.ListeningPorts -Columns @('PID','ProcessName','LocalAddress','LocalPort','Signature','ExecutablePath') } else { '' }
    $dnsTable   = if ($Telemetry.DnsMitm) { ConvertTo-HtmlTable -Items $Telemetry.DnsMitm.DnsComparison -Columns @('Domain','LocalDNS','DoH_1111','Status') } else { '' }
    $tlsTable   = if ($Telemetry.DnsMitm) { ConvertTo-HtmlTable -Items $Telemetry.DnsMitm.TlsCerts -Columns @('Host','Success','Issuer','NotAfter') } else { '' }
    $diskTable  = if ($Telemetry.MalwareIndicators) { ConvertTo-HtmlTable -Items $Telemetry.MalwareIndicators.TopDiskWriters -Columns @('Name','PID','WriteMBPerSec','ReadMBPerSec','PercentCPU') } else { '' }
    $tracePre   = if ($Telemetry.Connectivity -and $Telemetry.Connectivity.TracerouteHops.Count -gt 0) {
        "<pre>$(ConvertTo-HtmlEncoded ($Telemetry.Connectivity.TracerouteHops -join "`n"))</pre>"
    } else { '<p class="muted">No traceroute data.</p>' }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Network &amp; Endpoint Security Diagnostic Report</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; line-height: 1.5; }
  h1, h2, h3 { color: #f8fafc; margin-top: 24px; }
  .meta { background: #1e293b; padding: 14px 18px; border-radius: 8px; border: 1px solid #334155; display: flex; flex-wrap: wrap; gap: 20px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; margin-top: 12px; }
  .card { background: #1e293b; padding: 14px 18px; border-radius: 8px; border: 1px solid #334155; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 12px; }
  .badge-ok { background: #14532d; color: #86efac; }
  .badge-warning { background: #78350f; color: #fde68a; }
  .badge-investigate { background: #7f1d1d; color: #fca5a5; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; background: #1e293b; font-size: 13px; }
  th, td { border: 1px solid #334155; padding: 8px 10px; text-align: left; vertical-align: top; word-break: break-word; }
  th { background: #0f172a; color: #94a3b8; }
  pre { background: #1e293b; padding: 12px; border-radius: 6px; border: 1px solid #334155; overflow-x: auto; font-size: 12px; }
  .muted { color: #94a3b8; font-style: italic; }
</style>
</head>
<body>
  <h1>Windows Network &amp; Endpoint Security Diagnostic Report (Read-Only)</h1>
  <div class="meta">
    <div><strong>Generated:</strong> $(ConvertTo-HtmlEncoded $Metadata.GeneratedAt)</div>
    <div><strong>Host:</strong> $(ConvertTo-HtmlEncoded $Metadata.ComputerName)</div>
    <div><strong>User:</strong> $(ConvertTo-HtmlEncoded $Metadata.UserName)</div>
    <div><strong>Admin:</strong> $($Metadata.IsAdmin)</div>
    <div><strong>Summary:</strong> <span class="badge badge-ok">[OK] $($Metadata.OkCount)</span> <span class="badge badge-warning">[WARNING] $($Metadata.WarnCount)</span> <span class="badge badge-investigate">[INVESTIGATE] $($Metadata.InvCount)</span></div>
  </div>

  <h2>Probable Cause Summary</h2>
  <div class="grid">
    $($causeCards -join "`n")
  </div>

  <h2>All Diagnostic Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Observable Evidence</th><th>Recommended Next Step</th></tr></thead>
    <tbody>$findingsRows</tbody>
  </table>

  <h2>Local Network Devices (ARP Table)</h2>
  $arpTable

  <h2>External IP Ownership (RDAP / ASN Lookup)</h2>
  $whoisTable

  <h2>DNS Comparison (Local vs Cloudflare DoH 1.1.1.1)</h2>
  $dnsTable

  <h2>TLS Certificate Issuers</h2>
  $tlsTable

  <h2>Traceroute to 1.1.1.1</h2>
  $tracePre

  <h2>Active Established TCP Connections</h2>
  $estTable

  <h2>Open Listening TCP Ports</h2>
  $lstTable

  <h2>Top Disk-Writing Processes</h2>
  $diskTable
</body>
</html>
"@

    [System.IO.File]::WriteAllText($FilePath, $html, [System.Text.Encoding]::UTF8)
}
