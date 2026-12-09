# Check-Connectivity.ps1 - Module 1: ISP & Connectivity Health Check
# Strictly read-only network reachability, latency, packet loss, DNS, and traceroute checks.

function Measure-PingTarget {
    param(
        [Parameter(Mandatory)][string]$Target,
        [int]$Count = 5,
        [int]$TimeoutMs = 1500
    )

    $ping = New-Object System.Net.NetworkInformation.Ping
    $rtts = New-Object System.Collections.Generic.List[long]
    $success = 0

    try {
        for ($i = 0; $i -lt $Count; $i++) {
            try {
                $reply = $ping.Send($Target, $TimeoutMs)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $success++
                    $rtts.Add($reply.RoundtripTime)
                }
            }
            catch {
                # Count failed send as packet loss
            }
            if ($i -lt ($Count - 1)) {
                Start-Sleep -Milliseconds 120
            }
        }
    }
    finally {
        $ping.Dispose()
    }

    $lossPct = [math]::Round((($Count - $success) / [double]$Count) * 100, 1)
    $avgMs = if ($rtts.Count -gt 0) { [math]::Round(($rtts | Measure-Object -Average).Average, 1) } else { $null }
    $minMs = if ($rtts.Count -gt 0) { ($rtts | Measure-Object -Minimum).Minimum } else { $null }
    $maxMs = if ($rtts.Count -gt 0) { ($rtts | Measure-Object -Maximum).Maximum } else { $null }

    return [PSCustomObject]@{
        Target     = $Target
        Sent       = $Count
        Received   = $success
        LossPct    = $lossPct
        AvgMs      = $avgMs
        MinMs      = $minMs
        MaxMs      = $maxMs
    }
}

function Invoke-ConnectivityCheck {
    $findings = New-Object System.Collections.Generic.List[object]
    $telemetry = [ordered]@{
        DefaultGateway = $null
        GatewayPing    = $null
        InternetPings  = @()
        DnsTests       = @()
        TracerouteHops = @()
    }

    # 1. Discover Default Gateway
    $gwRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object -Property RouteMetric, InterfaceMetric |
        Select-Object -First 1

    $gatewayIP = if ($gwRoute -and $gwRoute.NextHop -and $gwRoute.NextHop -ne '0.0.0.0') {
        $gwRoute.NextHop
    } else {
        (Get-NetIPConfiguration -ErrorAction SilentlyContinue |
            Where-Object { $_.IPv4DefaultGateway } |
            Select-Object -First 1).IPv4DefaultGateway.NextHop
    }

    if ([string]::IsNullOrWhiteSpace($gatewayIP)) {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'ISP_Router_Hardware' -Severity 'INVESTIGATE' `
            -Title 'No IPv4 Default Gateway Detected' `
            -Details 'Windows has no active IPv4 default route (0.0.0.0/0). Local network interface may be disconnected or DHCP failed.' `
            -Recommendation 'Check Wi-Fi/Ethernet connection, cable, or router DHCP status.'))
        return [PSCustomObject]@{ Findings = $findings; Telemetry = $telemetry }
    }

    $telemetry.DefaultGateway = $gatewayIP

    # 2. Ping Default Gateway (local Wi-Fi / LAN / Router health)
    $gwPing = Measure-PingTarget -Target $gatewayIP -Count 5 -TimeoutMs 1500
    $telemetry.GatewayPing = $gwPing

    if ($gwPing.Received -eq 0) {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'ISP_Router_Hardware' -Severity 'INVESTIGATE' `
            -Title "Default Gateway Unreachable ($gatewayIP)" `
            -Details "0/$($gwPing.Sent) ICMP replies from gateway $gatewayIP (100% packet loss). Note: some routers block ICMP, but this often indicates a local Wi-Fi/LAN or router issue." `
            -Recommendation 'Verify Wi-Fi/Ethernet link and router responsiveness.'))
    }
    elseif ($gwPing.LossPct -gt 0 -or $gwPing.AvgMs -ge 50) {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'ISP_Router_Hardware' -Severity 'WARNING' `
            -Title "Local Gateway Latency or Packet Loss ($gatewayIP)" `
            -Details "Gateway ${gatewayIP}: $($gwPing.LossPct)% loss, avg $($gwPing.AvgMs) ms (min $($gwPing.MinMs) ms / max $($gwPing.MaxMs) ms). High local latency or loss points to Wi-Fi interference, weak signal, or router overload." `
            -Recommendation 'Test closer to the router or over Ethernet to isolate Wi-Fi vs router hardware.'))
    }
    else {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'None' -Severity 'OK' `
            -Title "Default Gateway Healthy ($gatewayIP)" `
            -Details "Gateway $gatewayIP responded with $($gwPing.LossPct)% loss, avg $($gwPing.AvgMs) ms (min $($gwPing.MinMs) / max $($gwPing.MaxMs) ms)."))
    }

    # 3. Ping Public Anycast DNS IPs (ISP & Upstream reachability)
    $internetTargets = @('1.1.1.1', '8.8.8.8')
    $internetResults = @()
    foreach ($t in $internetTargets) {
        $res = Measure-PingTarget -Target $t -Count 5 -TimeoutMs 2000
        $internetResults += $res
    }
    $telemetry.InternetPings = $internetResults

    $allFailed = ($internetResults | Where-Object { $_.Received -gt 0 }).Count -eq 0
    $anyLoss   = ($internetResults | Where-Object { $_.LossPct -gt 0 }).Count -gt 0
    $highLat   = ($internetResults | Where-Object { $null -ne $_.AvgMs -and $_.AvgMs -gt 150 }).Count -gt 0

    $summaryLines = ($internetResults | ForEach-Object {
        if ($_.Received -gt 0) { "$($_.Target): $($_.LossPct)% loss, avg $($_.AvgMs) ms (max $($_.MaxMs) ms)" }
        else { "$($_.Target): 100% loss (unreachable)" }
    }) -join '; '

    if ($allFailed) {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'ISP_Router_Hardware' -Severity 'INVESTIGATE' `
            -Title 'No Internet ICMP Reachability' `
            -Details "Failed to reach both 1.1.1.1 and 8.8.8.8 ($summaryLines). If gateway was reachable, the issue is likely on the ISP/modem side." `
            -Recommendation 'Check modem/ONT status lights or contact your ISP.'))
    }
    elseif ($anyLoss -or $highLat) {
        $sev = if (($internetResults | Where-Object { $_.LossPct -ge 20 }).Count -gt 0) { 'INVESTIGATE' } else { 'WARNING' }
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'ISP_Router_Hardware' -Severity $sev `
            -Title 'Internet Packet Loss or High Latency Detected' `
            -Details "$summaryLines. Local gateway loss was $($gwPing.LossPct)% (avg $($gwPing.AvgMs) ms)." `
            -Recommendation 'Compare gateway metrics vs internet metrics: clean gateway + bad internet indicates an ISP or upstream routing problem.'))
    }
    else {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'None' -Severity 'OK' `
            -Title 'Internet Connectivity Healthy' `
            -Details $summaryLines))
    }

    # 4. DNS Resolution Health & Timing
    $testDomains = @('www.google.com', 'www.microsoft.com', 'cloudflare.com')
    $dnsResults = @()
    $dnsFailures = 0
    foreach ($domain in $testDomains) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $ips = [System.Net.Dns]::GetHostAddresses($domain) | ForEach-Object { $_.IPAddressToString }
            $sw.Stop()
            $dnsResults += [PSCustomObject]@{
                Domain    = $domain
                Success   = $true
                ElapsedMs = $sw.ElapsedMilliseconds
                Addresses = ($ips -join ', ')
            }
        }
        catch {
            $sw.Stop()
            $dnsFailures++
            $dnsResults += [PSCustomObject]@{
                Domain    = $domain
                Success   = $false
                ElapsedMs = $sw.ElapsedMilliseconds
                Addresses = $_.Exception.Message
            }
        }
    }
    $telemetry.DnsTests = $dnsResults

    if ($dnsFailures -eq $testDomains.Count) {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'DNS_Proxy_Tampering' -Severity 'INVESTIGATE' `
            -Title 'System DNS Resolution Failing' `
            -Details "All $($testDomains.Count) test domains failed to resolve via system DNS while raw IP checks were attempted." `
            -Recommendation 'Inspect configured DNS servers (Module 4) or test switching DNS to 1.1.1.1 / 8.8.8.8.'))
    }
    elseif ($dnsFailures -gt 0) {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'ISP_Router_Hardware' -Severity 'WARNING' `
            -Title 'Intermittent DNS Resolution Failure' `
            -Details "$dnsFailures of $($testDomains.Count) test domains failed to resolve." `
            -Recommendation 'Check DNS server stability on your router or ISP.'))
    }
    else {
        $avgDns = [math]::Round(($dnsResults | Measure-Object -Property ElapsedMs -Average).Average, 1)
        $sev = if ($avgDns -gt 500) { 'WARNING' } else { 'OK' }
        $bucket = if ($sev -eq 'WARNING') { 'ISP_Router_Hardware' } else { 'None' }
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket $bucket -Severity $sev `
            -Title 'System DNS Resolution Operational' `
            -Details "Resolved $($testDomains.Count)/$($testDomains.Count) test domains with average lookup time $avgDns ms."))
    }

    # 5. Traceroute Hop Analysis (numeric, fast) to 1.1.1.1
    try {
        $tracertOutput = & tracert.exe -d -h 10 -w 800 1.1.1.1 2>&1
        $hopLines = @()
        $timeoutHops = 0
        foreach ($line in $tracertOutput) {
            $s = $line.ToString().Trim()
            if ($s -match '^\d+\s+') {
                $hopLines += $s
                if ($s -match '\*\s+\*\s+\*') {
                    $timeoutHops++
                }
            }
        }
        $telemetry.TracerouteHops = $hopLines

        if ($hopLines.Count -gt 0) {
            $sev = if ($timeoutHops -ge 4 -and $allFailed) { 'WARNING' } else { 'OK' }
            $bucket = if ($sev -eq 'WARNING') { 'ISP_Router_Hardware' } else { 'None' }
            $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket $bucket -Severity $sev `
                -Title "Traceroute to 1.1.1.1 Completed ($($hopLines.Count) hops)" `
                -Details "Observed $($hopLines.Count) hops ($timeoutHops full-timeout hops). See Traceroute section in report for per-hop latency."))
        }
    }
    catch {
        $findings.Add((New-DiagnosticFinding -Category 'Connectivity' -CauseBucket 'None' -Severity 'WARNING' `
            -Title 'Traceroute Unavailable' `
            -Details "Could not run tracert.exe: $($_.Exception.Message)"))
    }

    return [PSCustomObject]@{
        Findings  = $findings
        Telemetry = $telemetry
    }
}
