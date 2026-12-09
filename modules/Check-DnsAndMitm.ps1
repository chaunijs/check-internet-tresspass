# Check-DnsAndMitm.ps1 - Module 4: DNS Hijacking, Proxy & Traffic Tampering (MITM) Check
# Strictly read-only inspection of DNS settings, hosts file, proxy config, DoH comparison, and TLS certificate issuers.

function Invoke-TlsCertCheck {
    param(
        [Parameter(Mandatory)][string]$HostName,
        [int]$Port = 443
    )

    $client = $null
    $ssl = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(4000, $false)) {
            return [PSCustomObject]@{ Host = $HostName; Success = $false; Issuer = 'Connection timeout'; Subject = ''; NotAfter = '' }
        }
        $client.EndConnect($iar)

        $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, { $true })
        $ssl.ReadTimeout = 4000
        $ssl.AuthenticateAsClient($HostName)
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)

        return [PSCustomObject]@{
            Host       = $HostName
            Success    = $true
            Subject    = $cert.Subject
            Issuer     = $cert.Issuer
            Thumbprint = $cert.Thumbprint
            NotAfter   = $cert.NotAfter.ToString('yyyy-MM-dd')
        }
    }
    catch {
        return [PSCustomObject]@{
            Host       = $HostName
            Success    = $false
            Subject    = ''
            Issuer     = "TLS Error: $($_.Exception.Message)"
            Thumbprint = ''
            NotAfter   = ''
        }
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        if ($client) { $client.Dispose() }
    }
}

function Invoke-DnsAndMitmCheck {
    $findings = New-Object System.Collections.Generic.List[object]
    $telemetry = [ordered]@{
        DnsServers    = @()
        HostsEntries  = @()
        ProxySettings = $null
        DnsComparison = @()
        TlsCerts      = @()
    }

    # 1. Windows DNS Client Server Addresses
    $dnsServers = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0 } |
        ForEach-Object {
            [PSCustomObject]@{
                Interface = $_.InterfaceAlias
                Servers   = ($_.ServerAddresses -join ', ')
            }
        }
    $telemetry.DnsServers = @($dnsServers)

    if ($dnsServers) {
        $dnsSummary = ($dnsServers | ForEach-Object { "$($_.Interface): [$($_.Servers)]" }) -join '; '
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'None' -Severity 'OK' `
            -Title 'Configured IPv4 DNS Servers' `
            -Details $dnsSummary))
    }

    # 2. Hosts File Inspection
    $hostsPath = Join-Path -Path $env:SystemRoot -ChildPath 'System32\drivers\etc\hosts'
    $customHosts = @()
    if (Test-Path -LiteralPath $hostsPath) {
        $lines = Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue
        foreach ($line in $lines) {
            $trimmed = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith('#')) { continue }
            if ($trimmed -notmatch '^(127\.0\.0\.1|::1)\s+localhost(\s|$)') {
                $customHosts += $trimmed
            }
        }
    }
    $telemetry.HostsEntries = $customHosts

    if ($customHosts.Count -gt 0) {
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'DNS_Proxy_Tampering' -Severity 'INVESTIGATE' `
            -Title "Non-Default Entries in Windows Hosts File ($($customHosts.Count))" `
            -Details "Custom entries found in ${hostsPath}: $($customHosts -join ' | ')" `
            -Recommendation 'Verify each entry was added intentionally (e.g., local dev) and not to redirect security/banking domains.'))
    }
    else {
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'None' -Severity 'OK' `
            -Title 'Windows Hosts File Clean' `
            -Details "No non-default domain overrides found in $hostsPath."))
    }

    # 3. System Proxy & WinHTTP Settings
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $proxyEnable = 0
    $proxyServer = ''
    $autoConfigUrl = ''
    try {
        $props = Get-ItemProperty -LiteralPath $inetKey -ErrorAction Stop
        $proxyEnable   = if ($null -ne $props.ProxyEnable) { [int]$props.ProxyEnable } else { 0 }
        $proxyServer   = if ($props.ProxyServer) { $props.ProxyServer } else { '' }
        $autoConfigUrl = if ($props.AutoConfigURL) { $props.AutoConfigURL } else { '' }
    }
    catch {}

    $winhttpRaw = ''
    $winhttpProxyActive = $false
    try {
        $winhttpOut = & netsh.exe winhttp show proxy 2>&1
        $winhttpRaw = ($winhttpOut | Out-String).Trim()
        if ($winhttpRaw -notmatch 'Direct access \(no proxy server\)') {
            $winhttpProxyActive = $true
        }
    }
    catch {}

    $telemetry.ProxySettings = [PSCustomObject]@{
        WinInetProxyEnabled = ($proxyEnable -eq 1)
        WinInetProxyServer  = $proxyServer
        AutoConfigURL       = $autoConfigUrl
        WinHttpRaw          = $winhttpRaw
    }

    if ($proxyEnable -eq 1 -or -not [string]::IsNullOrWhiteSpace($autoConfigUrl) -or $winhttpProxyActive) {
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'DNS_Proxy_Tampering' -Severity 'INVESTIGATE' `
            -Title 'Active System or WinHTTP Proxy Detected' `
            -Details "ProxyEnable=$proxyEnable, ProxyServer='$proxyServer', AutoConfigURL='$autoConfigUrl', WinHTTP='$($winhttpRaw -replace "`r?`n", ' ')'. Unauthorized proxies can intercept or block traffic." `
            -Recommendation 'Confirm whether you configured a VPN/corporate proxy; otherwise disable the unexpected proxy in Windows Settings.'))
    }
    else {
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'None' -Severity 'OK' `
            -Title 'No System or WinHTTP Proxy Configured' `
            -Details 'WinINET ProxyEnable=0, no PAC AutoConfigURL, and WinHTTP is set to Direct access.'))
    }

    # 4. DNS Resolution Comparison: Local System DNS vs Cloudflare DoH (1.1.1.1)
    $compareDomains = @('www.google.com', 'www.microsoft.com', 'github.com')
    $dnsCompList = @()
    $tamperCount = 0

    foreach ($dom in $compareDomains) {
        $localIPs = @()
        try {
            $localIPs = @([System.Net.Dns]::GetHostAddresses($dom) |
                Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
                ForEach-Object { $_.IPAddressToString })
        }
        catch {}

        $dohIPs = @()
        try {
            $dohResp = Invoke-RestMethod -Uri "https://cloudflare-dns.com/dns-query?name=$dom&type=A" `
                -Headers @{ Accept = 'application/dns-json' } -TimeoutSec 4 -ErrorAction Stop
            if ($dohResp.Answer) {
                $dohIPs = @($dohResp.Answer | Where-Object { $_.type -eq 1 } | ForEach-Object { $_.data })
            }
        }
        catch {}

        # Flag if local DNS returns a private/loopback IP for a public site, or fails while DoH succeeds
        $localPrivate = @($localIPs | Where-Object { Test-IsPrivateOrLoopbackIP -IPAddress $_ })
        $status = 'Match/Normal'
        if ($localPrivate.Count -gt 0) {
            $status = 'SUSPICIOUS: Local DNS returned private/loopback IP'
            $tamperCount++
        }
        elseif ($localIPs.Count -eq 0 -and $dohIPs.Count -gt 0) {
            $status = 'MISMATCH: Local DNS failed while DoH succeeded'
            $tamperCount++
        }
        elseif ($dohIPs.Count -eq 0) {
            $status = 'DoH unreachable (cannot compare)'
        }

        $dnsCompList += [PSCustomObject]@{
            Domain   = $dom
            LocalDNS = ($localIPs -join ', ')
            DoH_1111 = ($dohIPs -join ', ')
            Status   = $status
        }
    }
    $telemetry.DnsComparison = $dnsCompList

    if ($tamperCount -gt 0) {
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'DNS_Proxy_Tampering' -Severity 'INVESTIGATE' `
            -Title 'DNS Resolution Discrepancy Detected' `
            -Details 'Local DNS returned a private/loopback IP or failed for public domains that resolved via Cloudflare DoH. See DNS Comparison table.' `
            -Recommendation 'Check router DNS settings and Windows adapter DNS servers.'))
    }
    else {
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'None' -Severity 'OK' `
            -Title 'DNS Resolution Consistent with Trusted DoH' `
            -Details 'No sinkholing or local-IP hijacking observed when comparing system DNS against 1.1.1.1 DoH.'))
    }

    # 5. SSL/TLS Certificate Issuer Verification
    $tlsSites = @('www.google.com', 'www.microsoft.com', 'github.com', 'www.cloudflare.com')
    $expectedIssuers = 'Google Trust Services|DigiCert|Sectigo|GlobalSign|Entrust|Microsoft|Cloudflare|Let''s Encrypt|Amazon|GTS CA|WR\d|WE\d'
    $tlsResults = @()
    $unexpectedIssuers = @()

    foreach ($site in $tlsSites) {
        $res = Invoke-TlsCertCheck -HostName $site
        $tlsResults += $res
        if ($res.Success -and ($res.Issuer -notmatch $expectedIssuers)) {
            $unexpectedIssuers += "$($res.Host) -> Issuer: $($res.Issuer)"
        }
    }
    $telemetry.TlsCerts = $tlsResults

    if ($unexpectedIssuers.Count -gt 0) {
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'DNS_Proxy_Tampering' -Severity 'INVESTIGATE' `
            -Title 'Unexpected TLS Certificate Issuer Detected (Possible MITM)' `
            -Details "One or more standard HTTPS sites presented an unexpected certificate issuer: $($unexpectedIssuers -join '; '). Note: corporate/antivirus HTTPS scanning proxies can also cause this." `
            -Recommendation 'Verify whether an antivirus HTTPS-scanning feature or corporate proxy is installed; otherwise treat as potential TLS interception.'))
    }
    else {
        $okCount = ($tlsResults | Where-Object { $_.Success }).Count
        $findings.Add((New-DiagnosticFinding -Category 'DnsMitm' -CauseBucket 'None' -Severity 'OK' `
            -Title "TLS Certificate Issuers Verified ($okCount/$($tlsSites.Count) sites)" `
            -Details 'Standard HTTPS sites presented expected public CA issuers without signs of local TLS interception.'))
    }

    return [PSCustomObject]@{
        Findings  = $findings
        Telemetry = $telemetry
    }
}
