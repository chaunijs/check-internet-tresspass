# Check-ConnectionsAndProcesses.ps1 - Module 3: Suspicious Connections & Process Inspection
# Strictly read-only inspection of active TCP connections, listening ports, process binaries, signatures, and optional RDAP/ASN lookup.

function Get-IpAsnInfo {
    param([Parameter(Mandatory)][string]$IPAddress)

    try {
        $uri = "https://rdap.org/ip/$IPAddress"
        $resp = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 4 -ErrorAction Stop

        $netName = if ($resp.name) { $resp.name } else { 'Unknown' }
        $country = if ($resp.country) { $resp.country } else { '' }
        $orgName = ''

        if ($resp.entities) {
            foreach ($ent in $resp.entities) {
                if ($ent.vcardArray -and $ent.vcardArray.Count -ge 2) {
                    foreach ($item in $ent.vcardArray[1]) {
                        if ($item -is [System.Collections.IList] -and $item.Count -ge 4 -and $item[0] -eq 'fn') {
                            $orgName = $item[3]
                            break
                        }
                    }
                }
                if ($orgName) { break }
            }
        }

        $asn = ''
        if ($resp.PSObject.Properties['arin_originas0_originautnums'] -and $resp.arin_originas0_originautnums) {
            $asn = "AS$($resp.arin_originas0_originautnums -join ',AS')"
        }

        $label = @($orgName, $netName, $asn, $country) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        if ($label.Count -eq 0) { return 'RDAP record returned (no org name)' }
        return ($label -join ' | ')
    }
    catch {
        return "Lookup unavailable ($($_.Exception.Message))"
    }
}

function Test-IsUnusualExecutablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }

    $patterns = @(
        '\\AppData\\Local\\Temp\\',
        '\\Windows\\Temp\\',
        '\\Users\\Public\\',
        '\\AppData\\Roaming\\',
        '\\ProgramData\\[^\\]+\.exe$',
        '\\Temp\\'
    )
    foreach ($p in $patterns) {
        if ($Path -match $p) { return $true }
    }
    return $false
}

function Invoke-ConnectionsAndProcessesCheck {
    param(
        [switch]$SkipWhois,
        [int]$MaxWhoisLookups = 10
    )

    $findings = New-Object System.Collections.Generic.List[object]
    $telemetry = [ordered]@{
        EstablishedConnections = @()
        ListeningPorts         = @()
        ExternalIpWhois        = @()
        SuspiciousProcesses    = @()
    }

    # 1. Build PID -> Process metadata map
    $procMap = @{}
    $cimProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue
    foreach ($p in $cimProcs) {
        $procMap[[int]$p.ProcessId] = [PSCustomObject]@{
            Name           = $p.Name
            ExecutablePath = Expand-ExecutablePath -Path $p.ExecutablePath
            CommandLine    = $p.CommandLine
        }
    }

    # Supplement with Get-Process for any missing entries
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        if (-not $procMap.ContainsKey($_.Id)) {
            $exePath = ''
            try { $exePath = $_.Path } catch { $exePath = '' }
            $procMap[$_.Id] = [PSCustomObject]@{
                Name           = $_.ProcessName
                ExecutablePath = Expand-ExecutablePath -Path $exePath
                CommandLine    = ''
            }
        }
    }

    # Cache Authenticode signatures per unique path
    $sigCache = @{}
    function Get-CachedSignatureStatus {
        param([string]$FilePath)
        if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -ErrorAction SilentlyContinue)) {
            return 'Unknown (Path Unavailable)'
        }
        if (-not $sigCache.ContainsKey($FilePath)) {
            try {
                $sig = Get-AuthenticodeSignature -FilePath $FilePath -ErrorAction Stop
                $sigCache[$FilePath] = $sig.Status.ToString()
            }
            catch {
                $sigCache[$FilePath] = 'Error'
            }
        }
        return $sigCache[$FilePath]
    }

    # 2. Query Established & Listening TCP connections
    $tcpConns = Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Where-Object { $_.State -in @('Established', 'Listen') }

    $establishedList = New-Object System.Collections.Generic.List[object]
    $listeningList   = New-Object System.Collections.Generic.List[object]
    $suspiciousList  = New-Object System.Collections.Generic.List[object]
    $seenSuspiciousPids = @{}
    $externalIPs = New-Object System.Collections.Generic.HashSet[string]

    foreach ($conn in $tcpConns) {
        $procId = [int]$conn.OwningProcess
        $pInfo = if ($procMap.ContainsKey($procId)) { $procMap[$procId] } else {
            [PSCustomObject]@{ Name = "PID $procId"; ExecutablePath = ''; CommandLine = '' }
        }

        $sigStatus = if ($procId -in @(0, 4)) { 'System' } else { Get-CachedSignatureStatus -FilePath $pInfo.ExecutablePath }
        $isUnusualPath = Test-IsUnusualExecutablePath -Path $pInfo.ExecutablePath

        $entry = [PSCustomObject]@{
            State          = $conn.State.ToString()
            LocalAddress   = $conn.LocalAddress
            LocalPort      = $conn.LocalPort
            RemoteAddress  = $conn.RemoteAddress
            RemotePort     = $conn.RemotePort
            PID            = $procId
            ProcessName    = $pInfo.Name
            ExecutablePath = $pInfo.ExecutablePath
            Signature      = $sigStatus
            UnusualPath    = $isUnusualPath
        }

        if ($conn.State -eq 'Established') {
            $establishedList.Add($entry)
            if (-not (Test-IsPrivateOrLoopbackIP -IPAddress $conn.RemoteAddress)) {
                [void]$externalIPs.Add($conn.RemoteAddress)
            }
        }
        else {
            $listeningList.Add($entry)
        }

        # Flag suspicious network-active processes
        $isUnsigned = ($sigStatus -notin @('Valid', 'System', 'Unknown (Path Unavailable)'))
        if (($isUnsigned -or $isUnusualPath) -and -not $seenSuspiciousPids.ContainsKey($procId)) {
            $seenSuspiciousPids[$procId] = $true
            $suspiciousList.Add($entry)
        }
    }

    $telemetry.EstablishedConnections = $establishedList.ToArray()
    $telemetry.ListeningPorts         = $listeningList.ToArray()
    $telemetry.SuspiciousProcesses    = $suspiciousList.ToArray()

    # 3. Evaluate findings for suspicious processes
    $unusualUnsigned = @($suspiciousList | Where-Object { $_.UnusualPath -and $_.Signature -ne 'Valid' })
    $unsignedOnly    = @($suspiciousList | Where-Object { -not $_.UnusualPath -and $_.Signature -notin @('Valid', 'System', 'Unknown (Path Unavailable)') })
    $unusualSigned   = @($suspiciousList | Where-Object { $_.UnusualPath -and $_.Signature -eq 'Valid' })

    if ($unusualUnsigned.Count -gt 0) {
        $names = ($unusualUnsigned | ForEach-Object { "$($_.ProcessName) (PID $($_.PID): $($_.ExecutablePath))" }) -join '; '
        $findings.Add((New-DiagnosticFinding -Category 'Processes' -CauseBucket 'Local_Software_Malware' -Severity 'INVESTIGATE' `
            -Title "Unsigned Network-Active Process in Unusual Directory ($($unusualUnsigned.Count))" `
            -Details "Detected unsigned executable(s) with active network sockets in Temp/AppData/Public paths: $names" `
            -Recommendation 'Verify the origin of these executables immediately and scan with Windows Defender or VirusTotal.'))
    }

    if ($unsignedOnly.Count -gt 0) {
        $names = ($unsignedOnly | ForEach-Object { "$($_.ProcessName) (PID $($_.PID), Sig=$($_.Signature): $($_.ExecutablePath))" }) -join '; '
        $findings.Add((New-DiagnosticFinding -Category 'Processes' -CauseBucket 'Local_Software_Malware' -Severity 'WARNING' `
            -Title "Unsigned Network-Active Executables ($($unsignedOnly.Count))" `
            -Details "Processes without a valid Authenticode signature are communicating on the network: $names" `
            -Recommendation 'Confirm these belong to software you intentionally installed (e.g., developer tools or open-source utilities).'))
    }

    if ($unusualSigned.Count -gt 0) {
        $names = ($unusualSigned | ForEach-Object { "$($_.ProcessName) (PID $($_.PID): $($_.ExecutablePath))" }) -join '; '
        $findings.Add((New-DiagnosticFinding -Category 'Processes' -CauseBucket 'None' -Severity 'WARNING' `
            -Title "Signed Process Running from User/AppData Directory ($($unusualSigned.Count))" `
            -Details "Validly signed processes running from user-writable paths (common for chat/updater apps, but worth noting): $names"))
    }

    if ($unusualUnsigned.Count -eq 0 -and $unsignedOnly.Count -eq 0) {
        $findings.Add((New-DiagnosticFinding -Category 'Processes' -CauseBucket 'None' -Severity 'OK' `
            -Title "Network-Active Processes Verified ($($establishedList.Count) Established, $($listeningList.Count) Listening)" `
            -Details 'No unsigned executables with active network connections were detected (note: some system/protected processes require Administrator privileges to inspect their file paths).'))
    }

    # Check for externally exposed listening ports (0.0.0.0 or ::) on non-standard ports
    $exposedListeners = @($listeningList | Where-Object {
        ($_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::') -and
        $_.LocalPort -notin @(135, 445, 5040, 5353, 5355, 7680)
    })
    if ($exposedListeners.Count -gt 0) {
        $portSummary = ($exposedListeners | Select-Object -First 10 | ForEach-Object { "$($_.ProcessName):$($_.LocalPort)" }) -join ', '
        $findings.Add((New-DiagnosticFinding -Category 'Processes' -CauseBucket 'Local_Software_Malware' -Severity 'WARNING' `
            -Title "All-Interface Listening Ports Detected ($($exposedListeners.Count))" `
            -Details "Ports listening on 0.0.0.0 / :: include: $portSummary" `
            -Recommendation 'Verify you expect these services to accept incoming LAN/network connections.'))
    }

    # 4. Optional RDAP / ASN Lookup on External IPs
    if (-not $SkipWhois -and $externalIPs.Count -gt 0) {
        $whoisResults = @()
        $targets = $externalIPs | Select-Object -First $MaxWhoisLookups
        foreach ($ip in $targets) {
            $owner = Get-IpAsnInfo -IPAddress $ip
            $procs = ($establishedList | Where-Object { $_.RemoteAddress -eq $ip } | Select-Object -ExpandProperty ProcessName -Unique) -join ', '
            $whoisResults += [PSCustomObject]@{
                RemoteIP  = $ip
                Processes = $procs
                OwnerAsn  = $owner
            }
        }
        $telemetry.ExternalIpWhois = $whoisResults
        $findings.Add((New-DiagnosticFinding -Category 'Processes' -CauseBucket 'None' -Severity 'OK' `
            -Title "External IP Ownership Lookup ($($whoisResults.Count) of $($externalIPs.Count) unique IPs)" `
            -Details 'Performed read-only RDAP lookups for unfamiliar external IPs. See External IP Ownership table in report.'))
    }

    return [PSCustomObject]@{
        Findings  = $findings
        Telemetry = $telemetry
    }
}
