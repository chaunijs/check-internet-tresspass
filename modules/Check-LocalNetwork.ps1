# Check-LocalNetwork.ps1 - Module 2: Local Network (Wi-Fi / LAN) Intrusion Check
# Strictly read-only inspection of network interfaces, Wi-Fi encryption, and ARP/neighbor table.

function Invoke-LocalNetworkCheck {
    $findings = New-Object System.Collections.Generic.List[object]
    $telemetry = [ordered]@{
        Adapters   = @()
        WifiInfo   = $null
        ArpDevices = @()
    }

    # 1. Active Network Interfaces
    $adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }
    $ipConfigs = Get-NetIPConfiguration -ErrorAction SilentlyContinue
    $adapterList = @()

    foreach ($ad in $adapters) {
        $cfg = $ipConfigs | Where-Object { $_.InterfaceIndex -eq $ad.ifIndex } | Select-Object -First 1
        $ipv4 = if ($cfg -and $cfg.IPv4Address) { ($cfg.IPv4Address | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', ' } else { '' }
        $gw   = if ($cfg -and $cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway.NextHop } else { '' }
        $dns  = if ($cfg -and $cfg.DNSServer) { ($cfg.DNSServer.ServerAddresses) -join ', ' } else { '' }

        $adapterList += [PSCustomObject]@{
            Name        = $ad.Name
            Description = $ad.InterfaceDescription
            MacAddress  = $ad.MacAddress
            LinkSpeed   = $ad.LinkSpeed
            IPv4        = $ipv4
            Gateway     = $gw
            DnsServers  = $dns
        }
    }
    $telemetry.Adapters = $adapterList

    if ($adapterList.Count -eq 0) {
        $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'ISP_Router_Hardware' -Severity 'INVESTIGATE' `
            -Title 'No Active Network Adapters Found' `
            -Details 'No network interfaces currently report Status = Up.' `
            -Recommendation 'Enable Wi-Fi or connect an Ethernet cable.'))
    }
    else {
        $summary = ($adapterList | ForEach-Object { "$($_.Name) [$($_.IPv4)] ($($_.LinkSpeed))" }) -join '; '
        $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'None' -Severity 'OK' `
            -Title "Active Network Interfaces ($($adapterList.Count))" `
            -Details $summary))
    }

    # 2. Wi-Fi Security & Signal Inspection via netsh wlan
    try {
        $wlanRaw = & netsh.exe wlan show interfaces 2>&1
        $wlanText = $wlanRaw -join "`n"
        if ($wlanText -match 'There is no wireless interface' -or $wlanText -match 'WLAN AutoConfig') {
            $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'None' -Severity 'OK' `
                -Title 'No Active Wi-Fi Interface Detected' `
                -Details 'System appears to be using Ethernet or WLAN service is inactive.'))
        }
        elseif ($wlanText -match 'State\s*:\s*connected') {
            $wifiObj = [ordered]@{}
            foreach ($line in $wlanRaw) {
                if ($line -match '^\s*([^:]+?)\s*:\s*(.+)$') {
                    $k = $Matches[1].Trim()
                    $v = $Matches[2].Trim()
                    if (-not $wifiObj.Contains($k)) { $wifiObj[$k] = $v }
                }
            }
            $telemetry.WifiInfo = [PSCustomObject]$wifiObj

            $ssid   = $wifiObj['SSID']
            $bssid  = $wifiObj['BSSID']
            $auth   = $wifiObj['Authentication']
            $cipher = $wifiObj['Cipher']
            $signal = $wifiObj['Signal']

            # Check encryption strength
            if ($auth -match 'Open|WEP|Shared' -or $cipher -match 'WEP|None') {
                $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'Local_LAN_Device' -Severity 'INVESTIGATE' `
                    -Title "Weak or Unencrypted Wi-Fi ($ssid)" `
                    -Details "Connected to SSID '$ssid' (BSSID: $bssid) using Authentication='$auth', Cipher='$cipher'. Traffic on this network can be intercepted locally." `
                    -Recommendation 'Switch router to WPA2-Personal (AES/CCMP) or WPA3, and avoid sensitive activity on open networks.'))
            }
            elseif ($auth -match 'WPA-' -and $auth -notmatch 'WPA2|WPA3') {
                $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'Local_LAN_Device' -Severity 'WARNING' `
                    -Title "Legacy Wi-Fi Encryption ($auth on $ssid)" `
                    -Details "Connected to SSID '$ssid' using legacy '$auth' / '$cipher'." `
                    -Recommendation 'Upgrade router Wi-Fi security to WPA2-AES or WPA3.'))
            }
            else {
                $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'None' -Severity 'OK' `
                    -Title "Wi-Fi Encryption Strong ($ssid)" `
                    -Details "SSID: '$ssid', BSSID: $bssid, Auth: $auth, Cipher: $cipher, Signal: $signal."))
            }

            # Check signal strength
            if ($signal -match '(\d+)%') {
                $sigPct = [int]$Matches[1]
                if ($sigPct -lt 45) {
                    $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'ISP_Router_Hardware' -Severity 'WARNING' `
                        -Title "Weak Wi-Fi Signal ($signal)" `
                        -Details "Wi-Fi signal strength is $signal on '$ssid', which commonly causes packet loss, jitter, and drops." `
                        -Recommendation 'Move closer to the router, reduce interference, or use Ethernet.'))
                }
            }
        }
    }
    catch {
        $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'None' -Severity 'WARNING' `
            -Title 'Wi-Fi Inspection Skipped' `
            -Details "Could not query netsh wlan: $($_.Exception.Message)"))
    }

    # 3. Local ARP / Neighbor Table Inspection
    $neighbors = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.State -in @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent') -and
            $_.IPAddress -notmatch '^(224\.|239\.|255\.|169\.254\.)' -and
            $_.IPAddress -ne '127.0.0.1' -and
            $_.LinkLayerAddress -and
            $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and
            $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF'
        }

    $arpDevices = @()
    foreach ($n in $neighbors) {
        $arpDevices += [PSCustomObject]@{
            IPAddress     = $n.IPAddress
            MacAddress    = $n.LinkLayerAddress.ToUpper()
            State         = $n.State.ToString()
            Interface     = $n.InterfaceAlias
        }
    }
    $telemetry.ArpDevices = $arpDevices

    # Check for duplicate MAC addresses across different IPs (potential ARP spoofing / MITM)
    $dynamicArp = $arpDevices | Where-Object { $_.State -ne 'Permanent' }
    $dupMacs = $dynamicArp | Group-Object -Property MacAddress | Where-Object { $_.Count -gt 1 }

    if ($dupMacs) {
        foreach ($dup in $dupMacs) {
            $ips = ($dup.Group | ForEach-Object { $_.IPAddress }) -join ', '
            $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'Local_LAN_Device' -Severity 'INVESTIGATE' `
                -Title "Duplicate MAC Address in ARP Table ($($dup.Name))" `
                -Details "MAC address $($dup.Name) is mapped to multiple IPs ($ips). While occasionally seen with multi-IP routers/VMs, this can also indicate ARP spoofing (local MITM)." `
                -Recommendation 'Verify whether the device at this MAC is your router/hypervisor or an unauthorized host.'))
        }
    }

    if ($dynamicArp.Count -gt 0) {
        $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'Local_LAN_Device' -Severity 'WARNING' `
            -Title "Detected $($dynamicArp.Count) Device(s) in Local ARP Table" `
            -Details "Observed $($dynamicArp.Count) local IPv4 neighbors on your subnet. Review the Local Network Devices table in the report and verify each IP/MAC belongs to a known device (router, phone, TV, PC)." `
            -Recommendation 'If you see unfamiliar MAC addresses, check your router DHCP client list and rotate your Wi-Fi password.'))
    }
    else {
        $findings.Add((New-DiagnosticFinding -Category 'LocalNetwork' -CauseBucket 'None' -Severity 'OK' `
            -Title 'Local ARP Table Empty' `
            -Details 'No dynamic IPv4 neighbor entries were present in the local ARP cache at scan time.'))
    }

    return [PSCustomObject]@{
        Findings  = $findings
        Telemetry = $telemetry
    }
}
