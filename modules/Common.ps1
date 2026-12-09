# Common.ps1 - Shared utilities, finding model, privilege detection, and safe wrappers
# Strictly read-only diagnostic helpers.

function Test-IsAdministrator {
    <#
    .SYNOPSIS
        Returns $true if the current PowerShell process has Administrator privileges.
    #>
    try {
        $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Get-DesktopPath {
    <#
    .SYNOPSIS
        Dynamically resolves the current user's Desktop directory.
    #>
    $desktop = [Environment]::GetFolderPath('Desktop')
    if ([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path -LiteralPath $desktop)) {
        $desktop = Join-Path -Path $env:USERPROFILE -ChildPath 'Desktop'
    }
    return $desktop
}

function New-DiagnosticFinding {
    <#
    .SYNOPSIS
        Creates a standardized finding object for reporting and root-cause correlation.
    .PARAMETER Category
        Diagnostic section name (e.g., 'Connectivity', 'LocalNetwork', 'Processes', 'DnsMitm', 'MalwareIndicators').
    .PARAMETER CauseBucket
        One of: 'None', 'ISP_Router_Hardware', 'Local_LAN_Device', 'Local_Software_Malware', 'DNS_Proxy_Tampering'.
    .PARAMETER Severity
        One of: 'OK', 'WARNING', 'INVESTIGATE'.
    .PARAMETER Title
        Short title of the check or finding.
    .PARAMETER Details
        Observable technical evidence (no speculation).
    .PARAMETER Recommendation
        Optional next step for the user.
    #>
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][ValidateSet('None', 'ISP_Router_Hardware', 'Local_LAN_Device', 'Local_Software_Malware', 'DNS_Proxy_Tampering')][string]$CauseBucket,
        [Parameter(Mandatory)][ValidateSet('OK', 'WARNING', 'INVESTIGATE')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Details,
        [string]$Recommendation = ''
    )

    return [PSCustomObject]@{
        Timestamp      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Category       = $Category
        CauseBucket    = $CauseBucket
        Severity       = $Severity
        Title          = $Title
        Details        = $Details
        Recommendation = $Recommendation
    }
}

function Invoke-SafeCheck {
    <#
    .SYNOPSIS
        Executes a check scriptblock safely, catching permission or runtime errors without crashing the diagnostic.
    #>
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$CheckName,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [string]$CauseBucket = 'None'
    )

    try {
        return & $ScriptBlock
    }
    catch [System.UnauthorizedAccessException] {
        return @(New-DiagnosticFinding -Category $Category -CauseBucket $CauseBucket -Severity 'WARNING' `
            -Title "$CheckName (Permission Limited)" `
            -Details "Access denied while running '$CheckName'. Re-run PowerShell as Administrator for complete visibility. Error: $($_.Exception.Message)" `
            -Recommendation 'Run the diagnostic script from an elevated (Administrator) PowerShell session.')
    }
    catch {
        return @(New-DiagnosticFinding -Category $Category -CauseBucket $CauseBucket -Severity 'WARNING' `
            -Title "$CheckName (Check Error)" `
            -Details "Could not complete '$CheckName': $($_.Exception.Message)" `
            -Recommendation 'Verify system service availability or run as Administrator.')
    }
}

function Test-IsPrivateOrLoopbackIP {
    <#
    .SYNOPSIS
        Returns $true if an IPv4/IPv6 address is loopback, link-local, multicast, or RFC1918 private.
    #>
    param([Parameter(Mandatory)][string]$IPAddress)

    $cleanIP = ($IPAddress -split '%')[0].Trim()
    [System.Net.IPAddress]$parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($cleanIP, [ref]$parsed)) {
        return $true
    }

    if ([System.Net.IPAddress]::IsLoopback($parsed)) { return $true }

    if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $bytes = $parsed.GetAddressBytes()
        # 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4+
        if ($bytes[0] -eq 0 -or $bytes[0] -eq 10 -or $bytes[0] -eq 127) { return $true }
        if ($bytes[0] -eq 169 -and $bytes[1] -eq 254) { return $true }
        if ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) { return $true }
        if ($bytes[0] -eq 192 -and $bytes[1] -eq 168) { return $true }
        if ($bytes[0] -ge 224) { return $true }
        return $false
    }
    elseif ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($parsed.IsIPv6LinkLocal -or $parsed.IsIPv6Multicast -or $parsed.IsIPv6SiteLocal) { return $true }
        $bytes = $parsed.GetAddressBytes()
        # fc00::/7 Unique Local Address
        if (($bytes[0] -band 0xFE) -eq 0xFC) { return $true }
        if ($cleanIP -eq '::' -or $cleanIP -eq '::1') { return $true }
        return $false
    }

    return $true
}

function Expand-ExecutablePath {
    <#
    .SYNOPSIS
        Normalizes a file path for consistent directory checks.
    #>
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    return $Path.Trim().Trim('"')
}
