# Windows Network & Endpoint Security Diagnostic (Read-Only)

A modular, strictly **read-only** Windows PowerShell diagnostic tool that checks whether internet or PC issues stem from:
1. **ISP / Router / Hardware issues**
2. **Local Wi-Fi / LAN unauthorized devices**
3. **Suspicious local software / Malware indicators**
4. **DNS / Proxy / Network configuration tampering (MITM)**

It uses built-in Windows PowerShell 5.1+ and .NET APIs—no third-party packages or Python installation required.

## Safety Guarantees
- **100% Read-Only:** Never deletes files, kills processes, edits registry keys, modifies firewall/network settings, or scans external networks.
- **Graceful Privilege Handling:** Runs as a standard user and clearly notes when Administrator rights are needed for deeper inspection (such as protected system process paths).
- **Evidence-Based:** Reports only observable technical facts (latency, packet loss, MAC addresses, binary signatures, RDAP/ASN ownership, DNS responses, TLS issuers, persistence entries).

## Project Structure
- `Run-Diagnostic.bat` — Easy double-click Batch launcher (recommended for most users)
- `Invoke-NetworkSecurityDiagnostic.ps1` — Main PowerShell entrypoint script
- `modules/Common.ps1` — Shared finding model, privilege detection, and safe wrappers
- `modules/Check-Connectivity.ps1` — Gateway/internet ping, packet loss, DNS timing, traceroute
- `modules/Check-LocalNetwork.ps1` — Active adapters, Wi-Fi encryption/signal (`netsh wlan`), ARP table
- `modules/Check-ConnectionsAndProcesses.ps1` — `ESTABLISHED`/`Listen` TCP sockets, PID/path mapping, Authenticode signatures, optional RDAP/ASN lookup
- `modules/Check-DnsAndMitm.ps1` — DNS servers, `hosts` file, WinINET/WinHTTP proxy, DoH comparison (`1.1.1.1`), TLS certificate issuer checks
- `modules/Check-MalwareIndicators.ps1` — Startup folders, Run/RunOnce keys, non-Microsoft Scheduled Tasks, high disk-write processes, Defender/Firewall status
- `modules/Report-Generator.ps1` — Generates timestamped `.txt` and `.html` reports

## How to Run (Step-by-Step)

### Option A: Easy Double-Click (Batch Launcher)
1. Double-click `Run-Diagnostic.bat` (or right-click it and select **Run as administrator** for full process-path visibility).
2. Wait 15–30 seconds for all 5 modules to finish.
3. Press any key when prompted, then open the generated report on your **Desktop**:
   - `network_security_report_YYYYMMDD_HHMM.html` (recommended for easy reading)
   - `network_security_report_YYYYMMDD_HHMM.txt`

### Option B: PowerShell CLI

1. Open **PowerShell** (for full process-path visibility, right-click **Start** -> **Terminal (Admin)** or **Windows PowerShell (Admin)**).
2. Navigate to the project folder:
   ```powershell
   cd "<path-to>\check-internet-tresspass"
   ```
3. Run the diagnostic (using `-ExecutionPolicy Bypass` for this single run only, without changing your system policy):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-NetworkSecurityDiagnostic.ps1
   ```
4. Wait 15–30 seconds for all 5 modules to finish.
5. Open the generated report on your **Desktop**:
   - `network_security_report_YYYYMMDD_HHMM.html` (recommended for easy reading)
   - `network_security_report_YYYYMMDD_HHMM.txt`

### Optional Parameters
- **Skip external IP RDAP/ASN lookups** (faster / fully offline):
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-NetworkSecurityDiagnostic.ps1 -SkipWhois
  ```
- **Generate only HTML or only TXT**:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-NetworkSecurityDiagnostic.ps1 -Format Html
  ```
- **Save report to a custom folder**:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-NetworkSecurityDiagnostic.ps1 -OutputDir "C:\Temp\Reports"
  ```

## Interpreting Severity Levels
- **[OK]**: Normal, healthy, or expected configuration observed.
- **[WARNING]**: Minor issue, degraded performance, or item worth reviewing (e.g., unfamiliar LAN device in ARP cache, unsigned developer tool).
- **[INVESTIGATE]**: Strong indicator of a technical fault or potential security issue (e.g., high packet loss, weak/open Wi-Fi, unsigned binary in `%TEMP%`/`%APPDATA%` with network activity, unexpected proxy/hosts entry, disabled Defender/Firewall).
