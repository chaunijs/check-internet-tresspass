@echo off
setlocal
title Windows Network ^& Endpoint Security Diagnostic (Read-Only)

echo ================================================================
echo   Windows Network ^& Endpoint Security Diagnostic (Read-Only)
echo ================================================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Running as Standard User.
    echo        Tip: Right-click this .bat file and choose "Run as administrator"
    echo        for full visibility into protected system process paths.
    echo.
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-NetworkSecurityDiagnostic.ps1" %*
set "EXIT_CODE=%errorlevel%"

echo.
if %EXIT_CODE% equ 0 (
    echo [DONE] Diagnostic finished. Check your Desktop for the report files.
) else (
    echo [ERROR] Diagnostic exited with code %EXIT_CODE%.
)

echo.
pause
exit /b %EXIT_CODE%
