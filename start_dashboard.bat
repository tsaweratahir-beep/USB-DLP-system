@echo off
title USB DLP System - Web Dashboard
color 0A
setlocal

:: Verify Windows Administrator elevation reliably via .NET WindowsPrincipal
powershell -NoProfile -Command "if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 1 }"
if %errorlevel% neq 0 (
    echo [*] Requesting Administrator privileges via UAC...
    powershell -NoProfile -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    if %errorlevel% neq 0 (
        echo [!] Elevation was declined or failed. Administrator rights are required for OS enforcement.
        pause
    )
    exit /b
)

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"

echo.
echo ========================================
echo   USB DLP System - Web Dashboard (Admin)
echo ========================================
echo.
cd /d "%ROOT_DIR%\web_dashboard"
call ..\venv\Scripts\activate.bat
echo [*] Server starting at http://127.0.0.1:5000
echo [*] Press Ctrl+C to stop
echo.
python app.py
pause
