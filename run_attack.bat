@echo off
cd /d "C:\Users\triou\Documents\Projects\MSF-Attack"
echo VulnHub Attack ^& Report v3
echo ==========================
echo.
echo Examples:
echo   run_attack.bat --discover
echo   run_attack.bat 192.168.56.120
echo.
echo Note: live scanning needs nmap in PATH; this workflow targets Linux/Fedora.
echo.
py msf_attack.py %*
pause
