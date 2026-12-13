@echo off
cd /d "C:\Users\triou\Documents\Projects\MSF-Attack"
echo Metasploitable 2 Attack ^& Report Generator v2
echo ==============================================
echo.
echo Runs the 3-phase orchestrator on Windows. For Linux, use run_attack.sh
echo Note: live scan/exploit needs nmap (and optional clients) in PATH.
echo.
py msf_attack.py 192.168.56.101 %*
pause
