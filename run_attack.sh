#!/bin/bash
# Launcher for the VulnHub Attack & Report workflow (Linux / Fedora).
#
# Examples:
#   ./run_attack.sh --discover                 # find the VM on your subnet
#   ./run_attack.sh 192.168.56.120             # full workflow against a target
#   ./run_attack.sh 192.168.56.120 --auto      # + auto-connect catalog footholds

echo "VulnHub Attack & Report v3"
echo "=========================="

if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is not installed or not in PATH."
    exit 1
fi
if ! command -v nmap &> /dev/null; then
    echo "Warning: nmap not found. Install it: sudo dnf install -y nmap"
fi

python3 msf_attack.py "$@"
