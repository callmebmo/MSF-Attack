#!/bin/bash
# Launcher for the Metasploitable 2 Attack & Report Script v2 (Linux).

echo "Metasploitable 2 Attack & Report Generator v2"
echo "=============================================="

if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is not installed or not in PATH."
    exit 1
fi

# Default lab target / local host (override by passing args).
TARGET="${1:-192.168.56.101}"
LHOST="${2:-}"

echo "Target: $TARGET"
echo

# Pass --auto as the 3rd arg to chain straight into a foothold, e.g.:
#   ./run_attack.sh 192.168.56.101 192.168.56.1 --auto
if [ -n "$LHOST" ]; then
    python3 msf_attack.py "$TARGET" --lhost "$LHOST" "${@:3}"
else
    python3 msf_attack.py "$TARGET" "${@:3}"
fi
