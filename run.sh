#!/bin/bash
# This script starts the main PostLine OS sending engine.
# It should only be used after the initial setup with install.sh has been completed.

set -e # Exit immediately if a command exits with a non-zero status.

# Get the directory where the script is located to ensure paths are correct
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
cd "$SCRIPT_DIR"

# --- Display Brand Header ---
python3 engine/branding.py
# --------------------------

echo "[START] Initiating the PostLine OS Engine..."

if [ ! -f "config.env" ]; then
    echo "[ERROR] config.env not found. Please run the first-time setup wizard first:"
    echo "        bash install.sh"
    exit 1
fi

python3 engine/sender_worker.py

echo "
[DONE] Sending operation concluded."