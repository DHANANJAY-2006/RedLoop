#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LOG_FILE="$REPO_DIR/redloop-launcher.log"

exec >> "$LOG_FILE" 2>&1
echo "=== RedLoop Launch $(date) ==="

cd "$REPO_DIR/electron"
unset ELECTRON_RUN_AS_NODE || true
exec npm start
