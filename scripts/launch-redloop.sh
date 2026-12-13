#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.docker/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LOG_FILE="$REPO_DIR/redloop-launcher.log"

exec >> "$LOG_FILE" 2>&1
echo "=== RedLoop Launch $(date) ==="

cd "$REPO_DIR"

# 1. Start Docker Desktop if engine is not running yet
if ! docker info >/dev/null 2>&1; then
  echo "Docker engine not running; launching Docker Desktop..."
  open -a Docker || true
  for _ in $(seq 1 45); do
    if docker info >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
fi

if ! docker info >/dev/null 2>&1; then
  osascript -e 'display dialog "Docker Desktop is still starting or not installed. Please wait until Docker Engine is running and click RedLoop again." buttons {"OK"} default button "OK" with icon caution with title "RedLoop"'
  exit 1
fi

# 2. Ensure searxng, backend, and frontend containers are up
docker compose up -d

# 3. Wait briefly for frontend & backend HTTP readiness
for _ in $(seq 1 30); do
  if curl -sf http://localhost:3000 >/dev/null 2>&1 && curl -sf http://localhost:8080/api/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# 4. Launch RedLoop Electron Browser (latest local code)
cd "$REPO_DIR/electron"
unset ELECTRON_RUN_AS_NODE || true
exec npm start
