#!/bin/bash
# Builds the app and installs it in /Applications.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build-app.sh release
target="/Applications/Agent Key Vault.app"
if pgrep -f "^$target/Contents/MacOS/AgentKeyVault" >/dev/null; then
  echo "Quit Agent Key Vault first, then run this again." >&2
  exit 1
fi
rm -rf "$target"
ditto "dist/Agent Key Vault.app" "$target"
open "$target"
