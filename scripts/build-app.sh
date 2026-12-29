#!/bin/bash
# Builds "dist/Agent Key Vault.app". Usage: scripts/build-app.sh [release|debug]
set -euo pipefail
cd "$(dirname "$0")/.."
config="${1:-release}"
app="dist/Agent Key Vault.app"
[ "$config" = debug ] && app="dist/debug/Agent Key Vault.app"

swift build -c "$config" --product AgentKeyVault
swift build -c "$config" --product akv
bin="$(swift build -c "$config" --show-bin-path)"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin/AgentKeyVault" "$bin/akv" "$app/Contents/MacOS/"
cp scripts/Info.plist "$app/Contents/Info.plist"
swift scripts/make-icon.swift "$app/icon.iconset"
iconutil -c icns "$app/icon.iconset" -o "$app/Contents/Resources/AppIcon.icns"
rm -r "$app/icon.iconset"

# Any signing identity keeps the Keychain item readable after an update. Without one, sign for this Mac only.
identity="${CODESIGN_IDENTITY:-$(security find-identity -v -p codesigning | awk 'NR==1 && /"/ {print $2}')}"
sign() { codesign --force --options runtime --timestamp=none --sign "${identity:--}" "$@"; }
sign --identifier com.dphidalgo.AgentKeyVault.akv "$app/Contents/MacOS/akv"
sign "$app"
codesign --verify --strict --deep "$app"
echo "Built $app"
