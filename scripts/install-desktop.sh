#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$HOME/.local/share/applications"
BIN_DIR="$HOME/.local/bin"
LAUNCHER_SRC="$REPO_DIR/scripts/launcher/autoreverse-launcher.c"
LAUNCHER_BIN="$BIN_DIR/autoreverse"
DESKTOP_BIN="$HOME/Desktop/AutoReverse"
ICON_PATH="$REPO_DIR/assets/autoreverse-icon.svg"

mkdir -p "$APP_DIR" "$BIN_DIR"

if [ ! -d "$REPO_DIR/dist" ] || [ ! -d "$REPO_DIR/dist-electron" ]; then
  (cd "$REPO_DIR" && npm run build)
fi

gcc -O2 -Wall -Wextra -DAUTOREVERSE_REPO_DIR="\"$REPO_DIR\"" "$LAUNCHER_SRC" -o "$LAUNCHER_BIN"
chmod 755 "$LAUNCHER_BIN"

if [ -d "$HOME/Desktop" ]; then
  rm -f "$HOME/Desktop/AutoReverse.desktop"
  cp "$LAUNCHER_BIN" "$DESKTOP_BIN"
  chmod 755 "$DESKTOP_BIN"
fi

ENTRY_CONTENT="[Desktop Entry]
Version=1.0
Type=Application
Name=AutoReverse
Comment=Linux APK Reverse-Engineering Studio (1:1 Functional Equivalence)
Icon=$ICON_PATH
Exec=$LAUNCHER_BIN
Path=$REPO_DIR
Terminal=false
Categories=Development;
StartupWMClass=AutoReverse
"

printf '%s' "$ENTRY_CONTENT" > "$APP_DIR/autoreverse.desktop"
chmod 755 "$APP_DIR/autoreverse.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" 2>/dev/null || true
fi

echo "Compiled native ELF binary: $LAUNCHER_BIN"
if [ -f "$DESKTOP_BIN" ]; then
  echo "Installed Desktop ELF binary: $DESKTOP_BIN"
fi
echo "Installed menu launcher: $APP_DIR/autoreverse.desktop"
