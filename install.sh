#!/bin/sh
# MATD one-line install (macOS/Linux):
#   curl -fsSL https://raw.githubusercontent.com/Alen1115/multi-agent-time-travel-debugger/main/install.sh | sh
set -e
REPO="Alen1115/multi-agent-time-travel-debugger"
OS=$(uname -s)
ARCH=$(uname -m)
case "$OS-$ARCH" in
  Linux-x86_64) ASSET="matd-linux-x86_64" ;;
  Darwin-arm64) ASSET="matd-macos-arm64" ;;
  Darwin-x86_64) ASSET="matd-macos-x86_64" ;;
  *) echo "No prebuilt binary for $OS-$ARCH yet; build from source: cargo build --release"; exit 1 ;;
esac
DEST="${MATD_INSTALL_DIR:-$HOME/.local/bin}"
mkdir -p "$DEST"
echo "Downloading $ASSET ..."
curl -fsSL "https://github.com/$REPO/releases/latest/download/$ASSET" -o "$DEST/matd"
chmod +x "$DEST/matd"
echo "Installed: $DEST/matd"
echo "Try it:    matd help"
case ":$PATH:" in
  *":$DEST:"*) ;;
  *) echo "Note: add $DEST to your PATH." ;;
esac
