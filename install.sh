#!/usr/bin/env bash
set -euo pipefail

# policyd-iam installer
# Builds and installs iamctl (and optionally iam-gui).
#
# Usage:
#   sudo ./install.sh                        # install to /usr/local/bin (when run as root)
#   ./install.sh                             # install to ~/.local/bin (when non-root)
#   ./install.sh --cli-only                  # install only iamctl
#   ./install.sh --prefix /opt/iam/bin       # install into a custom directory
#
# Requirements:
#   - Linux + Rust toolchain (cargo/rustc, edition 2024)
#   - For iam-gui on Linux: eframe/winit system dev libraries
#     (Debian/Ubuntu: libgtk-3-dev libxkbcommon-dev libwayland-dev libx11-dev libxext-dev
#      libxrandr-dev libxcb1-dev libxinerama-dev libxcursor-dev libxi-dev libxrender-dev libxfixes-dev)

PREFIX=""
CLI_ONLY=0

usage() {
  sed -n '3,14p' "$0"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "Error: --prefix requires a directory argument" >&2
        exit 2
      fi
      PREFIX="$2"
      shift 2
      ;;
    --cli-only)
      CLI_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown arg: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$PREFIX" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    PREFIX="/usr/local/bin"
  else
    PREFIX="$HOME/.local/bin"
  fi
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo not found. Install Rust from https://rustup.rs first." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "==> Building iamctl (release)..."
cargo build --release -p iam-cli

if [[ "$CLI_ONLY" -eq 0 ]]; then
  echo "==> Building iam-gui (release)..."
  cargo build --release -p iam-gui
fi

echo "==> Installing into $PREFIX ..."
mkdir -p "$PREFIX"
install -m 0755 "$ROOT/target/release/iamctl" "$PREFIX/iamctl"
echo "Installed $PREFIX/iamctl"
if [[ "$CLI_ONLY" -eq 0 ]]; then
  install -m 0755 "$ROOT/target/release/iam-gui" "$PREFIX/iam-gui"
  echo "Installed $PREFIX/iam-gui"
fi

echo ""
echo "Done."
echo "Try: $PREFIX/iamctl --help"
if [[ "$CLI_ONLY" -eq 0 ]]; then
  echo "Try: $PREFIX/iam-gui"
fi