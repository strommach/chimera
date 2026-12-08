#!/usr/bin/env bash
set -euo pipefail

# Chimera source installer: builds and installs the unified `chimera` binary
# (CLI + embedded Web UI + stdio MCP server), and optionally builds the Tauri
# desktop app bundle or installs the AI agent skill.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
BUILD_DESKTOP=0
INSTALL_SKILL=0
SKIP_UI=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --prefix <DIR>   Install prefix for binaries (default: ~/.local)
  --desktop        Also build the native Tauri desktop app bundle (.dmg/.AppImage/.msi)
  --skill          Also install skills/chimera-re into ~/.gemini/antigravity/skills/
  --skip-ui        Reuse existing ui/dist instead of rebuilding frontend with pnpm
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      PREFIX="$2"
      shift 2
      ;;
    --desktop)
      BUILD_DESKTOP=1
      shift
      ;;
    --skill)
      INSTALL_SKILL=1
      shift
      ;;
    --skip-ui)
      SKIP_UI=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

cd "$ROOT_DIR"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: Rust toolchain (cargo) not found. Install from https://rustup.rs" >&2
  exit 1
fi

if [[ "$SKIP_UI" -eq 0 ]]; then
  if command -v pnpm >/dev/null 2>&1; then
    echo "==> Building Svelte frontend (ui/dist)..."
    pnpm --dir ui install --frozen-lockfile
    pnpm --dir ui build
  elif [[ -d ui/dist ]]; then
    echo "warning: pnpm not found; reusing existing ui/dist"
  else
    echo "error: pnpm not found and ui/dist does not exist" >&2
    exit 1
  fi
fi

echo "==> Building Chimera release binary (CLI + Web UI + MCP)..."
cargo build --release -p chimera-cli

mkdir -p "$PREFIX/bin"
install -m 755 target/release/chimera "$PREFIX/bin/chimera"
install -m 755 target/release/chimera-cli "$PREFIX/bin/chimera-cli"
echo "==> Installed chimera & chimera-cli to $PREFIX/bin"

if [[ "$BUILD_DESKTOP" -eq 1 ]]; then
  echo "==> Building Tauri desktop bundle..."
  cargo tauri build
  echo "==> Desktop bundles written under target/release/bundle/"
fi

if [[ "$INSTALL_SKILL" -eq 1 ]]; then
  SKILL_DEST="$HOME/.gemini/antigravity/skills/chimera-re"
  mkdir -p "$SKILL_DEST"
  cp -R skills/chimera-re/. "$SKILL_DEST/"
  echo "==> Installed agent skill to $SKILL_DEST"
fi

case ":$PATH:" in
  *":$PREFIX/bin:"*) ;;
  *)
    echo ""
    echo "NOTE: Add $PREFIX/bin to your PATH:"
    echo "  export PATH=\"$PREFIX/bin:\$PATH\""
    ;;
esac

echo ""
echo "Done! Try:"
echo "  chimera analyze /bin/ls"
echo "  chimera serve /bin/ls --open"
echo "  chimera mcp"
