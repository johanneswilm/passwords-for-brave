#!/usr/bin/env bash
# Phase 0 bootstrap for building //pmaf inside a brave-core checkout.
# Verified against brave-core v1.102.55 (Chromium 142).
#
# Usage: run from the workspace root that contains src/brave/.
# Requires: git, curl, disk >= 120 GB, RAM >= 16 GB.
# Node >=26.13.1 and pnpm >=11.28.11 are enforced by brave-core devEngines.
set -euo pipefail

BRAVE_DIR="${BRAVE_DIR:-src/brave}"

if [ ! -d "$BRAVE_DIR" ]; then
  echo "Run from the directory containing src/brave/ (the brave-core checkout)." >&2
  exit 1
fi

# --- Node + pnpm (nvm) ---
if [ -s "$HOME/.nvm/nvm.sh" ]; then
  # shellcheck disable=SC1091
  source "$HOME/.nvm/nvm.sh"
  nvm install 26 >/dev/null
  nvm use 26 >/dev/null
fi
NODE_BIN="$(dirname "$(command -v node)")"
node --version
npm install -g pnpm@11
export PATH="$NODE_BIN:$PATH"

# --- depot_tools (brave's scripts also auto-install into src/brave/vendor) ---
if [ ! -d "$HOME/depot_tools" ]; then
  git clone --depth 1 https://chromium.googlesource.com/chromium/tools/depot_tools.git "$HOME/depot_tools"
fi
export PATH="$HOME/depot_tools:$PATH"

# --- sccache (optional) ---
mkdir -p "$HOME/.local/bin"
if ! command -v sccache >/dev/null; then
  curl -sL https://github.com/mozilla/sccache/releases/download/v0.16.0/sccache-v0.16.0-x86_64-unknown-linux-musl.tar.gz \
    | tar xz -C "$HOME/.local/bin" --strip-components=1 --wildcards '*/sccache' \
    || echo "sccache install skipped (optional)" >&2
fi
export PATH="$HOME/.local/bin:$PATH"
export SCCACHE_DIR="${SCCACHE_DIR:-$HOME/.cache/sccache}"

# --- Chromium checkout + Android deps (long-running) ---
cd "$BRAVE_DIR"
pnpm run init --target_os=android --target_arch=arm64
echo "Done. Next: ./pmaf/tools/build_pmaf.sh"
