#!/usr/bin/env bash
# Build //brave/pmaf for android/arm64 using brave's build wrapper, which
# generates ninja files with the full brave arg set and then builds targets.
#
# Assumes `pnpm run init --target_os=android --target_arch=arm64` completed.

set -euo pipefail

BRAVE_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"   # .../src/brave
SRC_ROOT="$(dirname "$BRAVE_ROOT")"                  # .../src
STATUS_FILE="$SRC_ROOT/../logs/pmaf_last_build_status"

export PATH="$HOME/.nvm/versions/node/v26.14.0/bin:$HOME/depot_tools:$PATH"

trap 'printf "rc=%s at=%s\n" "$?" "$(date -u +%FT%TZ)" > "$STATUS_FILE"' EXIT

if [ ! -d "$SRC_ROOT/base" ]; then
  echo "error: no chromium checkout at $SRC_ROOT (run init first)" >&2
  exit 1
fi

cd "$BRAVE_ROOT"

# First positional = brave build config name (-> out/android_<config>_<arch>).
# EXTRA_NINJA_OPTS can cap thread count, e.g. EXTRA_NINJA_OPTS="--ninja
# num_threads:10" for memory-constrained re-runs of TS actions.
# shellcheck disable=SC2086
pnpm run build pmaf_arm64 --target=brave/pmaf:pmaf \
  --target_os=android --target_arch=arm64 ${EXTRA_NINJA_OPTS:-}
