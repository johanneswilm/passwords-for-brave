#!/usr/bin/env bash
# Release build for //brave/pmaf, signed with a private keystore.
#
# Usage:
#   PMAF_KEYSTORE=~/keys/pmaf-release/pmaf-release.keystore \
#   PMAF_KEYSTORE_NAME=pmaf \
#   PMAF_KEYSTORE_PASSWORD=... \
#   pmaf/tools/release_build.sh [out_dir]
#
# Defaults to out/android_pmaf_arm64_arm64. Produces a signed APK and prints
# its path. Refuses to run without a keystore so a release is never silently
# signed with the debug key.

set -euo pipefail

BRAVE_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"   # .../src/brave
SRC_ROOT="$(dirname "$BRAVE_ROOT")"                  # .../src
OUT_DIR_NAME="${1:-android_pmaf_arm64_arm64}"
OUT_DIR="$SRC_ROOT/out/$OUT_DIR_NAME"

: "${PMAF_KEYSTORE:?set PMAF_KEYSTORE to the release keystore path}"
: "${PMAF_KEYSTORE_NAME:?set PMAF_KEYSTORE_NAME to the keystore alias}"
: "${PMAF_KEYSTORE_PASSWORD:?set PMAF_KEYSTORE_PASSWORD to the keystore password}"

if [ ! -f "$PMAF_KEYSTORE" ]; then
  echo "error: keystore not found at $PMAF_KEYSTORE" >&2
  exit 1
fi

export PATH="$HOME/.nvm/versions/node/v26.14.0/bin:$HOME/depot_tools:$PATH"

if [ ! -d "$SRC_ROOT/base" ]; then
  echo "error: no chromium checkout at $SRC_ROOT (run init first)" >&2
  exit 1
fi

# Absolute keystore path for GN (GN resolves relative to the build dir).
PMAF_KEYSTORE_ABS="$(cd "$(dirname "$PMAF_KEYSTORE")" && pwd)/$(basename "$PMAF_KEYSTORE")"

mkdir -p "$OUT_DIR"
ARGS_FILE="$OUT_DIR/args.gn"

# Remove any previous release-signing args we appended, then append fresh ones.
if [ -f "$ARGS_FILE" ]; then
  grep -v '^pmaf_keystore_' "$ARGS_FILE" > "$ARGS_FILE.tmp" || true
  mv "$ARGS_FILE.tmp" "$ARGS_FILE"
fi
{
  echo ""
  echo "# --- pmaf release signing (added by release_build.sh) ---"
  printf 'pmaf_keystore_path = "%s"\n' "$PMAF_KEYSTORE_ABS" >> "$ARGS_FILE"
  printf 'pmaf_keystore_name = "%s"\n' "$PMAF_KEYSTORE_NAME" >> "$ARGS_FILE"
  printf 'pmaf_keystore_password = "%s"\n' "$PMAF_KEYSTORE_PASSWORD" >> "$ARGS_FILE"
}

cd "$BRAVE_ROOT"
# shellcheck disable=SC2086
pnpm run build pmaf_arm64 --target=brave/pmaf:pmaf \
  --target_os=android --target_arch=arm64 ${EXTRA_NINJA_OPTS:-}

APK="$OUT_DIR/apks/PasswordsForBrave.apk"
if [ ! -f "$APK" ]; then
  echo "error: APK not produced at $APK" >&2
  exit 1
fi

# Verify the APK is signed with the release keystore, not the debug key.
APKSIGNER="$(find "$SRC_ROOT/third_party/android_sdk" -path "*build-tools*" -name apksigner 2>/dev/null | sort -V | tail -1)"
if [ -n "$APKSIGNER" ]; then
  "$APKSIGNER" verify --print-certs "$APK" 2>/dev/null | grep -q "CN=Passwords for Brave" \
    || { echo "error: APK is not signed with the release keystore" >&2; exit 1; }
  echo "signature verified"
fi

echo "RELEASE_APK=$APK"
