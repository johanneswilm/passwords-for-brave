#!/usr/bin/env bash
# Compile-checks the pmaf Java layer without the full Android toolchain:
# generates a stub R.java from the R.* references in the sources and runs
# javac against the android platform stub jar.
#
# Usage: pmaf/tools/javac_check.sh [android.jar]
# Requires: python3, curl. Downloads a JDK and the platform zip to
# ${TMPDIR:-/tmp/kilo} if not already present.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JAVA_DIR="$ROOT/android/java"
WORK="${TMPDIR:-/tmp/kilo}"
JDK="$WORK/jdk"
PLATFORM_ZIP="$WORK/platform-36_r02.zip"
JAR="${1:-$WORK/android-36/android.jar}"

if [ ! -x "$JDK/bin/javac" ]; then
  mkdir -p "$JDK"
  curl -sL "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jdk/hotspot/normal/eclipse" \
    -o "$JDK/jdk.tar.gz"
  tar xzf "$JDK/jdk.tar.gz" -C "$JDK" --strip-components=1
fi

if [ ! -f "$JAR" ]; then
  if [ ! -f "$PLATFORM_ZIP" ]; then
    curl -sL https://dl.google.com/android/repository/platform-36_r02.zip -o "$PLATFORM_ZIP"
  fi
  unzip -o -q "$PLATFORM_ZIP" "*/android.jar" -d "$WORK"
fi

STUB="$WORK/javastub"
mkdir -p "$STUB"
python3 - "$JAVA_DIR" "$STUB/R.java" <<'EOF'
import re, sys
java_dir, out = sys.argv[1], sys.argv[2]
refs = set()
import os
for base, _, files in os.walk(java_dir):
    for f in files:
        if f.endswith(".java"):
            src = open(os.path.join(base, f), encoding="utf-8").read()
            refs |= set(re.findall(r"\bR\.(\w+)\.(\w+)", src))
groups = {}
for kind, name in refs:
    groups.setdefault(kind, set()).add(name)
def block(kind, names, pfx):
    fields = "\n".join(f"    public static final int {n} = {pfx}{i};"
                       for i, n in enumerate(sorted(names)))
    return f"  public static final class {kind} {{\n{fields}\n  }}\n"
pkg = "app.passwordsforbrave.android"
src = f"package {pkg};\n\npublic final class R {{\n"
for i, kind in enumerate(sorted(groups)):
    src += block(kind, groups[kind], 0x7f0a00 + (i << 8))
src += "}\n"
open(out, "w").write(src)
EOF

OUT="$WORK/javac_out"
mkdir -p "$OUT"
find "$JAVA_DIR" -name "*.java" > "$WORK/javac_srcs.txt"
"$JDK/bin/javac" -nowarn -d "$OUT" -source 8 -target 8 \
  -classpath "$JAR" @"$WORK/javac_srcs.txt" "$STUB/R.java"
echo "OK: pmaf Java layer compiles ($(wc -l < "$WORK/javac_srcs.txt") sources)"
