#!/usr/bin/env bash
# Compiles the project with plain javac. The only third-party jar (H2) is
# downloaded once and verified against a pinned SHA-256 before use.
set -euo pipefail
cd "$(dirname "$0")"

H2_VER=2.3.232
H2_JAR="lib/h2-${H2_VER}.jar"
H2_SHA256=8dae62d22db8982c3dcb3826edb9c727c5d302063a67eef7d63d82de401f07d3
H2_URL="https://repo1.maven.org/maven2/com/h2database/h2/${H2_VER}/h2-${H2_VER}.jar"

mkdir -p lib
if [ ! -f "$H2_JAR" ]; then
  echo "Downloading H2 ${H2_VER}..."
  curl -fsSL -o "$H2_JAR.part" "$H2_URL"
  mv "$H2_JAR.part" "$H2_JAR"
fi
actual=$(sha256sum "$H2_JAR" | cut -d' ' -f1)
if [ "$actual" != "$H2_SHA256" ]; then
  echo "ERROR: $H2_JAR has SHA-256 $actual, expected $H2_SHA256" >&2
  exit 1
fi

JAVAC_OPTS=(--release 21 -Xlint:all -Werror -encoding UTF-8)

rm -rf out
mkdir -p out/main out/test
find src -name '*.java' > out/main.list
if [ -s out/main.list ]; then
  javac "${JAVAC_OPTS[@]}" -cp "$H2_JAR" -d out/main @out/main.list
fi
# Service registrations (the resolver provider that switches reverse DNS lookups off).
if [ -d src/META-INF ]; then cp -r src/META-INF out/main/; fi
find tests -name '*.java' > out/test.list
javac "${JAVAC_OPTS[@]}" -cp "out/main:$H2_JAR" -d out/test @out/test.list
echo "Build OK"
