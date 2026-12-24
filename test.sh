#!/usr/bin/env bash
# Runs every *Test class under out/test. Optional argument: a name filter,
# e.g. ./test.sh JsonTest
set -euo pipefail
cd "$(dirname "$0")"
[ -d out/test ] || ./build.sh
exec java -cp "out/main:out/test:lib/h2-2.3.232.jar" tr.smartcity.testkit.TestMain "$@"
