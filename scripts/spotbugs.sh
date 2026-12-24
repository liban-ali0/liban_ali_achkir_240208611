#!/usr/bin/env bash
# Static analysis of the compiled classes with SpotBugs and the FindSecBugs
# plugin (brief, Task 2: "Static Analysis / Fuzzing").
#
#   scripts/spotbugs.sh <label>        label: before | after
#   scripts/spotbugs.sh --dry-run <label>
#
# Downloads both tools once into ./tools/ (git-ignored, never in the zip),
# verifies them against the pinned SHA-256 values below, analyses out/main
# with the H2 jar as auxiliary class path, effort max, threshold low, and
# writes
#   evidence/phase6/spotbugs-<label>.html   report for the screenshots
#   evidence/phase6/spotbugs-<label>.xml    machine-readable, with messages
#   evidence/phase6/spotbugs-<label>.txt    one line per finding (triage input)
#   evidence/phase6/spotbugs-<label>-filtered.txt
#                                           the same list after a second run with
#                                           scripts/spotbugs-exclude.xml (patterns that
#                                           cannot apply to this project; each entry is
#                                           justified in the file and in the report)
# The three main reports are never filtered. Needs no root. Needs: java, curl, sha256sum, tar; python3 for the .txt file.
#
# Where the pinned hashes come from (checked on 2026-12-24):
# - SpotBugs: the SHA-256 digest GitHub records for the release asset
#   spotbugs-4.10.5.tgz (api.github.com/repos/spotbugs/spotbugs/releases/tags/4.10.5,
#   field "digest" of the asset).
# - FindSecBugs: Maven Central publishes only .sha1 and .md5 beside the jar.
#   The downloaded jar matched both published values (SHA-1 below, MD5
#   206b79320d0fd19553bd88c754ddb546); its SHA-256 was then computed and
#   pinned. The script checks the SHA-256 and the published SHA-1.
# To change a version: set the new version, leave its hash empty, run once.
# The script then prints the computed hash and stops, so that a hash is only
# ever pinned by a person who compared it with the publisher's value.
set -euo pipefail
cd "$(dirname "$0")/.."

SPOTBUGS_VER=4.10.5
SPOTBUGS_SHA256=cce3244900cc215ccd9f5a8db29ed9468fc47824faf662f4fad005343d96007e
SPOTBUGS_URL="https://github.com/spotbugs/spotbugs/releases/download/${SPOTBUGS_VER}/spotbugs-${SPOTBUGS_VER}.tgz"

FSB_VER=1.14.0
FSB_SHA256=6fa340344fa433ff46c2985dab1010e8bc739f9395c983594a5240095e92abc8
FSB_SHA1=6cc9a0bbd3d1ff0920a1113bbcf0ed3782c91d23
FSB_URL="https://repo1.maven.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/${FSB_VER}/findsecbugs-plugin-${FSB_VER}.jar"

TOOLS=tools
OUT=evidence/phase6
CLASSES=out/main

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
die() { echo "ERROR: $*" >&2; exit 1; }

DRY_RUN=0
LABEL=
for a in "$@"; do
  case "$a" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage ;;
    before|after) LABEL=$a ;;
    *) echo "Unknown argument: $a" >&2; usage ;;
  esac
done
[ -n "$LABEL" ] || usage

for tool in java curl sha256sum sha1sum tar; do
  command -v "$tool" >/dev/null || die "required tool not found: $tool"
done

# Prints the command; runs it unless --dry-run was given.
run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  if [ "$DRY_RUN" = 0 ]; then "$@"; fi
}

# fetch <url> <file> <sha256>: downloads once, then verifies on every run.
fetch() {
  local url=$1 file=$2 want=$3 got
  if [ ! -f "$file" ]; then
    run curl -fsSL --proto '=https' --tlsv1.2 -o "$file.part" "$url"
    run mv "$file.part" "$file"
  fi
  if [ "$DRY_RUN" = 1 ] && [ ! -f "$file" ]; then
    echo "(dry run: $file not downloaded, hash check skipped)"
    return 0
  fi
  got=$(sha256sum "$file" | cut -d' ' -f1)
  if [ -z "$want" ]; then
    die "no SHA-256 is pinned for $file. Computed: $got
Compare this value with the publisher's, write it into $0, and run again."
  fi
  [ "$got" = "$want" ] || die "$file has SHA-256 $got, expected $want (delete the file to download again)"
  echo "verified $file (sha256 $got)"
}

[ -d "$CLASSES" ] || die "$CLASSES not found: run ./build.sh first"
H2_JAR=$(find lib -maxdepth 1 -name 'h2-*.jar' 2>/dev/null | sort | head -n 1)
[ -n "$H2_JAR" ] || die "no lib/h2-*.jar: run ./build.sh first"

run mkdir -p "$TOOLS" "$OUT"

SB_TGZ="$TOOLS/spotbugs-${SPOTBUGS_VER}.tgz"
SB_HOME="$TOOLS/spotbugs-${SPOTBUGS_VER}"
FSB_JAR="$TOOLS/findsecbugs-plugin-${FSB_VER}.jar"

fetch "$SPOTBUGS_URL" "$SB_TGZ" "$SPOTBUGS_SHA256"
fetch "$FSB_URL" "$FSB_JAR" "$FSB_SHA256"
if [ -f "$FSB_JAR" ]; then
  got1=$(sha1sum "$FSB_JAR" | cut -d' ' -f1)
  [ "$got1" = "$FSB_SHA1" ] || die "$FSB_JAR has SHA-1 $got1, Maven Central publishes $FSB_SHA1"
fi
if [ ! -f "$SB_HOME/lib/spotbugs.jar" ]; then
  run tar -xzf "$SB_TGZ" -C "$TOOLS"
fi

HTML="$OUT/spotbugs-$LABEL.html"
XML="$OUT/spotbugs-$LABEL.xml"
TXT="$OUT/spotbugs-$LABEL.txt"
EXCLUDE=scripts/spotbugs-exclude.xml
FILTERED_TXT="$OUT/spotbugs-$LABEL-filtered.txt"
FILTERED_XML="$TOOLS/spotbugs-$LABEL-filtered.xml"   # intermediate, not evidence

# -effort:max   all detectors, interprocedural analysis
# -low          report every confidence level (threshold low)
# -pluginList   load FindSecBugs beside the core detectors
# -auxclasspath classes that are referenced but not analysed (H2)
# -sourcepath   lets the HTML report quote the source lines
# The exit status of the analysis is 0 whether or not bugs are found.
run java -Xmx1g -jar "$SB_HOME/lib/spotbugs.jar" -textui \
  -effort:max -low \
  -pluginList "$FSB_JAR" \
  -auxclasspath "$H2_JAR" \
  -sourcepath src \
  -projectName "DigiBank SmartCity bridge ($LABEL)" \
  -html:fancy-hist.xsl="$HTML" \
  -xml:withMessages="$XML" \
  "$CLASSES"

# Second run with the exclude filter, for the filtered summary only.
if [ -f "$EXCLUDE" ]; then
  run java -Xmx1g -jar "$SB_HOME/lib/spotbugs.jar" -textui \
    -effort:max -low \
    -pluginList "$FSB_JAR" \
    -auxclasspath "$H2_JAR" \
    -exclude "$EXCLUDE" \
    -xml="$FILTERED_XML" \
    "$CLASSES"
fi

[ "$DRY_RUN" = 1 ] && exit 0

# summarise <xml> <txt>: one line per finding (rank, priority, category,
# pattern, class, method, source line), then the counts per pattern.
summarise() {
  python3 - "$1" > "$2" <<'PY'
import sys
import xml.etree.ElementTree as ET
from collections import Counter

root = ET.parse(sys.argv[1]).getroot()
rows, patterns = [], Counter()
for bug in root.iter("BugInstance"):
    cls = bug.find("Class")
    method = bug.find("Method")
    line = None
    for sl in bug.findall("SourceLine"):          # the line the bug is reported at
        line = sl
    if line is None and method is not None:
        line = method.find("SourceLine")
    if line is None and cls is not None:
        line = cls.find("SourceLine")
    where = "?"
    if line is not None:
        where = "%s:%s" % (line.get("sourcepath", "?"), line.get("start", "?"))
    rows.append((int(bug.get("rank", 99)), int(bug.get("priority", 9)), bug.get("category"),
                 bug.get("type"), cls.get("classname") if cls is not None else "?",
                 method.get("name") if method is not None else "-", where))
    patterns[bug.get("type")] += 1
rows.sort()
print("# rank\tpriority\tcategory\tpattern\tclass\tmethod\tlocation")
for r in rows:
    print("\t".join(str(x) for x in r))
print()
print("# findings: %d" % len(rows))
for name, n in patterns.most_common():
    print("# %4d  %s" % (n, name))
PY
  echo "wrote $2"
}

if command -v python3 >/dev/null; then
  summarise "$XML" "$TXT"
  grep '^# ' "$TXT" | tail -n +2
  if [ -f "$FILTERED_XML" ]; then
    summarise "$FILTERED_XML" "$FILTERED_TXT"
    grep '^# findings' "$FILTERED_TXT" | sed "s|\$| (with $EXCLUDE)|"
    rm -f "$FILTERED_XML"
  fi
else
  echo "python3 not found: $TXT not written (the HTML and XML reports are complete)"
fi
echo "wrote $HTML"
echo "wrote $XML"
