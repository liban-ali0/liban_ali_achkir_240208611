#!/usr/bin/env bash
# Builds the submission archive the brief asks for: ONE zip of at most 5 MB
# named studentID_fullName.zip with the source code, the UML diagrams, the
# pseudocode, screenshots and summary tables. The report PDF
# (studentID_fullName.pdf) is uploaded separately and is NOT put in the zip.
#
#   ./package.sh [--dry-run] [--out DIR] <studentID> <fullName>
#   ./package.sh 123456789 "Ayse Yilmaz"      -> 123456789_Ayse_Yilmaz.zip
#   ./package.sh --dry-run 123456789 Ayse Yilmaz   lists what would go in
#
# studentID: digits only. fullName: one or more words; Turkish letters are
# transliterated (c g i o s u), spaces become underscores, and the result must
# consist of ASCII letters and underscores only. A wrong file name costs a
# point, so the script refuses anything else.
#
# In:  src tests build.sh run.sh test.sh package.sh README.md config network
#      scripts; diagrams (*.drawio, export/*.png, the generator); docs/report
#      (pseudocode and report sections); docs/paper sources and screenshots;
#      evidence summaries (*.md *.txt *.csv) and screenshots (*.png *.jpg).
# Out: out/ lib/ run/ tools/ .git, jars and class files, packet captures,
#      databases, PDFs, raw per-request CSVs (evidence/**/raw, *-requests.csv),
#      the exported SVGs (the PNGs are the same pictures) and internal planning
#      notes (docs/superpowers).
# Needs: bash, find, zip, sort; unzip for the listing (falls back to zip -sf).
set -euo pipefail
cd "$(dirname "$0")"

MAX_BYTES=5000000   # "size <= 5 MB": the decimal megabyte, the stricter reading

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

DRY=0
OUT=.
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --out) [ $# -ge 2 ] || usage; OUT=$2; shift ;;
    -h|--help) usage ;;
    --) shift; ARGS+=("$@"); break ;;
    -*) echo "Unknown option: $1" >&2; usage ;;
    *) ARGS+=("$1") ;;
  esac
  shift
done
[ ${#ARGS[@]} -ge 2 ] || usage

ID=${ARGS[0]}
NAME="${ARGS[*]:1}"

# --- name validation --------------------------------------------------------
case "$ID" in
  ''|*[!0-9]*) echo "ERROR: studentID must consist of digits only: '$ID'" >&2; exit 2 ;;
esac

# Turkish (and circumflex) letters to ASCII. Substitution is done on the bytes
# of each letter, so it does not depend on the locale.
translit() {
  local s=$1
  s=${s//ç/c}; s=${s//Ç/C}; s=${s//ğ/g}; s=${s//Ğ/G}; s=${s//ı/i}; s=${s//İ/I}
  s=${s//ö/o}; s=${s//Ö/O}; s=${s//ş/s}; s=${s//Ş/S}; s=${s//ü/u}; s=${s//Ü/U}
  s=${s//â/a}; s=${s//Â/A}; s=${s//î/i}; s=${s//Î/I}; s=${s//û/u}; s=${s//Û/U}
  printf '%s' "$s"
}
NAME=$(translit "$NAME")
NAME=$(printf '%s' "$NAME" | LC_ALL=C tr -s ' \t-' '___')   # spaces, tabs, hyphens -> one underscore
NAME=${NAME#_}; NAME=${NAME%_}
if ! printf '%s' "$NAME" | LC_ALL=C grep -Eq '^[A-Za-z]+(_[A-Za-z]+)*$'; then
  echo "ERROR: fullName must be ASCII letters and underscores after transliteration, got '$NAME'" >&2
  echo "       (digits, dots, apostrophes and other letters are not accepted; write the name without them)" >&2
  exit 2
fi
BASE="${ID}_${NAME}"
printf '%s' "$BASE" | LC_ALL=C grep -Eq '^[0-9]+_[A-Za-z]+(_[A-Za-z]+)*$' || { echo "ERROR: bad name $BASE" >&2; exit 2; }

# --- file list --------------------------------------------------------------
LIST=$(mktemp)
ZTMP=""
cleanup() {
  rm -f -- "$LIST"
  if [ -n "$ZTMP" ]; then rm -f -- "$ZTMP"; fi
}
trap cleanup EXIT

# Only the roots named below are walked, so the top-level out/ lib/ run/ tools/
# are never visited (src/tr/smartcity/tools is a package and must stay in).
# Never included, wherever they are:
PRUNE=( -name .git -o -name raw -o -name .claude -o -name .claude-flow -o -name .superpowers
        -o -name __pycache__ )
SKIP=( -name '*.pcap' -o -name '*.pcapng' -o -name '*.cap' -o -name '*.jar' -o -name '*.class'
       -o -name '*.db' -o -name '*.pdf' -o -name '*.zip' -o -name '*.tgz' -o -name '*.log'
       -o -name '*-requests.csv' -o -name '*.pyc' -o -name '*.aux' -o -name '*.bbl' -o -name '*.blg'
       -o -name '*.key' -o -name '*.p12' -o -name '*.pass' -o -name '.env' -o -name '.env.*' )

add() {   # add <path> [extra find tests...]: regular files under <path>
  local root=$1
  shift
  [ -e "$root" ] || return 0
  find "$root" \( "${PRUNE[@]}" \) -prune -o -type f ! \( "${SKIP[@]}" \) "$@" -print >> "$LIST"
}

for f in build.sh run.sh test.sh package.sh README.md; do add "$f"; done
add src
add tests
add config
add network
add scripts
add diagrams -name '*.drawio' ! -path 'diagrams/*/*'
add diagrams/export -name '*.png'
add diagrams/gen
add docs/report -name '*.md'
add docs/paper \( -name '*.tex' -o -name '*.bib' -o -name 'Makefile' -o -name '*.md' -o -name '*.py' \
               -o -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' -o -name '*.txt' \)
add evidence \( -name '*.md' -o -name '*.txt' -o -name '*.csv' -o -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' \)

LC_ALL=C sort -u -o "$LIST" "$LIST"
COUNT=$(wc -l < "$LIST")
[ "$COUNT" -gt 0 ] || { echo "ERROR: nothing to package" >&2; exit 1; }
[ -d src ] || { echo "ERROR: no src/ directory here" >&2; exit 1; }

RAW_BYTES=0
while IFS= read -r f; do
  RAW_BYTES=$((RAW_BYTES + $(stat -c %s "$f")))
done < "$LIST"

SHOTS=$(grep -Ec '\.(png|jpe?g)$' "$LIST" || true)
DIAG=$(grep -c '^diagrams/export/' "$LIST" || true)
SCREENS=$((SHOTS - DIAG))

if [ "$DRY" -eq 1 ]; then
  echo "Dry run: $BASE.zip would contain $COUNT files, $RAW_BYTES bytes before compression"
  echo "         (limit after compression: $MAX_BYTES bytes); screenshots found: $SCREENS"
  echo
  while IFS= read -r f; do printf '%9d  %s\n' "$(stat -c %s "$f")" "$f"; done < "$LIST"
  echo
  echo "Per top-level entry (bytes before compression):"
  awk -F/ '{print $1}' "$LIST" | LC_ALL=C sort -u | while IFS= read -r top; do
    n=0
    while IFS= read -r f; do n=$((n + $(stat -c %s "$f"))); done < <(grep -E "^${top}(/|\$)" "$LIST")
    printf '%9d  %s\n' "$n" "$top"
  done
  [ "$SCREENS" -gt 0 ] || echo "NOTE: no screenshots yet (evidence/**/screenshots, docs/paper/shots): the brief asks for them in the zip."
  exit 0
fi

# --- zip --------------------------------------------------------------------
command -v zip > /dev/null || { echo "ERROR: zip is not installed" >&2; exit 1; }
mkdir -p "$OUT"
ZIP="$OUT/$BASE.zip"
ZTMP="$OUT/.$BASE.zip.part"
rm -f -- "$ZTMP"
zip -q -X -9 "$ZTMP" -@ < "$LIST"
SIZE=$(stat -c %s "$ZTMP")

echo "Contents of $BASE.zip:"
if command -v unzip > /dev/null; then unzip -l "$ZTMP"; else zip -sf "$ZTMP"; fi
echo
echo "$BASE.zip: $COUNT files, $SIZE bytes ($(awk -v s="$SIZE" 'BEGIN { printf "%.2f", s / 1000000 }') MB), limit $MAX_BYTES bytes"

if [ "$SIZE" -gt "$MAX_BYTES" ]; then
  echo "ERROR: the zip exceeds 5 MB and was not written. Remove or shrink screenshots (PNG, 1600 px wide is enough)." >&2
  exit 1
fi
mv -f -- "$ZTMP" "$ZIP"
ZTMP=""
[ "$SCREENS" -gt 0 ] || echo "NOTE: no screenshots yet (evidence/**/screenshots, docs/paper/shots): the brief asks for them in the zip."
echo "Wrote $ZIP. Upload it together with $BASE.pdf (the report, built in docs/paper)."
