#!/usr/bin/env bash
# Regenerates every diagram in diagrams/ from the generators in this directory, validates each
# .drawio file (well-formed XML, unique ids, no overlapping vertices, no edge through a shape that
# is not one of its ends) and writes preview exports to diagrams/export/ (SVG, and PNG if
# rsvg-convert is installed). The previews are drawn by dg.py, not by draw.io: boxes, lines and
# plain text are exact, rich text formatting is approximated. Usage: diagrams/gen/build.sh
set -euo pipefail
cd "$(dirname "$0")"
OUT=..
EXP=../export
mkdir -p "$EXP"
run() { python3 -I -B -c "import sys; sys.path.insert(0, '.'); sys.argv = ['gen'] + sys.argv[1:]; exec(open(sys.argv.pop(1)).read())" "$@"; }
run class_gen.py     "$OUT/class.drawio"           "$EXP/class.svg"
run overview_gen.py  "$OUT/class-overview.drawio"  "$EXP/class-overview.svg"
run patterns_gen.py  "$OUT" "$EXP"
run seq_gen.py       "$OUT" "$EXP"
run usecase_gen.py   "$OUT/usecase.drawio"         "$EXP/usecase.svg"
run deploy_gen.py    "$OUT/deployment.drawio"      "$EXP/deployment.svg"
run gui_gen.py       "$OUT/gui-mockup.drawio"      "$EXP/gui-mockup.svg"
python3 -I -B check.py "$OUT"/*.drawio
if command -v rsvg-convert >/dev/null; then
  for f in "$EXP"/*.svg; do
    w=$(sed -n 's/.* width="\([0-9]*\)".*/\1/p;q' "$f")
    z=1; [ "$w" -gt 2400 ] && z=0.75; [ "$w" -gt 3200 ] && z=0.6
    rsvg-convert -z "$z" "$f" -o "${f%.svg}.png"
    if command -v magick >/dev/null; then   # 48-colour PNG8 keeps the submission zip small
      magick "${f%.svg}.png" -strip -colors 48 -define png:compression-level=9 "PNG8:${f%.svg}.png.tmp" && mv "${f%.svg}.png.tmp" "${f%.svg}.png"
    fi
  done
fi
