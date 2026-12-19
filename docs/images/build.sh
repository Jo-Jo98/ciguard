#!/usr/bin/env bash
# Regenerate the README / landing images in this directory.
#
#   docs/images/build.sh
#
# Each image is an HTML page in src/, rendered to PNG by headless Chrome.
# The product screenshots inside them are real: this script first runs
# ciguard on the demo pipeline in src/demo/ and screenshots the report.
#
# Needs: ciguard on PATH (or CIGUARD=...), Google Chrome (or CHROME=...).
# Fonts: headings use Avenir Next, which ships with macOS. On another OS
# the pages fall back to the system sans-serif and will look different.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/src"
SHOTS="$SRC/shots"
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
CIGUARD="${CIGUARD:-ciguard}"

render() {  # render <html> <png> <width> <height> <scale>
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars \
    --force-device-scale-factor="$5" --window-size="$3,$4" \
    --virtual-time-budget=6000 --screenshot="$2" "file://$1" >/dev/null 2>&1
  echo "  $(basename "$2")"
}

mkdir -p "$SHOTS"

echo "1. real product output for the demo pipeline"
# Exit code 2 means "Critical findings", which the demo has on purpose.
"$CIGUARD" scan --input "$SRC/demo/.gitlab-ci.yml" --offline --no-scanners \
  --format html-interactive --output "$SHOTS/map.html" >/dev/null || [ $? -eq 2 ]
render "$SHOTS/map.html" "$SHOTS/map.png" 1700 690 2

echo "2. check the example in what-it-catches.png is still true"
"$CIGUARD" scan --input "$SRC/demo/issue-triage.yml" --offline --no-scanners \
  --format json --output "$SHOTS/issue-triage.json" >/dev/null || [ $? -eq 2 ]
python3 - "$SHOTS/issue-triage.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
hits = [f for f in report["findings"] if f["rule_id"] == "GHA-PIPE-003"]
assert hits and hits[0]["severity"] == "Critical", "GHA-PIPE-003 no longer fires as Critical"
assert hits[0]["location"] == "jobs.greet.steps[0].run", hits[0]["location"]
assert report["risk_score"]["grade"] == "D", report["risk_score"]["grade"]
print("  GHA-PIPE-003 Critical at jobs.greet.steps[0].run, grade D: matches the image")
PY

echo "   and that grading.png's worked example matches the demo pipeline"
"$CIGUARD" scan --input "$SRC/demo/.gitlab-ci.yml" --offline --no-scanners \
  --format json --output "$SHOTS/demo.json" >/dev/null || [ $? -eq 2 ]
python3 - "$SHOTS/demo.json" <<'PY'
import json, sys
score = json.load(open(sys.argv[1]))["risk_score"]
shown = {"overall": 69.0, "uncapped_overall": 74.5, "grade": "D"}   # as drawn in src/grading.html
actual = {k: score[k] for k in shown}
assert actual == shown, (
    f"demo pipeline now scores {actual}; grading.html still shows {shown}. "
    "Update the two captions under the scale in src/grading.html. "
    "(The demo's end-of-life findings change with the date and the local SCA cache.)"
)
print("  69 reported, 74.5 before the ceiling, grade D: matches the image")
PY

echo "3. compose"
render "$SRC/hero.html"            "$HERE/hero.png"            1200 630 2
render "$SRC/how-it-works.html"    "$HERE/how-it-works.png"    1200 690 2
render "$SRC/what-it-catches.html" "$HERE/what-it-catches.png" 1200 720 2
render "$SRC/pipeline-map.html"    "$HERE/pipeline-map.png"    1200 796 2
render "$SRC/grading.html"         "$HERE/grading.png"         1200 720 2
# GitHub's social preview is 1280x640 and capped at 1 MB, so this one is 1x.
render "$SRC/social-card.html"     "$HERE/social-card.png"     1280 640 1

# Lossless recompression when ImageMagick is available (about 8% smaller).
if command -v magick >/dev/null 2>&1; then
  echo "4. recompress"
  for f in "$HERE"/*.png; do
    magick "$f" -strip -define png:compression-level=9 "png:$f.tmp" && mv "$f.tmp" "$f"
  done
fi
