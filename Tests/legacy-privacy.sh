#!/bin/bash
# Exercise the real option handling, report sinks and cleanup with fabricated probes.
set -eu
umask 077
scanner="$(cd "$(dirname "$0")/.." && pwd)/machunt.sh"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/machunt-privacy-test.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/PRIVATE-FIXTURE/reports" "$scratch/tmp" "$scratch/desktop"

cat > "$scratch/probes.sh" <<'PROBES'
source "$1"
shift
DESKTOP_DIR="$fixture/desktop"
_host_id() { printf '%s' 'PRIVATE-FIXTURE-host'; }
_user_id() { printf '%s' 'PRIVATE-FIXTURE-user'; }

collect() {
  section 'PRIVATE-FIXTURE-module'
  crit $'PRIVATE-FIXTURE-first\nhigh\tforged'
  alert 'PRIVATE-FIXTURE-high'
  warn 'PRIVATE-FIXTURE-medium'
  printf 'PRIVATE-FIXTURE direct stdout\n'
  printf 'PRIVATE-FIXTURE raw stderr\n' >&2
  printf 'PRIVATE-FIXTURE raw tee\n' | tee -a "$REPORT"

  test "$(stat -f '%Lp' "$SCAN_TMP")" = 700 || exit 12
  test "$(stat -f '%Lp' "$FIND_FILE")" = 600 || exit 13
  if [ "$WANT_REDACT" -eq 1 ]; then
    test "$REPORT" = /dev/null || exit 14
    test "$(cat "$FIND_FILE")" = "$(printf 'crit\nhigh\nmed\n')" || exit 15
  fi
  printf 'PRIVATE-FIXTURE transient\n' > "$SCAN_TMP/unified-log"
  if [ "${interrupt_fixture:-0}" = 1 ]; then kill -TERM "$$"; fi
}

main "$@"
PROBES

run_fixture() {
  ( cd "$scratch/PRIVATE-FIXTURE/reports"
    # A permissive caller must still get private report files.
    umask 000
    env fixture="$scratch" TMPDIR="$scratch/tmp" interrupt_fixture="${interrupt_fixture:-0}" \
      /bin/bash "$scratch/probes.sh" "$scanner" "$@" )
}
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
expect_empty() { [ -z "$(ls -A "$1")" ] || fail "unexpected leftover or copied output"; }
reports="$scratch/PRIVATE-FIXTURE/reports"

run_fixture --redact --html --json --desktop > "$scratch/terminal" 2> "$scratch/stderr"
expect_empty "$scratch/desktop"
expect_empty "$scratch/tmp"
[ ! -s "$scratch/stderr" ] || fail "redacted stderr contained input"
if grep -R -q PRIVATE-FIXTURE "$reports" "$scratch/terminal"; then fail "redacted data escaped"; fi
/usr/bin/python3 - "$reports" "$scratch/terminal" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
outputs = list(root.iterdir())
assert len(outputs) == 3
assert all(x.stat().st_mode & 0o777 == 0o600 for x in outputs)
assert all('shared_' in x.name for x in outputs)
raw = next(root.glob('*.txt')).read_text()
assert raw == pathlib.Path(sys.argv[2]).read_text()
assert raw == 'MacHunt shared summary\nScore 54/100 (grade F)\nCritical 1 | High 1 | Medium 1 | Low 0\n'
assert json.loads(next(root.glob('*.json')).read_bytes()) == {
    'tool':'machunt','shared':True,'score':54,'grade':'F',
    'counts':{'critical':1,'high':1,'medium':1,'low':0}}
assert '<dt>Critical</dt><dd>1</dd>' in next(root.glob('*.html')).read_text()
PY

# Detailed mode remains available and never mirrors to Desktop by default.
run_fixture --html --json > "$scratch/private-terminal" 2> "$scratch/private-stderr"
expect_empty "$scratch/desktop"
expect_empty "$scratch/tmp"
grep -q PRIVATE-FIXTURE "$scratch/private-terminal" || fail "detailed text missing"
for f in "$reports"/*; do [ "$(stat -f '%Lp' "$f")" = 600 ] || fail "permissions too broad"; done
run_fixture --desktop --html --json > /dev/null 2>&1
[ "$(ls -1 "$scratch/desktop" | wc -l | tr -d ' ')" = 3 ] || fail "opt-in Desktop output missing"
for f in "$scratch/desktop"/*; do [ "$(stat -f '%Lp' "$f")" = 600 ] || fail "Desktop permissions too broad"; done

# Refuse to truncate an existing output, a symlink, or a special file.
(
  source "$scanner"
  printf keep > "$scratch/existing"
  ln -s "$scratch/existing" "$scratch/existing-link"
  ln -s "$scratch/missing" "$scratch/dangling-link"
  mkfifo "$scratch/pipe"
  for target in existing existing-link dangling-link pipe; do
    if reserve_file "$scratch/$target"; then fail "overwrote $target"; fi
  done
  [ "$(cat "$scratch/existing")" = keep ] && [ ! -e "$scratch/missing" ] || fail "changed an existing destination"
)

if interrupt_fixture=1 run_fixture --redact > "$scratch/interrupt-out" 2> "$scratch/interrupt-err"; then
  fail "interrupted scan unexpectedly succeeded"
fi
expect_empty "$scratch/tmp"
[ ! -s "$scratch/interrupt-out" ] && [ ! -s "$scratch/interrupt-err" ] || fail "interrupted scan disclosed data"
printf 'Bash report privacy checks passed.\n'
