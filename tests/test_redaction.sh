#!/usr/bin/env bash

set -u

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MACHUNT="$ROOT_DIR/machunt.sh"
PASSED=0
FAILED=0

run_filter() {
  local input="$1"
  shift
  printf '%s' "$input" | env \
    MACHUNT_REDACTION_TEST_MODE=1 \
    MACHUNT_TEST_HOME='/Users/alice' \
    MACHUNT_TEST_USER='alice' \
    MACHUNT_TEST_SUDO_USER='operator' \
    MACHUNT_TEST_LOGNAME='analyst' \
    MACHUNT_TEST_CONSOLE_USER='consoleuser' \
    MACHUNT_TEST_HOSTNAME='alice-mac.example.test' \
    MACHUNT_TEST_NETWORK_HOST='alice-mac.example.test' \
    MACHUNT_TEST_LOCAL_HOST='alice-mac' \
    MACHUNT_TEST_COMPUTER_NAME='Alice MacBook Pro' \
    bash "$MACHUNT" "$@"
}

pass() {
  PASSED=$((PASSED + 1))
  printf 'ok - %s\n' "$1"
}

fail() {
  FAILED=$((FAILED + 1))
  printf 'not ok - %s\n' "$1" >&2
  [ $# -lt 2 ] || printf '  %s\n' "$2" >&2
}

assert_equal() {
  local name="$1" expected="$2" actual="$3"
  if [ "$actual" = "$expected" ]; then
    pass "$name"
  else
    fail "$name" "expected: <$expected> actual: <$actual>"
  fi
}

assert_not_contains() {
  local name="$1" haystack="$2" needle="$3"
  case "$haystack" in
    *"$needle"*) fail "$name" "unexpected value remained: <$needle>" ;;
    *) pass "$name" ;;
  esac
}

plain='Host alice-mac.example.test (alice-mac / Alice MacBook Pro); users: alice operator analyst consoleuser; home: /Users/alice/Library/Application Support; root and admin are role names; malice, alice2, alicealice, and alice-macbook are unrelated.'
redacted="$(run_filter "$plain" --redact)"

assert_not_contains 'removes the fully qualified hostname' "$redacted" 'alice-mac.example.test'
assert_not_contains 'removes the local hostname' "$redacted" '(alice-mac /'
assert_not_contains 'removes the computer name' "$redacted" 'Alice MacBook Pro'
assert_not_contains 'removes the home-directory path' "$redacted" '/Users/alice'
assert_not_contains 'removes the effective username token' "$redacted" 'users: alice '
assert_not_contains 'removes sudo/login/console user tokens' "$redacted" 'operator analyst consoleuser'

case "$redacted" in
  *'[redacted-host]'*'[redacted-user]'*'[redacted-home]'*) pass 'uses stable typed placeholders' ;;
  *) fail 'uses stable typed placeholders' "$redacted" ;;
esac
case "$redacted" in
  *'root and admin are role names; malice, alice2, alicealice, and alice-macbook are unrelated.'*) pass 'preserves generic roles and partial word matches' ;;
  *) fail 'preserves generic roles and partial word matches' "$redacted" ;;
esac

json='{"host":"alice-mac.example.test","user":"alice","report_file":"/Users/alice/report.txt","message":"Alice MacBook Pro /Users/operator/item"}'
expected_json='{"host":"[redacted-host]","user":"[redacted-user]","report_file":"[redacted-home]/report.txt","message":"[redacted-host] [redacted-home]/item"}'
assert_equal 'scrubs JSON-shaped output without damaging its structure' "$expected_json" "$(run_filter "$json" --redact)"

html='<div data-host="alice-mac.example.test">alice opened /Users/alice/Library/file</div>'
expected_html='<div data-host="[redacted-host]">[redacted-user] opened [redacted-home]/Library/file</div>'
assert_equal 'scrubs HTML-shaped output without damaging its structure' "$expected_html" "$(run_filter "$html" --redact)"

literal_input='host dev[01].example.test belongs to qa.user+scan; path /Users/qa.user/report'
literal_output="$(printf '%s' "$literal_input" | env \
  MACHUNT_REDACTION_TEST_MODE=1 \
  MACHUNT_TEST_HOME='/Users/qa.user' \
  MACHUNT_TEST_USER='qa.user' \
  MACHUNT_TEST_SUDO_USER='root' \
  MACHUNT_TEST_LOGNAME='root' \
  MACHUNT_TEST_CONSOLE_USER='loginwindow' \
  MACHUNT_TEST_HOSTNAME='dev[01].example.test' \
  MACHUNT_TEST_NETWORK_HOST='dev[01].example.test' \
  MACHUNT_TEST_LOCAL_HOST='dev[01]' \
  MACHUNT_TEST_COMPUTER_NAME='QA & Lab Mac' \
  bash "$MACHUNT" --redact)"
assert_equal 'treats dots and regex punctuation as literal identity text' \
  'host [redacted-host] belongs to [redacted-user]+scan; path [redacted-home]/report' "$literal_output"

assert_equal 'preserves output byte-for-byte when --redact is off' "$plain" "$(run_filter "$plain")"

empty_secondary="$(printf '%s' '/Users/alice/private and /Users/bystander/public' | env \
  MACHUNT_REDACTION_TEST_MODE=1 \
  MACHUNT_TEST_HOME='/Users/alice' \
  MACHUNT_TEST_USER='alice' \
  MACHUNT_TEST_SUDO_USER='' \
  MACHUNT_TEST_LOGNAME='' \
  MACHUNT_TEST_CONSOLE_USER='' \
  MACHUNT_TEST_HOSTNAME='' \
  MACHUNT_TEST_NETWORK_HOST='' \
  MACHUNT_TEST_LOCAL_HOST='' \
  MACHUNT_TEST_COMPUTER_NAME='' \
  bash "$MACHUNT" --redact)"
assert_equal 'empty optional identifiers do not consume unrelated /Users paths' \
  '[redacted-home]/private and /Users/bystander/public' "$empty_secondary"

neighboring_home="$(run_filter '/Users/alice/private and /Users/alice2/public' --redact)"
assert_equal 'home redaction stops at the path-component boundary' \
  '[redacted-home]/private and /Users/alice2/public' "$neighboring_home"

unsafe_home="$(printf '%s' '/System/Library /Users/bystander/file' | env \
  MACHUNT_REDACTION_TEST_MODE=1 MACHUNT_TEST_HOME='/' MACHUNT_TEST_USER='' \
  MACHUNT_TEST_SUDO_USER='' MACHUNT_TEST_LOGNAME='' MACHUNT_TEST_CONSOLE_USER='' \
  MACHUNT_TEST_HOSTNAME='localhost' MACHUNT_TEST_NETWORK_HOST='' \
  MACHUNT_TEST_LOCAL_HOST='' MACHUNT_TEST_COMPUTER_NAME='' \
  bash "$MACHUNT" --redact)"
assert_equal 'unsafe generic home/host values do not erase scan evidence' \
  '/System/Library /Users/bystander/file' "$unsafe_home"

unfiltered_text_sinks="$(grep -nF 'tee -a "$REPORT"' "$MACHUNT" | grep -vE ':(log|capture)\(\)' || true)"
assert_equal 'routes every text-report sink through the centralized filter' '' "$unfiltered_text_sinks"
assert_equal 'routes the HTML artifact through the centralized filter' '1' \
  "$(grep -cF '} | redact_stream > "$html"' "$MACHUNT")"
assert_equal 'routes the JSON artifact through the centralized filter' '1' \
  "$(grep -cF '} | redact_stream > "$JSON"' "$MACHUNT")"
assert_equal 'scrubs recorded findings before HTML/JSON consume them' '1' \
  "$(grep -cF '| redact_stream >> "$FIND_FILE"' "$MACHUNT")"

printf '\n%s passed, %s failed\n' "$PASSED" "$FAILED"
[ "$FAILED" -eq 0 ]
