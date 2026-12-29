#!/usr/bin/env bash
# Tests the checks build-dist.sh makes on what it built, with a stand-in nm, so they run without a Mac.
# build-dist.sh builds as soon as it is run, so the checks are taken out of it by name.
set -euo pipefail
script="$(cd "$(dirname "$0")/../.." && pwd)/build-dist.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

taken() { # name: the function's text in build-dist.sh
  local text
  text="$(sed -n "/^$1() {/,/^}/p" "$script")"
  [[ -n "$text" ]] || { echo "FAIL build-dist.sh no longer has $1" >&2; exit 1; }
  printf '%s\n' "$text"
}
{
  echo 'set -euo pipefail'
  grep '^fail() {' "$script"
  grep '^TEST_SEAM_SYMBOLS=' "$script"
  taken assert_no_test_seams
  taken assert_stripped
  echo '"$@"'
} > "$work/checks.sh"

mkdir "$work/bin"
cat > "$work/bin/nm" <<'FAKE'
#!/usr/bin/env bash
[[ -z "${NM_FAILS:-}" ]] || exit 1
# Not cat: some versions of it succeed even when nobody reads the rest.
printf '%s\n' "$(<"$SYMBOLS")"
FAKE
chmod +x "$work/bin/nm"
export PATH="$work/bin:$PATH" SYMBOLS="$work/symbols"

accepts() { # name, command...
  local name="$1" out; shift
  out="$(bash "$work/checks.sh" "$@" 2>&1)" || { echo "FAIL $name: $out"; exit 1; }
  echo "ok $name"
}
refuses() { # name, text the error must contain, command...
  local name="$1" text="$2" out; shift 2
  if out="$(bash "$work/checks.sh" "$@" 2>&1)"; then echo "FAIL $name: it was accepted"; exit 1; fi
  [[ "$out" == *"$text"* ]] || { echo "FAIL $name: unexpected error: $out"; exit 1; }
  echo "ok $name"
}

# A real library lists far more than a pipe holds. A search that stops at its first match then makes nm fail
# on a closed pipe, and with pipefail a seam that was found read as none.
many="$(seq -f '0000000000001000 t _internal%g' 20000)"
printf '%s\n' '0000000000001000 t _EncryptionBudgets' "$many" > "$SYMBOLS"
accepts "a library without test seams" assert_no_test_seams lib
printf '%s\n' '0000000000001000 t _EncryptionBudgets' '0000000000001000 t _auditCapture' "$many" > "$SYMBOLS"
refuses "a test seam listed early" "contains test seams" assert_no_test_seams lib
printf '%s\n' "$many" > "$SYMBOLS"
refuses "a library already stripped" "has no internal symbols" assert_no_test_seams lib
NM_FAILS=1 refuses "a library nm can't read" "could not list its symbols" assert_no_test_seams lib

echo '0000000000001000 T _hkdfguard_wrap_dek' > "$SYMBOLS"
accepts "a stripped library" assert_stripped lib
echo '0000000000001000 t _internal' > "$SYMBOLS"
refuses "local symbols" "still carries local symbols" assert_stripped lib
echo '0000000000001000 - 00 0000   SO /Users/builder/src/' > "$SYMBOLS"
refuses "debug symbols" "still carries debug symbol entries" assert_stripped lib

# The library embedded in the app is a build of its own, so it needs the checks too.
app="$(taken build_app)"
for call in 'assert_no_test_seams "$dsym"' 'assert_stripped "$embedded_dylib"' 'assert_stripped "$exe"' 'assert_exports "$embedded_dylib"'; do
  grep -qxF "    $call" <<<"$app" || { echo "FAIL build_app no longer runs: $call"; exit 1; }
  echo "ok build_app runs $call"
done
echo "All build check tests passed."
