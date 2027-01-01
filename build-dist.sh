#!/usr/bin/env bash
# Builds the Release dylib and the hkdfguard CLI for arm64
# (Apple silicon) -- the only supported architecture -- signs both with the
# hardened runtime, verifies them, and collects what a downstream consumer
# needs (dylib, C header, CLI, SHA256SUMS) into dist/osx-arm64/, named for
# the .NET runtime identifier. It must run on an Apple silicon Mac.
#
# It also builds the bundled CLI, dist/osx-arm64-app/hkdfguard.app:
# the same CLI as an arm64 app bundle carrying the shared
# com.hkdfguard.keys keychain access group and an embedded provisioning
# profile, which is what lets it run in data-protection keychain mode. It is
# archived and exported by Xcode, because only an export embeds the profile
# that entitlement requires.
#
# Usage: ./build-dist.sh
#
# For a release, set HKDFGUARD_RELEASE=1. It refuses to run unless every
# artifact will be signed with a "Developer ID Application" identity and
# notarized -- the bare CLI and dylib in dist/osx-arm64/ as well as
# the app bundle -- so a development-signed build, which Gatekeeper rejects on
# any other Mac, can never be mistaken for a release:
#
#   HKDFGUARD_RELEASE=1 \
#   HKDFGUARD_SIGN_IDENTITY="Developer ID Application: <Name> (<TEAMID>)" \
#   HKDFGUARD_NOTARY_PROFILE=<notarytool profile> \
#   ./build-dist.sh
#
# HKDFGUARD_APP_EXPORT selects how the bundled CLI is exported:
#   developer-id  for distribution; needs a "Developer ID Application"
#                 certificate on this Mac. The default when
#                 HKDFGUARD_SIGN_IDENTITY is a Developer ID identity.
#   debugging     development signing for testing only: the bundle launches
#                 only on Macs registered to the developer account. The
#                 default otherwise. A development-signed bundle may be
#                 one a debugger can attach to (get-task-allow, depending
#                 on the Xcode), so it is given the test-only
#                 com.hkdfguard.tests.keys access group instead: it never
#                 sees the KEKs a Developer ID build uses.
#
# Everything is assembled in a temporary staging directory and only moved
# into place as dist/ once every build, signature, and check has passed, so
# a failure part-way through never leaves an empty or half-populated dist/.
#
# Every build starts clean: the build folders this script owns
# (build-arm64/, hkdfguard-cli/.build-arm64/) are deleted first and the app
# is archived with its own temporary DerivedData, so nothing compiled by an
# earlier run -- from other sources, or with other settings -- can end up in
# what is signed here.
#
# Signing uses a secure timestamp (--timestamp), which contacts Apple's
# timestamp server: this script needs network access to complete.
set -euo pipefail

# Signing needs this user's login keychain, which root can't use: under sudo,
# codesign fails with errSecInternalComponent and root-owned files are left
# in the build folders. Run as yourself; nothing here needs root.
if [[ "$(/usr/bin/id -u)" -eq 0 ]]; then
    echo "error: don't run $(basename "$0") with sudo -- run it as yourself; nothing here needs root" >&2
    exit 1
fi

# The environment is an allow-list, not a deny-list (security review B5):
# xcodebuild turns every environment variable into a build setting -- an
# OTHER_SWIFT_FLAGS of -DDEBUG compiles the test seams into the Release
# dylib -- and SwiftPM, clang and codesign read others. So the script runs
# again under `env -i`, keeping only the variables named here, until the
# environment holds nothing else. Proxy settings (http_proxy and the like)
# are dropped too: nothing here needs one on a release machine.
BUILD_DIST_ENVIRONMENT=(
    HOME USER LOGNAME SHELL TMPDIR TERM LANG LC_ALL DEVELOPER_DIR
    HKDFGUARD_RELEASE HKDFGUARD_SIGN_IDENTITY HKDFGUARD_NOTARY_PROFILE
    HKDFGUARD_APP_EXPORT HKDFGUARD_APP_PROFILE HKDFGUARD_TEAM_ID
    HKDFGUARD_ASC_KEY_PATH HKDFGUARD_ASC_KEY_ID HKDFGUARD_ASC_ISSUER_ID
)
environment_is_clean() {
    local name allowed
    while IFS= read -r name; do
        case "$name" in
            PATH|PWD|OLDPWD|SHLVL|_) continue ;; # set by the shell itself
        esac
        allowed=0
        for keep in "${BUILD_DIST_ENVIRONMENT[@]}"; do
            [[ "$name" = "$keep" ]] && { allowed=1; break; }
        done
        [[ "$allowed" -eq 1 ]] || return 1
    done < <(compgen -e)
    return 0
}
if ! environment_is_clean; then
    kept=()
    for name in "${BUILD_DIST_ENVIRONMENT[@]}"; do
        [[ -n "${!name+set}" ]] && kept+=("$name=${!name}")
    done
    exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin ${kept[@]+"${kept[@]}"} "$BASH" "${BASH_SOURCE[0]}" "$@"
fi
environment_is_clean || { echo "error: the environment could not be reduced to the allow-list" >&2; exit 1; }

# This script signs what every machine will trust; don't let the caller's
# environment decide which codesign/xcodebuild/swift/security/curl it runs.
# PATH is pinned to the system folders. TOOLCHAINS (an alternate Swift
# toolchain for xcrun's shims) is cleared: nothing here needs it.
# DEVELOPER_DIR is left alone -- it is how a particular Xcode is chosen --
# but the folder in use is printed, so a build log always shows which
# toolchain built and signed the release.
#
# The same goes for what the build tools read from the environment:
# XCODE_XCCONFIG_FILE adds build settings to every xcodebuild below (CI sets
# it to build unsigned), SDKROOT picks the SDK, and SwiftPM takes its
# compilers from SWIFT_EXEC, SWIFT_EXEC_MANIFEST and CC. None may be
# inherited.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset TOOLCHAINS
unset XCODE_XCCONFIG_FILE SDKROOT SWIFT_EXEC SWIFT_EXEC_MANIFEST CC
echo "==> Developer tools: ${DEVELOPER_DIR:-$(xcode-select -p)}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST="$ROOT/dist"
CLI_PKG="$ROOT/hkdfguard-cli"
DYLIB_NAME="libhkdfguard.dylib"
HEADER="$ROOT/HkdfGuardNativeMacOS/hkdfguard.h"
EXPORTS="$ROOT/HkdfGuardNativeMacOS/libhkdfguard.exports"

# Signing identity for every artifact below. Override with
# HKDFGUARD_SIGN_IDENTITY=... (e.g. a "Developer ID Application" identity for
# distribution outside your own team) without editing this script.
SIGN_IDENTITY="${HKDFGUARD_SIGN_IDENTITY:-Apple Development}"

# --options runtime: hardened runtime. For the CLI this disables the DYLD_*
# environment variables (DYLD_LIBRARY_PATH can silently redirect which
# dylib the CLI loads) and turns on library validation, so
# it will only load dylibs signed by the same Team ID or by Apple -- which
# is why the dylib next to it is signed with the same identity, here, by
# this script, rather than relying on whatever the Xcode target's own
# signing step happened to do (ENABLE_HARDENED_RUNTIME is off in the
# project, and a plain `codesign --sign` does not add it).
CODESIGN_FLAGS=(--force --options runtime --timestamp --sign "$SIGN_IDENTITY")

case "${HKDFGUARD_APP_EXPORT:-}" in
    "")
        if [[ "$SIGN_IDENTITY" == "Developer ID Application"* ]]; then
            APP_EXPORT="developer-id"
        else
            APP_EXPORT="debugging"
        fi
        ;;
    developer-id|debugging)
        APP_EXPORT="$HKDFGUARD_APP_EXPORT"
        ;;
    *)
        echo "error: HKDFGUARD_APP_EXPORT must be developer-id or debugging, got '$HKDFGUARD_APP_EXPORT'" >&2
        exit 2
        ;;
esac

APP_SCHEME="hkdfguard-app"
APP_TARGET="hkdfguard-app"
APP_NAME="hkdfguard.app"
APP_EXECUTABLE="hkdfguard"
APP_BUNDLE_ID="com.hkdfguard.cli"
ACCESS_GROUP_SUFFIX="com.hkdfguard.keys"
TEST_ACCESS_GROUP_SUFFIX="com.hkdfguard.tests.keys"

# Credentials. None are stored in this script or the repository; each input
# below only *names* a credential kept elsewhere:
#
#   HKDFGUARD_SIGN_IDENTITY  (above) names a signing certificate in your
#                            login keychain, e.g. "Developer ID Application:
#                            Your Name (TEAMID)".
#   HKDFGUARD_TEAM_ID        the Team ID to sign the bundled CLI for. Not a
#                            secret; defaults to the project's DEVELOPMENT_TEAM.
#   HKDFGUARD_ASC_KEY_PATH, HKDFGUARD_ASC_KEY_ID, HKDFGUARD_ASC_ISSUER_ID
#                            optional App Store Connect API key, passed to
#                            xcodebuild so it can create or download
#                            provisioning profiles without an Apple ID signed
#                            in to Xcode. KEY_PATH is the path to the .p8 file;
#                            keep that file outside the repository. When
#                            unset, xcodebuild uses the account signed in to
#                            Xcode (Settings > Accounts). Not used with
#                            HKDFGUARD_APP_PROFILE.
#   HKDFGUARD_APP_PROFILE    optional name of an installed Developer ID
#                            provisioning profile for the bundled CLI
#                            ($APP_BUNDLE_ID). When set, the bundle is archived
#                            and exported with manual signing -- the
#                            HKDFGUARD_SIGN_IDENTITY certificate and this
#                            profile -- and xcodebuild never contacts Apple to
#                            create or download a certificate or profile.
#                            Requires a Developer ID HKDFGUARD_SIGN_IDENTITY.
#                            Install the profile with Xcode > Settings >
#                            Accounts > Download Manual Profiles. (Double-
#                            clicking the file does not put it where Xcode
#                            looks.)
#   HKDFGUARD_NOTARY_PROFILE optional name of a notarytool keychain profile.
#                            Create it once with
#                              xcrun notarytool store-credentials <name>
#                            which prompts for your Apple ID and an
#                            app-specific password (or an API key) and stores
#                            them in your keychain. When set, the bundled CLI
#                            is notarized and stapled; requires developer-id.
TEAM_ID="${HKDFGUARD_TEAM_ID:-}"
NOTARY_PROFILE="${HKDFGUARD_NOTARY_PROFILE:-}"
APP_PROFILE="${HKDFGUARD_APP_PROFILE:-}"

XCODE_AUTH_ARGS=()
if [[ -n "${HKDFGUARD_ASC_KEY_PATH:-}" ]]; then
    if [[ -z "${HKDFGUARD_ASC_KEY_ID:-}" ]] || [[ -z "${HKDFGUARD_ASC_ISSUER_ID:-}" ]]; then
        echo "error: HKDFGUARD_ASC_KEY_PATH requires HKDFGUARD_ASC_KEY_ID and HKDFGUARD_ASC_ISSUER_ID" >&2
        exit 2
    fi
    [[ -f "$HKDFGUARD_ASC_KEY_PATH" ]] || { echo "error: HKDFGUARD_ASC_KEY_PATH does not exist: $HKDFGUARD_ASC_KEY_PATH" >&2; exit 2; }
    XCODE_AUTH_ARGS=(
        -authenticationKeyPath "$HKDFGUARD_ASC_KEY_PATH"
        -authenticationKeyID "$HKDFGUARD_ASC_KEY_ID"
        -authenticationKeyIssuerID "$HKDFGUARD_ASC_ISSUER_ID"
    )
fi

if [[ -n "$NOTARY_PROFILE" ]] && [[ "$APP_EXPORT" != "developer-id" ]]; then
    echo "error: HKDFGUARD_NOTARY_PROFILE is set, but notarization requires HKDFGUARD_APP_EXPORT=developer-id (got $APP_EXPORT)" >&2
    exit 2
fi

# True when the dylib and bare CLI are signed with Developer
# ID -- the only certificate Gatekeeper accepts outside your own Macs, and the
# only one notarization accepts.
is_developer_id() { [[ "$SIGN_IDENTITY" == "Developer ID Application"* ]]; }

# Notarization covers the dylib and bare CLI as well as the app bundle, so it
# needs Developer ID on them too, not only on the app export.
if [[ -n "$NOTARY_PROFILE" ]] && ! is_developer_id; then
    echo "error: HKDFGUARD_NOTARY_PROFILE is set, but HKDFGUARD_SIGN_IDENTITY is '$SIGN_IDENTITY'; notarization requires a \"Developer ID Application\" identity" >&2
    exit 2
fi

# A Developer ID profile only works with a Developer ID certificate and a
# developer-id export.
if [[ -n "$APP_PROFILE" ]]; then
    is_developer_id \
        || { echo "error: HKDFGUARD_APP_PROFILE is set, but HKDFGUARD_SIGN_IDENTITY is '$SIGN_IDENTITY'; a Developer ID profile needs a \"Developer ID Application\" identity" >&2; exit 2; }
    [[ "$APP_EXPORT" = "developer-id" ]] \
        || { echo "error: HKDFGUARD_APP_PROFILE is set, but HKDFGUARD_APP_EXPORT is $APP_EXPORT; it requires developer-id" >&2; exit 2; }
fi

if [[ "${HKDFGUARD_RELEASE:-}" = "1" ]]; then
    is_developer_id \
        || { echo "error: HKDFGUARD_RELEASE=1 requires HKDFGUARD_SIGN_IDENTITY to be a \"Developer ID Application\" identity (got '$SIGN_IDENTITY')" >&2; exit 2; }
    [[ "$APP_EXPORT" = "developer-id" ]] \
        || { echo "error: HKDFGUARD_RELEASE=1 requires HKDFGUARD_APP_EXPORT=developer-id (got $APP_EXPORT)" >&2; exit 2; }
    [[ -n "$NOTARY_PROFILE" ]] \
        || { echo "error: HKDFGUARD_RELEASE=1 requires HKDFGUARD_NOTARY_PROFILE: an unnotarized dylib or CLI is blocked by Gatekeeper once downloaded" >&2; exit 2; }
elif ! is_developer_id || [[ -z "$NOTARY_PROFILE" ]]; then
    echo "note: this is NOT a release build (signing: $SIGN_IDENTITY; notarization: ${NOTARY_PROFILE:-off})." >&2
    echo "      Gatekeeper will reject its dylib and CLI on other Macs. Use HKDFGUARD_RELEASE=1 for releases." >&2
fi

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/hkdfguard-dist.XXXXXX")"
# Archive/export scratch space, kept out of STAGE so only finished artifacts
# are ever moved into dist/.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/hkdfguard-dist-work.XXXXXX")"
trap 'rm -rf "$STAGE" "$WORK"' EXIT

fail() { echo "error: $*" >&2; exit 1; }

# Asserts that a Mach-O file is a thin binary for exactly one architecture.
assert_arch() {
    local file="$1" expected="$2" actual
    actual="$(lipo -archs "$file")"
    [[ "$actual" = "$expected" ]] || fail "$file is built for '$actual', expected '$expected'"
}

# Tool output is captured into a variable before grepping, in every check
# below: piping a tool straight into `grep -q` lets grep exit on its first
# match, the tool then dies of SIGPIPE writing the rest of its output, and
# `set -o pipefail` reports that as a failed pipeline -- a false failure
# (or, for a negated check, a false pass).

# The binary's LC_RPATH list must be exactly the one given: nothing may be
# searched for the dylib before (or besides) the directory the binary is in.
assert_only_rpath() {
    local file="$1" expected="$2" rpaths
    rpaths="$(otool -l "$file" | awk '/LC_RPATH/{r=1} r && /path /{print $2; r=0}')"
    [[ "$rpaths" = "$expected" ]] \
        || fail "$file must have exactly one rpath, $expected; found: $(tr '\n' ' ' <<<"$rpaths")"
}

# Asserts `file`'s signature carries exactly the given top-level
# entitlements -- none at all when no keys are given. An allowlist, not a
# list of known-bad keys: get-task-allow (debugger attach),
# cs.disable-library-validation, cs.allow-dyld-environment-variables, or
# anything else added later fails the build, since each would undo part of
# what the hardened runtime and the signature checks promise.
assert_entitlements() {
    local file="$1" actual expected
    shift
    actual="$(codesign -d --entitlements - "$file" 2>/dev/null \
        | awk '/^\t\[Key\] /{sub(/^\t\[Key\] /, ""); print}' | sort)"
    expected="$(printf '%s\n' "$@" | sed '/^$/d' | sort)"
    [[ "$actual" = "$expected" ]] \
        || fail "$file: entitlements are [$(tr '\n' ' ' <<<"$actual")], expected [$(tr '\n' ' ' <<<"$expected")]"
}

# Asserts a Mach-O file carries no debug symbol entries and no local symbols.
# The debug entries name every object file by its absolute path on the build
# machine, with its modification time.
assert_stripped() {
    local file="$1" symbols
    # strip itself leaves one marker entry behind ("OPT radr://5614542"),
    # which names nothing.
    # --no-dyldinfo: only the symbol table is asked about. nm otherwise adds
    # entries it makes up from the function starts dyld needs ("<redacted
    # function 0>"), to a file whose Swift symbols the archive stripped.
    symbols="$(nm -a --no-dyldinfo "$file" | grep -v ' OPT radr://5614542$' || true)"
    if grep -q -E '^[0-9a-f]* +- ' <<<"$symbols"; then
        fail "$file: still carries debug symbol entries (build-machine paths)"
    fi
    symbols="$(nm -U --no-dyldinfo "$file")"
    if grep -q -E ' [a-z] ' <<<"$symbols"; then
        fail "$file: still carries local symbols"
    fi
}

# Asserts a build of the library, not yet stripped, has no test seam in it.
# `symbols_file` is the library itself, or its dSYM's copy of the symbol table.
TEST_SEAM_SYMBOLS='TestSeam|TestOverrides|ForTests|auditCapture|DeliveryCounters|MemoryDeliveryKeyStore|SoftwareDeliveryKeyProvider'
assert_no_test_seams() {
    local symbols_file="$1" symbols
    symbols="$(nm "$symbols_file")" || fail "$symbols_file: could not list its symbols"
    # A name every build has, and stripping removes: without it, this file
    # could not have shown a seam either.
    grep -q 'EncryptionBudgets' <<<"$symbols" \
        || fail "$symbols_file: has no internal symbols, so it can't be checked for test seams"
    if grep -qE "$TEST_SEAM_SYMBOLS" <<<"$symbols"; then
        fail "$symbols_file contains test seams; it was built with DEBUG or another test condition"
    fi
}

# Asserts the library's exports are exactly the checked-in list (security
# review B6): a function made public by mistake, or an entry point dropped,
# stops the release here. Update the list with the change that adds or
# removes an export.
assert_exports() {
    local file="$1" expected_exports actual_exports declared
    expected_exports="$(grep -v '^#' "$EXPORTS" | LC_ALL=C sort -u)"
    actual_exports="$(nm -gUj "$file" | LC_ALL=C sort -u)"
    if [[ "$expected_exports" != "$actual_exports" ]]; then
        echo "  expected (<) vs exported (>):" >&2
        diff <(printf '%s\n' "$expected_exports") <(printf '%s\n' "$actual_exports") >&2 || true
        fail "$file's exports differ from $EXPORTS"
    fi
    # And every C function the header declares is among them.
    for declared in $(grep -oE '\bhkdfguard_[a-z0-9_]+\(' "$HEADER" | tr -d '(' | LC_ALL=C sort -u); do
        grep -qx "_$declared" <<<"$actual_exports" || fail "hkdfguard.h declares $declared, which $file does not export"
    done
}

# Asserts a signature verifies strictly and carries the hardened-runtime
# flag and a secure timestamp.
assert_signed() {
    local file="$1" info
    codesign --verify --strict --verbose=1 "$file" \
        || fail "$file: signature does not verify"
    info="$(codesign -dv "$file" 2>&1)"
    grep -q 'flags=0x10000(runtime)' <<<"$info" \
        || fail "$file: hardened runtime flag missing"
    grep -q '^Timestamp=' <<<"$info" \
        || fail "$file: secure timestamp missing"
}

# Asserts `file` is signed for this build's Team -- always, since library
# validation only lets the CLI load a same-Team dylib -- and, when a
# Developer ID identity was requested, with a Developer ID certificate. The
# keychain identifies the CLI by this signature: a Developer ID binary is
# remembered by its Team, so certificate renewals don't invalidate the access
# an operator granted to the CLI that provisioned a legacy-mode KEK.
assert_identity() {
    local file="$1" info
    info="$(codesign -dvv "$file" 2>&1)"
    grep -q "^TeamIdentifier=$TEAM_ID\$" <<<"$info" \
        || fail "$file: not signed by team $TEAM_ID"
    if is_developer_id; then
        grep -q '^Authority=Developer ID Application:' <<<"$info" \
            || fail "$file: not signed with a Developer ID Application certificate"
    fi
}

# Asserts Apple's notarization log `log` lists `file`'s cdhash among the
# ticket contents -- the authoritative answer, straight from the notary
# service, with no local caching in between.
assert_in_ticket() {
    local file="$1" log="$2" cdhash i entry
    cdhash="$(codesign -dvvv "$file" 2>&1 | sed -n 's/^CDHash=//p')"
    [[ -n "$cdhash" ]] || fail "$file: could not read its cdhash"
    for ((i = 0; ; i++)); do
        entry="$(plist_value "$log" "ticketContents.$i.cdhash")"
        [[ -n "$entry" ]] || break
        [[ "$entry" = "$cdhash" ]] && return 0
    done
    fail "$file (cdhash $cdhash) is not in the notarization ticket: $(cat "$log")"
}

# Apple's ticket service: where Gatekeeper on any Mac fetches the
# notarization ticket of a bare dylib or executable (which, unlike an app or
# package, cannot carry a stapled one), keyed by cdhash. `stapler` uses the
# same service.
TICKET_LOOKUP_URL="https://api.apple-cloudkit.com/database/1/com.apple.gk.ticket-delivery/production/public/records/lookup"

# Asserts the ticket service publishes a notarization ticket for `file` --
# what every *other* Mac will find when it first runs it. Checked against
# the service directly rather than through this Mac's `spctl`: syspolicyd
# caches lookups by cdhash, and a cached negative answer can outlast a
# published ticket by many minutes. The build is
# reproducible, so the same cdhash recurs across builds of unchanged code.
# Retries cover the short delay between "Accepted" and publication.
assert_ticket_published() {
    local file="$1" cdhash response attempt
    cdhash="$(codesign -dvvv "$file" 2>&1 | sed -n 's/^CDHash=//p')"
    [[ -n "$cdhash" ]] || fail "$file: could not read its cdhash"
    response="$WORK/ticket-$cdhash.json"
    for attempt in $(seq 1 12); do
        if curl -fsS -m 20 -X POST -H 'Content-Type: application/json' \
                -d "{\"records\":[{\"recordName\":\"2/2/$cdhash\"}]}" \
                "$TICKET_LOOKUP_URL" -o "$response" 2>/dev/null \
            && [[ "$(plist_value "$response" records.0.recordType)" = DeveloperIDTicket ]] \
            && [[ -n "$(plist_value "$response" records.0.fields.signedTicket.value)" ]]; then
            return 0
        fi
        sleep 15
    done
    fail "Apple's ticket service has no notarization ticket for $file (cdhash $cdhash) after 3 minutes: $(cat "$response" 2>/dev/null)"
}

# Reports what this Mac's Gatekeeper says about `file`, as a warning only --
# see assert_ticket_published for why it is not the authority. Assessed by
# the file's own signature (--type open with the primary-signature context):
# `--type execute` on a bare executable only says "does not seem to be an
# app" and never reports a source.
report_local_gatekeeper() {
    local file="$1" assessment
    assessment="$(spctl --assess --type open --context context:primary-signature -vv "$file" 2>&1)" || true
    if ! grep -q 'source=Notarized Developer ID' <<<"$assessment"; then
        echo "    note: this Mac's Gatekeeper does not yet report $(basename "$file") as notarized"
        echo "          (likely a cached lookup; Apple's ticket service has the ticket, checked above)"
    fi
}

# Notarizes the dylib and bare CLI in dist/<rid>/. Nothing is
# modified on disk -- no ticket can be stapled to a bare Mach-O -- so the
# signatures checked above and the SHA256SUMS written afterward stay valid.
notarize_arch() {
    local rid="$1" out="$2"
    local bundle="$WORK/notarize-$rid" submission="$WORK/notarize-$rid.zip" result="$WORK/notary-$rid.json"
    local log="$WORK/notary-log-$rid.json" id
    echo "==> Notarizing $rid ($DYLIB_NAME, hkdfguard) with keychain profile \"$NOTARY_PROFILE\""
    mkdir -p "$bundle"
    cp "$out/$DYLIB_NAME" "$out/hkdfguard" "$bundle/"
    ditto -c -k --keepParent "$bundle" "$submission"
    xcrun notarytool submit "$submission" --keychain-profile "$NOTARY_PROFILE" \
        --wait --output-format json >"$result" \
        || fail "notarytool submit failed for $rid: $(cat "$result")"
    [[ "$(plist_value "$result" status)" = "Accepted" ]] \
        || fail "notarization of $rid not accepted: $(cat "$result") -- run 'xcrun notarytool log <id> --keychain-profile $NOTARY_PROFILE' for details"
    id="$(plist_value "$result" id)"
    xcrun notarytool log "$id" --keychain-profile "$NOTARY_PROFILE" "$log" >/dev/null \
        || fail "could not fetch the notarization log for $rid (submission $id)"
    assert_in_ticket "$out/$DYLIB_NAME" "$log"
    assert_in_ticket "$out/hkdfguard" "$log"
    assert_ticket_published "$out/$DYLIB_NAME"
    assert_ticket_published "$out/hkdfguard"
    report_local_gatekeeper "$out/$DYLIB_NAME"
    report_local_gatekeeper "$out/hkdfguard"
}

# build_arch <xcode-arch> <rid>
#   xcode-arch: value for xcodebuild ARCHS / swift build --arch (arm64)
#   rid:        dist/ subfolder name (osx-arm64)
build_arch() {
    local arch="$1" rid="$2"
    local build_dir="$ROOT/build-$arch"
    local dylib_dir="$build_dir/Release"
    local out="$STAGE/$rid"
    local scratch="$CLI_PKG/.build-$arch"

    echo
    echo "==================== $rid ($arch) ===================="
    mkdir -p "$out"

    # Both folders are this script's own build output (see .gitignore).
    # Starting from nothing means no object file from an earlier run, built
    # from other sources or with other settings, can be linked into the
    # release.
    echo "==> Removing earlier build output: $build_dir, $scratch"
    rm -rf "$build_dir" "$scratch"

    echo "==> Building $DYLIB_NAME for $arch (Release) into $build_dir"
    # Signed manually with the identity it is re-signed with below. The
    # project's automatic signing would want an Apple Development
    # certificate, which a release machine (CI) need not have. SYMROOT and
    # OBJROOT keep the intermediate files in $build_dir too: by default they
    # go to build/, which everyday builds share and nothing here cleans.
    xcodebuild -project "$ROOT/HkdfGuardNativeMacOS.xcodeproj" \
        -target HkdfGuardNativeMacOSDylib \
        -configuration Release \
        ARCHS="$arch" ONLY_ACTIVE_ARCH=NO \
        BUILD_DIR="$build_dir" \
        SYMROOT="$build_dir" \
        OBJROOT="$build_dir/Intermediates" \
        CODE_SIGN_STYLE=Manual \
        CODE_SIGN_IDENTITY="$SIGN_IDENTITY" \
        DEVELOPMENT_TEAM="$TEAM_ID" \
        'SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) HKDFGUARD_RELEASE_BUILD' \
        build
    [[ -f "$dylib_dir/$DYLIB_NAME" ]] || fail "expected $dylib_dir/$DYLIB_NAME after the xcodebuild above"
    # HKDFGUARD_RELEASE_BUILD makes the library refuse to compile alongside
    # DEBUG, HKDFGUARD_FUZZING or HKDFGUARD_BENCH; this checks the result
    # too, before anything is stripped: no test seam's symbol is in it.
    assert_no_test_seams "$dylib_dir/$DYLIB_NAME"

    echo "==> Building hkdfguard for $arch (release)"
    # A dedicated --scratch-path: SwiftPM caches the evaluated manifest (and
    # therefore the linker flags derived from HKDFGUARD_DYLIB_DIR) per
    # scratch directory, so a plain `swift build` can't bleed into this one.
    # HKDFGUARD_STRICT_HARDENING: this CLI is signed below with the
    # Hardened Runtime and no entitlements, so it can require that of itself
    # (HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE). The --help smoke test
    # after signing proves it does start. --force-resolved-versions: the CLI
    # has no package dependencies, and must never resolve one that isn't
    # pinned.
    HKDFGUARD_DYLIB_DIR="$dylib_dir" swift build -c release \
        --force-resolved-versions \
        --arch "$arch" \
        --package-path "$CLI_PKG" \
        --scratch-path "$scratch" \
        -Xswiftc -DHKDFGUARD_STRICT_HARDENING
    local cli_bin_dir
    cli_bin_dir="$(HKDFGUARD_DYLIB_DIR="$dylib_dir" swift build -c release \
        --force-resolved-versions \
        --arch "$arch" \
        --package-path "$CLI_PKG" \
        --scratch-path "$scratch" \
        -Xswiftc -DHKDFGUARD_STRICT_HARDENING \
        --show-bin-path)"
    [[ -f "$cli_bin_dir/hkdfguard" ]] || fail "expected CLI at $cli_bin_dir/hkdfguard"

    echo "==> Assembling $out"
    cp "$dylib_dir/$DYLIB_NAME" "$out/"
    cp "$HEADER" "$out/"
    cp "$cli_bin_dir/hkdfguard" "$out/"

    echo "==> Stripping $rid/$DYLIB_NAME and $rid/hkdfguard"
    # As built, both carry a debug map: the absolute path and modification
    # time of every object file, plus all local symbol names. That tells a
    # reader about the build machine and makes two builds of the same
    # source differ. The dylib keeps its exported symbols (the C ABI); the
    # CLI keeps only what dyld needs. Both are signed afterwards, below.
    strip -S -x -no_code_signature_warning "$out/$DYLIB_NAME"
    strip -no_code_signature_warning "$out/hkdfguard"

    echo "==> Checking $rid/$DYLIB_NAME's exports against $(basename "$EXPORTS")"
    assert_exports "$out/$DYLIB_NAME"

    echo "==> Making $rid/hkdfguard self-contained"
    # As linked (see Package.swift), the CLI finds the dylib via an -rpath
    # baked in as this machine's absolute build directory -- fine
    # locally, useless once dist/ is copied anywhere else. The dylib's own
    # install_name is the relocatable "@rpath/<name>.dylib", so the CLI
    # only needs an rpath that resolves relative to itself:
    # @executable_path, i.e. "the directory this binary lives in".
    #
    # And ONLY that rpath. SwiftPM also records the toolchain's own
    # directories (/usr/lib/swift and a path inside /Applications/Xcode.app),
    # and dyld searches rpaths in order: an rpath under /Applications --
    # writable by the admin group -- ahead of @executable_path would let an
    # admin who isn't root plant a (Team-signed) libhkdfguard.dylib that a
    # root `hkdfguard` loads in preference to the root-only installed copy.
    # Every rpath other than @executable_path is removed, and the result is
    # asserted to be exactly that one.
    local cli="$out/hkdfguard"
    local rpath
    while read -r rpath; do
        [[ -n "$rpath" ]] && install_name_tool -delete_rpath "$rpath" "$cli"
    done < <(otool -l "$cli" | awk '/LC_RPATH/{r=1} r && /path /{print $2; r=0}')
    install_name_tool -add_rpath "@executable_path" "$cli"
    assert_only_rpath "$cli" "@executable_path"

    echo "==> Signing (hardened runtime, timestamped) with: $SIGN_IDENTITY"
    # install_name_tool invalidated the CLI's linker signature; and the
    # dylib is re-signed here too so both carry identical options and
    # identity regardless of the Xcode target's own signing settings.
    codesign "${CODESIGN_FLAGS[@]}" "$out/$DYLIB_NAME"
    codesign "${CODESIGN_FLAGS[@]}" "$cli"

    echo "==> Verifying $rid"
    assert_arch "$out/$DYLIB_NAME" "$arch"
    assert_arch "$cli" "$arch"
    assert_stripped "$out/$DYLIB_NAME"
    assert_stripped "$cli"
    assert_signed "$out/$DYLIB_NAME"
    assert_signed "$cli"
    assert_identity "$out/$DYLIB_NAME"
    assert_identity "$cli"
    assert_entitlements "$out/$DYLIB_NAME"
    assert_entitlements "$cli"
    local links
    links="$(otool -L "$cli")"
    grep -q "@rpath/$DYLIB_NAME" <<<"$links" \
        || fail "$cli does not reference @rpath/$DYLIB_NAME"

    # Smoke test: --help must launch, which means dyld resolved the dylib
    # next to the binary via @executable_path AND library validation
    # (hardened runtime) accepted its signature.
    echo "==> Smoke test: $cli --help"
    local help
    help="$("$cli" --help 2>&1)" || fail "$cli --help exited non-zero: $help"
    grep -qi usage <<<"$help" || fail "$cli --help did not print usage"

    if [[ -n "$NOTARY_PROFILE" ]]; then
        notarize_arch "$rid" "$out"
    fi

    echo "==> Writing $rid/SHA256SUMS"
    (cd "$out" && shasum -a 256 "$DYLIB_NAME" "$(basename "$HEADER")" hkdfguard > SHA256SUMS)
}

# Prints `key`'s raw value from a plist, or nothing if it is absent.
plist_value() {
    plutil -extract "$2" raw -o - "$1" 2>/dev/null || true
}

# build_app: archives the bundled CLI (arm64), exports it with the
# embedded provisioning profile its keychain-access-groups entitlement
# requires, verifies it, optionally notarizes and staples it, and stages it
# as osx-arm64-app/hkdfguard.app.
build_app() {
    local out="$STAGE/osx-arm64-app"
    local archive="$WORK/app.xcarchive"
    local export_dir="$WORK/export"
    local options="$WORK/ExportOptions.plist"

    # A debugging export is development-signed, and some Xcodes make that
    # debuggable (get-task-allow): any process of the same user can then
    # attach to it and act as it. So it gets the test-only access group, like the Debug builds --
    # with the production group, every production KEK on this Mac would be
    # usable through it. HKDFGUARD_APP_ENTITLEMENTS is the app target's own
    # build setting (the file its Release configuration signs with); no other
    # target reads it. Its project default is the test-only file, so that a
    # Release build made any other way (Xcode's Profile action, a bare
    # xcodebuild) is never debuggable with the production group; only this
    # script names the production file.
    local expected_group="$TEAM_ID.$ACCESS_GROUP_SUFFIX"
    local entitlements_file="hkdfguard.entitlements"
    if [[ "$APP_EXPORT" != "developer-id" ]]; then
        expected_group="$TEAM_ID.$TEST_ACCESS_GROUP_SUFFIX"
        entitlements_file="hkdfguard.tests.entitlements"
    fi
    [[ -f "$CLI_PKG/$entitlements_file" ]] || fail "missing $CLI_PKG/$entitlements_file"

    echo
    echo "==================== osx-arm64-app ($APP_NAME, export: $APP_EXPORT) ===================="

    # A developer-id export carries no get-task-allow, so its CLI can require
    # a protected signature of itself (see main.swift); a debugging export
    # is development-signed and stays advisory. The smoke test after
    # stapling proves the strict build starts.
    # HKDFGUARD_RELEASE_BUILD always (see the library's
    # HkdfGuardSessionTestSeams.swift): this archive is what ships.
    local strict_conditions=('SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) HKDFGUARD_RELEASE_BUILD')
    if [[ "$APP_EXPORT" = "developer-id" ]]; then
        strict_conditions=('SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) HKDFGUARD_RELEASE_BUILD HKDFGUARD_STRICT_HARDENING')
    fi

    # Automatic signing lets xcodebuild create or download what it needs
    # (-allowProvisioningUpdates). With HKDFGUARD_APP_PROFILE the archive is
    # signed manually, with the Developer ID certificate and the named
    # profile, and nothing is fetched. These settings apply to every target
    # the scheme builds, including the dylib, which can't take a profile, so
    # the profile is looked up by target name: only $APP_TARGET resolves one,
    # every other target gets an empty specifier.
    local provisioning_args=(-allowProvisioningUpdates ${XCODE_AUTH_ARGS[@]+"${XCODE_AUTH_ARGS[@]}"})
    local manual_signing=()
    if [[ -n "$APP_PROFILE" ]]; then
        provisioning_args=()
        local profile_key
        profile_key="HKDFGUARD_PROFILE_FOR_$(tr -c 'A-Za-z0-9_\n' '_' <<<"$APP_TARGET")"
        manual_signing=(
            CODE_SIGN_STYLE=Manual
            "CODE_SIGN_IDENTITY=$SIGN_IDENTITY"
            'PROVISIONING_PROFILE_SPECIFIER=$(HKDFGUARD_PROFILE_FOR_$(TARGET_NAME:c99extidentifier))'
            "$profile_key=$APP_PROFILE"
        )
    fi

    # Its own DerivedData, in the scratch folder: the default one under
    # ~/Library is shared with Xcode and every other build of this project,
    # and would be built on incrementally.
    echo "==> Archiving $APP_SCHEME (Release, arm64, team $TEAM_ID, signing: ${APP_PROFILE:+manual, profile $APP_PROFILE}${APP_PROFILE:-automatic})"
    xcodebuild archive \
        -project "$ROOT/HkdfGuardNativeMacOS.xcodeproj" \
        -scheme "$APP_SCHEME" \
        -configuration Release \
        -destination "generic/platform=macOS" \
        -archivePath "$archive" \
        -derivedDataPath "$WORK/DerivedData" \
        ${provisioning_args[@]+"${provisioning_args[@]}"} \
        ARCHS=arm64 ONLY_ACTIVE_ARCH=NO \
        DEVELOPMENT_TEAM="$TEAM_ID" \
        "HKDFGUARD_APP_ENTITLEMENTS=$entitlements_file" \
        ${manual_signing[@]+"${manual_signing[@]}"} \
        ${strict_conditions[@]+"${strict_conditions[@]}"}

    echo "==> Exporting ($APP_EXPORT)"
    plutil -create xml1 "$options"
    plutil -insert method -string "$APP_EXPORT" "$options"
    plutil -insert teamID -string "$TEAM_ID" "$options"
    if [[ -n "$APP_PROFILE" ]]; then
        plutil -insert signingStyle -string manual "$options"
        plutil -insert signingCertificate -string "$SIGN_IDENTITY" "$options"
        # PlistBuddy, not plutil: the bundle ID's dots would read as a key path.
        /usr/libexec/PlistBuddy \
            -c "Add :provisioningProfiles dict" \
            -c "Add :provisioningProfiles:$APP_BUNDLE_ID string $APP_PROFILE" \
            "$options"
    else
        plutil -insert signingStyle -string automatic "$options"
    fi
    xcodebuild -exportArchive \
        -archivePath "$archive" \
        -exportPath "$export_dir" \
        -exportOptionsPlist "$options" \
        ${provisioning_args[@]+"${provisioning_args[@]}"}

    local app="$export_dir/$APP_NAME"
    local exe="$app/Contents/MacOS/$APP_EXECUTABLE"
    local embedded_dylib="$app/Contents/Frameworks/$DYLIB_NAME"
    [[ -x "$exe" ]] || fail "expected $exe after export"
    [[ -f "$embedded_dylib" ]] || fail "expected the dylib embedded at $embedded_dylib"

    echo "==> Verifying $APP_NAME"
    codesign --verify --strict --deep --verbose=1 "$app" \
        || fail "$app: signature does not verify"

    # -dvv, not -dv: only the second level of verbosity prints the
    # Authority= (certificate chain) lines checked below.
    local info
    info="$(codesign -dvv "$app" 2>&1)"
    grep -q 'flags=0x10000(runtime)' <<<"$info" || fail "$app: hardened runtime flag missing"
    grep -q "^TeamIdentifier=$TEAM_ID\$" <<<"$info" || fail "$app: not signed by team $TEAM_ID"
    if [[ "$APP_EXPORT" = "developer-id" ]]; then
        grep -q '^Timestamp=' <<<"$info" || fail "$app: secure timestamp missing"
        grep -q '^Authority=Developer ID Application:' <<<"$info" || fail "$app: not signed with a Developer ID Application certificate"
    fi

    # Library validation (hardened runtime) only loads a dylib signed by the
    # same team, so the embedded copy must carry the app's Team ID.
    info="$(codesign -dv "$embedded_dylib" 2>&1)"
    grep -q "^TeamIdentifier=$TEAM_ID\$" <<<"$info" || fail "$embedded_dylib: not signed by team $TEAM_ID"

    # The embedded copy is a build of its own, not dist/osx-arm64's, so it
    # gets the same checks. The archive strips it (STRIP_STYLE in the
    # project), so its symbols are read from the dSYM made just before that,
    # which the UUID ties to this very build.
    local dsym="$archive/dSYMs/$DYLIB_NAME.dSYM/Contents/Resources/DWARF/$DYLIB_NAME"
    [[ -f "$dsym" ]] || fail "expected the embedded dylib's dSYM at $dsym"
    local built_uuid dsym_uuid
    built_uuid="$(dwarfdump --uuid "$embedded_dylib" | awk '{print $2}')"
    dsym_uuid="$(dwarfdump --uuid "$dsym" | awk '{print $2}')"
    [[ -n "$built_uuid" ]] && [[ "$built_uuid" = "$dsym_uuid" ]] \
        || fail "$dsym (UUID $dsym_uuid) is not of the embedded dylib (UUID $built_uuid)"
    assert_no_test_seams "$dsym"
    assert_stripped "$embedded_dylib"
    assert_stripped "$exe"
    assert_exports "$embedded_dylib"

    # The app's own keychain identity and nothing more. A development
    # export may also be debuggable (get-task-allow: older Xcodes add it
    # to a "debugging" export, Xcode 27 does not); either way it holds only
    # the test-only access group (checked below) and is never packaged:
    # build-pkg.sh accepts only the developer-id set.
    local app_entitlements=(com.apple.application-identifier com.apple.developer.team-identifier keychain-access-groups)
    info="$(codesign -d --entitlements - "$exe" 2>/dev/null)"
    if [[ "$APP_EXPORT" != "developer-id" ]] && grep -q 'com\.apple\.security\.get-task-allow' <<<"$info"; then
        app_entitlements+=(com.apple.security.get-task-allow)
        echo "    note: this export is debuggable (get-task-allow)"
    fi
    assert_entitlements "$exe" "${app_entitlements[@]}"
    assert_entitlements "$embedded_dylib"

    assert_arch "$exe" arm64
    assert_arch "$embedded_dylib" arm64

    # The library stores KEKs under the FIRST listed access group.
    local entitlements="$WORK/entitlements.plist"
    codesign -d --entitlements - --xml "$app" >"$entitlements" 2>/dev/null \
        || fail "$app: could not read entitlements"
    local first_group
    first_group="$(plist_value "$entitlements" keychain-access-groups.0)"
    [[ "$first_group" = "$expected_group" ]] \
        || fail "$app: first keychain-access-groups entry is '$first_group', expected '$expected_group'"
    # Exactly that one group: a second entry would be readable too.
    [[ -z "$(plist_value "$entitlements" keychain-access-groups.1)" ]] \
        || fail "$app: carries more than one keychain access group"
    # The test-only group belongs to the unhardened test host, the Debug
    # builds and a debugging export; a shipped bundle carrying it would
    # share KEKs with them. And the reverse: nothing debuggable may hold the
    # production group.
    if [[ "$APP_EXPORT" = "developer-id" ]]; then
        if grep -q 'com\.hkdfguard\.tests\.keys' "$entitlements"; then
            fail "$app: carries the test-only com.hkdfguard.tests.keys access group"
        fi
    else
        echo "    note: development build; uses the test-only $TEST_ACCESS_GROUP_SUFFIX access group, not production KEKs"
    fi
    if grep -q 'get-task-allow' "$entitlements" && grep -q "$TEAM_ID\.com\.hkdfguard\.keys" "$entitlements"; then
        fail "$app: is debuggable (get-task-allow) and carries the production $ACCESS_GROUP_SUFFIX access group"
    fi

    local profile="$app/Contents/embedded.provisionprofile"
    [[ -f "$profile" ]] || fail "$app: no embedded provisioning profile (the access-group entitlement requires one)"
    local profile_plist="$WORK/profile.plist"
    security cms -D -i "$profile" >"$profile_plist" 2>/dev/null || fail "$profile: could not decode"
    [[ "$(plist_value "$profile_plist" TeamIdentifier.0)" = "$TEAM_ID" ]] \
        || fail "$profile: not issued for team $TEAM_ID"
    if [[ -n "$APP_PROFILE" ]]; then
        [[ "$(plist_value "$profile_plist" Name)" = "$APP_PROFILE" ]] \
            || fail "$profile: is '$(plist_value "$profile_plist" Name)', expected HKDFGUARD_APP_PROFILE '$APP_PROFILE'"
    fi
    local profile_group
    profile_group="$(plist_value "$profile_plist" Entitlements.keychain-access-groups.0)"
    [[ "$profile_group" = "$expected_group" ]] || [[ "$profile_group" = "$TEAM_ID.*" ]] \
        || fail "$profile: does not grant '$expected_group' (grants '$profile_group')"
    if [[ "$APP_EXPORT" = "developer-id" ]]; then
        [[ "$(plist_value "$profile_plist" ProvisionsAllDevices)" = "true" ]] \
            || fail "$profile: not a Developer ID profile (it does not provision all devices)"
    else
        [[ -n "$(plist_value "$profile_plist" ProvisionedDevices.0)" ]] \
            || fail "$profile: expected a development profile with registered devices"
        echo "    note: development-signed; launches only on Macs registered in this profile"
    fi

    if [[ -n "$NOTARY_PROFILE" ]]; then
        echo "==> Notarizing with keychain profile \"$NOTARY_PROFILE\""
        local submission="$WORK/notarize.zip" result="$WORK/notary-result.json"
        ditto -c -k --keepParent "$app" "$submission"
        xcrun notarytool submit "$submission" --keychain-profile "$NOTARY_PROFILE" \
            --wait --output-format json >"$result" \
            || fail "notarytool submit failed: $(cat "$result")"
        [[ "$(plist_value "$result" status)" = "Accepted" ]] \
            || fail "notarization not accepted: $(cat "$result") -- run 'xcrun notarytool log <id> --keychain-profile $NOTARY_PROFILE' for details"
        xcrun stapler staple "$app" || fail "stapling the notarization ticket failed"
        xcrun stapler validate "$app" || fail "stapled ticket does not validate"
        local assessment
        assessment="$(spctl --assess --type execute --verbose=2 "$app" 2>&1)" \
            || fail "Gatekeeper rejects $app: $assessment"
        grep -q 'source=Notarized Developer ID' <<<"$assessment" \
            || fail "Gatekeeper does not report $app as notarized: $assessment"
    elif [[ "$APP_EXPORT" = "developer-id" ]]; then
        echo "    note: not notarized (HKDFGUARD_NOTARY_PROFILE unset); Gatekeeper will block it on other Macs"
    fi

    mkdir -p "$out"
    ditto "$app" "$out/$APP_NAME"

    # Read-only smoke test on this Mac, run only now -- after stapling, and on
    # the work copy rather than the one staged for dist/. Once a notarized
    # app has been launched, macOS App Management protection blocks writes
    # into the bundle, so stapler would fail ("Error 73", can't create
    # output). The code is reproducible, so even a fresh export can already
    # be notarized from an earlier run. The bundle launches (AMFI accepted the
    # profile, library validation accepted the embedded dylib) and the
    # library reports data-protection mode. `status` never creates a key.
    echo "==> Smoke test: $APP_EXECUTABLE --help, status"
    local output
    output="$("$exe" --help 2>&1)" || fail "$exe --help exited non-zero: $output"
    grep -qi usage <<<"$output" || fail "$exe --help did not print usage"
    output="$("$exe" status --service-name com.hkdfguard.builddist.smoketest 2>&1)" \
        || fail "$exe status exited non-zero: $output"
    grep -q '^keychain: data-protection$' <<<"$output" \
        || fail "$exe does not run in data-protection keychain mode: $output"
}

# Resolves the Team ID and checks signing prerequisites up front, so a
# missing certificate fails in seconds rather than after the builds.
preflight_app() {
    # The hardware, not this shell: hw.optional.arm64 is 1 on Apple silicon
    # even under Rosetta, and does not exist on Intel. The arm64 smoke tests
    # below have to launch what was just built.
    [[ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]] \
        || fail "build-dist.sh builds arm64 only and must run on an Apple silicon Mac"

    if [[ -z "$TEAM_ID" ]]; then
        TEAM_ID="$(xcodebuild -project "$ROOT/HkdfGuardNativeMacOS.xcodeproj" \
            -scheme "$APP_SCHEME" -configuration Release -showBuildSettings 2>/dev/null \
            | awk -F' = ' '/ DEVELOPMENT_TEAM /{print $2; exit}')"
    fi
    [[ -n "$TEAM_ID" ]] || fail "could not determine the Team ID; set HKDFGUARD_TEAM_ID"

    if [[ "$APP_EXPORT" = "developer-id" ]]; then
        local identities
        identities="$(security find-identity -v -p codesigning)"
        grep -q "\"Developer ID Application: .*($TEAM_ID)\"" <<<"$identities" || fail "$(cat <<EOF
no "Developer ID Application" certificate for team $TEAM_ID in your keychain.
Create one in Xcode > Settings > Accounts > (your team) > Manage Certificates
> + > Developer ID Application (requires the Account Holder role), or set
HKDFGUARD_APP_EXPORT=debugging to build a development-signed bundle for
testing on registered Macs only.
EOF
)"
    fi

    [[ -z "$APP_PROFILE" ]] || preflight_profile
}

# Finds the installed profile named HKDFGUARD_APP_PROFILE -- where Xcode 16
# and later keep profiles, and where older versions did -- and checks it
# before anything is built: exactly one with that name, a Developer ID
# profile for this team and $APP_BUNDLE_ID, granting the production access
# group, and not expired.
preflight_profile() {
    local dir file name matches=()
    for dir in "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles" \
               "$HOME/Library/MobileDevice/Provisioning Profiles"; do
        [[ -d "$dir" ]] || continue
        for file in "$dir"/*.provisionprofile; do
            [[ -f "$file" ]] || continue
            name="$(security cms -D -i "$file" 2>/dev/null | plutil -extract Name raw -o - - 2>/dev/null)" || continue
            [[ "$name" = "$APP_PROFILE" ]] && matches+=("$file")
        done
    done
    [[ "${#matches[@]}" -gt 0 ]] || fail "$(cat <<EOF
no installed provisioning profile named "$APP_PROFILE" (HKDFGUARD_APP_PROFILE).
Install it with Xcode > Settings > Accounts > (your team) > Download Manual
Profiles; double-clicking the file does not put it where Xcode looks.
EOF
)"
    [[ "${#matches[@]}" -eq 1 ]] \
        || fail "found ${#matches[@]} installed profiles named \"$APP_PROFILE\"; remove the stale ones: ${matches[*]}"

    local plist="$WORK/preflight-profile.plist"
    security cms -D -i "${matches[0]}" >"$plist" 2>/dev/null || fail "${matches[0]}: could not decode"
    echo "==> Provisioning profile: $APP_PROFILE (${matches[0]})"
    [[ "$(plist_value "$plist" TeamIdentifier.0)" = "$TEAM_ID" ]] \
        || fail "profile \"$APP_PROFILE\" is not issued for team $TEAM_ID"
    [[ "$(plist_value "$plist" ProvisionsAllDevices)" = "true" ]] \
        || fail "profile \"$APP_PROFILE\" is not a Developer ID profile (it does not provision all devices)"
    [[ "$(plist_value "$plist" Entitlements.com\\.apple\\.application-identifier)" = "$TEAM_ID.$APP_BUNDLE_ID" ]] \
        || fail "profile \"$APP_PROFILE\" is for '$(plist_value "$plist" Entitlements.com\\.apple\\.application-identifier)', expected '$TEAM_ID.$APP_BUNDLE_ID'"
    local group
    group="$(plist_value "$plist" Entitlements.keychain-access-groups.0)"
    [[ "$group" = "$TEAM_ID.$ACCESS_GROUP_SUFFIX" ]] || [[ "$group" = "$TEAM_ID.*" ]] \
        || fail "profile \"$APP_PROFILE\" does not grant the keychain access group '$TEAM_ID.$ACCESS_GROUP_SUFFIX' (grants '$group')"
    local expires
    expires="$(plist_value "$plist" ExpirationDate)"
    [[ "$expires" > "$(date -u +%Y-%m-%dT%H:%M:%SZ)" ]] \
        || fail "profile \"$APP_PROFILE\" expired at $expires"
}

preflight_app
build_arch arm64 osx-arm64
build_app

echo
echo "==> All builds and checks passed; installing into $DIST"
rm -rf "$DIST"
mv "$STAGE" "$DIST"
rm -rf "$WORK"
trap - EXIT

echo "==> Done:"
find "$DIST" -type f | sort | while read -r f; do
    printf '%-70s %s\n' "${f#"$ROOT"/}" "$(lipo -archs "$f" 2>/dev/null || echo '-')"
done
echo
cat "$DIST"/osx-arm64/SHA256SUMS
