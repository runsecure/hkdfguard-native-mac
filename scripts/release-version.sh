#!/usr/bin/env bash
# Checks that the Xcode project is prepared for one release version, and prints it.
#
#   scripts/release-version.sh           the project's version; fails if its targets disagree
#   scripts/release-version.sh 0.9.5     also fails unless that is the version, and has no tag yet
#
# Run by release.yml and, without an argument, by ci.yml. So the pull request that set
# MARKETING_VERSION decides the version, not whoever starts the release.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "::error::$*" >&2; exit 1; }
project=HkdfGuardNativeMacOS.xcodeproj/project.pbxproj
values() { { grep -o "$1 = [^;]*;" "$project" || true; } | sed "s/$1 = //; s/;//" | sort -u; }

version="$(values MARKETING_VERSION)"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
  || fail "MARKETING_VERSION must be one MAJOR.MINOR.PATCH in every target; it is: ${version//$'\n'/ }"
# The language ports read the library's version from its Mach-O header (LC_ID_DYLIB
# current_version, i.e. DYLIB_CURRENT_VERSION) to refuse releases older than their minimum, so that
# header must carry the release version.
dylib="$(values DYLIB_CURRENT_VERSION)"
[[ "$dylib" == "$version" ]] || fail "DYLIB_CURRENT_VERSION (${dylib//$'\n'/ }) must equal MARKETING_VERSION $version"

if (( $# > 0 )); then
  [[ "$1" == "$version" ]] \
    || fail "MARKETING_VERSION is $version, not '$1'. Change it in a pull request to main first."
  if git rev-parse --quiet --verify "refs/tags/v$version" >/dev/null; then
    fail "v$version already exists. If its release failed part way, re-run that run's failed jobs; otherwise use a new version."
  fi
fi
echo "$version"
