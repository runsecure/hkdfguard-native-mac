#!/usr/bin/env bash
# Tests scripts/release-version.sh and scripts/release-record.sh. Needs bash, git and jq.
set -euo pipefail
scripts="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export HOME="$work" GIT_CONFIG_NOSYSTEM=1

expect() { [[ "$2" == "$3" ]] || { echo "FAIL $1: got '$2', expected '$3'"; exit 1; }; echo "ok $1"; }
refuses() { # name, text the error must contain, command...
  local name="$1" text="$2" out; shift 2
  if out="$("$@" 2>&1)"; then echo "FAIL $name: it succeeded"; exit 1; fi
  [[ "$out" == *"$text"* ]] || { echo "FAIL $name: unexpected error: $out"; exit 1; }
  echo "ok $name"
}

mkdir -p "$work/repo/scripts" "$work/repo/HkdfGuardNativeMacOS.xcodeproj"
cp "$scripts/release-version.sh" "$work/repo/scripts/"
cd "$work/repo"
git init --quiet .
git -c user.name=t -c user.email=t@example.invalid commit --quiet --allow-empty -m one
project() { # marketing versions, dylib versions
  { for v in $1; do echo "MARKETING_VERSION = $v;"; done; for v in $2; do echo "DYLIB_CURRENT_VERSION = $v;"; done; } \
    > HkdfGuardNativeMacOS.xcodeproj/project.pbxproj
}
check=scripts/release-version.sh
project "1.2.3 1.2.3" "1.2.3 1.2.3"
expect "prints the project's version" "$($check)" 1.2.3
expect "accepts the project's version" "$($check 1.2.3)" 1.2.3
refuses "another version" "is 1.2.3, not '1.2.4'" $check 1.2.4
refuses "a version with a v" "not 'v1.2.3'" $check v1.2.3
refuses "a pattern" "not '1?2?3'" $check '1?2?3'
refuses "an empty version" "not ''" $check ""
git tag v1.2.3
refuses "a version already tagged" "already exists" $check 1.2.3
expect "a tagged version is fine for a dry run" "$($check)" 1.2.3
project "1.2.3 1.2.4" "1.2.3"; refuses "targets that disagree" "1.2.3 1.2.4" $check
project "1.2.3" "1.2.2"; refuses "a dylib version that differs" "DYLIB_CURRENT_VERSION (1.2.2)" $check
project "1.2.3" ""; refuses "no dylib version" "DYLIB_CURRENT_VERSION ()" $check
project "1.2.3-rc.1" "1.2.3-rc.1"; refuses "a pre-release version" "MAJOR.MINOR.PATCH" $check

export VERSION=1.2.3 REPOSITORY=o/r RUN_ID=42 BRANCH=release/1.2.3 PACKAGE=p.pkg
COMMIT="$(printf 'a%.0s' {1..40})"; TAG_OBJECT="$(printf 'b%.0s' {1..40})"; SHA256="$(printf 'c%.0s' {1..64})"
export COMMIT TAG_OBJECT SHA256
export APPROVALS='[{"state":"approved","comment":"","environments":[{"name":"release"}],"user":{"login":"me"}}]'
record="$("$scripts/release-record.sh")"
expect "records the approval" "$(jq -c .approvals <<<"$record")" '[{"environments":["release"],"user":"me","state":"approved"}]'
expect "records the package" "$(jq -c .artifacts <<<"$record")" "[{\"name\":\"p.pkg\",\"sha256\":\"$SHA256\"}]"
expect "records the tag and branch" "$(jq -r '.tag + " " + .release_branch' <<<"$record")" "v1.2.3 release/1.2.3"
TAG_OBJECT='' refuses "no tag" "no signed tag" "$scripts/release-record.sh"
BRANCH='' refuses "no branch" "No release branch" "$scripts/release-record.sh"
SHA256='' refuses "no checksum" "No SHA-256" "$scripts/release-record.sh"
echo "All release script tests passed."
