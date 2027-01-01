#!/usr/bin/env bash
# Runs pkg/scripts/postinstall against made-up volumes in a temporary folder:
# what it creates on a clean one, and that it makes, changes and links
# nothing where a folder could be, or has been, swapped by another account.
#
# Never touches the real /Library or /usr, and needs no root: the copy under
# test trusts the account running it in root's place, and changes nothing
# else. (The two constants it replaces are checked to be there.)
#
# Usage: scripts/test-postinstall.sh [path to a postinstall]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
source=${1:-$root/pkg/scripts/postinstall}
work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$work"' EXIT

script=$work/postinstall
sed -e "s/^trusted_uid=0\$/trusted_uid=$(id -u)/" \
    -e "s/^new_owner=root:wheel\$/new_owner=$(id -u):$(id -g)/" "$source" >"$script"
[[ "$(diff "$source" "$script" | grep -c '^>' || true)" = 2 ]] \
    || { echo "test-postinstall: $source does not have the two constants to replace" >&2; exit 2; }

support="Library/Application Support"
failures=0
check() { # <what> <command...>
    local what=$1
    shift
    if ! "$@"; then
        echo "FAILED: $name: $what" >&2
        sed 's/^/    /' "$work/log" >&2
        failures=$((failures + 1))
    fi
}
absent() { [[ ! -e "$1" ]] && [[ ! -L "$1" ]]; }
logged() { grep -q "$1" "$work/log"; }
empty() { [[ -z "$(ls -A "$1")" ]]; }
mode_is() { [[ "$(stat -f '%Lp' "$1")" = "$2" ]]; }

# A volume as the package's payload leaves it, and a folder of someone else's.
volume() {
    name=$1
    v=$work/$name
    elsewhere=$work/$name.elsewhere
    mkdir -p "$v/$support/HkdfGuard/v1" "$v/usr" "$elsewhere"
    printf '#!/bin/sh\n' >"$v/$support/HkdfGuard/v1/hkdfguard"
    chmod -R go-w "$v"
    chmod 0755 "$v/$support/HkdfGuard/v1/hkdfguard"
}
run() {
    /bin/sh "$script" package.pkg "$v" "$v" >"$work/log" 2>&1 || { echo "FAILED: $name: exited $?" >&2; failures=$((failures + 1)); }
}
keys() { echo "$v/$support/HkdfGuard/keys"; }
link() { echo "$v/usr/local/bin/hkdfguard"; }

volume clean
run
check "makes the keys folder" mode_is "$(keys)" 755
check "makes /usr/local" mode_is "$v/usr/local" 755
check "makes the symlink" [ "$(readlink "$(link)")" = "/$support/HkdfGuard/v1/hkdfguard" ]
run
check "runs again" [ -L "$(link)" ]

volume existing
mkdir -p "$(keys)/orders" "$v/usr/local/bin"
chmod 0700 "$(keys)"
touch "$elsewhere/target"
ln -s "$elsewhere/target" "$(link)"
run
check "leaves an existing keys folder as it is" mode_is "$(keys)" 700
check "replaces a symlink, not its target" [ "$(readlink "$(link)")" = "/$support/HkdfGuard/v1/hkdfguard" ]
check "leaves the old target alone" [ ! -s "$elsewhere/target" ]

volume real-file
mkdir -p "$v/usr/local/bin"
echo mine >"$(link)"
run
check "leaves a real file at the link's name" [ "$(cat "$(link)")" = mine ]

volume support-symlink
mv "$v/$support/HkdfGuard" "$elsewhere/HkdfGuard"
ln -s "$elsewhere/HkdfGuard" "$v/$support/HkdfGuard"
run
check "makes no keys folder through a symlink" absent "$elsewhere/HkdfGuard/keys"
check "says why" logged "HkdfGuard is not a plain folder"

volume support-writable
chmod g+w "$v/$support"
run
check "makes no keys folder below one others can write" absent "$(keys)"

volume support-acl
chmod +a "everyone allow add_subdirectory,delete_child" "$v/$support"
run
check "makes no keys folder below one an ACL opens" absent "$(keys)"

volume usr-local-symlink
ln -s "$elsewhere" "$v/usr/local"
run
check "makes nothing through /usr/local" empty "$elsewhere"

volume bin-dangling
mkdir "$v/usr/local"
ln -s "$elsewhere/bin" "$v/usr/local/bin"
run
check "makes nothing at a dangling symlink's target" empty "$elsewhere"

volume usr-local-writable
mkdir "$v/usr/local"
chmod g+w "$v/usr/local"
run
check "makes no bin in a folder others can write" absent "$v/usr/local/bin"
check "names the folder" logged "usr/local is not owned by root"

volume usr-writable
chmod o+w "$v/usr"
run
check "makes no /usr/local below one others can write" absent "$v/usr/local"

volume volume-writable
chmod g+w "$v"
run
check "makes no keys folder" absent "$(keys)"
check "makes no /usr/local" absent "$v/usr/local"

volume no-cli
rm "$v/$support/HkdfGuard/v1/hkdfguard"
run
check "links nothing without the CLI" absent "$v/usr/local"

[[ "$failures" = 0 ]] || { echo "test-postinstall: $failures checks failed" >&2; exit 1; }
echo "test-postinstall: all checks passed"
