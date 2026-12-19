#!/bin/sh
# Removes what the com.hkdfguard.native package installed:
#
#   /Library/Application Support/HkdfGuard/v1/
#   /usr/local/bin/hkdfguard   (only if it is still our symlink)
#   the package receipt                      (pkgutil --forget)
#
# Usage: sudo "/Library/Application Support/HkdfGuard/v1/uninstall.sh"
#
# KEKs are NOT touched: user-scoped ones live in each user's keychain, and
# machine-scoped ones in $root_dir/keks, outside v1/. Retire
# any that should go *before* uninstalling, while the CLI still exists:
#   hkdfguard retire --service-name <name> --fingerprint <hex>
#
# Nor are a local policy.plist or the production-mode marker beside it: a
# reinstalled library must find this Mac still in production mode. Delete
# them by hand to return the Mac to development mode. Nor are key files:
# $root_dir/keys, the default folder for them, is removed only if empty.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

[ "$(id -u)" -eq 0 ] || { echo "error: must run as root: sudo $0" >&2; exit 1; }

root_dir="/Library/Application Support/HkdfGuard"
cli="$root_dir/v1/hkdfguard"
link="/usr/local/bin/hkdfguard"

if [ -L "$link" ] && [ "$(readlink "$link")" = "$cli" ]; then
    rm -f "$link"
    echo "==> Removed $link"
fi

# Whether "$1" carries an access control list entry that allows anything
# (deny entries only take rights away); a listing that can't be read counts
# as one. As in the package's postinstall.
has_allow_acl() {
    acl_listing="$(ls -lde "$1" 2>/dev/null)" || return 0
    printf '%s\n' "$acl_listing" | grep -qE '^ *[0-9]+: .* allow '
}

# Delete only through a real HkdfGuard folder that root alone can write --
# by owner, by mode and by access control list: were it a symlink, or could
# anyone else rename or replace entries in it, `rm -rf .../v1` would resolve
# into wherever they pointed it.
if [ -e "$root_dir" ] || [ -L "$root_dir" ]; then
    if [ -L "$root_dir" ] || [ ! -d "$root_dir" ] || [ "$(stat -f '%u' "$root_dir")" != 0 ] \
        || [ $(( 0$(stat -f '%Lp' "$root_dir") & 022 )) -ne 0 ] || has_allow_acl "$root_dir"; then
        echo "error: $root_dir is not a folder that only root can write (owner, mode, or an ACL: ls -lde \"$root_dir\"); refusing to remove anything under it" >&2
        exit 1
    fi
    if [ -d "$root_dir/v1" ] && [ ! -L "$root_dir/v1" ]; then
        rm -rf "$root_dir/v1"
        echo "==> Removed $root_dir/v1"
    fi
    if [ -d "$root_dir/keys" ] && [ ! -L "$root_dir/keys" ]; then
        rmdir "$root_dir/keys" 2>/dev/null \
            && echo "==> Removed $root_dir/keys (it was empty)" \
            || echo "==> Left $root_dir/keys: it holds key files"
    fi
    rmdir "$root_dir" 2>/dev/null || true
    if [ -e "$root_dir/production-mode" ] || [ -L "$root_dir/production-mode" ]; then
        echo "==> Left $root_dir/production-mode: this Mac stays in production mode (delete it to return to development mode)"
    fi
fi

pkgutil --forget com.hkdfguard.native >/dev/null 2>&1 \
    && echo "==> Forgot package receipt com.hkdfguard.native" || true
