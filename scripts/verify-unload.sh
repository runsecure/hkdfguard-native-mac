#!/usr/bin/env bash
# Confirms that dlclose never unmaps libhkdfguard.dylib
# (docs/specs/aead-sessions-v1.md §5.10, ADR-0003 decision 10).
#
# Once a process encrypts or decrypts, the library's refresher thread runs
# library code, so the image must stay mapped whatever the host does with
# its handle. dyld does not unload an image that holds Swift code, which
# is what this relies on: there is no pin in the library. This check is
# what would say so if a toolchain or macOS release changed that, and the
# library would then have to pin itself (dlopen of its own path with
# RTLD_NODELETE) when the first session opens.
#
# It loads the dylib, calls into it, closes the handle, and asks dyld
# whether the image is still loaded (RTLD_NOLOAD). A plain C dylib built
# here goes through the same steps and must be unloaded, which shows the
# question can be answered "no".
#
# Usage: scripts/verify-unload.sh <path to libhkdfguard.dylib>
# Needs Xcode's command line tools (clang, python3). No signing, no KEK.
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 <path to libhkdfguard.dylib>" >&2; exit 2; }
dylib=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
[[ -f "$dylib" ]] || { echo "verify-unload: no such file: $dylib" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat >"$work/control.c" <<'C'
int hkdfguard_unload_control(void) { return 7; }
C
xcrun clang -dynamiclib -o "$work/libcontrol.dylib" "$work/control.c"

cat >"$work/check.py" <<'PY'
import _ctypes
import ctypes
import sys

RTLD_NOLOAD = 0x10


def still_loaded_after_close(path, symbol):
    library = ctypes.CDLL(path)
    getattr(library, symbol)  # bound: the image is in use
    if symbol == "hkdfguard_keychain_mode":
        mode = ctypes.c_int(-1)
        status = library.hkdfguard_keychain_mode(ctypes.byref(mode))
        if status != 0:
            sys.exit(f"verify-unload: hkdfguard_keychain_mode returned {status}")
    _ctypes.dlclose(library._handle)
    try:
        ctypes.CDLL(path, mode=RTLD_NOLOAD)
    except OSError:
        return False
    return True


library, control = sys.argv[1], sys.argv[2]
if still_loaded_after_close(control, "hkdfguard_unload_control"):
    sys.exit("verify-unload: the control dylib was not unloaded, so this check proves nothing here")
if not still_loaded_after_close(library, "hkdfguard_keychain_mode"):
    sys.exit(
        "verify-unload: FAIL: dlclose unloaded libhkdfguard.dylib. A pending session refresh would "
        "then run unmapped code: the library must pin itself (spec section 5.10)"
    )
print("verify-unload: dlclose leaves libhkdfguard.dylib loaded (the control dylib was unloaded)")
PY
python3 -I "$work/check.py" "$dylib" "$work/libcontrol.dylib"
