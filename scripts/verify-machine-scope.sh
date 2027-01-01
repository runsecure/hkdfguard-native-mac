#!/bin/bash
# Verifies production mode's machine scope end to end on this Mac -- the
# parts the unit tests can't reach, because they need root, a policy, and
# real LaunchDaemons -- once per KEK suite: ML-KEM-1024 (the default, on
# macOS 26 and later) and P-256 (the policy's KekSuite opt-in):
#
#   - provision: refused without root, refused for an admin outside
#     SecurityAdminGroup, then a machine KEK of the policy's suite created
#     by the one-off system job, in that suite's KEK file format, owned
#     root:<RunnerGroup> 0640, its folder excluded from Time Machine; a
#     second run verifies it
#   - wrap: refused for an admin outside DeploymentAdminGroup, then done in
#     the system job, --fingerprint confirmed, the payload naming the suite,
#     the key file given to the runner group by default; a user-scoped
#     `wrap --force` over that key file refused for the same admin; a key
#     file outside the policy's KeyFileRoots refused, and with none set,
#     one outside the default /Library/Application Support/HkdfGuard/keys
#   - protect: refused for the same admin, then done in the system job, the
#     file given to the runner group; a sealed secret refused; the secret
#     unwrapped by the same LaunchDaemon
#   - as root: `__system-job` refused outside the system context, and an
#     inserted library root doesn't control stops the tool
#   - unwrap: works for a LaunchDaemon running as a RunnerGroup member
#     (nobody); refused from this Terminal (root, via sudo) and for an
#     account outside the group
#   - decrypt and `__system-job`: refused for an admin behind `sudo` in a
#     job outside every login session (cron's, say), imitated by a root
#     LaunchDaemon with SUDO_UID set; decrypt not refused so without it
#   - RequirePostQuantum (P-256 only): the KEK is reported as refused, can't
#     be provisioned or wrap, and its payload doesn't unwrap -- but it can
#     still be retired
#   - retire: refused with the wrong fingerprint; with the right one the KEK
#     file is deleted and the payload no longer unwraps
#   - retire --corrupt: refused for a healthy KEK file the library rejects
#     only for its permissions; deletes a file that is not a KEK file
#
# Before macOS 26 the ML-KEM pass only checks that provisioning refuses,
# rather than creating a P-256 KEK in its place.
#
# Uses this repo's builds (build them first):
#   xcodebuild -project HkdfGuardNativeMacOS.xcodeproj -target HkdfGuardNativeMacOSDylib -configuration Release build
#   (cd hkdfguard-cli && swift build -c release)
# copied to a root-owned staging folder, since machine-scoped commands run
# only root-owned code as root.
#
# Creates, and removes on exit: a local policy file, the group
# _hkdfguardverify (member: nobody), the KEK files for
# com.hkdfguard.verify.mlkem and com.hkdfguard.verify.p256, temporary
# LaunchDaemons, and its staging folder. Refuses to start if a policy, that
# group, either KEK, the staging folder or its LaunchDaemon already exists,
# so everything it removes on exit is something it made.
#
# Run with: sudo bash scripts/verify-machine-scope.sh
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

fail_now() { echo "error: $*" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || fail_now "run with sudo"
[[ -n "${SUDO_USER:-}" ]] && [[ "$SUDO_USER" != root ]] || fail_now "run with sudo from your own (admin) account"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
CLI_SRC="$REPO/hkdfguard-cli/.build/release/hkdfguard"
LIB_SRC="$REPO/build/Release/libhkdfguard.dylib"
for f in "$CLI_SRC" "$LIB_SRC"; do [[ -f "$f" ]] || fail_now "missing $f -- build first (see the header)"; done

HG="/Library/Application Support/HkdfGuard"
POLICY="$HG/policy.plist"
MANAGED="/Library/Managed Preferences/com.hkdfguard.plist"
KEKS="$HG/keks"
# The library writes this the first time root sees a valid policy, and from
# then on a missing policy fails closed. This script's policy is temporary,
# so the marker it causes is removed with it (see cleanup).
MARKER="$HG/production-mode"
STAGE="$HG/verify"
SERVICES="com.hkdfguard.verify.mlkem com.hkdfguard.verify.p256"
GROUP=_hkdfguardverify
LABEL=com.hkdfguard.verify.consumer
JOBPLIST=/Library/LaunchDaemons/$LABEL.plist
MLKEM_AVAILABLE=0
[[ "$(sw_vers -productVersion | cut -d. -f1)" -ge 26 ]] && MLKEM_AVAILABLE=1

[[ -e "$POLICY" ]] && fail_now "$POLICY already exists; not touching a real policy"
[[ -e "$MANAGED" ]] && fail_now "$MANAGED exists (an MDM policy); run this on a Mac without one"
[[ -e "$MARKER" || -L "$MARKER" ]] && fail_now "$MARKER exists: this Mac has been in production mode; not touching it"
for s in $SERVICES; do [[ -e "$KEKS/$s.kek" ]] && fail_now "$KEKS/$s.kek already exists"; done
dscl . -read "/Groups/$GROUP" >/dev/null 2>&1 && fail_now "group $GROUP already exists"
# Not -e: a dangling symbolic link exists too.
[[ -e "$STAGE" || -L "$STAGE" ]] && fail_now "$STAGE already exists (left by an interrupted run?); look at what it holds, then remove it: sudo rm -rf \"$STAGE\""
[[ -e "$JOBPLIST" || -L "$JOBPLIST" ]] && fail_now "$JOBPLIST already exists (left by an interrupted run?); remove it: sudo launchctl bootout system/$LABEL; sudo rm \"$JOBPLIST\""
# Whether `$1` carries an access control list entry that allows anything.
# `ls -le` prints one line per entry ("  0: group:staff allow add_file,...");
# deny entries only take rights away. An ACL can give an account add, delete
# or rename rights in a folder whatever its mode says -- and an inheritable
# one passes those rights on to every folder and file made inside it.
has_allow_acl() {
    local listing
    listing="$(ls -lde "$1" 2>/dev/null)" || return 0 # can't tell: assume the worst
    grep -qE '^ *[0-9]+: .* allow ' <<<"$listing"
}

# Root works in these folders below, and in the folders above them by path;
# nobody else may be able to put anything in any of them: root-owned, not
# writable by group or others, and no ACL allowing anything.
root_only_folder() {
    [[ -d "$1" && ! -L "$1" && "$(stat -f '%u' "$1")" = 0 && -z "$(find "$1" -maxdepth 0 -perm +022)" ]] \
        && ! has_allow_acl "$1"
}
for d in / /Library "/Library/Application Support" "$HG" "$KEKS"; do
    [[ -e "$d" || -L "$d" ]] || continue
    root_only_folder "$d" \
        || fail_now "$d is not a folder that only root can write (owner, mode, or an ACL: ls -lde \"$d\")"
done

CREATED_HG=0; CREATED_KEKS=0
[[ -d "$HG" ]] || { mkdir -m 0755 "$HG" && chown root:wheel "$HG" && CREATED_HG=1; }
[[ -d "$KEKS" ]] || CREATED_KEKS=1

cleanup() {
    launchctl bootout system/$LABEL 2>/dev/null; rm -f "$JOBPLIST"
    rm -f "$POLICY"
    # Checked absent above, so this one is ours: left behind, it would make
    # every hkdfguard call on this Mac fail with POLICY_INVALID.
    rm -f "$MARKER"
    for s in $SERVICES; do rm -f "$KEKS/$s.kek"; done
    [[ "$CREATED_KEKS" -eq 1 ]] && rmdir "$KEKS" 2>/dev/null
    rm -rf "$STAGE"
    [[ "$CREATED_HG" -eq 1 ]] && rmdir "$HG" 2>/dev/null
    dseditgroup -o delete -n . "$GROUP" >/dev/null 2>&1
}
trap cleanup EXIT

PASS=0; FAILS=0
pass() { echo "  PASS  $*"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
expect() { # expect <description> <grep pattern> <output>
    if grep -q -- "$2" <<<"$3"; then pass "$1"; else fail "$1"; echo "        expected /$2/ in: $3"; fi
}
byte_at() { # byte_at <offset> <file>: that byte, as two hex digits
    xxd -s "$1" -l 1 -p "$2" 2>/dev/null
}

echo "== staging root-owned copies of this repo's builds in $STAGE"
# All of it root's, 0755, and it stays that way: root creates, reads and
# removes files by name in here, so no other account may be able to add,
# rename or replace an entry (a symbolic link planted at one of those names
# would have root act on whatever it points at).
# umask covers the mode bits only: an inheritable ACL on a folder above
# would still be copied onto each new folder. So every ACL is removed before
# anything is written into them, and each folder is checked again.
( umask 022; mkdir "$STAGE" "$STAGE/bin" "$STAGE/keys" "$STAGE/out" ) || fail_now "could not create $STAGE"
chown -R root:wheel "$STAGE"
chmod -RN "$STAGE"
for d in "$STAGE" "$STAGE/bin" "$STAGE/keys" "$STAGE/out"; do
    root_only_folder "$d" || fail_now "$d is not a folder that only root can write, even after removing its ACL"
done
install -o root -g wheel -m 0755 "$CLI_SRC" "$STAGE/bin/hkdfguard"
install -o root -g wheel -m 0644 "$LIB_SRC" "$STAGE/bin/libhkdfguard.dylib"
chmod -N "$STAGE/bin/hkdfguard" "$STAGE/bin/libhkdfguard.dylib"
# The development CLI finds its library in the repo; the staged one must
# use the root-owned copy beside it.
otool -l "$STAGE/bin/hkdfguard" | awk '/LC_RPATH/{r=1} r && /path /{print $2; r=0}' \
    | while read -r rp; do install_name_tool -delete_rpath "$rp" "$STAGE/bin/hkdfguard" 2>/dev/null; done
install_name_tool -add_rpath @executable_path "$STAGE/bin/hkdfguard"
codesign -s - --force "$STAGE/bin/hkdfguard" 2>/dev/null
cat > "$STAGE/consumer.c" <<'C'
#include "hkdfguard.h"
#include <bsm/audit.h>
#include <stdio.h>
#include <unistd.h>
/* consumer <key-file> <service>: what a service does at startup. With a
   wrapped secret "verify.secret" in <key-file>.secret, that too. */
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    auditinfo_addr_t a; unsigned long long flags = 0;
    if (getaudit_addr(&a, sizeof a) == 0) flags = a.ai_flags;
    uint8_t wrapped[HKDFGUARD_WRAPPED_MAX_LEN]; int wrapped_len = sizeof wrapped;
    int open_status = hkdfguard_open_file(argv[1], wrapped, &wrapped_len);
    uint8_t dek[32]; int dek_len = sizeof dek;
    int unwrap_status = open_status == 0 ? hkdfguard_unwrap_dek(argv[2], wrapped, wrapped_len, dek, &dek_len) : 999;
    /* The groups this process really runs with: what the kernel checks the
       key file's group against, whatever the directory says by now. */
    gid_t groups[64]; int n = getgroups(64, groups);
    printf("uid=%d gid=%d groups=", (int)getuid(), (int)getgid());
    for (int i = 0; i < n; i++) printf("%s%d", i ? "," : "", (int)groups[i]);
    printf(" session_flags=0x%llx open=%d unwrap=%d dek=", flags, open_status, unwrap_status);
    if (unwrap_status == 0) for (int i = 0; i < 32; i++) printf("%02x", dek[i]);
    char secret_path[1024];
    snprintf(secret_path, sizeof secret_path, "%s.secret", argv[1]);
    uint8_t blob[HKDFGUARD_SECRET_WRAPPED_MAX_LEN]; int blob_len = sizeof blob;
    uint8_t secret[HKDFGUARD_SECRET_MAX_LEN]; int secret_len = sizeof secret;
    int secret_status = hkdfguard_open_secret_file(secret_path, blob, &blob_len);
    if (secret_status == 0) secret_status = hkdfguard_unwrap_secret(argv[2], "verify.secret", blob, blob_len, secret, &secret_len);
    printf(" secret_status=%d secret=%.*s", secret_status, secret_status == 0 ? secret_len : 0, (const char *)secret);
    printf("\n");
    return 0;
}
C
cc -I "$REPO/HkdfGuardNativeMacOS" "$STAGE/consumer.c" -L "$STAGE/bin" -lhkdfguard -Wl,-rpath,@executable_path -o "$STAGE/bin/consumer" \
    || fail_now "could not build the consumer"
chown root:wheel "$STAGE/bin/consumer"; chmod 0755 "$STAGE/bin/consumer"
CLI="$STAGE/bin/hkdfguard"

echo "== a runner group holding only the service account (nobody)"
dseditgroup -o create -n . -r "HkdfGuard verification" "$GROUP" || fail_now "could not create $GROUP"
dseditgroup -o edit -n . -a nobody -t user "$GROUP" || fail_now "could not add nobody to $GROUP"
GROUP_GID="$(dscl . -read "/Groups/$GROUP" PrimaryGroupID 2>/dev/null | awk '{print $2}')"
# launchd gives a job its account's groups as it knows them when the job
# starts. The group is seconds old and nobody was just added to it, so drop
# every cached answer about either before the first job runs.
dscacheutil -flushcache
dsmemberutil flushcache >/dev/null 2>&1

echo "== the tool as root (security review C5, C6)"
# C5: the job's side runs only as the LaunchDaemon job, never from a login
# session -- a second administrator can't race a live job for its DEK.
OUT=$("$CLI" __system-job "$HG/jobs/job.verify" 2>&1)
expect "__system-job from this Terminal is refused" "never from a login session" "$OUT"
# C6: any image loaded into the tool that root alone doesn't control stops
# it, not just the executable and libhkdfguard: here a library of
# $SUDO_USER's, inserted through DYLD_INSERT_LIBRARIES (the staged tool is
# not built with the Hardened Runtime, so dyld honors it).
INSERTED="$(sudo -u "$SUDO_USER" mktemp -d /tmp/hkdfguard-verify.XXXXXX)"
printf 'void hkdfguard_verify_inserted(void) {}\n' > "$INSERTED/i.c"
cc -dynamiclib "$INSERTED/i.c" -o "$INSERTED/i.dylib" 2>/dev/null && chown -R "$SUDO_USER" "$INSERTED"
if [[ -f "$INSERTED/i.dylib" ]]; then
    OUT=$(DYLD_INSERT_LIBRARIES="$INSERTED/i.dylib" "$CLI" status -sn com.hkdfguard.verify.mlkem 2>&1)
    expect "a library root doesn't control, loaded into the tool, stops it" "i.dylib, loaded into it, must be owned by root" "$OUT"
else
    fail "could not build a library to insert"
fi
rm -rf "$INSERTED"

# The suite pass in progress: its service, key file, and the policy's suite
# settings (empty: the defaults).
SERVICE=""; KEYFILE=""; SUITE_KEYS=""
# Where key files may be (KeyFileRoots, security review C1; the library
# reads none elsewhere): this script's key folder. Emptied for the one case
# that checks a policy without it, where the default applies.
ROOTS_KEYS="<key>KeyFileRoots</key><array><string>$STAGE/keys</string></array>"

write_policy() { # write_policy <security group> <deployment group>
    cat > "$POLICY" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>MachineServices</key><dict>
    <key>$SERVICE</key><dict><key>RunnerGroup</key><string>$GROUP</string></dict>
  </dict>
  <key>SecurityAdminGroup</key><string>$1</string>
  <key>DeploymentAdminGroup</key><string>$2</string>
  $SUITE_KEYS
  $ROOTS_KEYS
</dict></plist>
PLIST
    chown root:wheel "$POLICY"; chmod 0644 "$POLICY"
}

# Runs the consumer as a real LaunchDaemon as <user>; prints its one line.
# The job writes its output to a file root makes for it first -- new, empty,
# and the job's account's own -- in the root-owned out folder: the account
# gets one file to write, not a folder to put things in.
consumer_daemon() { # consumer_daemon <user> <tag>
    local out="$STAGE/out/$2.txt"
    rm -f "$out"
    # noclobber: created here or not at all, never an existing file or a link.
    ( set -o noclobber; umask 077; : > "$out" ) 2>/dev/null || { echo "(could not create $out)"; return; }
    chown -h "$1" "$out" || { echo "(could not give $out to $1)"; return; }
    launchctl bootout system/$LABEL 2>/dev/null
    cat > "$JOBPLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL</string>
<key>UserName</key><string>$1</string>
<key>ProgramArguments</key><array>
  <string>$STAGE/bin/consumer</string><string>$KEYFILE</string><string>$SERVICE</string>
</array>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>$out</string>
</dict></plist>
PLIST
    chown root:wheel "$JOBPLIST"; chmod 0644 "$JOBPLIST"
    launchctl bootstrap system "$JOBPLIST"
    for _ in $(seq 1 40); do [[ -s "$out" ]] && break; sleep 0.25; done
    launchctl bootout system/$LABEL 2>/dev/null; rm -f "$JOBPLIST"
    cat "$out" 2>/dev/null || echo "(no output)"
}

# Runs the tool as root in a LaunchDaemon, outside every login session, and
# prints what it said. With a <sudo uid>, SUDO_UID is set as `sudo` sets it:
# what the tool sees when a cron job runs it through `sudo`.
tool_daemon() { # tool_daemon <tag> <sudo uid, or ""> <tool arguments...>
    local out="$STAGE/out/$1.txt" environment="" arguments="" argument
    [[ -n "$2" ]] && environment="<key>EnvironmentVariables</key><dict><key>SUDO_UID</key><string>$2</string></dict>"
    shift 2
    for argument in "$@"; do arguments="$arguments<string>$argument</string>"; done
    rm -f "$out"
    ( set -o noclobber; umask 077; : > "$out" ) 2>/dev/null || { echo "(could not create $out)"; return; }
    launchctl bootout system/$LABEL 2>/dev/null
    cat > "$JOBPLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL</string>
<key>ProgramArguments</key><array><string>$CLI</string>$arguments</array>
$environment
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>$out</string>
<key>StandardErrorPath</key><string>$out</string>
</dict></plist>
PLIST
    chown root:wheel "$JOBPLIST"; chmod 0644 "$JOBPLIST"
    launchctl bootstrap system "$JOBPLIST"
    for _ in $(seq 1 40); do [[ -s "$out" ]] && break; sleep 0.25; done
    launchctl bootout system/$LABEL 2>/dev/null; rm -f "$JOBPLIST"
    [[ -s "$out" ]] && cat "$out" || echo "(no output)"
}

# When the runner-group daemon can't even open the key file (-33), show what
# decides that: the file, the folders above it, and the account's groups.
explain_open_denied() { # explain_open_denied <consumer output>
    grep -q 'open=-33' <<<"$1" || return 0
    echo "        the daemon was denied the key file itself; what decides that:"
    ls -lde@O "$KEYFILE" "$STAGE/keys" "$STAGE" "$HG" 2>&1 | sed 's/^/          /'
    echo "          nobody's groups: $(id -Gn nobody 2>&1)"
    echo "          $(dsmemberutil checkmembership -U nobody -G "$GROUP" 2>&1)"
    echo "          read as nobody from this shell: $(sudo -u nobody head -c 1 "$KEYFILE" >/dev/null 2>&1 && echo allowed || echo denied)"
    if grep -q -E "groups=([0-9]+,)*$GROUP_GID(,| )" <<<"$1"; then
        echo "          the daemon ran with $GROUP (gid $GROUP_GID) among its groups, and was still denied"
    else
        echo "          the daemon ran WITHOUT $GROUP (gid $GROUP_GID) among its groups: launchd started it with a stale group list"
    fi
}

# One full pass for a suite.
verify_suite() { # verify_suite <tag> <suite name> <suite byte> <KEK file format byte> <policy suite keys>
    local tag="$1" suite="$2" suite_byte="$3" format_byte="$4"
    SERVICE="com.hkdfguard.verify.$tag"; KEYFILE="$STAGE/keys/verify-$tag.key"; SUITE_KEYS="$5"
    local OUT FP DEK_HEX WRONG

    echo "== $suite: 1. provision (security admin)"
    write_policy "$GROUP" "$GROUP"   # $SUDO_USER is in neither role yet
    OUT=$("$CLI" status -sn $SERVICE 2>&1)
    expect "status: the service is machine-scoped" "scope: machine" "$OUT"
    expect "status: no KEK yet" "kek: absent" "$OUT"
    expect "status: the policy provisions $suite" "provisions: $suite" "$OUT"
    OUT=$(sudo -u "$SUDO_USER" "$CLI" provision -sn $SERVICE 2>&1)
    expect "provision without root is refused" "only root can provision" "$OUT"
    OUT=$("$CLI" provision -sn $SERVICE 2>&1)
    expect "provision by an admin outside SecurityAdminGroup is refused" "not a member of $GROUP, the policy's SecurityAdminGroup" "$OUT"

    write_policy admin "$GROUP"      # now a security admin, still not a deployment admin
    OUT=$("$CLI" provision -sn $SERVICE 2>&1)
    expect "provision creates the machine KEK" "machine KEK provisioned" "$OUT"
    expect "of suite $suite" "suite: $suite" "$OUT"
    FP=$(sed -n 's/^fingerprint: \([0-9a-f]\{64\}\) .*/\1/p' <<<"$OUT")
    [[ ${#FP} -eq 64 ]] && pass "provision printed a fingerprint" || fail "provision printed no fingerprint: $OUT"
    expect "the KEK file is root:$GROUP 0640" "root:$GROUP 640" "$(stat -f '%Su:%Sg %Lp' "$KEKS/$SERVICE.kek" 2>&1)"
    [[ "$(byte_at 4 "$KEKS/$SERVICE.kek")" = "$format_byte" ]] && pass "the KEK file is format $format_byte" \
        || fail "the KEK file is format $(byte_at 4 "$KEKS/$SERVICE.kek"), not $format_byte"
    expect "the KEK folder is excluded from Time Machine" "\\[Excluded\\]" "$(tmutil isexcluded "$KEKS" 2>&1)"
    OUT=$("$CLI" provision -sn $SERVICE 2>&1)
    expect "a second provision verifies, not replaces" "already provisioned.*verified" "$OUT"
    expect "with the same fingerprint" "fingerprint: $FP" "$OUT"
    expect "status reports the suite" "suite: $suite" "$("$CLI" status -sn $SERVICE 2>&1)"

    echo "== $suite: 2. wrap (deployment admin)"
    DEK_HEX=$(head -c 32 /dev/urandom | xxd -p -c 32)
    ( umask 077; xxd -r -p <<<"$DEK_HEX" | base64 > "$STAGE/dek.b64" )
    OUT=$("$CLI" wrap -kf "$KEYFILE" -sn $SERVICE --dek-file "$STAGE/dek.b64" 2>&1)
    expect "wrap by an admin outside DeploymentAdminGroup is refused" "not a member of $GROUP, the policy's DeploymentAdminGroup" "$OUT"
    [[ ! -e "$KEYFILE" ]] && pass "and nothing was written" || fail "a key file was written despite the refusal"

    write_policy admin admin
    OUT=$("$CLI" wrap -kf "$KEYFILE" -sn $SERVICE --dek-file "$STAGE/dek.b64" -fp "$FP" 2>&1)
    expect "wrap succeeds in the system job" "wrapped key written" "$OUT"
    expect "under the provisioned KEK" "fingerprint: $FP (confirmed)" "$OUT"
    [[ "$(byte_at 32 "$KEYFILE")" = "$suite_byte" ]] && pass "the payload names suite $suite_byte" \
        || fail "the payload names suite $(byte_at 32 "$KEYFILE"), not $suite_byte"
    expect "the key file goes to the runner group by default" "root:$GROUP 640" "$(stat -f '%Su:%Sg %Lp' "$KEYFILE" 2>&1)"

    # A secret takes the same way: the deployment role, then the system job.
    local SECRET="verify-$tag-secret"
    write_policy admin "$GROUP"
    OUT=$(printf '%s\n' "$SECRET" | "$CLI" protect -kf "$KEYFILE.secret" -sn $SERVICE -sid verify.secret --secret-stdin 2>&1)
    expect "protect by an admin outside DeploymentAdminGroup is refused" "not a member of $GROUP, the policy's DeploymentAdminGroup" "$OUT"
    write_policy admin admin
    OUT=$(printf 'x' | "$CLI" protect -kf "$KEYFILE.secret" -sn $SERVICE -sid verify.secret --secret-envelope-stdin 2>&1)
    expect "a sealed secret is refused for a machine-scoped service" "ERR_DELIVERY_UNSUPPORTED, -128" "$OUT"
    [[ ! -e "$KEYFILE.secret" ]] && pass "and nothing was written" || fail "a secret file was written despite the refusals"
    OUT=$(printf '%s\n' "$SECRET" | "$CLI" protect -kf "$KEYFILE.secret" -sn $SERVICE -sid verify.secret --secret-stdin -fp "$FP" 2>&1)
    expect "protect succeeds in the system job" "protected secret written" "$OUT"
    expect "its file is 359 bytes and goes to the runner group" "root:$GROUP 640 359" "$(stat -f '%Su:%Sg %Lp %z' "$KEYFILE.secret" 2>&1)"

    # Security review 2026-12-18, M1: a user-scoped name on the command line
    # doesn't make replacing the machine service's key file a user-scoped
    # wrap. Root replacing a file sealed to another KEK takes the deployment
    # role, --fingerprint or not.
    write_policy admin "$GROUP"      # a security admin, not a deployment admin
    local BEFORE
    BEFORE=$(shasum -a 256 "$KEYFILE")
    OUT=$("$CLI" wrap -kf "$KEYFILE" -sn "$SERVICE.user" --dek-file "$STAGE/dek.b64" --force -fp "$(printf '%064d' 1)" 2>&1)
    expect "a user-scoped wrap --force over a machine key file is refused" "replacing it as root takes the deployment role" "$OUT"
    expect "for an admin outside DeploymentAdminGroup" "not a member of $GROUP, the policy's DeploymentAdminGroup" "$OUT"
    [[ "$(shasum -a 256 "$KEYFILE")" = "$BEFORE" ]] && pass "and the machine key file is unchanged" \
        || fail "the machine key file was replaced"
    write_policy admin admin

    # Security review C1: a key file is written only under the policy's
    # KeyFileRoots -- not in a root-only folder elsewhere (the staging
    # folder's out/ stands in for /etc/sudoers.d) -- and, when the policy
    # names none, only under the default, which this script's folder isn't.
    OUT=$("$CLI" wrap -kf "$STAGE/out/c1-$tag.key" -sn $SERVICE --dek-file "$STAGE/dek.b64" -fp "$FP" 2>&1)
    expect "as root, a key file outside KeyFileRoots is refused" "is not under a folder key files may be in" "$OUT"
    [[ ! -e "$STAGE/out/c1-$tag.key" ]] && pass "and nothing was written there" || fail "a key file was written outside KeyFileRoots"
    ROOTS_KEYS=""; write_policy admin admin
    OUT=$("$CLI" wrap -kf "$KEYFILE" -sn $SERVICE --dek-file "$STAGE/dek.b64" -fp "$FP" --force 2>&1)
    expect "with no KeyFileRoots in the policy, only the default folder is allowed" "(/Library/Application Support/HkdfGuard/keys)" "$OUT"
    OUT=$("$STAGE/bin/consumer" "$KEYFILE" $SERVICE 2>&1)
    expect "and the library won't read a key file outside it" "open=-40" "$OUT"
    ROOTS_KEYS="<key>KeyFileRoots</key><array><string>$STAGE/keys</string></array>"; write_policy admin admin

    echo "== $suite: 3. unwrap (runtime)"
    OUT=$(consumer_daemon nobody "$tag-nobody-1")
    echo "        nobody daemon: $OUT"
    expect "a LaunchDaemon in the runner group unwraps the DEK" "unwrap=0 dek=$DEK_HEX" "$OUT"
    explain_open_denied "$OUT"
    expect "and the secret" "secret_status=0 secret=$SECRET" "$OUT"
    OUT=$("$STAGE/bin/consumer" "$KEYFILE" $SERVICE)
    echo "        root via sudo (this Terminal): $OUT"
    expect "root in a login session is refused (-18)" "unwrap=-18" "$OUT"
    OUT=$(consumer_daemon "$SUDO_USER" "$tag-$SUDO_USER")
    echo "        $SUDO_USER daemon (not in the group): $OUT"
    if grep -q 'unwrap=0' <<<"$OUT"; then fail "an account outside the runner group unwrapped"; else pass "an account outside the runner group can't unwrap"; fi

    # Security review 2026-12-30: `sudo` from a job outside every login
    # session passes the library's session test, so the tool itself refuses
    # to decrypt, or to act as the system job, for the admin behind it. The
    # value is not a real one: a run that isn't refused fails on it instead.
    OUT=$(tool_daemon "$tag-decrypt-sudo" "$SUDO_UID" decrypt -kf "$KEYFILE" -sn $SERVICE -alg aesgcm256 --purpose none --value AAAA)
    expect "decrypt through sudo outside a login session is refused" "may decrypt with its key" "$OUT"
    OUT=$(tool_daemon "$tag-decrypt-root" "" decrypt -kf "$KEYFILE" -sn $SERVICE -alg aesgcm256 --purpose none --value AAAA)
    expect "root's own job gets past that, to the value" "value is not a valid encrypted value" "$OUT"
    OUT=$(tool_daemon "$tag-job-sudo" "$SUDO_UID" __system-job "$HG/jobs/job.verify")
    expect "and __system-job through sudo is refused" "never through sudo" "$OUT"

    if [[ "$tag" = p256 ]]; then
        echo "== $suite: RequirePostQuantum"
        SUITE_KEYS="<key>RequirePostQuantum</key><true/>"
        write_policy admin admin
        expect "status flags the P-256 KEK as refused" "refused by the policy's RequirePostQuantum" "$("$CLI" status -sn $SERVICE 2>&1)"
        OUT=$(consumer_daemon nobody "$tag-nobody-pq")
        echo "        nobody daemon: $OUT"
        expect "its payload doesn't unwrap (-12)" "unwrap=-12" "$OUT"
        OUT=$("$CLI" wrap -kf "$KEYFILE" -sn $SERVICE --dek-file "$STAGE/dek.b64" -fp "$FP" --force 2>&1)
        expect "it can't wrap" "RequirePostQuantum" "$OUT"
        OUT=$("$CLI" provision -sn $SERVICE 2>&1)
        expect "provision refuses it rather than verifying it" "RequirePostQuantum" "$OUT"
        [[ -e "$KEKS/$SERVICE.kek" ]] && pass "and leaves it in place" || fail "the KEK file was removed"
        # Retired with RequirePostQuantum still set: how a migration ends.
    fi

    echo "== $suite: 4. retire (security admin)"
    WRONG=$(printf '%064d' 0)
    OUT=$("$CLI" retire -sn $SERVICE -fp "$WRONG" 2>&1)
    expect "retire with the wrong fingerprint is refused" "nothing was deleted" "$OUT"
    [[ -e "$KEKS/$SERVICE.kek" ]] && pass "the KEK file is still there" || fail "the KEK file was deleted"

    # A healthy KEK the library refuses only for its permissions is not corrupt.
    chmod o+r "$KEKS/$SERVICE.kek"
    expect "a KEK file others can read is reported as -19" "kek: corrupt" "$("$CLI" status -sn $SERVICE 2>&1)"
    OUT=$("$CLI" retire -sn $SERVICE --corrupt 2>&1)
    expect "retire --corrupt refuses it: its key is usable" "holds a usable KEK" "$OUT"
    [[ -e "$KEKS/$SERVICE.kek" ]] && pass "the KEK file is still there" || fail "the KEK file was deleted"
    chmod 0640 "$KEKS/$SERVICE.kek"
    expect "with its permissions restored it is present again" "fingerprint: $FP" "$("$CLI" status -sn $SERVICE 2>&1)"

    # The mode is 0640, but an ACL can still let everyone read the blobs.
    chmod +a "everyone allow read" "$KEKS/$SERVICE.kek"
    expect "a KEK file with an everyone-read ACL is reported as -19" "kek: corrupt" "$("$CLI" status -sn $SERVICE 2>&1)"
    OUT=$(consumer_daemon nobody "$tag-nobody-acl")
    echo "        nobody daemon, ACL on the KEK file: $OUT"
    # -19, or -12 while the P-256 pass has RequirePostQuantum on: never 0.
    if grep -q 'unwrap=0' <<<"$OUT"; then fail "a KEK file with an ACL was still used"; else pass "and nothing unwraps under it"; fi
    chmod -N "$KEKS/$SERVICE.kek"
    expect "with the ACL removed it is present again" "fingerprint: $FP" "$("$CLI" status -sn $SERVICE 2>&1)"

    OUT=$("$CLI" retire -sn $SERVICE -fp "$FP" 2>&1)
    expect "retire with the right fingerprint deletes the KEK" "retired machine KEK" "$OUT"
    [[ ! -e "$KEKS/$SERVICE.kek" ]] && pass "the KEK file is gone" || fail "the KEK file is still there"
    SUITE_KEYS="$5"
    write_policy admin admin
    OUT=$(consumer_daemon nobody "$tag-nobody-2")
    echo "        nobody daemon after retire: $OUT"
    expect "the payload no longer unwraps (-17)" "unwrap=-17" "$OUT"
    expect "status reports it absent" "kek: absent" "$("$CLI" status -sn $SERVICE 2>&1)"

    # A file that is not a KEK file is what --corrupt is for.
    ( umask 077; echo "not a KEK file" > "$KEKS/$SERVICE.kek" )
    chown root:wheel "$KEKS/$SERVICE.kek"
    expect "a file the library didn't write is reported as -19" "kek: corrupt" "$("$CLI" status -sn $SERVICE 2>&1)"
    OUT=$("$CLI" retire -sn $SERVICE --corrupt 2>&1)
    expect "retire --corrupt deletes it" "retired corrupt machine KEK file" "$OUT"
    [[ ! -e "$KEKS/$SERVICE.kek" ]] && pass "the file is gone" || fail "the file is still there"
}

if [[ "$MLKEM_AVAILABLE" -eq 1 ]]; then
    verify_suite mlkem ML-KEM-1024 02 03 ""
else
    echo "== ML-KEM-1024: this macOS is before 26, so provisioning must refuse"
    SERVICE=com.hkdfguard.verify.mlkem; KEYFILE="$STAGE/keys/verify-mlkem.key"; SUITE_KEYS=""
    write_policy admin admin
    OUT=$("$CLI" provision -sn $SERVICE 2>&1)
    expect "provision fails, naming the opt-in" "KekSuite P-256" "$OUT"
    [[ ! -e "$KEKS/$SERVICE.kek" ]] && pass "and creates no KEK of another suite" || fail "a KEK file was created"
fi
verify_suite p256 P-256 01 01 "<key>KekSuite</key><string>P-256</string>"

echo "== the production-mode marker"
# Everything above ran as root under a valid policy, which records
# production mode. From then on a missing policy must fail closed, not
# return this Mac to development mode -- until root deletes the marker.
if [[ -f "$MARKER" && ! -L "$MARKER" && "$(stat -f '%u %Lp' "$MARKER")" = "0 644" ]]; then
    pass "root's use of a valid policy recorded production mode"
else
    fail "no root-owned 0644 marker at $MARKER"
fi
SERVICE=com.hkdfguard.verify.p256
rm -f "$POLICY"
OUT=$("$CLI" status -sn $SERVICE 2>&1)
expect "with the policy removed, the CLI fails closed" "has been in production mode" "$OUT"
OUT=$("$CLI" provision -sn $SERVICE 2>&1)
expect "and provisions nothing" "policy is invalid" "$OUT"
rm -f "$MARKER"
OUT=$("$CLI" status -sn $SERVICE 2>&1)
expect "with the marker deleted too, this Mac is back in development mode" "^scope: user$" "$OUT"

echo
echo "== $PASS passed, $FAILS failed"
[[ "$FAILS" -eq 0 ]]
