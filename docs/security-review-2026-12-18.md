# Security review, December 2026: findings and resolution order

**Date:** 2026-12-18 · **Branch:** `security/PostEphemeralReview` · **Reviewed at:** commit `1e5de1c`

This document records the findings of a read-only security review of the
library, the command-line tool and the build, packaging and CI surface, and
puts the fixes in the order to resolve them on a Mac.

## How to read this

- **No critical or high-severity finding.** There are two medium findings
  (one in the CLI, one in the Xcode project defaults) and a set of low ones.
- **Nothing was built or run.** The review was done on Linux with no Swift
  toolchain. Every finding comes from reading the code. Claims about macOS
  runtime behaviour are marked **unverified**, and step 0 below confirms or
  dismisses them before any fix is written.
- **Line numbers** are those of commit `1e5de1c`. Paths are relative to the
  repository root.
- **IDs** are stable: `M` medium, `L` library, `C` command-line tool, `B`
  build, packaging and CI.

## Resolution order at a glance

| Step | What | Items | Needs |
| --- | --- | --- | --- |
| 0 | Confirm the unverified claims | V1 to V7 | Mac; V1 and V2 also need a Secure Enclave |
| 1 | Medium fixes | M1, M2 | Mac; M1's test needs root and a production policy |
| 2 | Behaviour the spec already commits to | L1a, L1b, L1c | Mac, Debug test suite |
| 3 | Library fixes | L2 to L7 | Mac, Debug test suite |
| 4 | CLI fixes | C1 to C7 | Mac; C1, C5 and C7 need root |
| 5 | Build and packaging scripts | B1, B5, B6 | Mac with Xcode; B5 and B6 need a dist build |
| 6 | CI and release workflow | B3, B4, B7, B8 | GitHub only, no Mac |

Steps 1 to 5 are independent of each other once step 0 is done; the order
is by severity and by how much later work depends on each. Step 6 can be
done in parallel by anyone with repository admin rights.

---

## Step 0: confirm the unverified claims

Each of these decides whether a finding below is real, or how it is fixed.
Record the outcome next to the finding before starting on it.

| ID | Question | How to check | Decides |
| --- | --- | --- | --- |
| V1 | Can root hold a usable user-scoped KEK? | Under a production policy, `sudo hkdfguard provision --service-name <a name not in MachineServices>`, then `sudo hkdfguard wrap` under it | Whether M1 is exploitable as described |
| V2 | Does a plain Release build of `hkdfguard-app` carry `get-task-allow` and the production group? | `xcodebuild -target hkdfguard-app build`, then `codesign -d --entitlements - <app>` | M2 severity |
| V3 | Does the Hardened Runtime already imply `CS_HARD` and `CS_KILL`? | In a hardened-runtime host, print `kSecCodeInfoStatus` (or `codesign -d -vvv` flags of the running process) and test bits `0x100` and `0x200` | Whether L6 needs a code change |
| V4 | Does `xcodebuild` accept `-configuration release` (lower case)? | Run it against the project | Whether B1 is reachable |
| V5 | Do inherited environment variables such as `SWIFT_ACTIVE_COMPILATION_CONDITIONS` reach a `build-dist.sh` build? | `SWIFT_ACTIVE_COMPILATION_CONDITIONS=DEBUG ./build-dist.sh`, then `nm -gU` the dylib for `SessionTestSeams` | Whether B5 is reachable |
| V6 | Does `security export` succeed unprompted for a key imported without `-x` under the workflow's partition list? | On a scratch keychain, repeat the workflow's import, then `security export -t identities` | B4 severity |
| V7 | Does `case .found(var bytes)` give a uniquely referenced array in Debug and Release? | A unit test that records the array's base address before `secureZero`, then reads it after | Whether L7c needs a change |

---

## Step 1: medium fixes

### M1. Root `wrap --force` checks the role for the service named, not for the key file replaced

- **Where:** `hkdfguard-cli/Sources/hkdfguard/main.swift:2891-2895` and `2995-3007`.
- **Problem:** the DeploymentAdminGroup check runs only when `--service-name`
  is machine-scoped, and passing `--fingerprint` skips the pin to the
  replaced file's KEK. A sudoer allowed to run `hkdfguard` but not in the
  deployment group can name a user-scoped service, point `-kf` at a machine
  service's key file, and pass `--force --fingerprint <that KEK>`. The
  machine service's wrapped DEK is replaced and the old copy overwritten.
  The daemon then fails with `-16` and the DEK is lost unless backed up. No
  key is disclosed. Depends on V1.
- **Fix:** under a production policy with euid 0, require the deployment
  role for any `wrap --force` that replaces a file sealed to a KEK other
  than the one in use. A stricter alternative is to restrict root-run wraps
  to machine-scoped services.
- **Verify:** a test in `HkdfGuardCommandLineToolTests` (or
  `scripts/verify-machine-scope.sh`) that runs the command above as a
  non-deployer and expects exit 1, the original file byte-identical, and
  the role-refusal audit record.

### M2. A plain Release build of `hkdfguard-app` carries the production keychain group

- **Where:** `HkdfGuardNativeMacOS.xcodeproj/project.pbxproj:909`
  (`HKDFGUARD_APP_ENTITLEMENTS = hkdfguard.entitlements`), with
  `defaultConfigurationName = Release` at line 1151 onward.
- **Problem:** only `build-dist.sh` enforces the safe choice. Xcode's
  Profile action, or `xcodebuild` with no `-configuration`, produces a
  development-signed app in the production access group. If V2 confirms
  `get-task-allow`, any same-user process on a Mac holding production-group
  KEKs can attach to that app and use them. `build-dist.sh:709` says this
  state must never exist.
- **Fix:** default the setting to `hkdfguard.tests.entitlements`.
  `build-dist.sh:619` already passes it explicitly on every archive, so the
  release path does not change. Optionally add
  `CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO` to that Release configuration.
- **Verify:** repeat V2 and expect the test group; run `./build-dist.sh`
  and expect the production group in the exported app, unchanged.

---

## Step 2: behaviour the spec already commits to

The uncommitted amendment to `docs/specs/aead-sessions-v1.md` (dated
2026-12-18) describes behaviour the code does not have yet. These go
before the other library fixes because the spec is the contract the other
platforms implement.

### L1a. Age limits do not reach a session whose refresh is failing (§17.4)

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardSessionRefresh.swift:298-300`.
- **Problem:** `session.ages` is updated only after a successful reveal. A
  tightened `PayloadMaxAgeSeconds` or `PayloadEncryptMaxAgeSeconds` never
  reaches a session whose provider is failing, including a fail-open one.
- **Fix:** in `finishAttempt`, store the limits whenever the attempt read
  the policy (`settings != nil`), whatever its outcome, alongside the
  refresh and idle settings already stored there. End the session when the
  DEK is past the new `maxAge`, whether or not the provider answered.
- **Verify:** the tests the amendment lists in §17.8: a fail-open session
  with failing refreshes ends at the next refresh after `max_age_seconds`
  is lowered, and encrypt returns `KEY_ROTATION_REQUIRED` after
  `encrypt_max_age_seconds` is lowered while decrypt still works.

### L1b. Budget registry entries are never freed (§8, §16.9)

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardAeadFormat.swift:331-345`;
  entries are taken at session open in
  `HkdfGuardNativeMacOS/HkdfGuardSessionCache.swift:749-752`.
- **Problem:** a process using one wrapped key per object grows the
  registry by two entries per object for its whole life.
- **Fix:** as the amendment says: create an entry at a session's first
  encryption, not at open; when a session ends, remove each of its entries
  if no other live session holds it and its count is below 2^16, deciding
  under the registry lock.
- **Verify:** the §11.2 tests: a few thousand distinct wrapped keys opened,
  decrypted and released leave the registry empty; two sessions sharing a
  DEK, one ended, keep the entry; a count at or above the threshold
  survives a reopen.

### L1c. CLI `rewrap` steps (§17.6, §17.7)

- **Where:** `hkdfguard-cli/Sources/hkdfguard/main.swift`, the `rewrap`
  command.
- **Problem:** not checked in this review. The amendment adds
  `--fingerprint`, the owner and group pre-check, the fingerprint
  comparison before any provider call, the `old & 0o640` mode rule, and
  event 1016 only after the file is replaced.
- **Fix:** compare the command against §17.6 steps 2 to 8 and implement
  what is missing.
- **Verify:** the §17.8 CLI tests.

---

## Step 3: library fixes

### L2. A symlink in the key-file path's prefix is outside the folder trust walk

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardKeyFile.swift:260-263`
  (the open) and `64-112` (`keyFileFoldersAreTrusted`).
- **Problem:** the folder is opened following symlinks, and the walk then
  goes up through `..` from the resolved folder. The directory holding the
  symlink is never inspected. Someone who can retarget a link such as
  `/opt/app/current`, without being the owner or root, can point the
  service at an older genuine payload for the same service and KEK. The
  code comment accepts this; the README's trust-boundary section says a
  swap needs the owner or root.
- **Fix, preferred:** resolve the folder part one component at a time, and
  apply the same owner, mode and ACL checks to the folder that holds each
  symlink met. `/etc`, `/tmp` and `/var` still work, since `/` passes.
- **Fix, minimal:** correct the README bullet and
  `hkdfguard.h` to say that only the final component is protected against
  links.
- **Verify:** a test in `HkdfGuardOpenFileTests` with a symlink in a
  group-writable folder pointing at a trusted folder; expect `-39`.

### L3. The unwrap audit record hashes the caller's buffer, not the bytes opened

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardNativeMacOS.swift:735-737`.
- **Problem:** `unwrapDekUnderPolicy` copies the payload once, but
  `auditDekCall` reads `wrappedPtr` again afterwards. A caller that changes
  the buffer concurrently gets an event 1003 with the wrong
  `payload_sha256` and `kek_fingerprint`.
- **Fix:** return the copy, or its hash and fingerprint, from the core and
  audit from that.
- **Verify:** a test that rewrites the buffer from inside a seam between
  the copy and the audit and checks the record's hash is the original's.

### L4. The "more than one keychain holds this item" check fails open

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardKeychain.swift:229` and
  `HkdfGuardNativeMacOS/HkdfGuardDeliveryStore.swift:96`.
- **Problem:** the duplicate count refuses only on `errSecSuccess` with
  more than one result. Any other status, such as a locked keychain in the
  search list, falls through to a first-match lookup.
- **Fix:** treat the count query's access failures as `.accessDenied` and
  anything other than success or `errSecItemNotFound` as `.failed`.
- **Verify:** the delivery store already takes an injectable
  `copyMatching`; add the same seam for the KEK lookup and test each
  status.

### L5. The encryption budget is per process

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardAeadFormat.swift:285-292`.
- **Problem:** the 2^31 limit resets at every restart and in every forked
  child, so it does not bound a DEK's total random-nonce use across a
  fleet or over time. `PayloadEncryptMaxAgeSeconds` is the real bound, and
  it is off by default.
- **Fix:** documentation, in the README's "Encrypt and decrypt" section and
  `hkdfguard.h`. Decide separately whether production mode should require
  or default `PayloadEncryptMaxAgeSeconds`; that is a cross-platform policy
  decision.
- **Verify:** none needed for the documentation change.

### L6. The hardening check is a point-in-time read of two status bits

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardHardening.swift:67-76`.
- **Problem:** the check reads `CS_VALID` and `CS_RUNTIME` once. If the
  Hardened Runtime does not imply `CS_HARD` and `CS_KILL` (V3), a process
  whose signature is invalidated later keeps running.
- **Fix:** if V3 shows the bits are not implied, report their absence as a
  weakness in `codeSignatureWeaknesses`. If they are implied, close this
  with a comment saying so.
- **Verify:** `codeSignatureWeaknesses` against a hardened and an
  unhardened test host.

### L7. Minor hygiene

- **L7a. Age check structure.**
  `HkdfGuardNativeMacOS/HkdfGuardNativeMacOS.swift:958`: the age check is
  skipped if `payloadDekCreatedAt` returns nil. Unreachable today. Make it a
  `guard` that returns `INTERNAL_ERROR`.
- **L7b. Unbounded `strlen`.**
  `HkdfGuardNativeMacOS/HkdfGuardDekAge.swift:323`: bound the key-file path
  with `strnlen(…, PATH_MAX)` as every other entry point does.
- **L7c. Delivery-key blob zeroing.**
  `HkdfGuardNativeMacOS/HkdfGuardDelivery.swift:89-90` and
  `HkdfGuardNativeMacOS/HkdfGuardDeliveryStore.swift:108-110`: the blob
  passes through `[UInt8]` copies whose zeroing depends on the array being
  uniquely referenced (V7). If V7 fails, carry the blob in a `Data` with a
  zeroing deallocator, as `takeKeychainSecret` does for a KEK.

---

## Step 4: CLI fixes

All in `hkdfguard-cli/Sources/hkdfguard/`.

| ID | Where | Problem | Fix |
| --- | --- | --- | --- |
| C1 | `main.swift:2821` | Root `wrap` can create a 133-byte file with any name in almost any root-only folder, such as `/etc/sudoers.d`. Only three folders are refused. The content is not attacker-chosen | A policy allow-list of key-file roots for root runs, or a deny-list of system configuration folders |
| C2 | `main.swift:2962-2965`, `3009-3019` | If `writeWrappedKeyFile` throws after the rename succeeded, the delivery is abandoned, so the envelope stays accepted until it expires | Report "replaced, with a warning" apart from "not written", and commit whenever the rename happened |
| C3 | `main.swift:1869-1886` | `--dek-file` has no ownership-ignoring-volume check, unlike every other file check. Confirmed by reading | Call `ownershipIgnored(fd)` and refuse |
| C4 | `Delivery.swift:346-381` | `--public-key-out` opens and unlinks by path, so symlinked parent folders are followed | Use `openRealFolder`, `openat` and `unlinkIfStillSame`, as `wrap` does |
| C5 | `MachineScope.swift:523-538` | `__system-job` does not require the system context. A second sudoer can race a live job and consume the DEK from the FIFO; a denial of service only | Require the system context in `runSystemJobSide` |
| C6 | `main.swift:3492-3505`, `MachineScope.swift:320-341` | The root-owned-self check runs after dyld has loaded the library, and checks two images only | Walk `_dyld_image_count` and refuse any non-system image root does not control; reword the comment to say what the check does and does not give |
| C7 | `MachineScope.swift:445-448`, `497` | SIGINT, SIGTERM or SIGPIPE during a system job skips cleanup. No secret is left on disk | Ignore SIGPIPE globally; handle SIGINT and SIGTERM with cleanup |

Two informational items, to fix when the code nearby is touched:

- `main.swift:1796-1821`: `openRealFolder` accepts a root-owned symlink
  without checking its parent's ACL.
- `main.swift:1842-1889`: for a user-scoped service, root-run read flags
  reveal the existence, owner and mode of root-only paths in their error
  messages.

**Verify:** each gets a test in `HkdfGuardCommandLineToolTests`. C1, C5 and
C7 need root, so they belong in `scripts/verify-machine-scope.sh`.

---

## Step 5: build and packaging scripts

| ID | Where | Problem | Fix |
| --- | --- | --- | --- |
| B1 | `setup-hosted-test-kek.sh:69` | Only the exact string `Release` is refused (V4) | Allow-list: `Debug` and `DebugHosted`, anything else exits 2 |
| B5 | `build-dist.sh:77-78` | The environment is scrubbed with a deny-list, and nothing asserts the shipped dylib has no test seams (V5). Release configurations do exclude them today | Re-exec under `env -i` with an allow-list. Pass a marker condition such as `HKDFGUARD_RELEASE_BUILD` and add `#error` in the library when it meets `DEBUG`, `HKDFGUARD_FUZZING` or `HKDFGUARD_BENCH` |
| B6 | `build-dist.sh`, `build_arch` | Nothing compares the dylib's exports with an expected list, so a newly `public` symbol ships unnoticed | Compare `nm -gU` with a checked-in list: the header's functions plus the known `hkdfguard.delivery.*` and `hkdfguard.rewrap.*` names |

Informational:

- `build-pkg.sh:96` picks the first matching installer identity with
  `head -1`; `build-release.sh:61` refuses to guess between two. Make them
  agree.
- `HkdfGuardNativeMacOS.entitlements` gives the framework target
  `com.apple.security.app-sandbox`, which has no effect on a framework.
  Remove it.
- `pkg/scripts/postinstall:30-35` checks `$volume/usr/local` and its `bin`
  but not `$volume` or `$volume/usr`. Harmless while the distribution sets
  `enable_anywhere="false"`.

**Verify:** run `./build-dist.sh` and `./build-pkg.sh` end to end after each
change; B5 and B6 should fail a deliberately broken build.

---

## Step 6: CI and release workflow

These need repository admin rights, not a Mac.

| ID | Where | Problem | Fix |
| --- | --- | --- | --- |
| B3 | `.github/workflows/release.yml:26`, `173-197` | A manual dry run uploads a fully signed, notarized package of unreleased `main` under the current version number | Upload the verification output only, or stop the dry run before notarization |
| B4 | `.github/workflows/release.yml:57-58`, `111-117` | The `.p12` is imported without `-x`, so the keys are extractable while the keychain is unlocked (V6), and the same job holds `contents: write` | Add `-x`. Split into a build-and-sign job with `contents: read` and a publish job with `contents: write` and no signing secrets |
| B7 | `.github/workflows/release.yml:85-88`, `199-222` | Release integrity rests on the Developer ID signature alone: no provenance attestation, no tag-signature check, and the checksum in the release notes is editable with the same permission as the asset | Add a pinned `actions/attest-build-provenance`, enable immutable releases, verify the tag signature |
| B8 | `.github/workflows/fuzz.yml:41-43`, `84` | The nightly run executes `develop` with `security-events: write`, and a finding's only copy is the code-scanning alert | Move the SARIF upload to a job that alone holds the permission; keep a second copy of the reproducer, encrypted to a maintainer key |

---

## Already documented: not findings

The README states these, and the code matches. They are listed so nobody
reports them again.

- A KEK or delivery-key item can be planted by a same-user process in
  legacy keychain mode.
- `DeliveryRequireSigned` and the admin roles bind the CLI, not the C ABI.
- The replay state can be deleted by the user who owns it.
- Fail-open sessions (`SessionMaxRefreshFailures` 0).
- CryptoKit's own copies of secrets can't be wiped.
- Root is trusted.

## What held up

- **Wrap and unwrap:** hashed-point ECDH, HKDF `info` framing, the header
  bound into both key and tag, the fingerprint and suite checks, and the
  hybrid chaining.
- **Hash-to-curve arithmetic:** the Montgomery reduction and the 48-byte
  reduce were traced by hand.
- **C ABI:** no memory-safety issue and no reachable trap. NULL, negative
  length and overlap handling, bounded `strnlen` and zero-on-failure are
  consistent.
- **File trust checks:** descriptor-based walks, `O_NOFOLLOW`, ACL and
  ownership-ignoring-volume checks, and exclusive renames for the policy,
  machine KEK and replay state files.
- **Sessions:** the identity-keyed cache, fork handling, the staging and
  active swap, suspension and expiry.
- **Envelope delivery:** the signer is bound into the KDF input, so an
  envelope re-signed by another pinned signer fails; the check order and
  the replay floor are correct.
- **Installer and CI:** the root-run `postinstall` and `uninstall.sh`, no
  `pull_request_target`, actions pinned by full SHA.
