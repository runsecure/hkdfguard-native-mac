# Security review, December 2026: findings and resolution order

**Date:** 2026-12-18 · **Branch:** `security/PostEphemeralReview` · **Reviewed at:** commit `1e5de1c` · **Specs aligned with:** `hkdfguard-native-linux` `05955ce` (step 2)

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
| 2 | Behaviour the specs already commit to (ports of the Linux remediation) | L1a to L1e | Mac, Debug test suite |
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

### Outcomes (2026-12-18, macOS 27.3, Xcode 27.3)

| ID | Outcome | Effect |
| --- | --- | --- |
| V1 | **Closed without running (2026-12-19), by the maintainer's decision.** The answer would only set M1's severity: M1's fix (root needs the deployment role to replace a file sealed to another KEK, refused before any KEK is used) applies whether or not root can hold a usable user-scoped KEK, and `scripts/verify-machine-scope.sh` passes with it. | M1: fixed regardless; severity left as reported |
| V2 | **Confirmed.** A plain `xcodebuild -scheme hkdfguard-app -configuration Release build`, signed `Apple Development` with the team provisioning profile, carries `com.apple.security.get-task-allow = true` and `keychain-access-groups = [<team>.com.hkdfguard.keys]`, the production group. | M2 stands at medium as described |
| V3 | **No change needed.** A probe signed `--options runtime` reads `CS_HARD` and `CS_KILL` set in its live `kSecCodeInfoStatus` (`0x22011311`), the same as one signed `runtime,kill,hard`; unsigned, `CS_HARD` is clear. The Hardened Runtime implies both. | L6: close with a comment saying so |
| V4 | **Confirmed.** `xcodebuild -configuration release` (and `RELEASE`) resolves to `Release`. `setup-hosted-test-kek.sh --configuration release` passes its check and builds `hkdfguard-app` with the production entitlements. | B1 is real |
| V5 | **Confirmed, by another variable.** `SWIFT_ACTIVE_COMPILATION_CONDITIONS` from the environment is ignored (Xcode defines it), but `OTHER_SWIFT_FLAGS` from the environment reaches the Release dylib build's settings, so `OTHER_SWIFT_FLAGS=-DDEBUG ./build-dist.sh` would compile the test seams in. A Release dylib built as `build-dist.sh` builds it, with `OTHER_SWIFT_FLAGS=-DDEBUG` in the environment, holds 13 `SessionTestSeams` symbols, among them `plantedKEK`. | B5 is real; also unset or allow-list `OTHER_SWIFT_FLAGS` |
| V6 | **Closed without running (2026-12-19), by the maintainer's decision.** The answer would only set B4's severity: `release.yml` now imports with `-x`, and signing runs in a job with `contents: read` and no publishing rights, whatever an import without `-x` would have allowed. | B4: fixed regardless; severity left as reported |
| V7 | **Holds.** A probe of the same pattern (an existential store returning `.found([UInt8](data))`, `case .found(var bytes)`, `defer { secureZero(&bytes) }`) zeroes the store's own buffer at `-Onone` and `-O`. | L7c: no change; a library unit test can pin it |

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
- **Status:** done. Under euid 0, a
  user-scoped `wrap --force` whose replaced file is sealed to a KEK other
  than the service's (or whose KEK can't be read) calls
  `requireAdminRole(.deployment, …)` before the DEK is read, with or without
  `--fingerprint`. `scripts/verify-machine-scope.sh` section 2 runs the
  review's command as a security admin who is not a deployer and expects
  the refusal and the machine key file byte-identical; it needs root, so it
  is still to be run. The role-refusal audit record is `requireAdminRole`'s
  own, unchanged. Run 2026-12-18 by the maintainer (`sudo
  scripts/verify-machine-scope.sh`): passes.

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
- **Status:** done. `HKDFGUARD_APP_ENTITLEMENTS`
  now defaults to `hkdfguard.tests.entitlements` in the app's Release
  configuration; `-showBuildSettings` confirms Release takes the test file
  by default and the production file when `build-dist.sh` passes it.
  `CODE_SIGN_INJECT_BASE_ENTITLEMENTS` is unchanged. V2 rerun and a
  `./build-dist.sh` export, 2026-12-18 by the maintainer: a plain Release
  app carries the test group, and the exported app the production group.

---

## Step 2: behaviour the spec already commits to

The 2026-12-18 amendments to the shared specifications (committed here in
`8a90cde`) describe behaviour the Mac code does not have yet. They come
from the Linux library's December 2026 remediation,
`hkdfguard-native-linux/docs/specs/security-review-2026-12-remediation.md`,
which says the Mac needs its F5, F6, F7 and F8 as behaviour changes. The
amended `aead-sessions-v1.md` binds every platform to its F1, F9 and N5
`rewrap` rules as well. These go before the other library fixes because
the specs are the contract the other platforms implement.

**Spec alignment, checked 2026-12-18** against `hkdfguard-native-linux`
at `05955ce`:

- `aead-sessions-v1.md` and both vector files are byte-identical to the
  Linux canonical copies.
- `dek-delivery-v1.md` is the Mac's own specification. Its §4, §6, §10
  and §11 differ from Linux's only in platform wording, plus the sealing
  text the Mac deliberately leaves out (unsigned envelopes, `mu`, and
  hedged signing in `seal-dek`). Its §5.3, which it says is "the Linux
  spec's format and rule", lacked the Linux amendment for F8. It has now
  been amended to match Linux, along with its §12 replay tests. With L1e
  done, its status line reads "Implemented in 0.9.4", as Linux's does.

| Item | Linux ID | Spec | Status |
| --- | --- | --- | --- |
| L1a | F6 | `aead-sessions-v1.md` §17.4 | Done: `finishAttempt` stores the limits whenever the attempt read the policy and ends a session past `maxAge`; test `aTightenedAgeLimitReachesAFailOpenSessionWhoseRefreshesFail` |
| L1b | F5 | `aead-sessions-v1.md` §8, §16.9 | Done: entries taken at first encryption, released at `endRemoved`, removed below 2^16 with no other holder; seam `budgetKeepThreshold`; tests `aCountBelowTheKeepThresholdIsResetByAReopenAndOneAtItIsNot`, `endedSessionsLeaveNoBudgetEntriesAndASharedOneStays` |
| L1c | F1, F9, N5 | `aead-sessions-v1.md` §17.6 | Done, with the Mac rule decided below: `--fingerprint`; the owner and group check before the KEK is used; the fingerprint comparison and the check after the re-wrap; mode `old & 0o640` with owner read; event 2005 naming the key file through the new Swift-only `hkdfguard.rewrap.not_replaced`. CLI tests for the fingerprint, each starting mode and a failed publish need a provisioned KEK, so they run only on a Mac with a Secure Enclave |
| L1d | F7 | `aead-sessions-v1.md` §17.7 | Done: `old_provider` before `provider`; README audit table notes it always equals `provider` on the Mac |
| L1e | F8 | `dek-delivery-v1.md` §5.3 | Done: `verdict` refuses anything older than the newest remembered; test `afterAFastClockEnvelopeAnOlderOneIsRefusedUntilTheClockPassesIt`; the delivery fuzz target checks the rule |

**L1c, decided 2026-12-18: the Mac always re-wraps under the same KEK.**
On the Mac a key file is always under the service's one KEK, and a re-wrap
keeps it, so §17.6 step 4 read literally would make `rewrap` never change a
file. Instead the Mac checks that the file is under that KEK, and
`--fingerprint` only names which KEK that must be. The README's "Differences
from the Linux tool" records it. The shared spec is unchanged here, since it
must stay identical to the Linux canonical copy; a platform note in §17.6
belongs in the Linux repository first.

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

### L1c. CLI `rewrap` does not follow the amended §17.6

- **Where:** `hkdfguard-cli/Sources/hkdfguard/main.swift:761-784`
  (`parseRewrap`), `3050-3094` (`runRewrap`), and the mode choice in
  `writeWrappedKeyFile` at about `2601`.
- **Already done:** event 1016 is written only after the file is replaced,
  through `hkdfguard.rewrap.replaced` (§17.6 step 7, first half).
- **Missing, by step:**
  - **Step 2.** There is no owner and group check before the provider
    call. A non-root owner outside the file's group fails only at the
    `fchown`, after an unwrap and a wrap.
  - **Step 4.** `parseRewrap` refuses `--fingerprint`. Nothing compares the
    payload's fingerprint with the current KEK's, so a re-wrap that changes
    nothing exits 0. That is the Linux F1 case: a KEK that was never
    created looks like a successful rotation.
  - **Step 5.** The new payload's fingerprint is not checked against the
    one read before the re-wrap.
  - **Step 6, mode.** The group-read bit picks `0640` or `0600`, so a
    `0400` file comes back `0600` and a `0440` file comes back `0640` (Linux
    N5). The rule is now `old & 0o640`, with owner read always set.
  - **Step 7, failure.** A failure after the re-wrap throws without
    writing event 2005 naming the key file.
- **Fix:** accept `--fingerprint|-fp` (at most once, 64 hex, exit 2
  otherwise). Then, in this order: the owner and group pre-check, the
  `hkdfguard_open_file` read, the fingerprint comparison with the no-op
  rule (exit 0 only when `--fingerprint` matches; otherwise exit 1 naming
  `provision` and `--fingerprint`), the re-wrap, the post-re-wrap
  fingerprint check, publishing with the new mode rule, and 1016 or 2005.
  The CLI needs a Swift-only entry point to write 2005, like
  `hkdfguard.rewrap.replaced`.
- **Verify:** the §17.8 CLI tests. Same KEK without `--fingerprint`: exit
  1, file bytes and inode unchanged, no 1016. Same KEK with a matching
  `--fingerprint`: exit 0, "unchanged". Another KEK named: exit 1 with no
  Secure Enclave call. One case per starting mode: 0400, 0440, 0600, 0640
  and 0644, and 0660 refused as `FILE_UNTRUSTED`. A forced publish failure
  writes 2005 and no 1016.

### L1d. Event 1016 has no `old_provider` field (§17.7)

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardAudit.swift:541-548`
  (`auditDekRewrapped`).
- **Problem:** §17.7 now lists `old_provider` before `provider`, at
  warning severity when they differ. The Mac record has `provider` only.
- **Fix:** add `old_provider=`. On the Mac a re-wrap never changes
  provider: the CLI refuses machine-scoped services, and there is no
  `allow_unwrap_from_lower_provider` setting. So the field equals
  `provider`, the record stays at info, and Linux's once-per-process
  lower-provider warning does not apply. Note this as a platform
  difference in the README's audit table, so the field set matches across
  platforms.
- **Verify:** an audit-capture test asserts the field order and info
  severity for both `hkdfguard_rewrap_dek` and the CLI's 1016.

### L1e. Delivery accepts an envelope older than the newest accepted (`dek-delivery-v1.md` §5.3)

- **Where:** `HkdfGuardNativeMacOS/HkdfGuardDeliveryFormat.swift:312-323`
  (`ReplayState.verdict`).
- **Problem:** the floor rises only to `min(created_at, now)`. After an
  envelope B dated up to S ahead of the Mac's clock is accepted, an older
  envelope A that was never delivered, dated between the floor and B's
  `created_at`, is still accepted and replaces B's DEK.
- **Fix:** in `verdict`, after the floor check, refuse as
  `ENVELOPE_REPLAYED` an envelope whose `createdAt` is earlier than the
  largest `createdAt` in `entries`; equal times pass. The message names
  the time deliveries resume (that largest `createdAt`). The state file
  format does not change. Update the comment on `recording`, which still
  gives the old reason.
- **Verify:** unit tests on `verdict`. A after B as above is refused. An
  envelope dated after B is accepted. A correctly dated envelope is refused
  until `now` passes B's time and accepted after. The existing test at
  `HkdfGuardNativeMacOSTests/HkdfGuardDeliveryTests.swift:484-493` asserts
  the behaviour this change reverses: it expects an envelope dated 131 to
  be `.fresh` right after one dated 400 was accepted. Change it to expect
  `.replayed` until `now` passes 400, and keep its floor and "still
  remembered" checks.

---

## Step 3: library fixes

Verified 2026-12-18 by the maintainer on Apple silicon: the full suite in
legacy and hosted mode and `scripts/verify-machine-scope.sh` all pass with
L2 to L7 applied.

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
- **Status:** done, the preferred fix.
  `openKeyFileFolder` opens the folder part one component at a time with
  `O_NOFOLLOW`. A link is followed only if it is owned by this user or
  root, sits on a volume that keeps ownership, has no ACL letting anyone
  else change it, and the folder holding it passes
  `keyFileFoldersAreTrusted` (sticky excused, as for any folder above the
  key's own). Otherwise `-39`. Absolute targets restart at `/`; at most
  `MAXSYMLINKS` links (ELOOP). Tests:
  `refusesAPathThroughASymlinkInAFolderOthersCanWrite` (0775 holding
  folder: `-39`; 1777: accepted; an `everyone allow delete` ACL on the
  link: `-39`) and `followsLinksInTrustedFoldersAsTheKernelWould`. README
  and `hkdfguard.h` updated.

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
- **Status:** done. The core returns the copy
  it opened, and event 1003 is written from it. The test-only
  `UnwrapTestSeam.afterOpen` runs between the open and the audit;
  `theUnwrapRecordNamesThePayloadOpenedNotTheBufferAfterwards` overwrites
  the caller's buffer there and finds the original's `payload_sha256` and
  `kek_fingerprint` in the record.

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
- **Status:** done. Both lookups go through
  `searchForDuplicateKeychainItems`: success with at most one item, or
  `errSecItemNotFound`, lets the read go ahead; more than one is refused as
  before; the four access statuses are `.accessDenied`; any other status,
  or success with no list, is `.failed`. `loadKEKDataRepresentation` takes
  `copyMatching`. Test:
  `aSearchForASecondItemThatCannotBeAnsweredRefusesTheLookup`, which also
  checks that no read follows a refused search.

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
- **Status:** documented in the README's
  "Encryption budget" paragraph and at `hkdfguard_encrypt` in
  `hkdfguard.h`. Whether production mode should require or default
  `PayloadEncryptMaxAgeSeconds` is still open, as a cross-platform
  decision.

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
- **Status:** closed with a comment. V3
  showed the Hardened Runtime implies `CS_HARD` and `CS_KILL`, so the
  `CS_RUNTIME` check covers them.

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
- **Status:** L7a and L7b done. L7c needs no
  change: V7 holds.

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

**Status:** verified 2026-12-18 by the
maintainer on Apple silicon: the full test suite passes. The first run
failed two tests, both fixed in the tests:
`theReleaseDylibExportsNoDeliverySeamAndNoNewCFunction` was missing
`hkdfguard.rewrap.not_replaced` (added in step 2, L1c), and
`cliDeliveryKeyRefusesAnOutputPathItCannotExamine` expected the unresolved
`/var` spelling of the temporary folder.

- **C1:** fixed with the policy allow-list, by the maintainer's choice,
  and then brought in line with Linux's `key_files.roots` (Linux #74):
  `KeyFileRoots`, 1 to 64 absolute folders (no `.`/`..`, not `/`, none
  twice), validated strictly by the library. The library itself reads a
  key file only from a folder that is a root or beneath one, every link
  followed, compared by identity (`hkdfguard_open_file` and the sessions'
  opens and refreshes); anywhere else is the new shared code
  `HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS` (-40), decided before the file is
  opened and recorded as event 2003. Without the setting:
  `/Library/Application Support/HkdfGuard/keys` (the installer package
  creates it, root:wheel 0755), and in development mode also the effective
  user's `~/.hkdfguard`; listing roots replaces the default, as on Linux.
  `wrap` and `rewrap` write only there too, whoever runs them, so the root
  case the finding names is covered. `hkdfguard_machine_policy` reports the
  roots in effect. Tests: `onlyAFileBeneathAKeyFileRootIsRead`,
  `theDefaultRootsDependOnTheMode`, `aFileOutsideTheRootsIsAudited`,
  `keyFileErrorsAreOpenFilesCodes` (sessions), `keyFileRootsAreValidatedAndReported`,
  `cliKeyFilesAreOnlyWrittenAndReadInAKeyFileRoot`; root cases in
  `scripts/verify-machine-scope.sh` section 2. The CLI tests keep their
  key files in `~/.hkdfguard/cli-tests-<uuid>`.
- **C2:** a failure after the rename (durability, the old contents'
  overwrite) is now `PublishedWithWarning`. `wrap` commits the delivery and
  then reports it; `rewrap` writes 1016, not 2005. No automated test: the
  failure can't be forced from outside the process.
- **C3:** `--dek-file` on a volume that ignores ownership is refused. Test
  `cliDekFileRefusesAVolumeThatIgnoresOwnership`.
- **C4:** `--public-key-out` goes through `openRealFolder`, `openat` and
  `unlinkIfStillSame`. Test `cliDeliveryKeyRefusesAnOutputPathThroughALink`;
  two existing tests take the new messages.
- **C5:** `runSystemJobSide` requires the system context (the library's
  audit-session test, repeated in the CLI). Root case in the script.
- **C6:** `rootOwnedSelf` also checks every dyld image outside the shared
  cache; the comments now say the check runs after the images loaded. Root
  case in the script, inserting a user-owned library.
- **C7:** SIGPIPE ignored for the whole process; SIGINT and SIGTERM are
  held during a system job, which the waits notice, and delivered once the
  job is booted out and its folder removed. `launchctl` is spawned with an
  empty mask. No automated test: the timing can't be made reliable.
- **Informational:** `openRealFolder` now also refuses a root-owned link
  whose folder has an allow ACL. The other item (path details in root-run
  error messages) is not changed.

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

**Status:**

- **B1:** `setup-hosted-test-kek.sh --configuration` accepts only `Debug`
  and `DebugHosted`; anything else exits 2 (checked: `release`,
  `Release`, `Profile`).
- **B5:** `build-dist.sh` runs itself again under `env -i` with an
  allow-list until the environment holds nothing else; checked with
  `OTHER_SWIFT_FLAGS`, `XCODE_XCCONFIG_FILE` and `https_proxy` set, which are
  dropped. The dylib build and the app archive pass `HKDFGUARD_RELEASE_BUILD`;
  `HkdfGuardSessionTestSeams.swift` has an `#error` for it with `DEBUG`,
  `HKDFGUARD_FUZZING` or `HKDFGUARD_BENCH` (checked: a Release dylib built
  with `-DDEBUG` and the marker fails at the `#error`). The script also
  fails if a seam symbol is in the unstripped dylib.
- **B6:** `HkdfGuardNativeMacOS/libhkdfguard.exports` lists the 51 exports;
  `build-dist.sh` compares `nm -gUj` with it exactly and checks every
  function `hkdfguard.h` declares is exported.
  `theReleaseDylibExportsNoDeliverySeamAndNoNewCFunction` compares against
  the same list.
- **Informational:** `build-pkg.sh` refuses to choose between two installer
  identities; the framework's entitlements file no longer has
  `com.apple.security.app-sandbox`; `postinstall` checks `/`, `/usr`,
  `/usr/local` and `bin`.
- Still to run, by the maintainer: `./build-dist.sh` and `./build-pkg.sh`
  end to end (they sign, and the sandbox here cannot).

---

## Step 6: CI and release workflow

These need repository admin rights, not a Mac.

| ID | Where | Problem | Fix |
| --- | --- | --- | --- |
| B3 | `.github/workflows/release.yml:26`, `173-197` | A manual dry run uploads a fully signed, notarized package of unreleased `main` under the current version number | Upload the verification output only, or stop the dry run before notarization |
| B4 | `.github/workflows/release.yml:57-58`, `111-117` | The `.p12` is imported without `-x`, so the keys are extractable while the keychain is unlocked (V6), and the same job holds `contents: write` | Add `-x`. Split into a build-and-sign job with `contents: read` and a publish job with `contents: write` and no signing secrets |
| B7 | `.github/workflows/release.yml:85-88`, `199-222` | Release integrity rests on the Developer ID signature alone: no provenance attestation, no tag-signature check, and the checksum in the release notes is editable with the same permission as the asset | Add a pinned `actions/attest-build-provenance`, enable immutable releases, verify the tag signature |
| B8 | `.github/workflows/fuzz.yml:41-43`, `84` | The nightly run executes `develop` with `security-events: write`, and a finding's only copy is the code-scanning alert | Move the SARIF upload to a job that alone holds the permission; keep a second copy of the reproducer, encrypted to a maintainer key |

**Status:**

- **B3:** a manual run's package stays on the runner; only
  `DRY-RUN-report-<sha>` is uploaded (`pkgutil --check-signature`, `spctl`,
  `stapler validate`, the checksum and the payload list). The dry run still
  notarizes, since that is part of what it checks.
- **B4:** `security import -x`. `release.yml` is now `build` (the `release`
  environment and its secrets, `contents: read`) and `publish` (no
  environment and no secrets, on `ubuntu-latest`, `contents: write`). The
  package goes between them as an artifact and is checked against the
  SHA-256 `build` reports as a job output.
- **B7:** `publish` runs `actions/attest` (pinned to `1e69f48`, v4.2.2;
  `attest-build-provenance` v4 is now a wrapper around it) on the package.
  `build` refuses a tag that is not annotated and signed by a key in
  `.github/release-signers`, read from `origin/main`. That file holds the
  maintainer's SSH key; the maintainer chose to require signed tags from
  v0.9.4, the release this work ships in, on (v0.9.0-v0.9.2 are unsigned). Immutable releases are a
  repository setting, to be turned on by an admin (README, "Setting up
  `release.yml`").
- **B8:** the fuzz jobs hold `contents: read` only. A finding (SARIF and raw
  inputs) is encrypted with S/MIME to `.github/fuzz-findings/ci.pem` and
  `maintainer.pem`, read from the workflow's own commit, and kept 90 days as
  an artifact. A `report` job (the `fuzz-report` environment, holding
  `FUZZ_FINDINGS_CI_KEY`; `security-events: write`; no checkout) decrypts
  each one, checks its category, ref and commit, and uploads it through the
  code-scanning API. Until the two certificates are committed, every fuzz
  job fails before fuzzing (fuzz/README.md, "Where a finding goes").
- Not run: none of the workflows can run from here. The first tag release
  and the first fuzz night after this change are their tests.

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
