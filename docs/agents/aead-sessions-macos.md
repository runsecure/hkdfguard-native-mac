# Agent brief: implement encrypt and decrypt (ADR-0003) in hkdfguard-native-mac

You are implementing a new feature in this repository: Swift 6.2, macOS 14+, arm64,
built as a framework and as `libhkdfguard.dylib` from the same sources, with C exports
via `@_cdecl`.

The C ABI gains exactly two functions, `hkdfguard_encrypt` and `hkdfguard_decrypt`. Each
takes a service and a key file path; the library keeps one implicit session per (service,
path), holding that key file's DEK in protected memory. There are no handles and no other
new exports.

**Prerequisite:** the Linux reference implementation's header changes must already be in
`../hkdfguard-native-linux/include/hkdfguard.h`. This repo's cross-platform ABI test
reads that file and fails on any constant that exists here but not there. If the new
constants are not in the Linux header yet, stop and tell the user. Do not work around the
test.

## Read these first, in order

1. `docs/specs/aead-sessions-v1.md`: **the spec. It is normative.** It is a copy of
   `../hkdfguard-native-linux/docs/specs/aead-sessions-v1.md`. If the two differ, the
   Linux one is canonical: copy it over and tell the user. When this brief and the spec
   disagree, the spec wins. Stop and report the conflict.
2. `../hkdfguard-native-linux/docs/adr/0003-native-aead-sessions.md`: why this exists.
3. `docs/specs/aead-sessions-v1-vectors.json`: the known-answer vectors. **Never edit
   them to make a test pass.**
4. Existing code you will reuse or imitate:
   - `HkdfGuardNativeMacOS/HkdfGuardNativeMacOS.swift`:
     - the `@_cdecl` export pattern, with every pointer optional and `Int32` returned;
     - the validation order (NULL, then length or capacity, then service, then size probe,
       all before any keychain work);
     - `copyOut`;
     - `zeroingOutOnFailure`;
     - `secureZero` with `memset_s`, including the copy-on-write warning at lines ~810–814;
     - `withPolicySnapshot`;
     - `unwrap` / `openPayload`, which the session reveal must call;
     - `hkdfguard_open_file`'s implementation: sessions read key files through the same
       checks, with the same codes and audit records.
   - `HkdfGuardStatus.swift`: the `HKDFGuardStatus` enum, `sharedName`, `auditName`, and
     the first-line `///` label convention a test parses.
   - `HkdfGuardPolicy.swift`:
     - `parseMachinePolicy`'s known-key set and strict type checks;
     - the CFBoolean check;
     - `PolicyError`;
     - `currentSuitePolicy()` as the model for a `currentSessionPolicy()`.
   - `HkdfGuardAudit.swift`:
     - `AuditOp` and `AuditEvent`;
     - `auditEmit`, `auditQuote`;
     - severity mapping;
     - the `auditCapture` test hook.
   - `HkdfGuardHardening.swift`: what the library already does process-wide (core dumps
     off, `PT_DENY_ATTACH`).
   - `HkdfGuardNativeMacOSTests/HkdfGuardNativeMacOSTests.swift`:
     - Swift Testing style;
     - `theLibraryHasNoTrapsOnItsExportPaths`;
     - `HkdfGuardCrossPlatformABITests`, with `macOnlyFunctions`.
   - `fuzz/`: `build.sh`, `FuzzKEKStore` under `HKDFGUARD_FUZZING`, the target layout,
     and the README table.
   - README sections: C ABI, Audit trail, Status codes, Production mode / policy,
     Concurrency, Tests, Differences from the Linux tool.

## What to build

### 1. Header

- Add everything in spec §4.1 and §4.2 to `HkdfGuardNativeMacOS/hkdfguard.h`, with the
  **same values as the Linux header**, using `HKDFGUARD_NONNULL`/`HKDFGUARD_NULLABLE`
  where pointers may be NULL. Keep `int`, never `int32_t`, for status and lengths; a test
  enforces it. `HKDFGUARD_AEAD_VALUE_LEN` is a macro: the drift test must compare it (or
  its values for a few `n`) with Linux too.
- Do **not** add the new functions to `macOnlyFunctions`: they exist on Linux.
- Bump `MARKETING_VERSION` and `DYLIB_CURRENT_VERSION` to 0.9.3 on both library targets.

### 2. Status codes

Add seven `HKDFGuardStatus` cases (-112…-118), each with its `HKDFGUARD_ERR_*` label as
the first doc line, and extend `sharedName` and `auditName`.

### 3. New Swift files (suggested)

| File | Contents |
|---|---|
| `HkdfGuardSecurePages.swift` | The protected slab. |
| `HkdfGuardAead.swift` | The two exports, in the normative check order of spec §4.4. |
| `HkdfGuardAeadFormat.swift` | §3: the ChaCha20-Poly1305 key, seal and open, strict base64, the test-only nonce seam. |
| `HkdfGuardSessionCache.swift` | (service, path) → session, single-flight open, idle eviction, the state machine. |
| `HkdfGuardSessionRefresh.swift` | Timers and attempts. |

Add every file to **both** library targets in the Xcode project, to the fuzz build's
source list, and to the test target if it compiles sources directly.

Decisions the spec leaves to you, made here:

- **The protected reveal path (spec §7.4) is mandatory.** The unwrap in
  `openPayload` today derives the wrapping key as a CryptoKit `SymmetricKey` (from ECDH
  or ML-KEM plus HKDF) and returns the DEK in a `Data`. For sessions:
  - Factor the payload checks out of `openPayload`, so that a session reveal and
    `hkdfguard_unwrap_dek` share them and cannot drift, and add a test that feeds both the
    same good and bad payloads and gets identical results.
  - The wrapping key can't be placed in the slab, because CryptoKit owns that memory.
    Keep its lifetime to the one call and list it in the README's "Encrypt and decrypt:
    reveal path" table as an uncontrolled copy.
  - Copy the DEK from `AES.GCM.open`'s `Data` into the session's staging region at once,
    then `secureZero` that `Data`. Do this on the original binding only, given the
    copy-on-write note at `HkdfGuardNativeMacOS.swift` ~810–814.
  - Do the commitment check, `K_chacha` derivation and swap in staging, per spec §7.4 steps 4–6.
  - Implement the reveal-path probe and tests (spec §11.2–§11.3). On macOS the probe
    checks the DEK's buffers. The CryptoKit-owned key is the documented exception.
- **Protected slab (spec §7.2, macOS column):**
  - `mmap(nil, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0)`;
  - `mlock`;
  - `minherit(…, VM_INHERIT_NONE)`;
  - a `PROT_NONE` guard page each side;
  - wipe with `memset_s`, then `munlock`/`munmap`.

  Record locked, no-fork and guard pages (0x01, 0x04, 0x10) in event 1008's
  `memory_protection`. Do **not** record no-dump (0x02): core dumps are only off if the
  host called `hkdfguard_harden_process`, so say that in the docs.
  Confirm early, with a test, that `mlock` works in the framework's app-sandbox context
  and in the test host. If it doesn't, stop and report to the user rather than defaulting
  `SessionRequireLockedMemory` to false.
- **Crypto:** CryptoKit only.
  - `K_chacha`: `HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: dekBytes))`.
  - AES: keyed by the DEK itself. `AES.GCM.seal` / `AES.GCM.open`, with
    `AES.GCM.Nonce(data:)` and `AES.GCM.SealedBox(nonce:ciphertext:tag:)`.
  - ChaCha: `ChaChaPoly.seal` / `ChaChaPoly.open`, likewise.
  - Nonces come from `SecRandomCopyBytes`, as `randomBytes()` does.
  - Base64: the spec's rules are strict (§3.4). Foundation's `Data(base64Encoded:)` is not
    documented to refuse non-canonical trailing bits, so check it against every
    `invalid[]` vector expecting `CIPHERTEXT_MALFORMED`; if it accepts any of them, add a
    strict pre-check (alphabet, length, padding, trailing bits) before decoding. Encode
    with `base64EncodedString()` (no options: no line breaks).

  Build each `SymmetricKey` per call from the slot's bytes, and let it go at the end of
  the call. It cannot be zeroed (`HkdfGuardKEK.swift:145`), so document the gap in the
  README, per spec §7.1.

  Pass inputs as `UnsafeRawBufferPointer` views (they conform to `DataProtocol`) so that
  caller data is not copied into a `Data`. Where CryptoKit returns a `Data` of plaintext,
  copy it into `out` and `secureZero` it, minding the copy-on-write pitfall.

  On a tag failure CryptoKit throws `CryptoKitError.authenticationFailure`; map it to
  `CIPHERTEXT_AUTH_FAILED`, and any other error to `CRYPTO_ERROR`.
- **Key files.** The open and every refresh read the key file through the code behind
  `hkdfguard_open_file`, keep a copy of the payload and the file's `st_dev`/`st_ino`, and
  end the session when either changes (spec §5.4). The session cache key is the
  normalized service plus the path bytes exactly as passed.
- **Concurrency:**
  - `OSAllocatedUnfairLock` guards the cache (`[CacheKey: Session]`) and each session's
    state. Concurrent first calls for one key open it once (spec §5.2); the others wait on
    that open's result. Do not hold it across a cipher call: copy what you need (an index into the
    slab plus a read count) under the lock, then release it. A per-session reader count
    with a condition is acceptable, since unfair locks can't be read-shared; a
    `pthread_rwlock_t` in the slab's control block is also acceptable.
  - Everything must compile cleanly under Swift 6 strict concurrency: `Sendable`, and no
    `nonisolated(unsafe)` without a comment that justifies it.
- **Refresher (spec §5.9):**
  - one `DispatchSourceTimer` per session, on a private serial queue `com.hkdfguard.session`;
  - attempts run on `.global(qos: .utility)`;
  - check idle deadlines on the same timer;
  - cancel the timer when a session ends.
- **Clock:** `mach_continuous_time()` converted with `mach_timebase_info`, behind a test seam.
- **Fork:** pid check per spec §6.3. `VM_INHERIT_NONE` means the child has no slab pages,
  so the child must never touch them: check the pid before any slab access, drop the
  inherited cache without touching its keys, and let the child's first call open afresh.
- **Policy:** add the six plist keys of spec §9 to the known-key set, with strict type
  and range checks (`PolicyError` on any violation, including F = 0 without
  `SessionAllowFailOpen`, so the whole policy is invalid). Add a
  `SessionPolicy` to `MachinePolicy` and report it in the `hkdfguard_machine_policy` JSON.
- **Audit:** add `AuditOp` cases `encrypt`, `decrypt` and `sessionRefresh`
  (`session_refresh`), `AuditEvent` 1008–1012 and
  2009–2011, and records with spec §10's fields. Implement the 2011 rate limit per session.
- **No-trap rule:** no `!`, `try!`, `as!`, `fatalError`, `precondition` or
  `assertionFailure` anywhere in `HkdfGuardNativeMacOS/`. The scanning test will catch
  you. An impossible state returns `INTERNAL_ERROR`.

### 3b. CLI: `hkdfguard decrypt` (spec §15)

Do this after the exports work. It lives in
`hkdfguard-cli/Sources/hkdfguard/main.swift`:

- add `case "decrypt"` beside `provision`, `wrap`, `retire` and `status`, with a parser
  that uses `flagValue`, `setOnce` and `parseServiceName` like the others;
- call `hkdfguard_decrypt` through the C ABI, as the CLI already does for
  `hkdfguard_wrap_dek`, and declare it the same way. The CLI does not read the key file
  itself;
- `--algorithm` takes `aesgcm256` or `chachapoly` only;
- hold the value, the AAD and the plaintext in page-aligned `mlock`ed memory,
  with `memset_s` and `munlock` in a `defer`, following the `withSuppliedDek` pattern;
- check `isatty(STDOUT_FILENO)` for the terminal rule;
- the `hkdfguard.app` bundle target builds from the same sources, so check that it
  builds and runs `decrypt` too.

Tests go in `HkdfGuardCommandLineToolTests.swift`, driving the built CLI as the existing
tests do: the `cli` vectors, the usage errors, and a pty test via `openpty`. The
vectors' KEK comes from the test keychain group, or from the software KEK store in test
builds. If the unhosted CI run can't provision a KEK, run the CLI vector tests in the
hosted scheme and say so in the PR.

Docs: the README "CLI" section and its usage text.

### 3c. Caller identity and unloading (spec revision of 2026-12-14)

ADR-0003 decisions 9 and 10 were added after the first pass. Both are implemented:

- **Caller identity (spec §5.1, §5.4).** `SessionIdentity` and `SessionCacheKey`
  (`HkdfGuardSessionCache.swift`) hold `(geteuid(), getegid(), sorted getgroups())`, read
  on every call. The groups go beyond the spec's macOS row; `docs/adr/0001-encrypt-decrypt.md`
  says why. A refresh attempt (`HkdfGuardSessionRefresh.swift`) first compares the
  process's credentials with the session's; a mismatch is a failed attempt
  (`KEK_ACCESS_DENIED`, `last_result` `IDENTITY_CHANGED`) that reads nothing. Records
  written for a session carry `session_euid` and `session_egid` (`withAuditSessionIdentity`
  in `HkdfGuardAudit.swift`). `SessionTestSeams.identity` stands in for the process's
  credentials in tests, which can't change them.
- **Unloading (spec §5.10).** No pin: dyld does not unload a Swift image.
  `scripts/verify-unload.sh` confirms it of a built dylib, and CI runs it.
- The tests are in spec §11.2 under "Caller identity" and "Unloading".

### 4. Tests (Swift Testing)

Implement every item of spec §11 that applies to macOS, in a new
`HkdfGuardSessionTests.swift`:

- The KAT test's KEK (the ABI vectors need a key file holding the vector DEK): under `HKDFGUARD_FUZZING`/test builds use `FuzzKEKStore`'s software
  KEK, or wrap the vector DEK through the normal path in the hosted test scheme. The
  unhosted CI run must exercise the vectors without a Secure Enclave, so the
  format-level KAT (internal functions, nonce seam) must not need a KEK at all.
- The fork test: `fork()` in a Swift test process is fragile. Run it in a small helper
  executable, or `posix_spawn` the test binary in a mode that forks, and assert from the
  parent. If neither is workable in XCTest/Swift Testing, put it in
  `scripts/verify-machine-scope.sh`-style shell verification and say so in the PR.
- Concurrency stress under Thread Sanitizer: add a scheme or test plan configuration with
  TSan enabled, or run it in the fuzz `ApiThreads`-style target.
- Suites that touch the keychain or enclave stay `@Suite(.serialized)`, as the existing
  ones do.

### 5. Fuzzing

Add `Decrypt`, `EncryptRoundTrip` and `AeadThreads` targets under
`fuzz/Sources/Targets`, with seeds from the vectors, wired into `fuzz/build.sh`,
`fuzz/README.md` and `.github/workflows/fuzz.yml`'s matrix.

### 6. Docs

Spec §12:

- README: an "Encrypt and decrypt" section; the C ABI, Status codes, Audit trail, policy,
  Concurrency and "Differences from the Linux tool" sections (no isolated-memory mode: macOS
  has no memfd_secret or VBS-enclave equivalent, so event 1008 never reports isolated;
  no no-dump bit; CryptoKit key copies);
- the header doc comments;
- a short `docs/adr/0001-encrypt-decrypt.md` pointing to the Linux ADR-0003. Create
  `docs/adr/` if needed.

## Rules

- Never weaken an existing check, test or default to make something pass.
- CryptoKit and Security framework only. No CommonCrypto SPI, no hand-written crypto, no
  new packages.
- Match the existing style: file header block, `// MARK: -`, and `///` comments that
  explain *why* and cross-reference Linux and Windows.
- Do not change signing, entitlements or hardened-runtime settings. If something seems to
  need it, stop and ask the user.
- Work on a feature branch (`feature/aead-sessions`). Do not push unless the user asks.

## Definition of done

- [ ] Every item of spec §11 that applies to macOS is implemented and passing.
- [ ] CI's unhosted run passes: `xcodebuild test -scheme HkdfGuardNativeMacOSTests -destination 'platform=macOS,arch=arm64'` with `.github/ci/unsigned.xcconfig`.
- [ ] The hosted scheme passes on a machine with a Secure Enclave. Say whether you could
  run it.
- [ ] The cross-platform ABI test passes against the Linux header.
- [ ] The no-trap scan passes.
- [ ] Release builds of the framework, the dylib and `hkdfguard-cli` succeed, and
  `build-dist.sh` still passes its strip and sign assertions. Run unsigned if you have no
  identity, and say so.
- [ ] Fuzz smoke runs of the new targets are clean.
- [ ] Docs are updated.
- [ ] Benchmark numbers are in the PR.
- [ ] `hkdfguard decrypt` passes every spec §15.8 test, including the `cli` vectors.
- [ ] Spec ambiguities, and how you resolved them, are listed in the PR.
