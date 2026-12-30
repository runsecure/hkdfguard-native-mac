# hkdfguard-native-macos

Core key and key-material protection for macOS. Sibling of
`hkdfguard-native-linux` and the Windows native library: the three share
the C ABI, the status codes, the service-name rules, and the CLI contract,
so one consumer and one pipeline work on every platform. They do **not**
share payload bytes, and nothing requires them to: a KEK is bound to the
Secure Enclave of the machine that created it and never leaves it, so a
wrapped key file is only ever read on the machine that wrote it. The macOS
payload construction is the same as theirs, described below.

`HkdfGuardNativeMacOS` wraps and unwraps 32-byte Data Encryption
Keys (DEKs) under a per-service Key Encryption Key (KEK) that lives in the
device's Secure Enclave, exposed as a plain C ABI so it can be called from
Swift, Objective-C, C/C++, or any language that can load a Mach-O dylib
(Python `ctypes`, Go `cgo`, .NET P/Invoke, Java JNA, …). A companion
command-line tool, `hkdfguard`, provisions KEKs and wraps DEKs
for pipelines.

## What it does

Each calling application identifies itself with a **service name** (see
below). A service's KEK is generated inside the Secure Enclave: an
ML-KEM-1024 key paired with a P-256 key-agreement key by default, or a
P-256 key-agreement key alone where the policy opts in to one (see
[KEK suites](#kek-suites)). Its private half never leaves the enclave and can only be *used*, never extracted. What the
library persists, in the keychain or a machine KEK file, is the enclave's
opaque, device-bound reference to that key.

Provisioning is explicit. `hkdfguard_create_kek` is the only function that
creates a KEK; every wrap/unwrap function requires one to already exist and
fails with `kekNotFound` (-17) otherwise. Nothing is ever created "on first
use".

Every payload is sealed the same way: **a secret only the Secure Enclave
can compute, HKDF-SHA512, AES-256-GCM**, with CryptoKit doing every
primitive. The KEK's suite decides where the secret comes from:

1. A fresh random 32-byte **salt** and 12-byte **nonce** are drawn.
2. The **Secure Enclave** computes the secret:
   - **ML-KEM-1024** (suite `0x02`), a hybrid of two enclave keys. With
     the KEK's ML-KEM key it decapsulates the ciphertext stored with the
     KEK, which was encapsulated to it once, at provisioning, and gets back
     the 32-byte secret `K`. With the KEK's P-256 key it computes
     `Z = ECDH(KEK_priv, H)` as the P-256 suite below does, with `CS02` in
     the DST in place of `CS01`.
   - **P-256** (suite `0x01`), the Linux and Windows libraries'
     construction: the salt is hashed to a P-256 point `H` with RFC 9380
     hash-to-curve, suite `P256_XMD:SHA-256_SSWU_RO_`, under the DST
     `"HkdfGuard-payload-ECDH-point-V01-CS01-with-P256_XMD:SHA-256_SSWU_RO_"`
     (the Linux library's hash, byte for byte), and the enclave computes
     `Z = ECDH(KEK_priv, H)`.
3. **HKDF-SHA512** turns the secret into the 32-byte AES key, with the salt
   as HKDF's salt and an `info` of `"hkdfguard-wrap-v1:"` ‖ the service
   name's length (u16, little-endian) ‖ the service name ‖ the payload
   header. The header holds the suite byte, so the two suites never derive
   the same key. Suite `0x02` runs it twice: first over `Z`, to 64 bytes,
   then over `K` with those 64 bytes as the salt (same `info`). HKDF's
   first step is HMAC keyed by the salt, so the AES key is secret as long
   as either `Z` or `K` is, the way TLS 1.3 chains its secrets.
4. **AES-256-GCM** seals the DEK under the nonce, with the payload header
   as additional authenticated data.

Unwrapping reverses this: the payload names the suite, the Secure Enclave
computes the same secret. Every wrap draws a new salt and nonce, so two
wraps of the same DEK never produce the same bytes, and a payload wrapped
for one service can never be opened under another.

### KEK suites

| | ML-KEM-1024 (`0x02`) | P-256 (`0x01`) |
|---|---|---|
| Provisioned | by default, on macOS 26 and later | only with `KekSuite` `P-256` in the [policy](#the-policy) |
| The secret | `K`, one per KEK, and `Z`, one per payload; the key needs both | `Z`: one per payload |
| A quantum computer that sees the public keys | recovers the P-256 private key, but learns nothing that gives `K` | recovers the private key, and with it every payload |
| Fingerprint | SHA-256 of the 1568-byte ML-KEM public key ‖ the 1568-byte stored ciphertext ‖ the P-256 public key (`0x04 ‖ x ‖ y`) | SHA-256 of `0x04 ‖ x ‖ y` |
| Same construction on Linux and Windows | not yet | yes |

Both keep the payload at 133 bytes, and with both only this Mac can create
a payload, not merely open one. A KEK has exactly one suite, fixed when it
is provisioned: changing a service's suite means retiring its KEK and
provisioning a new one (see [Moving to post-quantum KEKs](#moving-to-post-quantum-keks)).

### Why only this Mac can create a payload

For **P-256**, nobody knows the private key of a point that came out of a
hash, so `Z` can only be computed with the KEK's private key, which never
leaves the Secure Enclave. Creating a payload therefore needs the enclave
as much as opening one does. Knowing the KEK's **public** key is not enough.

That is the difference from ordinary public-key encryption (ECIES, HPKE base
mode), where the sender picks an ephemeral key `e` and computes `e · KEK_pub`.
Anyone holding the public key can do that, and could therefore write a key
file carrying a DEK of their choosing that `unwrap` accepts. The public key
isn't secret, and once it has been seen it can't be made secret again, so
with that design the key file's permissions would be the only thing standing
in the way.

For **ML-KEM-1024**, `K` came out of one encapsulation, made at
provisioning and then dropped; from then on only decapsulating the stored
ciphertext gives it back, and that takes the enclave. The public key lets
anyone encapsulate a secret of their own, not recover `K`, so it can't be
used to forge a payload either. Neither the public key nor the stored
ciphertext needs to stay secret. The suite's P-256 half is the paragraph
above again: every payload also needs a `Z` only the enclave can compute.

The stored ciphertext is part of the KEK: the same enclave keys with another
ciphertext give another `K`, and ML-KEM decapsulation never fails on a
wrong one. So the fingerprint covers both public keys and the ciphertext. A
ciphertext swapped or damaged in storage makes the KEK a different KEK:
a payload wrapped under the original is refused by it with `-16`
(`KEK_FINGERPRINT_MISMATCH`). The KEK's own store records the fingerprint
beside the ciphertext, in the keychain item and in the machine KEK file
alike, so damage there is caught at the source: the KEK is `-19`
(`KEK_INVALID`), never loaded as a different one. That record guards
against damage, not against someone able to rewrite the store, who can
record a fingerprint to match; the fingerprint in each payload, and the one
you recorded at provisioning, are what catch a substituted KEK. The
fingerprint is in the payload header, so the ciphertext is bound into every
payload's key and tag as well.

### What each suite gives up

**P-256** gives each payload its own point, so `Z` is unique to the
payload: if one `Z` is ever captured (from memory, say), it opens that one
payload, not the service's history, and still lets nobody create a new one.
What it can't survive is a quantum computer that has seen the KEK's public
key: Shor's algorithm turns the public key into the private key, and that
opens every payload ever wrapped under the KEK, offline, without this Mac.
No payload or fingerprint carries the public key, but a P-256 machine KEK
file does, in the clear, and so does every copy of that file a backup or
snapshot keeps.

**ML-KEM-1024** has one `K` per KEK, not one per payload: that is what
keeps the payload at 133 bytes. `K` passes through the process on every
wrap and unwrap. On its own, captured once, it would open every payload
under the KEK and let its holder create new ones, offline, until the KEK
was retired. The suite's P-256 half is there so that it doesn't: each
payload's key also needs that payload's `Z`, which takes this Mac's Secure
Enclave every time. So a captured `K` is worth nothing without the enclave,
and a captured `Z` opens one payload, as with P-256.

What the hybrid gives up is that against a quantum computer the P-256 half
adds nothing, so there `K` is all that stands: an attacker who has both
captured `K` from this Mac's memory and can break P-256 opens every payload
under the KEK. Either alone opens none. The alternative that removes the
shared `K` altogether, a fresh encapsulation per payload with an ML-DSA
signature to keep payloads unforgeable, makes every payload about 4.5 KB.
A suite `0x02` KEK also costs two enclave operations per wrap and unwrap
where P-256 costs one.

## Wrapped payload format

Always exactly **133 bytes**:

```
[ 32-byte KEK fingerprint — see the Fingerprint row under "KEK suites"      ]
[  1-byte suite id — 0x01 (P-256) or 0x02 (ML-KEM-1024), the KEK's suite    ]
[ 32-byte random salt                                                       ]
[ 12-byte random AES-GCM nonce                                              ]
[  8-byte dek_created_at — seconds since 1970 (UTC), little-endian          ]
[ 32-byte AES-256-GCM ciphertext || 16-byte tag                             ]
```

`dek_created_at` is when the DEK was first wrapped, by this Mac's wall
clock (see [DEK age and re-wrapping](#dek-age-and-re-wrapping)). Payloads
made before 0.9.4 were 125 bytes, without it; they are refused as
`payloadMalformed` (-10), or `fileTooShort` (-35) as a key file, and must
be wrapped again (see [Troubleshooting a 0.9.4 upgrade](#troubleshooting-a-094-upgrade)).

The **header** is every byte before the ciphertext. It is bound twice, as on
Linux: into the derived key (HKDF `info`, with the service name) and into
the tag (AES-GCM additional data). No header byte can be changed without the
open failing.

The fingerprint identifies *which* KEK a payload was wrapped under. For a
P-256 KEK it hashes the uncompressed public key (`0x04 || x || y`), as Linux
does; Windows hashes the raw `x || y`, without the `0x04` prefix, so the same
key would fingerprint differently there. That is harmless, since a payload
is only ever opened on the machine that wrapped it, but a fingerprint is
only meaningful on the platform that produced it. For an ML-KEM-1024 KEK it
hashes the raw 1568-byte ML-KEM public key, the stored ciphertext and the
P-256 public key. On unwrap it is compared to the current
KEK's **before** any key agreement, decapsulation or decryption is
attempted, so "wrong or rotated KEK" is reported as `fingerprintMismatch`
(-16) rather than as a generic decryption failure. That includes a payload
of the other suite: no KEK of one suite has the other's fingerprint.
Pipelines and consumers pin a KEK by comparing these 32 bytes with the
fingerprint recorded at provisioning.

The **suite id** names the construction above: `0x01` or `0x02`, the suite
of the KEK that wrapped it. Any other value is `unsupportedCiphersuite`
(-12) from unwrap, reported before the keychain is consulted (`fileMalformed`,
-38, from `hkdfguard_open_file`, as on Linux and Windows), so a future
construction is a parse-time dispatch rather than a new file format. The
right fingerprint with the other suite's byte can only be an alteration, and
is `decryptionFailed` (-11). With the policy's `RequirePostQuantum`, a `0x01`
payload is `unsupportedCiphersuite` (-12) too, before the keychain is
consulted.

Unwrap failures are kept apart: the Secure Enclave refusing the key
agreement or the decapsulation (locked, unavailable) is `encryptionFailed`
(-5, CRYPTO_ERROR), a fact about this machine; only a tag that doesn't
verify is `decryptionFailed` (-11, PAYLOAD_AUTH_FAILED): the payload was
altered, or sealed for a different service.

### The trust boundary

- A key file can be **read** by anyone, safely: it is ciphertext under a
  key that never leaves this Mac's Secure Enclave.
- A key file can be **created** only by code that can use the KEK — the
  service's account, through the Secure Enclave. Someone who can merely
  write files (a configuration push, a backup restore, a process that once
  saw the public key) cannot forge one.
- A key file can be **swapped** for another genuine one only by someone who
  can write it as its owner (or root). `hkdfguard_open_file` refuses files
  owned by anyone else, writable by anyone else, reached through a
  symbolic link someone else could change, or in a folder someone else
  can write (`-39`); the AEAD rejects any alteration of a
  genuine file; `wrap --fingerprint` and the fingerprint check at unwrap
  reject a payload for the wrong KEK.
- Whoever **is** the owning user — or has code running as them — can wrap a
  DEK of their choosing, or put back an older genuine file. That is the
  user account's boundary, the same one the login keychain already draws,
  and it is where the protection stops.

### Payload formats are per-platform

The macOS, Linux, and Windows libraries share one C ABI: the function names
and signatures, the status codes, the `HKDFGUARD_*` flags, and what every
call does. They also share the P-256 construction above; the ML-KEM-1024
suite is this library's alone for now. The payload **layout**
is not shared: Linux adds a version byte, a provider tag and a key id
(140–284 bytes), and this library's is the fixed 133 bytes above. That's why
`HKDFGUARD_WRAPPED_MAX_LEN` has the same name everywhere but a per-platform
value (133 here). A payload is only opened on the Mac whose Secure Enclave
KEK wrapped it, so the layouts never need to interoperate:

- Treat a payload as opaque bytes. Size buffers with
  `HKDFGUARD_WRAPPED_MAX_LEN` or a size probe, and never parse one.
- Moving a service to another platform means re-wrapping its DEKs there,
  under that host's KEK. A payload never moves between platforms.

## Service names

1–128 bytes, each an ASCII letter, digit, or `.`, not starting with `.` and
with no two consecutive dots (`..`) — typically reverse-DNS.
Matched **case-insensitively**: every entry point validates the name as
ASCII first and then lowercases it, and that lowercased form is what is
stored, looked up, and bound into the AES-GCM AAD and HKDF info. Validation
comes first on purpose: Unicode case-folding can map non-ASCII input onto
ASCII (KELVIN SIGN → `k`), so lowercasing first would let such names
through. Anything else (empty, over-length, any non-ASCII byte, `-`, `_`,
a leading `.`, `..`, …) is `invalidServiceIdentifier` (-8). The rule is enforced on bytes,
identically in the library, the CLI, and the Linux and Windows tools.

## C ABI

Declared in
[`hkdfguard.h`](HkdfGuardNativeMacOS/hkdfguard.h)
(plain C; `extern "C"`-guarded; nullability-annotated). All pointers are
required — a NULL is reported, never dereferenced — except `out` in a size
probe (`out = NULL`, `*out_len = 0`), as on Linux. `hkdfguard_keychain_mode`,
`hkdfguard_kek_fingerprint`, `hkdfguard_kek_suite` and `hkdfguard_machine_policy`
(the KEK policy in effect, as JSON; the CLI uses it to enforce the admin
roles and to show the suite settings) are macOS-only; everything else, `hkdfguard_encrypt`,
`hkdfguard_decrypt` and the wrapped-key functions included, is the C ABI shared with Linux and Windows.
`aad` and `plaintext` may be NULL when their length is 0.

```c
int hkdfguard_keychain_mode(int* out_mode);          // macOS-only: 0 legacy, 1 data-protection
int hkdfguard_kek_exists(const char* service, int* out_exists);
int hkdfguard_kek_fingerprint(const char* service, uint8_t* out, int* out_len); // macOS-only: 32 bytes, public
int hkdfguard_kek_suite(const char* service, int* out_suite); // macOS-only: HKDFGUARD_KEK_SUITE_P256 (1) or _MLKEM1024 (2)
int hkdfguard_create_kek(const char* service);        // the only function that creates a KEK
int hkdfguard_wrap_dek(const char* service, const uint8_t* dek, int dek_len,
                       uint8_t* out, int* out_len);
int hkdfguard_unwrap_dek(const char* service, const uint8_t* wrapped, int wrapped_len,
                         uint8_t* out, int* out_len);
int hkdfguard_generate_and_wrap_dek(const char* service, uint8_t* out, int* out_len);
int hkdfguard_open_file(const char* path, uint8_t* out, int* out_len); // reads a 133-byte payload file
int hkdfguard_wrap_secret(const char* service, const char* secret_name,
                          const uint8_t* secret, int secret_len,
                          uint8_t* out, int* out_len);    // see "Wrapping a secret"
int hkdfguard_unwrap_secret(const char* service, const char* secret_name,
                            const uint8_t* wrapped, int wrapped_len,
                            uint8_t* out, int* out_len);
int hkdfguard_open_secret_file(const char* path, uint8_t* out, int* out_len); // reads a 359-byte wrapped secret
int hkdfguard_harden_process(void);                           // opt-in; see below
int hkdfguard_harden_process_with_flags(unsigned int flags);
int hkdfguard_machine_policy(uint8_t* out, int* out_len); // macOS-only: the policy in effect, as JSON
int hkdfguard_encrypt(const char* service, const char* key_file_path, int algorithm,
                      const uint8_t* aad, int aad_len, const uint8_t* plaintext, int plaintext_len,
                      char* out, int* out_len);      // see "Encrypt and decrypt"
int hkdfguard_decrypt(const char* service, const char* key_file_path, int algorithm,
                      const uint8_t* aad, int aad_len, const char* value, int value_len,
                      uint8_t* out, int* out_len);
int hkdfguard_encrypt_wrapped(const char* service, const uint8_t* payload, int payload_len,
                              int algorithm, const uint8_t* aad, int aad_len,
                              const uint8_t* plaintext, int plaintext_len,
                              char* out, int* out_len);   // see "Encrypting with a wrapped key"
int hkdfguard_decrypt_wrapped(const char* service, const uint8_t* payload, int payload_len,
                              int algorithm, const uint8_t* aad, int aad_len,
                              const char* value, int value_len, uint8_t* out, int* out_len);
int hkdfguard_wrapped_key_release(const char* service, const uint8_t* payload, int payload_len);
int hkdfguard_rewrap_dek(const char* service, const uint8_t* payload, int payload_len,
                         uint8_t* out, int* out_len);   // see "DEK age and re-wrapping"
```

`*out_len` is the buffer capacity on entry and, on return, either the bytes
written or — on `outputBufferTooSmall` — the required size (133 for wrap,
32 for unwrap; 359 and 256 for a secret). Both wrap and unwrap check the capacity, and unwrap checks
`wrapped_len == 133`, **before** touching the keychain or the enclave, so a
sizing call costs nothing and a DEK is never decrypted for a caller who
cannot receive it. If `hkdfguard_unwrap_dek` or `hkdfguard_open_file` fails
for any reason, every byte of the `out` capacity declared on entry is zeroed,
so no partial or stale key material is left behind (as on Linux).

### Hardening the host process (opt-in)

Keys and DEKs pass through your process's memory. `hkdfguard_harden_process`
makes that memory harder to recover, as on Linux. It is process-wide and
can't be undone (debuggers and crash reporters stop working for your
process), so it is opt-in: call it once, early in startup.

1. **Core dumps off:** `RLIMIT_CORE` set to 0, hard limit included.
2. **Debugger attachment denied:** `ptrace(PT_DENY_ATTACH)`. If a debugger
   is *already* attached -- running under Xcode's debugger, say -- it
   returns `HKDFGUARD_ERR_PROCESS_HARDENING_FAILED` (-20) instead, because
   the kernel would otherwise terminate the process.
3. **Code signature checked.** On macOS, what really stops another process
   of the same user from reading yours (through its task port) is the
   *host executable's* signature: the Hardened Runtime (`codesign --options
   runtime`) without `com.apple.security.get-task-allow` (which Xcode adds
   to Debug builds), `cs.allow-dyld-environment-variables`, or
   `cs.disable-library-validation`. The check reads the status and
   entitlements the kernel holds for the *running process*, not the
   signature of the file on disk, which can have changed since launch. A
   library can check that but not change it, so by default a weak signature is only **logged** (os_log, subsystem
   `com.hkdfguard`, category `hardening`) and the call still succeeds. That
   keeps the library usable from python, dotnet, Go, and Xcode Debug builds
   during development.

To make a weak signature a startup failure -- a release build of a signed
app -- pass `HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE`:

```swift
#if DEBUG
let rc = hkdfguard_harden_process()
#else
let rc = hkdfguard_harden_process_with_flags(HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE)
#endif
guard rc == 0 else { fatalError("could not harden the process: \(rc)") }
```

Steps 1 and 2 are applied even when strict mode fails. The flag is part of
the shared C ABI: Linux accepts it and changes nothing (`PR_SET_DUMPABLE`
already gives that guarantee there), so a cross-platform binding can pass
it everywhere. Unknown flag bits return -1 before anything changes.

The `hkdfguard` CLI calls `hkdfguard_harden_process()` at startup and
refuses to run if it fails, like the Linux tool.

### Audit trail

The library writes one record per security-relevant event to the macOS
unified log, whatever the host does about logging: subsystem
`com.hkdfguard`, category `audit`. These are the Linux build's syslog records
and the Windows build's Event Log events, with the same IDs, meanings and
fields, so one set of alerts covers all three. To read them:

```sh
/usr/bin/log show --last 1h --info \
    --predicate 'subsystem == "com.hkdfguard" AND category == "audit"'
```

(Use the full path: in zsh, `log` is a shell builtin that shadows the tool.)
Console.app shows the same records live.

| ID | Level | When |
|---|---|---|
| 1000 | default | A KEK was created (not merely found). |
| 1002 | default | A DEK was wrapped (`hkdfguard_wrap_dek` or `hkdfguard_generate_and_wrap_dek`), or a secret (`hkdfguard_wrap_secret`, with its name as `secret`). |
| 1003 | default | A DEK, or a secret, was unwrapped. |
| 1004 | error | A KEK was retired by the CLI's `retire` (written by the CLI, category `audit`); names its fingerprint, scope and the admin behind `sudo`. A corrupt item or file retired with `--corrupt` has no fingerprint: its record carries `kek_fingerprint=none corrupt=1`. |
| 2000 | error | `KEK_ACCESS_DENIED`. |
| 2002 | fault | `KEK_INVALID`. |
| 2003 | error | Unwrap rejected a tampered, corrupted, misdirected or unknown-suite payload: `PAYLOAD_AUTH_FAILED`, `KEK_FINGERPRINT_MISMATCH`, `PAYLOAD_MALFORMED`, `PAYLOAD_UNSUPPORTED`. Or `hkdfguard_open_file` refused a key file outside every folder key files may be in (`FILE_OUTSIDE_ROOTS`); names the file. |
| 2004 | fault | `POLICY_INVALID`: the production policy can't be used; every call fails closed until it is fixed (see [Production mode](#production-mode-machine-scoped-keks)). |
| 2005 | fault | `PROVIDER_UNAVAILABLE`, `CRYPTO_ERROR`, `INTERNAL_ERROR`, or one of the macOS refinements of `PROVIDER_ERROR` (-96..-100). |
| 2006 | fault | `hkdfguard_open_file` refused a file that looks like an unwrapped DEK; names the file. |
| 2007 | warning | A process made more than 10 `hkdfguard_create_kek` / `hkdfguard_kek_exists` / `hkdfguard_kek_fingerprint` calls (each held to at least 1000 ms; see [Concurrency](#concurrency)). Logged once per process. |
| 2008 | error | The CLI refused `provision`, `retire` or `wrap` on a machine-scoped service because the admin behind `sudo` is not in the role's group, or can't be identified (written by the CLI, category `audit`); names the command, service, role, group and admin. Also written, with `reason=NOT_THE_SERVICE` and no role, when it refused `decrypt` on one through `sudo`. macOS only. |
| 1008 | default | An encrypt/decrypt session was opened (see [Encrypt and decrypt](#encrypt-and-decrypt)): `key_file` (or `key_source=payload` for a [wrapped-key session](#encrypting-with-a-wrapped-key)), `kek_fingerprint`, `payload_sha256`, `dek_created_at`, `refresh_seconds`, `max_refresh_failures`, `idle_seconds`, `memory_protection`. |
| 1009 | default | A suspended session's refresh succeeded; `failures` before it. |
| 1010 | error | A session was opened fail-open (`SessionMaxRefreshFailures` 0): its keys outlive a revoked KEK. Fields as 1008. |
| 1011 | error | A key reached 2^28 encryptions with one algorithm in this process: `algorithm`, `count`, `limit`. |
| 1012 | error | Session memory could not be locked into RAM and `SessionRequireLockedMemory` false allowed it; once per process, `reason` the errno's name. |
| 2009 | fault | A session was suspended: `reason=refresh_failures` or `expired`, `failures`, `last_result` (a code name, or `TIMEOUT` for an attempt that outlived its deadline). |
| 2010 | fault | A key reached its encryption limit (2^31); once per key per process. |
| 1013 | default | A delivery key was created (`delivery-key create`): `delivery_key_id`, `kek_fingerprint`, keychain mode. See [Delivering a DEK in an envelope](#delivering-a-dek-in-an-envelope). |
| 1014 | error | A delivery key was rotated or retired: `action`, `delivery_key_id`, and for a rotation `previous`. |
| 1015 | default | A DEK was wrapped from an envelope (`op=wrap_envelope`, `delivery=envelope`): `envelope_id`, `signer`, `delivery_key_id`, `created_at`, `expires_at`, and 1002's `kek_fingerprint` and `payload_sha256`. Written once the key file is in place. |
| 1017 | default | A secret was wrapped from a sealed one (`op=protect_envelope`): 1015's fields, and the name as `secret`. |
| 2012 | error or fault | An envelope or sealed secret was refused: `reason` is one of the [reason codes](#status-codes) `-128` to `-137` or `-139`, with its fields when it parsed. `fault` for an unpinned signer, a signature that does not verify, a replay, or a DEK that fails authentication; `error` for the rest. |
| 2013 | error | The CLI refused a plaintext DEK for a service the policy's `DeliveryRequireSigned` covers, or a plaintext secret (`secret` names it) for one its `DeliveryRequireSignedSecrets` covers. It was not read. |
| 2011 | error | `hkdfguard_decrypt` authentication failures: the first in a session, then at most once a minute per session, `failures` counting those since the last record. |
| 1016 | default | A DEK was re-wrapped (`op=hkdfguard_rewrap_dek`; see [DEK age and re-wrapping](#dek-age-and-re-wrapping)): `old_payload_sha256`, `payload_sha256`, `old_kek_fingerprint`, `kek_fingerprint`, `old_provider`, `provider`, `dek_created_at`, and `key_file` when the CLI's `rewrap` did it, written once the file is replaced. On the Mac `old_provider` always equals `provider` (`SECURE_ENCLAVE`), since a re-wrap never changes provider, so the record is never at the warning level the shared spec gives a re-wrap across providers. |
| 2014 | error | A payload was refused, or an open session ended, by a DEK age limit: `dek_created_at`, `limit` (`encrypt` or `max`), `future=true` for a payload dated ahead, and `key_file` or `payload_sha256`. Once per payload and limit per process. |

The unified log has no "warning" level, so Linux's info / warning / error
are `default` / `error` / `fault` here. `default` is the level the log keeps
on disk by default. Linux's 1001 (a KEK created on a fallback provider)
never occurs on macOS: there is one provider, the Secure Enclave. 2004
occurs only with a production policy.

Encrypt and decrypt use these IDs with `op=hkdfguard_encrypt`,
`op=hkdfguard_decrypt`, or `op=session_refresh` for the refresher. A
session's reveal fails with the records an unwrap would write (2000, 2003,
2004, 2005), and its key file's refusals with `hkdfguard_open_file`'s (2006 for a
plaintext key; 2003 for a file outside the key file folders, and for an
untrusted or malformed one, as the spec asks, where `hkdfguard_open_file`
itself records nothing for the last two). A refresh
writes them at most once per attempt, and every record written for a
session by the refresher names the session's identity as `session_euid`
and `session_egid`: the record's own `uid` and `euid` are the process's.
A wrapped-key session's records carry `key_source=payload` and the
payload's `payload_sha256` in place of `key_file`. A record that names a
relative path (`key_file=` or `path=`) is followed by `cwd=`, the directory
it was resolved against, or `cwd="(unknown)"`: without it the record names
no file.
Successful refreshes, idle evictions
and session ends are not recorded, and no record ever holds a value,
plaintext, AAD or key.

Each record is `key=value` fields followed by a sentence:

```text
event=1002 op=hkdfguard_wrap_dek result=OK service="com.example.ingest" provider=SECURE_ENCLAVE
  kek_fingerprint=d7a1... payload_sha256=7fbd... uid=501 euid=501 pid=4242 exe="/usr/local/bin/ingest" msg="DEK wrapped"
```

The fields identify the caller (`uid`, `euid`, `pid`, `exe`) and the service
by name, and every field is logged public, so nothing appears as
`<private>`. Wrap and unwrap records also carry the KEK's fingerprint and a
SHA-256 of the 133-byte payload. Both are public, and the same payload hashes
the same in its wrap record and in every unwrap record, which ties each
unwrap back to the wrap that made it (`shasum -a 256 <file>` hashes a key
file for comparison). The creation record (1000) also names the keychain
mode.

The records never contain DEKs, KEKs, shared secrets, derived keys or
plaintext. Caller mistakes (`INVALID_ARGUMENT`, `BUFFER_TOO_SMALL`,
`INVALID_SERVICE_NAME`) and `KEK_NOT_FOUND` aren't recorded. Unlike Linux,
the unwrap-success record (1003) can't be turned off: Linux does that in its
policy file, and this library takes no configuration. Any process can write
to the unified log, so these records are an audit aid, not tamper-proof
evidence.

### Reading a wrapped key file: `hkdfguard_open_file`

Reads the 133-byte payload that the CLI's `wrap` writes, validates it, and
copies it to `out`, ready for `hkdfguard_unwrap_dek`. It never touches the
keychain or the Secure Enclave and never unwraps, so the plaintext DEK does
not pass through it:

```c
uint8_t wrapped[HKDFGUARD_WRAPPED_MAX_LEN];
int wrapped_len = sizeof wrapped;
int status = hkdfguard_open_file("/Library/Application Support/HkdfGuard/keys/ingest/ingest.key", wrapped, &wrapped_len);
if (status == 0)
    status = hkdfguard_unwrap_dek("com.example.ingest", wrapped, wrapped_len, dek, &dek_len);
```

`*out_len` is the capacity on entry (at least 133). It is set to 133 — the
bytes read — on success, and to 133 on `outputBufferTooSmall` (checked
before the file is opened). Every other failure leaves it as the caller set
it, as on Linux and as wrap and unwrap do. The file's bytes
reach `out` only on success; on any failure the whole declared capacity of
`out` is zeroed, as on Linux.

- **Safe opening.** The path must name a regular file. A symbolic link as
  its last component is refused, not followed (`O_NOFOLLOW`), as
  `fileInsecure` (-39). A symlink to a folder partway along the path is
  followed only if it, and the folder holding it, pass the same checks as
  the folders the file sits in (see **Symbolic links to folders in the
  path**), so `/etc/...` and `/tmp/...` work. A FIFO,
  socket, directory, or device is refused without blocking. Every check is
  made on the opened descriptor (`fstat`), so it describes the file that is
  actually read. At most 126 bytes are read, and a file larger than a
  payload is rejected from its size before any read.
- **Where.** The folder the file is in, reached with every link in the
  path followed, must be one of the folders key files may be in, or
  beneath one at any depth, or it is `fileOutsideRoots` (-40), as on
  Linux: by default `/Library/Application Support/HkdfGuard/keys`, and in
  development mode (no policy) also `~/.hkdfguard`; under a policy, its
  `KeyFileRoots` (see [Where key files may be](#where-key-files-may-be)).
  Decided before the file is opened, so nothing outside the folders is
  opened, not even to see what it is (a missing file is still
  `fileNotFound`). The folder checks below come first: a key file in a
  folder someone else could change is `fileInsecure` (-39) wherever it is.
  Recorded as event 2003, naming the file.
- **Ownership.** The file must be owned by the process's effective user
  **or by root**, and writable by no one but its owner, or it is
  `fileInsecure` (-39). The CLI's `wrap` output (0600) always passes. Root is accepted so an administrator or MDM can
  deploy key files that a service account reads; root can already alter
  anything on the machine, so this adds no new party who could tamper with
  the file. A file owned by any *other* user is refused, because that user
  could swap in a different payload, and that would otherwise be a silent
  rollback rather than a loud error. A file with more than one hard link is
  accepted, as on Linux and Windows: putting a second name for an older
  payload where the service looks means creating an entry in the key's
  folder, which the folder checks below limit to the owner and root (the
  key's own folder may not be writable by group or others, sticky or not).
  Group- or world-*readable* is allowed, since the payload is ciphertext. A
  root-owned file must still be readable by the reading account: `0644`, or
  `0640` with a group the account belongs to. Otherwise it is
  `fileAccessDenied` (-33).
- **Folders.** The same holds for every folder above the file, up to `/`,
  as on Linux: each must be owned by root or the process's effective user,
  and not writable by group or others. A sticky folder (`/tmp`-style,
  where only an entry's owner can rename or remove it) is excused when it
  is further up the path, but not when it is the folder the key file is
  directly in: sticky stops nobody adding an entry, and macOS lets any user
  hard-link a file they don't own, so whenever the key's name was free
  someone else could link an older payload to it. Keep a key in a folder of
  its own (`/tmp/myservice/ingest.key`, not `/tmp/ingest.key`). Write bits are
  ignored only on the sealed system volume, which nothing can change; any
  other read-only volume, such as a mounted disk image, is checked like the
  rest. Otherwise someone else could rename a file of their choosing over
  the key, and it is `fileInsecure` (-39). The folders are walked from the
  one the opened file actually sits in, by descriptor through each `..`,
  never by re-reading the path's spelling.
- **Access control lists.** Mode bits are not the whole story on macOS: an
  ACL entry can grant write to anyone, whatever the mode. The file is
  `fileInsecure` (-39) if its ACL allows anyone but this user or root to
  write, append, delete it, or change its attributes, permissions, owner or
  ACL; a folder in the chain is, if its ACL allows anyone else to add,
  remove or rename entries in it, or change its permissions, owner or ACL.
  Deny entries, such as the `everyone deny delete` on every home folder,
  and entries that grant only reading or listing, are fine.
- **Volumes.** A file or folder on a volume mounted with ownership ignored
  (`noowners`, the default for disk images and removable media a user
  mounts) is `fileInsecure` (-39): there every item reports whoever asks as
  its owner, so the owner checks above would prove nothing. So is one on a
  volume mounted by anyone but root or this user, ownership honored or not:
  whoever mounted it can have built it elsewhere, with files owned by anyone
  they chose. Volumes macOS mounts at startup are root's. A folder the `admin` group
  can write, such as `/Applications`, is refused: every administrator could
  replace the key there without root. Keep key files in a folder per
  service under `/Library/Application Support/HkdfGuard/keys` (`0755`,
  root's), or, on a developer's Mac, under `~/.hkdfguard` (`0700`).
- **Pass a trusted, absolute path.** The function opens what it is told.
  Don't hand it paths from untrusted input (its status codes say whether a
  file exists, is readable, and its size class — a small oracle if a
  privileged process is pointed at arbitrary files), and don't use relative
  paths, which resolve against a working directory the caller may not
  control. Keep the file in a directory only its owner can write.
- **Symbolic links to folders in the path.** Whoever can change a link
  partway along the path decides which folder the path names: pointed at
  another folder that passes the checks, it picks which of this user's
  genuine key files is read, an older one for the same service included
  (see **Replay**). So the path is opened one component at a time, and a
  link is followed only if it is owned by this user or root, no ACL lets
  anyone else delete or change it, and the folder holding it passes the
  folder checks above, as the key file's own folder must (so not a sticky
  folder: anyone can hard-link a root-owned link into one). Otherwise the open fails
  with `fileInsecure` (-39). A `current -> releases/41` link in a
  group-writable `/opt/app` is refused; the root-owned system links
  (`/tmp`, `/var`, `/etc`) pass. At most 32 links are followed.
- **Replay.** A genuine payload is genuine forever. Nothing in it records
  when it was made or whether it is the latest, so someone who can write
  the key file as its owner (or as root) can put back an *older* payload
  wrapped under the same KEK, and it opens and unwraps normally, giving
  the older DEK. Neither this function nor unwrap can tell. Wrapping a new
  DEK doesn't revoke the old payload: only retiring the KEK does
  (`hkdfguard retire`, then provision a new KEK and wrap again), since
  every payload under the old KEK then fails to unwrap. If an older DEK
  being reused would matter, record which payload is current somewhere
  the file's writer can't change, such as its SHA-256.
- **Length.** Anything other than exactly 133 bytes is `fileTooShort`
  (-35) or `fileTooLong` (-36).
- **Unprotected key.** A file holding a bare 32-byte DEK instead of a
  payload — raw bytes, or base64 (padded or not, standard or URL alphabet)
  or hex text, with optional surrounding whitespace, 96 bytes at most — is
  reported as `fileUnprotectedKey` (-37), not merely as too short. The
  check is the Linux and Windows one, and like theirs it runs in constant
  time in the file's contents and never decodes them. The key was stored
  unprotected: treat it as exposed and rotate it, rather than wrapping it
  now. Its bytes never reach the caller's buffer, and the library zeroes
  its own read buffer on every return.
- **Malformed.** A 133-byte file whose KEK fingerprint is all zeros is
  `fileMalformed` (-38), and so is one whose suite byte is neither `0x01`
  nor `0x02`: as
  on Linux and Windows, every format problem in a key file is this one code
  (unwrap, given the same bytes, reports the suite as -12). These are structural checks only: whether the payload is genuine,
  unaltered, and for this service is decided by `hkdfguard_unwrap_dek`
  (`-16`, `-11`). Reading the file proves nothing about it — pin the KEK by
  comparing bytes 0–31 with the recorded fingerprint before unwrapping, as
  with any payload.

### Status codes

The numbering is the shared HkdfGuard status table, the same on every
platform; `hkdfguard.h` defines each as an `HKDFGUARD_*` constant. The source
of record is `hkdfguard-native-linux/include/hkdfguard.h`. Codes not listed
here are defined there but never returned on macOS. `-128` to `-139` are
not returned by any function of the C ABI: they are the reason codes the
CLI prints, and the audit trail records, for
[envelope delivery](#delivering-a-dek-in-an-envelope).

| Value | Constant (`HKDFGUARD_…`) | Swift case | Meaning on macOS |
|------:|---------|---------|---------|
| `0`   | `OK` | `success` | success |
| `-1`  | `ERR_INVALID_ARGUMENT` | `invalidInputLength` | `dek_len != 32`, a NULL buffer/length pointer, or a NULL or empty `path` |
| `-2`  | `ERR_BUFFER_TOO_SMALL` | `outputBufferTooSmall` | `*out_len` set to the required size |
| `-3`  | `ERR_PROVIDER_UNAVAILABLE` | `enclaveUnavailable` | no Secure Enclave on this machine; or, from `hkdfguard_create_kek`, one that can't create the KEK suite the policy asks for (ML-KEM-1024 needs macOS 26 or later). Never answered by creating a P-256 KEK instead: `KekSuite` `P-256` is the opt-in |
| `-5`  | `ERR_CRYPTO_ERROR` | `encryptionFailed` | the RNG failed, the Secure Enclave refused the key agreement (wrap or unwrap), or AES-GCM sealing failed |
| `-6`  | `ERR_INTERNAL_ERROR` | `unexpectedOutputLength` | an internal failure the library detected: output of an impossible length, or a buffer that should exist not existing (a bug). Also a wrap on a Mac whose clock reads before 2026-01-01 (unset), which would stamp the DEK with a nonsensical age. Linux also returns it for a caught panic; a Swift runtime trap can't be caught, so this library has no force-unwrap, `try!`, `fatalError` or `precondition` on its export paths (a test enforces it), and returns -6 where Linux would have caught one |
| `-8`  | `ERR_INVALID_SERVICE_NAME` | `invalidServiceIdentifier` | see `service` above |
| `-9`  | `ERR_POLICY_INVALID` | `policyInvalid` | the production policy can't be used (an unknown setting, a wrong type, not root's, or a runner group that doesn't exist or is too broad); **every** call fails until it is fixed |
| `-10` | `ERR_PAYLOAD_MALFORMED` | `payloadMalformed` | `wrapped_len != 133`: also a payload from before 0.9.4, which was 125 bytes (wrap the DEK again) |
| `-11` | `ERR_PAYLOAD_AUTH_FAILED` | `decryptionFailed` | the AES-GCM tag did not verify: an altered payload, or one wrapped for a different service under the same KEK |
| `-12` | `ERR_PAYLOAD_UNSUPPORTED` | `unsupportedCiphersuite` | the payload's suite byte is not one this build implements; a newer or different build wrote it. Not tampering. Also a P-256 (`0x01`) payload under the policy's `RequirePostQuantum`: wrap the DEK again under the service's new KEK |
| `-16` | `ERR_KEK_FINGERPRINT_MISMATCH` | `fingerprintMismatch` | payload was wrapped under a different KEK |
| `-17` | `ERR_KEK_NOT_FOUND` | `kekNotFound` | no KEK for this service in this process's keychain mode; call `hkdfguard_create_kek` |
| `-18` | `ERR_KEK_ACCESS_DENIED` | `keychainAccessDenied` | locked keychain / no UI session / ACL denial / declined prompt / missing entitlement / Secure Enclave won't load keys in this session (keybag locked, e.g. SSH after `security unlock-keychain`) / an ML-KEM KEK on a macOS before 26. **A key likely exists**; don't create or delete anything. Also, from wrap and provision, a P-256 KEK under the policy's `RequirePostQuantum`: `hkdfguard status` says so; retire it and provision again |
| `-19` | `ERR_KEK_INVALID` | `kekCorrupted` | an item exists but can't be reconstructed into a key, and a throwaway probe key shows the enclave works in this session; never auto-replaced |
| `-20` | `ERR_PROCESS_HARDENING_FAILED` | `processHardeningFailed` | `hkdfguard_harden_process` couldn't disable core dumps or debugger attachment, or (with `HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE`) the process can still be debugged by its own user |
| `-32` | `ERR_FILE_NOT_FOUND` | `fileNotFound` | no file at the path, or a path component is not a directory (`hkdfguard_open_file` only, as are `-33` to `-40`) |
| `-33` | `ERR_FILE_ACCESS_DENIED` | `fileAccessDenied` | this process may not read the file or a directory on its path |
| `-34` | `ERR_FILE_IO` | `fileIO` | a directory, FIFO, socket, or device; or `open`/`fstat`/`read` failed |
| `-35` | `ERR_FILE_TOO_SHORT` | `fileTooShort` | fewer than 133 bytes, and not a plaintext DEK |
| `-36` | `ERR_FILE_TOO_LONG` | `fileTooLong` | more than 133 bytes |
| `-37` | `ERR_FILE_PLAINTEXT_KEY` | `fileUnprotectedKey` | the file appears to hold a bare, unwrapped DEK (any 32-byte value as raw/base64/hex matches). **Treat the key as exposed** and rotate it |
| `-38` | `ERR_FILE_MALFORMED` | `fileMalformed` | 133 bytes, but the fingerprint is all zeros |
| `-39` | `ERR_FILE_UNTRUSTED` | `fileInsecure` | a symbolic link (refused, never followed), or a path through a link to a folder that someone else could retarget; owned by someone other than this user or root, or writable by group or others; or an ACL lets someone else change it; or it is on a volume that ignores ownership, or that someone other than this user or root mounted; or a folder above it is owned by someone else, writable by group or others (a sticky folder is excused unless it is the one the file, or a link in the path, is directly in), or has an ACL letting someone else add or remove entries |
| `-40` | `ERR_FILE_OUTSIDE_ROOTS` | `fileOutsideRoots` | the file's folder (links followed) is not one of the folders key files may be in, nor beneath one: the policy's `KeyFileRoots`, by default `/Library/Application Support/HkdfGuard/keys`, and `~/.hkdfguard` in development mode. It was not opened (see [Where key files may be](#where-key-files-may-be)) |
| `-96` | `ERR_MAC_ACCESS_CONTROL_CREATION_FAILED` | `accessControlCreationFailed` | refines `ERR_PROVIDER_ERROR` (-4) |
| `-97` | `ERR_MAC_KEY_GENERATION_FAILED` | `keyGenerationFailed` | the enclave refused to generate a key; refines -4 |
| `-98` | `ERR_MAC_KEYCHAIN_WRITE_FAILED` | `keychainWriteFailed` | refines -4 |
| `-99` | `ERR_MAC_KEK_VERIFICATION_FAILED` | `kekVerificationFailed` | stored, but couldn't be reloaded immediately after; refines -4 |
| `-100` | `ERR_MAC_KEYCHAIN_READ_FAILED` | `keychainReadFailed` | refines -4; also, in legacy keychain mode, more than one keychain in the search list holds a KEK item for the service (the log says so): remove the stray ones |
| `-112` | `ERR_SESSION_SUSPENDED` | `sessionSuspended` | the encrypt and decrypt functions only (as are `-113` to `-118`): the key file's (or wrapped key's) session failed `SessionMaxRefreshFailures` refreshes in a row, or none succeeded for `SessionRefreshSeconds × (SessionMaxRefreshFailures + 1)`; its keys were wiped. Calls fail until a refresh succeeds (see [Encrypt and decrypt](#encrypt-and-decrypt)) |
| `-113` | `ERR_SESSION_LIMIT_REACHED` | `sessionLimitReached` | a first call for a key file when the process already holds `SessionMaxSessions` sessions, or for a wrapped key when it holds `SessionMaxWrappedSessions` wrapped-key sessions |
| `-114` | `ERR_ENCRYPTION_LIMIT_REACHED` | `encryptionLimitReached` | this key has made 2^31 encryptions with this algorithm in this process (random nonces); decryption still works. Rotate the DEK |
| `-115` | `ERR_ALGORITHM_UNSUPPORTED` | `algorithmUnsupported` | `algorithm` is neither `HKDFGUARD_AEAD_AES_256_GCM` (1) nor `HKDFGUARD_AEAD_CHACHA20_POLY1305` (2) |
| `-116` | `ERR_CIPHERTEXT_MALFORMED` | `ciphertextMalformed` | the value is not strict, padded, standard base64 of at least 28 bytes; refused before the key file is read |
| `-117` | `ERR_CIPHERTEXT_AUTH_FAILED` | `ciphertextAuthFailed` | the value's tag did not verify: tampered or truncated, or decrypted under another AAD, algorithm or key file |
| `-118` | `ERR_MEMORY_PROTECTION_FAILED` | `memoryProtectionFailed` | the session's protected memory couldn't be mapped, or locked into RAM while `SessionRequireLockedMemory` is true; also `hkdfguard_rewrap_dek`'s |
| `-119` | `ERR_KEY_ROTATION_REQUIRED` | `keyRotationRequired` | encrypt only: the DEK is older than the policy's `PayloadEncryptMaxAgeSeconds`. Decrypt still works; generate a new DEK and encrypt with it (see [DEK age and re-wrapping](#dek-age-and-re-wrapping)) |
| `-120` | `ERR_PAYLOAD_EXPIRED` | `payloadExpired` | the DEK is older than the policy's `PayloadMaxAgeSeconds`, or, while an age limit is set, dated more than 300 seconds ahead of this Mac's clock; it can't be used at all. From unwrap, rewrap and every encrypt and decrypt |
| `-128` | `ERR_DELIVERY_UNSUPPORTED` | `deliveryUnsupported` | CLI reason code. This macOS can't open envelopes (before 26), or the service is machine-scoped |
| `-129` | `ERR_DELIVERY_KEY_NOT_FOUND` | `deliveryKeyNotFound` | CLI reason code. The service has no delivery key (or, for `delivery-key retire`, not that previous key) |
| `-130` | `ERR_ENVELOPE_MALFORMED` | `envelopeMalformed` | CLI reason code. Not an envelope, or not a sealed secret, this version understands |
| `-131` | `ERR_ENVELOPE_WRONG_SERVICE` | `envelopeWrongService` | CLI reason code. Sealed for another service |
| `-132` | `ERR_ENVELOPE_WRONG_DELIVERY_KEY` | `envelopeWrongDeliveryKey` | CLI reason code. Sealed to a key that is not this service's current or previous delivery key |
| `-133` | `ERR_ENVELOPE_SIGNER_UNTRUSTED` | `envelopeSignerUntrusted` | CLI reason code. The signer is not pinned for this service in `DeliveryPinnedSigners` |
| `-134` | `ERR_ENVELOPE_SIGNATURE_INVALID` | `envelopeSignatureInvalid` | CLI reason code. The ML-DSA-87 signature does not verify |
| `-135` | `ERR_ENVELOPE_EXPIRED` | `envelopeExpired` | CLI reason code. Expired, dated further ahead than `DeliveryClockSkewSeconds`, or older than `DeliveryMaxEnvelopeLifetimeSeconds` |
| `-136` | `ERR_ENVELOPE_REPLAYED` | `envelopeReplayed` | CLI reason code. Already delivered, or older than one that was |
| `-137` | `ERR_ENVELOPE_AUTH_FAILED` | `envelopeAuthFailed` | CLI reason code. The DEK failed AES-GCM authentication after decapsulation |
| `-138` | `ERR_SIGNED_DELIVERY_REQUIRED` | `signedDeliveryRequired` | CLI reason code. A plaintext DEK was refused by `DeliveryRequireSigned`, or a plaintext secret by `DeliveryRequireSignedSecrets` |
| `-139` | `ERR_ENVELOPE_WRONG_SECRET` | `envelopeWrongSecret` | CLI reason code. Sealed under another secret name |

## Wrapping a secret

A password a program needs before it has a DEK, such as a certificate's or a
vault's, can be wrapped under the service's KEK directly.
`hkdfguard_wrap_secret` takes 1 to 256 bytes and a **secret name** (1 to 64
lowercase letters, digits, `.`, `_` and `-`), and `hkdfguard_unwrap_secret`
gives the secret back for the same service and the same name only:

```c
uint8_t wrapped[HKDFGUARD_SECRET_WRAPPED_MAX_LEN], secret[HKDFGUARD_SECRET_MAX_LEN];
int wrapped_len = sizeof wrapped, secret_len = sizeof secret;
int rc = hkdfguard_open_secret_file(path, wrapped, &wrapped_len);
if (rc == HKDFGUARD_OK)
    rc = hkdfguard_unwrap_secret("com.example.orders", "vault.password",
                                 wrapped, wrapped_len, secret, &secret_len);
/* use secret[0 .. secret_len), then zero it */
```

A wrapped secret is always 359 bytes, whatever the secret's length. It is not
a wrapped DEK: neither kind opens as the other, and a DEK's age limits don't
apply to it. The CLI's `protect` makes one, from a plaintext secret or from
[one a pipeline sealed](#delivering-a-secret-sealed).

## Encrypt and decrypt

`hkdfguard_encrypt` and `hkdfguard_decrypt` encrypt and decrypt an
application's own data (configuration values, cached secrets) with the DEK
in a key file, without the DEK ever reaching the application. Values are
bare base64 of `nonce(12) | ciphertext | tag(16)`: exactly what the .NET,
Go, Java, Node and Python ports write inside `enc::v<n>::<base64>`, so
either side can read the other's values. The `enc::v<n>::` prefix is the
caller's to add and strip; the library never writes or accepts it. The
design is in the Linux library's ADR-0003 (see
[docs/adr/0001-encrypt-decrypt.md](docs/adr/0001-encrypt-decrypt.md)), and
the normative rules in [the spec](docs/specs/aead-sessions-v1.md), which is
the same on every platform.

```c
#include "hkdfguard.h"

const char* aad = "HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:DB";
const uint8_t secret[] = "Server=db;Password=...";
char value[HKDFGUARD_AEAD_VALUE_LEN(sizeof secret - 1) + 1];
int value_len = sizeof value;
int rc = hkdfguard_encrypt("com.example.orders", "/Library/Application Support/HkdfGuard/keys/orders/key.bin",
                           HKDFGUARD_AEAD_AES_256_GCM,
                           (const uint8_t*)aad, (int)strlen(aad),
                           secret, (int)(sizeof secret - 1),
                           value, &value_len);
/* value: NUL-terminated base64, value_len characters */

uint8_t plain[256];
int plain_len = sizeof plain;
rc = hkdfguard_decrypt("com.example.orders", "/Library/Application Support/HkdfGuard/keys/orders/key.bin",
                       HKDFGUARD_AEAD_AES_256_GCM,
                       (const uint8_t*)aad, (int)strlen(aad),
                       value, value_len, plain, &plain_len);
```

[Consuming this library](#consuming-this-library) has the same calls from
Python. There are two algorithms, and nothing in a value records which one
made it, so both calls name it:

| `algorithm` | Name | Key | Use |
|---|---|---|---|
| `HKDFGUARD_AEAD_AES_256_GCM` (1) | `aesgcm256` | the DEK itself | the ports' format, both ways |
| `HKDFGUARD_AEAD_CHACHA20_POLY1305` (2) | `chachapoly` | a subkey: HMAC-SHA-256 of the DEK | values only native callers read |

A value decrypted under the other algorithm, another AAD or another DEK
fails authentication (`-117`). Anything that isn't strict, padded,
standard base64 of at least 28 bytes is `-116`, refused before the key
file is read. `*out_len` works as for unwrap: a capacity on entry, and
`HKDFGUARD_AEAD_VALUE_LEN(n) + 1` (encrypt) or the plaintext's length
(decrypt) back on `-2`. That sizing call is answered from the arguments
alone and writes nothing to `out`; every other failure zeroes `out`'s
whole capacity. An `out` that overlaps an input is refused with `-1`,
and nothing is written.

### The key file is the session

There is no handle and nothing to open or close. The first call for a
(service, key file path) pair reads the key file with every check
`hkdfguard_open_file` makes and unwraps its DEK as `hkdfguard_unwrap_dek`
would, through the same code: the same suite and policy rules, the same
KEK lookup and fingerprint check, the same status codes. It then keeps the
DEK in protected memory; that is the pair's *session*. Later calls reuse
it, reading no file and reaching neither the keychain nor the Secure
Enclave. A session is identified by the caller's identity, the service
(case-insensitively, as everywhere) and the path's bytes exactly as
passed, so two spellings of one file are two sessions: use one spelling.
A relative path's session is also its working directory's (its device and
inode, from one `stat(".")` per call): the same spelling after a `chdir`
names another file, and finds another session, never the DEK of the file
it named before. The key file is read only from that directory: a `chdir` on
another thread during the first call fails it with `fileIO` (`-34`), and a
refresh made while the process is in another directory is a failed refresh.
Threads that make the first call at once wait for one reveal, and a failed
first call caches nothing. That wait has no time limit: the waiting threads
return when the reveal does, with its result. A reveal that blocks -- in
legacy keychain mode, a keychain prompt nobody has answered yet -- therefore
holds every thread making the first call for that key file, not only the
one that reached the keychain, until the prompt is answered or dismissed.
Threads using other key files, or sessions already open, are not affected.
A service that must not stall this way runs in data-protection mode, or
with a KEK its own signature is already allowed to use, where there is no
prompt (see [Access policy and headless use](#access-policy-and-headless-use)).

**A session belongs to the identity that opened it**
([ADR-0001](docs/adr/0001-encrypt-decrypt.md), the Linux ADR-0003's
decision 9). Whether a key file is trusted, which keychain is searched and
whether a machine KEK's file can be read at all depend on who is calling,
so the identity is the effective uid, the effective gid and the
supplementary groups, read on every call. A call under other credentials
never uses another identity's session; it opens its own, with every check
made for it, and it counts against `SessionMaxSessions`. The refresher
runs with the process's credentials: once they no longer match a session's
identity, its refreshes fail without reading the key file or reaching the
KEK (event 2000, `result=KEK_ACCESS_DENIED`, then
`last_result=IDENTITY_CHANGED` in the 2009 that suspends it). So a daemon
that drops privileges stops using the sessions it opened before within
`SessionRefreshSeconds × (SessionMaxRefreshFailures + 1)`. A process that
switches its effective uid only briefly may see a refresh land in the
switch and fail; it takes `SessionMaxRefreshFailures` in a row to suspend.
A per-thread identity (`pthread_setugid_np`) is not supported with encrypt
and decrypt: such a thread gets a session no refresh can ever re-check.

**The library is never unloaded.** Once a process encrypts or decrypts,
the library's own threads run its code. `dlclose` (or .NET's
`NativeLibrary.Free`) leaves `libhkdfguard.dylib` loaded, because dyld
does not unload an image that holds Swift code; the library therefore
needs no pin of its own. `scripts/verify-unload.sh` confirms it of a built
dylib, and CI runs it on every macOS it tests.

The Secure Enclave is therefore asked once per session and once per
refresh, not once per value. The first call's keychain prompt, locked
keychain or missing session (see
[Access policy and headless use](#access-policy-and-headless-use)) applies
to every refresh as well.

What keeps a cached key honest, all set in the
[policy](#encrypt-and-decrypt-sessions-in-the-policy):

- **Refresh.** Every `SessionRefreshSeconds` (60) a background thread,
  `hkdfguard-refresh`, re-reads the key file and reveals the DEK again,
  re-checking the KEK, its fingerprint and the policy. A revoked KEK, a
  changed policy or an untrusted key file is noticed within one interval.
  Each attempt runs on a thread of its own (`hkdfguard-refresh-attempt`),
  so a keychain or enclave call that hangs delays nothing else. An attempt
  still running when the next one is due counts as a failure (`TIMEOUT`),
  and its late result is wiped unused. A changed `SessionRefreshSeconds`
  takes effect from the next scheduled attempt.
- **Suspension.** After `SessionMaxRefreshFailures` (3) failures in a row,
  the keys are wiped and calls return `-112` (event 2009) until a refresh
  succeeds (event 1009). Independently of the thread, a call that finds the
  last successful reveal older than `SessionRefreshSeconds ×
  (SessionMaxRefreshFailures + 1)` on the continuous clock
  (`mach_continuous_time`, which counts sleep) treats the session as
  suspended, so a starved thread or a Mac that slept never extends a key's
  life. `SessionMaxRefreshFailures` 0 keeps the keys however many refreshes
  fail; it needs `SessionAllowFailOpen` as well, and is recorded (event
  1010).
- **A new key file.** A refresh that finds different contents, or a
  different file (device and inode), at the path ends the session, and the
  next call reveals the new DEK. A removed or unreadable key file is a
  refresh failure. So is an unchanged file whose DEK no longer matches the
  one the session holds (a substituted KEK: event 2003,
  `result=DEK_MISMATCH`). The keys never change underneath a session.
- **Idle eviction.** A session unused for `SessionIdleSeconds` (900) is
  wiped; the next call reveals it again.
- **A limit.** A process holds at most `SessionMaxSessions` (8, at most 64)
  at once, in total: one limit for the whole process, not one per caller
  identity, and each identity's session for a key file counts toward it. A
  first call past it returns `-113`. In a process that calls under several
  identities, size it for all of them together: one identity's sessions
  can use it up for the others.

**Encryption budget.** Both algorithms use random 96-bit nonces, so a key
may encrypt at most 2^31 values per process (event 1011 at 2^28, then
`-114` and event 2010). The count is per key and algorithm, shared by every
session with that DEK, and it outlives them: opening and releasing a session
for each value does not reset it. A count below 2^16 is, when the key's last
session ends, added to one of 4,096 running totals, which the key starts from
if it is used again. Keys that land on the same total share it, so a count can
read high but never low; it would take about 2^43 encryptions under such keys
to refuse one early. Decryption never uses it. It is not counted across processes or machines, and it starts again
at every restart and in every forked child: it bounds one process's use
of a DEK, not the DEK's. Across a fleet, or over a DEK's life, nothing
here counts the encryptions made. The bound that holds there is the DEK's
age: set `PayloadEncryptMaxAgeSeconds` (see
[DEK age](#dek-age-and-re-wrapping)) so a DEK stops encrypting before the
processes using it could together make anywhere near 2^31 encryptions,
and rotate it. It is off by default.

### Encrypting with a wrapped key

`hkdfguard_encrypt_wrapped` and `hkdfguard_decrypt_wrapped` are
`hkdfguard_encrypt` and `hkdfguard_decrypt` with the key passed as a
payload, a wrapped DEK as `hkdfguard_generate_and_wrap_dek` returns it, in
place of a key file path. They are for keys an application keeps in memory
rather than on disk: one per process, per job, per tenant or per
connection, made at run time and rotated on the application's own
schedule. The DEK still never crosses the C ABI (the Linux library's
ADR-0005; see [docs/adr/0002-wrapped-key-sessions.md](docs/adr/0002-wrapped-key-sessions.md)).

```c
uint8_t payload[HKDFGUARD_WRAPPED_MAX_LEN];
int payload_len = sizeof payload;
int rc = hkdfguard_generate_and_wrap_dek("com.example.orders", payload, &payload_len);

char value[HKDFGUARD_AEAD_VALUE_LEN(sizeof secret - 1) + 1];
int value_len = sizeof value;
rc = hkdfguard_encrypt_wrapped("com.example.orders", payload, payload_len,
                               HKDFGUARD_AEAD_AES_256_GCM,
                               (const uint8_t*)aad, (int)strlen(aad),
                               secret, (int)(sizeof secret - 1), value, &value_len);
/* ... hkdfguard_decrypt_wrapped with the same payload ... */
rc = hkdfguard_wrapped_key_release("com.example.orders", payload, payload_len);
```

**The payload is the key.** It isn't secret: it opens only through the
service's KEK, in this Mac's Secure Enclave, with every check
`hkdfguard_unwrap_dek` makes. But anyone on this Mac who can call the
library with that KEK and has a copy can decrypt what it encrypted, for
as long as the KEK exists. Data encrypted under a payload kept only in
memory is gone when every copy of the payload is; a payload written
anywhere keeps it recoverable.

Everything above holds (the value format, the algorithms, the buffer
conventions, refresh, suspension, idle eviction, fork, the encryption
budget, [DEK age](#dek-age-and-re-wrapping)), with these differences:

- **The payload names the session.** A session is identified by the
  caller's identity, the service and all of the payload's bytes, so a copy
  of the payload in another buffer finds the same session. Two payloads of
  one DEK (re-wrapped) are two sessions; they share the DEK's encryption
  budget, as does a key file holding either. The library keeps its own copy
  of the payload: the caller's buffer is never written, and may be freed
  as soon as a call returns.
- **A refresh reveals the stored payload again,** re-checking the KEK and
  the policy, so a deleted KEK suspends the session within
  `SessionRefreshSeconds × (SessionMaxRefreshFailures + 1)`. It reads no
  file, and the key never changes under a session.
- **A separate limit.** A process holds at most `SessionMaxWrappedSessions`
  (16, at most 256) wrapped-key sessions, counted apart from
  `SessionMaxSessions`, so neither kind takes the other's places; past it,
  `-113`. Their slots are page-sized chunks mapped as they are needed, with
  the slab's protections; a process that never uses a wrapped key maps
  none.
- **Release ends a session early.** `hkdfguard_wrapped_key_release` wipes
  the calling identity's session for the payload now, once the calls
  already using it return, instead of at its idle timeout. It never reads
  the policy or reaches the keychain, and returns `0` also when there is no
  session. The key isn't destroyed: the next call with the payload opens a
  new session. A release that arrives while the first call for the payload
  is still opening its session ends that session as soon as it opens.
- **Interoperable with key files.** A value encrypted with a payload
  decrypts with `hkdfguard_decrypt` and a key file holding the same DEK,
  and the reverse.
- **No key file codes.** In place of `hkdfguard_open_file`'s `-32` to
  `-39`, the call that opens a session returns unwrap's: `-10` for a
  payload that isn't 133 bytes (checked before the value, with no session
  opened), `-12`, `-11`, `-16`, `-17`. Audit records carry
  `key_source=payload` and the payload's `payload_sha256`, never a path.

### DEK age and re-wrapping

Every payload records when its DEK was first wrapped: `dek_created_at`, in
the header, so it is authenticated, and changing it makes the payload fail
(`-11`). The library sets it from this Mac's wall clock when a DEK is first
wrapped (`hkdfguard_wrap_dek`, `hkdfguard_generate_and_wrap_dek`, the CLI's
`wrap`, and a wrap from a delivery envelope) and at no other time: no
argument, flag or policy setting supplies it, and re-wrapping copies it
unchanged. A wrap whose clock reads before 2026-01-01 fails with `-6`
rather than stamp a DEK with a nonsensical age. It is an authenticated
claim from this Mac, as true as its clock was, not a trusted timestamp.

Two optional [policy](#encrypt-and-decrypt-sessions-in-the-policy) limits
measure it, for key files, wrapped keys and `hkdfguard_unwrap_dek` alike:

- past `PayloadEncryptMaxAgeSeconds`, encrypt returns `-119`
  (`KEY_ROTATION_REQUIRED`). Decrypt still works, so values already
  written stay readable while the application moves to a new DEK. Unwrap
  can't apply it: the library doesn't know what the caller does with the
  DEK.
- past `PayloadMaxAgeSeconds`, every use returns `-120`
  (`PAYLOAD_EXPIRED`): unwrap, rewrap, opening a session and every encrypt
  and decrypt on an open one, which is ended and its keys wiped.

Sessions compute both deadlines when they open and at every refresh, and
every call compares the wall clock with them, so a limit takes effect on
time. With either limit set, a payload dated more than 300 seconds ahead
of this Mac's clock is `-120` too. With neither, `dek_created_at` is
recorded and reported (events 1008 and 1016), never checked. Event 2014
records each refusal once per payload and limit.

**Re-wrapping.** `hkdfguard_rewrap_dek` unwraps a payload into protected
memory, with every check unwrap makes, and wraps the same DEK again with a
new salt and nonce, keeping `dek_created_at`. The DEK never crosses the C
ABI. The CLI does it to a key file in place, keeping its owner, group and
mode:

```sh
hkdfguard rewrap --key-file-path|-kf <path> --service-name|-sn <name> [--fingerprint|-fp <hex>]
```

It runs in the order of spec §17.6. Before the KEK is used it checks that
the new file can keep the old one's owner and group (the caller is root, or
owns the file and is in its group), reads the file with every check
`hkdfguard_open_file` makes, and compares fingerprints: the file must
already be under the service's KEK, and with `--fingerprint` that KEK must
be the one named. It then re-wraps, checks the new payload is under the same
KEK, and replaces the file, refusing if it changed meanwhile. The new file's
mode is the old one's limited to owner read and write and group read, with
owner read always set: `0400` and `0440` are kept, `0644` becomes `0640`,
and nothing is ever added. Event 1016 is written once the new file is in
place; a failure after the re-wrap writes event 2005 naming the key file
instead, and leaves the file as it was. Open sessions see the new bytes at their next refresh and
reopen to the same DEK.

**A re-wrap changes only the wrapped output.** The DEK stays the same,
and so does the KEK: a macOS service has exactly one KEK, its keychain
item, and the new payload is wrapped under it, as the old one was. Only the
salt, the nonce, the wrapped DEK and the tag are new; the KEK fingerprint,
the suite and `dek_created_at` are copied, and event 1016's
`old_kek_fingerprint` and `kek_fingerprint` are equal. If the service's
KEK is replaced while a re-wrap runs, the re-wrap is refused with `-16`
(`KEK_FINGERPRINT_MISMATCH`) rather than moving the DEK to the new KEK. A
re-wrap is not KEK rotation. Rotating a KEK on the Mac means a new service name: provision it, wrap the DEK under it (from
its source, or through `hkdfguard_unwrap_dek` in a process you trust), then
retire the old service. Neither re-wrapping nor that is DEK rotation,
which is a new DEK from `hkdfguard_generate_and_wrap_dek` and re-encrypting
the data. `rewrap` refuses machine-scoped services: their KEK is the
LaunchDaemons', and is never replaced in place.

### Troubleshooting a 0.9.4 upgrade

- **Every key file is refused.** 0.9.4 added `dek_created_at` to the
  payload, which grew from 125 to 133 bytes, with no new format version.
  A payload wrapped by an earlier version fails as `-10` from unwrap and
  rewrap, and a key file as `-35` (`FILE_TOO_SHORT`) from
  `hkdfguard_open_file` and from encrypt and decrypt. Wrap the DEK again
  with this version's `hkdfguard wrap`; `rewrap` can't read the old layout
  either.
- **`-119` or `-120`.** The policy's age limits, above. Event 2014 gives
  the payload's `dek_created_at` and which limit refused it; `future=true`
  means the payload is dated ahead of this Mac's clock, so the clock is
  wrong here or was where it was wrapped. A clock that jumped forward ages
  every DEK at once: check it before raising a limit.
- **A wrap fails with `-6`.** The clock reads before 2026-01-01 (unset).
  Set it and wrap again; unwrap and rewrap don't depend on it.

### Memory protection

Each session's keys live in one slab of dedicated pages, mapped once per
process and never moved: 16 KiB (a header and 127 slots of 128 bytes) with
a guard page each side.

| Property | How | When it can't be had |
|---|---|---|
| Locked in RAM | `mlock` | `-118`, unless `SessionRequireLockedMemory` is false, which opens unlocked and writes event 1012 once per process. The library never raises the process's limits itself. |
| Not inherited by `fork()` | `minherit(VM_INHERIT_NONE)`: the child has no mapping at those addresses | always |
| Guard pages | a `PROT_NONE` page each side | always |
| Wiped | `memset_s` when a session ends, a region is swapped out, or a reveal fails, and before `munlock`/`munmap` | always |
| Out of core dumps | not by the slab: macOS has no per-mapping exclusion. Core dumps are off only if the host calls [`hkdfguard_harden_process`](#hardening-the-host-process-opt-in) | never recorded |
| Isolated from the kernel | no macOS equivalent of Linux's `memfd_secret` | never |

What a session got is recorded in its event 1008 as `memory_protection`:
locked 0x01, no-fork 0x04, guard pages 0x10, so `0x15` normally and `0x14`
unlocked. No-dump (0x02) and isolated (0x08) are never set on macOS. The
slab also holds two per-process keys: one for a commitment to each
session's DEK, and one that names encryption budgets without
fingerprinting the keys.

**Fork.** A child created with `fork()` never uses its parent's sessions.
The slab isn't mapped in the child at all, the child abandons the
parent's cache without touching any lock a parent thread may have held,
and its first call reveals its own session. The refresher uses plain
pthreads, not GCD, because libdispatch refuses to run in a child forked
from a multithreaded process. A child that has not called `exec` can't
reach the keychain or the Secure Enclave either (their XPC connections
don't survive a fork), so its first encrypt or decrypt fails as an unwrap
there would. Fork-then-exec, or `posix_spawn`, as usual. A `vfork()`
child shares the parent's memory and its sessions.

### Encrypt and decrypt: reveal path

A cached key is protected for its whole life, so the moment it is made is
too. Every reveal, the first and each refresh, works in a *staging* region
of the session's slot. The DEK is copied there from CryptoKit's result at
once and that result wiped. Then the DEK is checked against the session's
commitment, the ChaCha subkey is derived into staging, and only then is
staging swapped with the active region under the session's write lock and
the old region wiped. A failed or abandoned reveal wipes staging.

CryptoKit does the cryptography and owns its own memory, so it keeps
copies that HKDFGuard can't place or wipe. These are all of them:

| Library | What it holds | For how long | Wiped? |
|---|---|---|---|
| CryptoKit `SymmetricKey` (reveal) | the payload's wrapping key: HKDF's output over the enclave's shared secret | the reveal | No: `SymmetricKey` has no zeroing API. Released at the end of the reveal |
| CryptoKit `SharedSecret` and ML-KEM decapsulation output (reveal) | the Secure Enclave's ECDH secret, and for suite 0x02 the decapsulated `K` | the reveal | No, likewise |
| CryptoKit `AES.GCM.open` (reveal) | the decrypted DEK in a `Data` | until it is copied into staging, within the reveal | Yes: `secureZero` on its one binding (unwrap does the same) |
| CryptoKit `SymmetricKey` and `HMAC` (reveal) | the DEK as the HMAC key, and the MAC (`K_chacha`) it returns | until `K_chacha` is copied into staging | No |
| CryptoKit `SymmetricKey` (every call) | the session's key (DEK or `K_chacha`), copied from the slab to key the cipher | the call | No |
| CryptoKit `AES.GCM.open` / `ChaChaPoly.open` (decrypt) | the plaintext in a `Data` | until it is copied to `out`, within the call | Yes: `secureZero` |
| corecrypto (under CryptoKit) | the cipher's expanded key schedule | the call | Not documented |

Tests check the reveal path (spec §11.2–§11.3): in test builds a probe
records every buffer the DEK or `K_chacha` is written to on a reveal, and
the tests require each to be inside the slab, or `AES.GCM.open`'s `Data`
above, and the staging region to read as zeros after a successful reveal.

### Performance

`bench/build.sh` builds `bench/build/hkdfguard-bench`, which times the calls
with the session already open against CryptoKit plus Foundation's base64
called directly (spec §11.6). It compiles the library's own sources with a
software ML-KEM-1024 KEK in place of the Secure Enclave
(`HKDFGUARD_BENCH`), and nothing else differs from a Release build. On an
Apple M6 with 2 performance and 4 efficiency cores (macOS 27.2.1, `-O`):

| Operation | Size | hkdfguard | direct | ratio |
|---|---:|---:|---:|---:|
| encrypt `aesgcm256` | 64 B | 1,223 ns | 661 ns | 1.85× |
| decrypt `aesgcm256` | 64 B | 1,098 ns | 562 ns | 1.95× |
| encrypt `aesgcm256` | 1 KiB | 1,564 ns | 980 ns | 1.60× |
| decrypt `aesgcm256` | 1 KiB | 1,569 ns | 922 ns | 1.70× |
| encrypt `aesgcm256` | 64 KiB | 24,304 ns | 23,085 ns | 1.05× |
| decrypt `aesgcm256` | 64 KiB | 34,835 ns | 28,922 ns | 1.20× |
| encrypt `chachapoly` | 64 B | 1,379 ns | 837 ns | 1.65× |
| decrypt `chachapoly` | 64 B | 1,240 ns | 725 ns | 1.71× |
| encrypt `chachapoly` | 1 KiB | 2,445 ns | 1,909 ns | 1.28× |
| decrypt `chachapoly` | 1 KiB | 2,433 ns | 1,837 ns | 1.32× |
| encrypt `chachapoly` | 64 KiB | 76,578 ns | 75,124 ns | 1.02× |
| decrypt `chachapoly` | 64 KiB | 87,752 ns | 82,149 ns | 1.07× |

1 KiB AES-256-GCM encryptions, calls per second in total: 606,030 on 1
thread, 772,121 on 2 threads, 974,785 on 4 threads, 994,162 on 8 threads.
The first (opening) call took 2.1 ms with the software KEK. With a real
Secure Enclave ML-KEM-1024 KEK (legacy keychain mode, measured separately
through the Release dylib from Python) it took 10.6–12.6 ms: the keychain
read and the enclave's decapsulation and key agreement. Every refresh pays
that again, on the refresher's thread rather than a caller's.

The per-call overhead over the direct path is roughly constant (about
0.5 µs), so it is a smaller share for bigger values. AES-GCM at 1 KiB sits
just over the spec's 1.5× target (1.55–1.6× to encrypt and 1.6–1.7× to
decrypt across runs); ChaCha20-Poly1305 is within it. Thread scaling is limited by two
things. First, the system CSPRNG: every encryption draws a nonce, and
`SecRandomCopyBytes` (and CryptoKit's own `Nonce()`) gets slower in total
as threads are added. Second, the calls share one session's lock and
objects, so every call touches the same cache lines.

## Keychain modes (hybrid)

The KEK's keychain item lives in one of two keychains, chosen once per
process from the process's **own code-signing entitlements** — never from
configuration:

| Mode | When | Where the item lives | Cross-process access |
|---|---|---|---|
| **data-protection** (1) | the process has a `keychain-access-groups` entitlement — on macOS that means a Team-signed **app bundle with an embedded provisioning profile** | the data-protection keychain, under the first listed access group | decided by securityd from the caller's signed identity: no prompts, no ACLs; any Team-signed bundle listing the same group shares it |
| **legacy** (0) | no such entitlement — a bare executable (the CLI as a plain Mach-O, a .NET/Python/Go host that `dlopen`s the dylib, the `xctest` agent) | the login keychain | login-keychain lock plus a per-item ACL keyed to the creating binary; other identities get an interactive prompt, or, headless, `-18` |

The two keychains are disjoint: **the process that provisions a service's
KEK and every process that unwraps under it must run in the same mode**, or
consumers see `kekNotFound`. `hkdfguard_keychain_mode` reports the mode and
the CLI prints it on every command. Both modes set
`kSecAttrSynchronizable = false`; iCloud Keychain never sees these items.

`kSecUseDataProtectionKeychain` is set explicitly for both modes —
`true` for data-protection, `false` for legacy — never omitted. On the
current SDK an omitted key can default to the data-protection keychain for
a process that also carries `keychain-access-groups`, which would silently
defeat this disjointness for any call made with `mode: .legacy` from inside
an entitled process. Covered by `dataProtectionModeStoresItemsOnlyInTheDataProtectionKeychain`
(see Tests), which asserts a data-protection item is invisible to an
explicit legacy-mode query from the same process.

### What the legacy-mode ACL checks, and what it doesn't

A legacy-mode item's ACL lists the programs allowed to use it without a
prompt: the one that created it, plus any an operator approved with
"Always Allow". "Program" means the **main executable of the process**
that asks, identified by its code signature. That has three consequences:

- **The library and the calling code are never checked.** The ACL sees the
  process's executable, not `libhkdfguard.dylib` and not whatever script,
  assembly or jar made the call.
- **An interpreter is one program, whatever it runs.** For a consumer
  launched as `python3 app.py`, `node app.js`, `java -jar app.jar` or
  `dotnet App.dll`, the approved program is the shared interpreter. Every
  other script that interpreter runs as the same user then passes the same
  ACL, with no prompt, including one someone else dropped into that
  user's home folder. The approval amounts to "this user, through this
  interpreter", not "this application".
- **What identifies the program is its signature.** A Developer ID
  signed executable is matched by its Team and identifier, so rebuilds and
  updates keep the approval; an ad-hoc or unsigned one by its hash, so
  every rebuild prompts again.

So for a service written in an interpreted or managed language:

- **Prefer data-protection mode**: package the service as a Team-signed
  app bundle carrying the `keychain-access-groups` entitlement and a
  provisioning profile (an interpreter embedded in a signed bundle
  qualifies). There, securityd decides from that bundle's signed identity,
  and a script run by a stock interpreter can't present it.
- **Otherwise, ship it as its own signed executable** (a .NET apphost or
  single-file publish, a PyInstaller or Nuitka binary), so the approval
  covers that program alone. See [Consuming this library](#consuming-this-library).
- **Never approve a shared interpreter** (`/usr/bin/python3`, a Homebrew
  `node`, `dotnet`) for a production KEK unless every program that
  interpreter may run as that user is equally trusted.

Either way the user account remains the boundary (see
[The trust boundary](#the-trust-boundary)): code running as the service's
user can also read its files and, unless the process runs with the
hardened runtime, attach a debugger to it.

### A KEK item can be planted ahead of time

The ACL protects an item **after** it exists, but it does not control who
creates it. In legacy mode, any process running as the same user can create
the service's KEK item in the login keychain before HkdfGuard does. It can
store a Secure Enclave key of its own there, under its own ACL. `provision`
then finds an item already present. It reports "already provisioned"
and prints that key's fingerprint, and every DEK wrapped afterwards is
sealed to a key the other process controls. **Legacy mode trusts every
process running as that user**, not just the ones the ACL lists.

Data-protection mode narrows this to apps signed by the same Team that list
the same access group. A stock interpreter or a dropped-in script running as
the user can't write there. **Prefer data-protection mode** (the bundled
`hkdfguard.app` CLI and Team-signed consumers) for production KEKs.

In either mode, the fingerprint is how a planted or swapped item is
caught:

- On `provision`, "already provisioned" for a service you have never
  provisioned means someone else created the item. Don't use it.
  Retire it, then provision again.
- `wrap --fingerprint <recorded value>` refuses to write a payload sealed
  to any other KEK. Make it the normal way to wrap, and especially the
  **first** wrap, which has nothing else to compare with; `wrap` warns when
  neither check applies.
- `wrap --force` over an existing wrapped key, without `--fingerprint`, is
  pinned to the KEK that file was wrapped under. It refuses a different
  one and leaves the old file intact.

The C ABI does none of this for you. `hkdfguard_wrap_dek` wraps under
whatever item the service name resolves to. A consumer that wraps should
compare the first 32 bytes of the payload with its recorded fingerprint
before storing it (see `wrap --fingerprint` below). 

## Access policy and headless use

This section describes **user-scoped** KEKs: every KEK with no policy, and
any service a production policy doesn't list. Machine-scoped KEKs differ;
see [Production mode](#production-mode-machine-scoped-keks).

Every user-scoped KEK is created with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and
`privateKeyUsage` only — no user-presence or biometric requirement, so
using the key never triggers a Touch ID/password prompt. Consequences:

- The key can never leave this device; no backup or restore carries it.
- "Unlocked" means the login user's keybag. A LaunchDaemon or SSH session on
  a Mac with no unlocked GUI session may find the key unavailable
  (`keyGenerationFailed`/`decryptionFailed` from the enclave, or
  `keychainAccessDenied` from a locked keychain). Run headless consumers as
  a LaunchAgent in a logged-in session, or ensure the login keychain is
  unlocked.
- The protection boundary is *which processes may read the keychain item*
  (the keychain mode's job), not *a human approved this use*.
- **Everything runs as one macOS user.** Both keychains are per-user, so a
  KEK provisioned by one account is invisible to every other account —
  administrator or not. `provision`, `wrap`, and the application that
  unwraps must all run as the same user, in the same keychain mode. A
  different user gets `kekNotFound` (`-17`), and running `provision` there
  would silently create a second, unrelated KEK under the same name. `sudo`
  does not bridge users; it runs in a different keychain context. No
  administrator rights are needed for any of these operations.

The access policy of a user-scoped KEK is fixed. The library has no
delete or rotate API — a service that needs a new KEK adopts a new service
name — and deletion exists only as the CLI's fingerprint-confirmed
`retire` command (below), so no process that merely loads the dylib gets a
one-call wipe.

### If a KEK is compromised

Retiring the KEK does not undo a compromise: assume anyone who could use it
has already unwrapped every DEK they could reach. Recover in this order:

1. `provision` a **new service name** and record its fingerprint.
2. Generate **new DEKs**, re-encrypt the data, and `wrap` them under the new
   service.
3. Only then `retire` the old service's KEK. Anything still wrapped under it
   stops unwrapping.

`retire` is not a crypto-shred, and it does not revoke anything. It deletes
the KEK's keychain item or key file, which holds the Secure Enclave key in
the only form the library stores it in. That stored form is all it takes to
use the key, so any account that could read it before the retire may have
kept a copy and can go on using it in the same context: a member of the
machine KEK's `RunnerGroup`, or, in legacy keychain mode, a process running
as the same user. That is why the steps above replace the DEKs rather than
rely on the retire.

A copy taken before the retire still holds it too: a Time Machine or other
backup of the login keychain or of `/Library/Application Support`, or a
local APFS snapshot. Restored onto the same Mac, that copy unwraps every
payload under the KEK again. (On another Mac it is useless: only this Mac's
Secure Enclave can use it.) The machine KEK folder is excluded from Time
Machine, but local snapshots and backup tools that ignore Time Machine's
exclusions still keep it. If a retire must hold, delete the local snapshots
taken before it (`tmutil listlocalsnapshots /`, then
`sudo tmutil deletelocalsnapshots <date>`) and any backups that hold the
KEK.

## Production mode: machine-scoped KEKs

With no policy, every KEK is user-scoped, as above: one person may
provision, wrap and unwrap. That is **development mode**. A **production
policy** can make chosen services machine-scoped instead, which separates
the roles:

| Role | Does | As | Allowed by the policy's |
|---|---|---|---|
| Security admin | `provision`, `retire` | `sudo` | `SecurityAdminGroup` |
| Deployment admin | `wrap` | `sudo` | `DeploymentAdminGroup` |
| Application runtime | `hkdfguard_open_file` + `hkdfguard_unwrap_dek` | a LaunchDaemon running as a member of the service's `RunnerGroup` | `MachineServices` |

The deployment role also covers root's `wrap --force` for a user-scoped
service when the file it would replace is sealed to a KEK other than that
service's (or the service's KEK can't be read): replacing another service's
key file, a machine service's for instance, is a deployment, whatever name is
on the command line, and `--fingerprint` doesn't change that.

A machine KEK suits a service that runs as a LaunchDaemon: it works logged
out, at the login window, and after an unattended restart
(`sudo fdesetup authrestart`), and survives password resets and account
changes, which a user's keychain does not.

### The policy

On a managed Mac, deliver it as a configuration profile for the preference
domain **`com.hkdfguard`** (Jamf "Application & Custom Settings", an Intune
custom profile, and so on), scoped to the device. macOS writes it to
`/Library/Managed Preferences/com.hkdfguard.plist`. On a Mac without MDM,
put the same keys in `/Library/Application Support/HkdfGuard/policy.plist`
(`root:wheel 0644`). The managed one wins when both exist. Either must be
root's and writable only by root, as must every folder above it.

```xml
<dict>
  <key>MachineServices</key>
  <dict>
    <key>com.example.orders</key>
    <dict><key>RunnerGroup</key><string>_orders</string></dict>
  </dict>
  <key>SecurityAdminGroup</key><string>secadmins</string>
  <key>DeploymentAdminGroup</key><string>deployers</string>
  <key>KeyFileRoots</key>
  <array><string>/Library/Application Support/Orders/keys</string></array>
</dict>
```

The library reads the policy as a file and checks every setting. An
unknown key (a misspelling, say) or a wrong type makes the policy
**invalid**, and then every call, for every service, fails with `-9`
(`POLICY_INVALID`) until it is fixed: a misspelt `MachineServices` must not
quietly leave a production service user-scoped. `hkdfguard status` prints
why. Services the policy doesn't list stay user-scoped. Leaving out
`SecurityAdminGroup` or `DeploymentAdminGroup` lets any admin who can
`sudo` act in that role.

### Where key files may be

The library reads a key file only from a folder key files may be in, or
one beneath it at any depth: `hkdfguard_open_file`, and the encrypt and
decrypt sessions at their open and every refresh. A file anywhere else is
`HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS` (`-40`), never opened, and recorded as
audit event 2003 with its path. `hkdfguard wrap` and `hkdfguard rewrap`
write a key file nowhere else either, whoever runs them, and check before
any DEK is read or any key used. As on Linux, where the setting is
`key_files.roots`.

| Mode | Folders |
|---|---|
| Development (no policy) | `/Library/Application Support/HkdfGuard/keys`, and `~/.hkdfguard` in the home folder of the process's effective user |
| Production, without `KeyFileRoots` | `/Library/Application Support/HkdfGuard/keys` |
| Production, with `KeyFileRoots` | the folders it lists, and only those |

| Setting | Type | Without it |
|---|---|---|
| `KeyFileRoots` | array of 1 to 64 absolute folder paths (no `.` or `..`, not `/`, none twice) | `/Library/Application Support/HkdfGuard/keys` |

- **The default folder.** The installer package creates
  `/Library/Application Support/HkdfGuard/keys`, `root:wheel 0755`, and
  leaves an existing one as it is. It makes none, and says so in
  `/var/log/install.log`, if a folder above it is a symlink or can be
  written by anyone but root. Inside it, make a folder per service.
  Installed some other way, create it yourself, the same way.
- **`~/.hkdfguard`** is development mode's only: a developer's key files,
  in a folder of their own (`mkdir -m 700 ~/.hkdfguard`). The home folder
  is the user database's, not `$HOME`. A production policy doesn't allow
  it unless it lists it.
- **Listing roots replaces the default.** To keep it, list it too. To
  allow more folders, list them all.
- **Any depth.** `/Library/Application Support/HkdfGuard/keys` allows
  `.../keys/orders/dek.key`. A root itself is not a key file.
- **Compared by identity** (device and inode), not as text:
  `/srv/keys` does not allow `/srv/keys-old/a.key`, and another spelling of
  the same folder is the same folder.
- **Links are judged by where they lead.** A link to a folder inside a
  root that leads outside every root is refused; one elsewhere that leads
  into a root is accepted (if it passes the folder checks). Each root is
  opened the way a key file's folder is, so a root that doesn't exist, or
  is reached through a link someone else could change, allows nothing.
  The CLI is stricter: it writes only through macOS's own root-owned
  links.
- **On top of the ownership checks, never instead of them.** A key file
  someone else could have replaced is `-39` wherever it is, so a root
  listed by mistake (`/tmp`, say) still admits nothing untrusted.
- **Invalid policies.** An empty list, a relative path, `.` or `..` in a
  path, `/` itself, a duplicate, or more than 64 folders makes the whole
  policy invalid (`-9`).
- **Sessions.** A session reads its key file again at every refresh, with
  the policy as it is then. One whose folder is removed from the roots
  fails each refresh, and after `SessionMaxRefreshFailures` it is
  suspended, as for any key file that stops passing its checks.
- **Root.** Root can create a file in almost any folder, so without this
  a deployment admin whose `sudo` allows only `hkdfguard wrap` could put a
  133-byte file into `/etc/sudoers.d`, `/Library/LaunchDaemons` or the
  like: not content they choose, but enough to break whatever reads that
  folder (security review C1).
- **Refused:** "<path> is not under a folder key files may be in (…), so
  the library would refuse to read it (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS).
  … Nothing was written".
- **`hkdfguard_machine_policy`** reports the folders in effect as
  `keyFileRoots`, the defaults included.

### When the policy goes away

A Mac that has been in production mode does not go back to development
mode because its policy disappeared: a removed profile, an unenrolled Mac,
a deleted `policy.plist`. Otherwise "no policy" would quietly drop
`RequirePostQuantum`, and let anyone provision a user-scoped KEK for a
service that was machine-scoped.

The first time a **root** process reads a valid policy (`sudo hkdfguard
…`, or a LaunchDaemon running as root), the library writes a marker:

```
/Library/Application Support/HkdfGuard/production-mode    (root:wheel 0644)
```

While the marker exists, no policy at all counts as an invalid policy:
every call fails with `-9` (`POLICY_INVALID`), and `hkdfguard status` says
this Mac has been in production mode. Restore the profile or `policy.plist`
to fix it. To return the Mac to development mode on purpose, delete the
marker as root:

```sh
sudo rm "/Library/Application Support/HkdfGuard/production-mode"
```

- **Arming it.** Provisioning or wrapping for a machine-scoped service runs
  as root, so those Macs are armed by their first use. A policy that holds
  only suite settings is never read by root in normal use; run
  `sudo hkdfguard status --service-name <any service>` once to arm such a
  Mac. Until then, each process that reads the policy without being root
  logs once that production mode is not recorded. A root process that
  can't write the marker logs why (`log show
  --predicate 'subsystem == "com.hkdfguard"'`) and carries on.
- **Why there.** It sits beside the local policy and the machine KEKs, not
  in `/Library/Managed Preferences`: macOS owns that folder and clears a
  domain's file when its profile is removed, which is the event the marker
  has to outlive.
- **What it is not.** A tripwire for a lost policy, not a defence against
  root: whoever can delete a root-owned `policy.plist` can delete the
  marker too. It does not notice a policy replaced by a weaker one. And
  while MDM replaces a profile, calls can briefly fail with `-9`.
- The uninstaller leaves the marker in place, like the KEKs and the policy.

### KEK suites in the policy

Two more settings choose the [KEK suite](#kek-suites). They apply to every
service, user-scoped and machine-scoped alike, and a policy may hold only
them: it then leaves every service user-scoped, as no policy does.

| Setting | Values | Without it |
|---|---|---|
| `KekSuite` | `ML-KEM-1024` or `P-256` | `ML-KEM-1024`, also with no policy at all |
| `RequirePostQuantum` | a boolean (`<true/>`, `<false/>`; not `<integer>`) | `false` |

```xml
<dict>
  <!-- The opt-in to classical KEKs, e.g. for Macs before macOS 26: -->
  <key>KekSuite</key><string>P-256</string>
</dict>
```

- **`KekSuite`** is what `hkdfguard_create_kek` (and `hkdfguard provision`)
  creates. A Mac that can't create that suite -- ML-KEM-1024 needs macOS 26
  or later -- fails with `-3` (`PROVIDER_UNAVAILABLE`) and logs why; it
  never quietly creates a P-256 KEK instead, so the default can't silently
  mean nothing. It doesn't touch existing KEKs: a KEK keeps the suite it was
  provisioned with, and provisioning never replaces one.
- **`RequirePostQuantum`** refuses what is left of P-256: a P-256 KEK can't
  wrap or be provisioned (`-18`), and a `0x01` payload can't be unwrapped
  (`-12`). Its existence, fingerprint and suite can still be read, so
  `hkdfguard status` shows it, flagged, and `hkdfguard retire` removes it.
  `KekSuite` `P-256` with `RequirePostQuantum` `true` contradict each other,
  and make the policy invalid.

`hkdfguard status` prints what the policy provisions and each KEK's suite;
an application can read a KEK's with `hkdfguard_kek_suite`.

### Moving to post-quantum KEKs

A KEK's suite can't change, so a P-256 service moves by rotation:

1. Make sure the policy provisions ML-KEM-1024 (no `KekSuite`, or
   `ML-KEM-1024`), on macOS 26 or later.
2. `hkdfguard retire` the old KEK, `hkdfguard provision` a new one, and
   wrap the service's DEKs again under it -- or, to keep the old payloads
   readable while the new ones go out, provision under a new service name
   and retire the old one last (see [If a KEK is compromised](#if-a-kek-is-compromised)).
3. Once no service has a P-256 KEK left (`hkdfguard status`), set
   `RequirePostQuantum` so none can come back.

### Encrypt and decrypt sessions in the policy

Nine more settings govern how [encrypt and decrypt](#encrypt-and-decrypt)
keep a DEK, and how old it may be. They are the Linux policy's `[session]`
and `[payloads]` tables and the Windows registry values, with the same
defaults and ranges; macOS has no
isolated-memory setting (Linux `use_secretmem`, Windows
`SessionUseVbsEnclave`), so one set there is an unknown setting like any
other. They apply to every service, user- or machine-scoped, and need no
other setting: with no policy at all, the defaults apply.

| Key | Type | Default | Range | Meaning |
|---|---|---|---|---|
| `SessionRefreshSeconds` | integer | 60 | 1–300 | Seconds between refreshes: how soon a revoked KEK, a changed policy or a replaced key file is noticed |
| `SessionMaxRefreshFailures` | integer | 3 | 0–100 | Consecutive refresh failures before a session's keys are wiped (`-112`). 0 keeps them however many fail, and needs `SessionAllowFailOpen` |
| `SessionAllowFailOpen` | boolean | false | | Allows `SessionMaxRefreshFailures` 0 (event 1010 for each session opened so) |
| `SessionIdleSeconds` | integer | 900 | 1–86400 | Seconds unused before a session is wiped |
| `SessionMaxSessions` | integer | 8 | 1–64 | Most sessions in one process (`-113` past it), across every caller identity together: a process that changes its credentials holds one session per identity for each key file, and each counts |
| `SessionMaxWrappedSessions` | integer | 16 | 1–256 | Most [wrapped-key sessions](#encrypting-with-a-wrapped-key) in one process (`-113` past it), counted apart from `SessionMaxSessions`. Lowering it ends no open session |
| `SessionRequireLockedMemory` | boolean | true | | Refuse to open a session whose keys can't be locked into RAM (`-118`). False opens it unlocked, with event 1012 |
| `PayloadEncryptMaxAgeSeconds` | integer | none | 60–315360000 | A DEK older than this no longer encrypts (`-119`); it still decrypts. See [DEK age](#dek-age-and-re-wrapping) |
| `PayloadMaxAgeSeconds` | integer | none | 60–315360000 | A DEK older than this can't be used at all (`-120`) |

```xml
<dict>
  <key>SessionRefreshSeconds</key><integer>30</integer>
  <key>SessionMaxRefreshFailures</key><integer>2</integer>
  <key>SessionIdleSeconds</key><integer>300</integer>
  <key>SessionMaxSessions</key><integer>4</integer>
  <key>PayloadEncryptMaxAgeSeconds</key><integer>7776000</integer>  <!-- 90 days -->
  <key>PayloadMaxAgeSeconds</key><integer>31536000</integer>        <!-- 365 days -->
</dict>
```

They are checked as strictly as the rest: a value out of range, a wrong
type, `SessionMaxRefreshFailures` 0 without `SessionAllowFailOpen`, or
`PayloadEncryptMaxAgeSeconds` greater than `PayloadMaxAgeSeconds` makes
the whole policy invalid (`-9` from every call). The policy is read when a
session opens and by every refresh, so a change reaches an open session at
its next refresh. A new `SessionRefreshSeconds` applies from the next
scheduled attempt, and an invalid policy is a failed refresh. A policy that
holds only these settings is still a policy, and
`hkdfguard_machine_policy` reports them all under `session` (the age limits
only when set): once a root process has read
it, the Mac is in production mode (see
[When the policy goes away](#when-the-policy-goes-away)).

### Envelope delivery in the policy

Five settings govern [envelope delivery](#delivering-a-dek-in-an-envelope)
and [sealed secrets](#delivering-a-secret-sealed).
They are the Linux policy's `[delivery]` table, with the same defaults and
ranges, and they apply to user-scoped services only.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `DeliveryPinnedSigners` | dictionary: service name → array of 1 to 16 fingerprints (64 hex characters) | none | The ML-DSA-87 keys that may sign envelopes for a service. `hkdfguard delivery-signer fingerprint --service-name` prints the entry. A service with no entry accepts no envelope |
| `DeliveryRequireSigned` | boolean, or array of service names | `false` | The services for which `hkdfguard wrap` refuses `--dek-stdin` and `--dek-file`. `true` is every service |
| `DeliveryRequireSignedSecrets` | boolean, or array of service names | `false` | The same for `hkdfguard protect`: the services for which it refuses `--secret-stdin` and `--secret-file` |
| `DeliveryMaxEnvelopeLifetimeSeconds` | integer, 60 to 86400 | 3600 | The age, from `created_at`, at which an envelope or sealed secret is refused, even if its sender allowed longer. A longer lifetime is no reason to refuse by itself |
| `DeliveryClockSkewSeconds` | integer, 0 to 3600 | 300 | How far ahead of this Mac's clock an envelope's `created_at` may be |

```xml
<key>DeliveryPinnedSigners</key>
<dict>
    <key>com.example.orders</key>
    <array><string>9b1f…64 hex characters…c2e0</string></array>
</dict>
<key>DeliveryRequireSigned</key>
<array><string>com.example.orders</string></array>
```

The policy is invalid, and every call fails closed with `POLICY_INVALID`,
when a setting has the wrong type or is out of range; when a service name
is not valid or appears twice; when `DeliveryRequireSigned` names a service
with no pinned signer, or is `true` with none pinned at all (the service
could then receive no DEK); when it is set on a Mac before macOS 26, which
can't open an envelope; and when either setting names a machine-scoped
service, or `DeliveryRequireSigned` is `true` while `MachineServices` lists
any (they can't receive envelopes). Pinning signers alone is valid on any
macOS. `DeliveryRequireSignedSecrets` follows `DeliveryRequireSigned`'s
rules, and neither implies the other.

Upgrade the library and CLI to 0.9.4 on every Mac **before** installing a
profile with these settings: an older library treats them as unknown
settings, and an unknown setting makes the policy invalid. For
`DeliveryRequireSignedSecrets` the version is the first after 0.9.5.

What the settings do not do:

- **`DeliveryRequireSigned` binds the CLI, not the C ABI.** A program that
  already holds a DEK and calls `hkdfguard_wrap_dek` is not refused: the
  library can't tell how that DEK reached the program. The setting is about
  how an operator or a pipeline hands a DEK to `hkdfguard wrap`. Record 1002
  carries `delivery=plaintext` for every such wrap, and 1015 for a wrap from
  an envelope, so the audit trail shows which happened.
- **A policy puts the Mac in production mode.** Envelope delivery needs
  pinned signers, so it needs a policy, with everything
  [When the policy goes away](#when-the-policy-goes-away) says about one.

### The service account and its runner group

Run the service's LaunchDaemon as a dedicated account that cannot log in,
and make it the only member of the `RunnerGroup`. People must never be
members: the group is what can read the KEK file.

```sh
sudo dseditgroup -o create -r "Orders service" _orders
sudo dscl . -create /Users/_orders UserShell /usr/bin/false   # plus UniqueID, PrimaryGroupID, IsHidden 1, NFSHomeDirectory /var/empty
sudo dseditgroup -o edit -a _orders -t user _orders
```

The library refuses a `RunnerGroup` that covers too many accounts (`staff`,
`everyone`, `localaccounts`, `admin`, `com.apple.access_ssh`, …), whatever
name it goes by: the check is on the group's gid. It also refuses a group
that has root as a member, which is what a group with one of those nested
inside it looks like. It can't tell a small group of people from a small
group of service accounts; that part is yours.

The KEK file's group is checked against the policy on every use, not just
when the KEK is created -- with every check above, not only its name: if
a broad group is later nested into the `RunnerGroup` (so root becomes a
member), or the name comes to mean a broad group's gid, every call for the
service fails with `-19` even though the file's gid hasn't changed. Fix the
group, then rotate the KEK: whoever the group admitted meanwhile may have
read it. If you change a service's `RunnerGroup`, the
existing file still belongs to the old group, and every call for that
service fails with `-19` (the log names both groups) until you move it:

```sh
sudo chgrp _orders2 "/Library/Application Support/HkdfGuard/keks/com.example.orders.kek"
```

Do the same for the service's wrapped key files. Members of the old group
could read the KEK file until then; if they should never have had it,
retire the KEK and provision a new one instead. Removing a `RunnerGroup`
calls for `chmod 600`.

### Provisioning, wrapping and retiring

```sh
sudo hkdfguard provision -sn com.example.orders            # security admin
# machine KEK provisioned for service "com.example.orders" at
#   /Library/Application Support/HkdfGuard/keks/com.example.orders.kek (runner group: _orders)
# fingerprint: 3f1c…e09a -- record this; retire requires it

printf '%s' "$DEK_B64" | sudo hkdfguard wrap \
    -kf /Library/Application\ Support/Orders/keys/dek.key -sn com.example.orders \
    --dek-stdin -fp 3f1c…e09a                               # deployment admin

sudo hkdfguard retire -sn com.example.orders -fp 3f1c…e09a # security admin
```

- **The role is checked against the admin behind `sudo`**: the account that
  logged in to the session, which `sudo` doesn't change. `sudo` alone isn't
  enough. Root itself is trusted: a root login, or a process with no login
  behind it and no `sudo` (a LaunchDaemon, an MDM script). Where the
  session records no login but `sudo` was used (a cron job, say), the
  account `sudo` ran for is checked instead. An admin who can't be
  identified, or whose membership can't be looked up, is refused.
- **The roles bind only admins whose `sudo` is limited to `hkdfguard`.**
  They are enforced by this tool, not by the library or the system: an
  admin with unrestricted `sudo` is root, and root can do either role's
  work without it. To separate the roles, give each group a sudoers rule
  for its own commands only. Pin the deployment admins' `wrap` rule to the
  key file paths they may write: `wrap` runs as root, so it writes its
  output wherever `--key-file-path` says. It limits the damage a loose rule
  can do: it writes only under the folders key files may be in (see
  [Where key files may be](#where-key-files-may-be));
  `--force` replaces only an existing wrapped key, never any other file; a
  path containing `..` is refused under `sudo`; and nothing is written
  among hkdfguard's own files (machine KEKs, the policy, the installed
  tool).

  Write the rule out in full, ending in `--dek-stdin`, rather than ending
  it in a wildcard:

  ```
  %orders-deploy ALL = (root) /usr/local/bin/hkdfguard wrap -kf /Library/Application\ Support/Orders/keys/dek.key -sn com.example.orders --dek-stdin -fp [0-9a-f]*
  ```

  sudo's `*` matches spaces too, so a rule ending `-kf /Library/Application\ Support/Orders/keys/*`
  also allows whatever is added after the path: another `-sn`, `--group`,
  `--force`, `--dek-file`. And `--dek-file` should not be left open: under
  `sudo` the tool reads as root, so it accepts any root-only file. Its
  error messages then say whether that file is over 64 bytes, valid base64
  and how long it decodes to, and a file that does hold a 32-byte base64
  key (another pipeline's DEK) is wrapped for this admin's service.
- **The Secure Enclave work runs in a one-off LaunchDaemon job.** The
  Secure Enclave binds a key to the context it was created in, so a key
  made from Terminal, `sudo` included, would be unusable by the service's
  daemons. `provision` and `wrap` hand that step to a short-lived system job
  running the same `hkdfguard` executable. The DEK goes to it through a FIFO
  in a root-only folder, so it never touches disk. That folder is made in
  `/Library/Application Support/HkdfGuard/v1/jobs`, and the job runs only if
  it and every folder above it are owned and writable by root alone, so no
  other account can swap the job's definition, its DEK channel or its answer.
  If the CLI dies before sending the DEK, the job gives up after 30 seconds
  and removes its folder; a folder left by a crashed run is removed on the
  next one. The job's side runs only as that LaunchDaemon job: started from
  a login session (`sudo hkdfguard __system-job …`), it refuses, so a
  second administrator can't race a live job for its DEK. Interrupted
  (Ctrl-C, `kill`) while a job runs, the CLI first stops the job and
  removes its folder, then exits. The job runs only if the
  `hkdfguard` executable, the library it loaded and every other library
  loaded into it outside the system's own are root's and writable only by
  root, which the installed package's are; a build run from a source tree
  is refused. That check runs once dyld has loaded those libraries, so it
  stops the tool going on with one it shouldn't trust; it can't keep that
  library's start-up code from running.
- **`wrap` gives the key file to the `RunnerGroup`** (`0640`) unless
  `--group` says otherwise, so the daemons can read it.
- **`retire` deletes the KEK file** after confirming the fingerprint, and
  writes audit event 1004. Every payload wrapped under it stops unwrapping,
  unless the file comes back from a snapshot or backup (see "If a KEK is
  compromised").

### What the runtime can and can't do

The application calls the same functions as for a user-scoped KEK. For a
machine-scoped service:

- **Only LaunchDaemons can unwrap.** A process in a login session
  (Terminal, `sudo` from it, a GUI app, SSH) gets `-18`
  (`KEK_ACCESS_DENIED`). The library refuses those sessions itself, and the
  Secure Enclave would refuse them anyway: a key created by a daemon can't
  be used from a login session.
- **Only root and `RunnerGroup` members can read the KEK file**; anyone else
  gets `-18`. A file whose group is not the policy's current `RunnerGroup`
  is refused with `-19`, for every caller.
- **The KEK file** is `/Library/Application Support/HkdfGuard/keks/<service>.kek`,
  `root:<RunnerGroup>` `0640` (`0600` with no `RunnerGroup`). A P-256 KEK's
  (format 1) holds the public key and the Secure Enclave key blob; an
  ML-KEM-1024 KEK's (format 3) holds the suite, the 32-byte fingerprint,
  the ML-KEM blob, the stored ciphertext and the P-256 blob, and no public
  key. A format 2 file, from a build before the suite became a hybrid, is
  not read: it reports `-19`, and `retire --corrupt` removes it. Either way
  `status` and `retire` read the fingerprint from the file, without the
  Secure Enclave. The blob is usable only by this
  Mac's Secure Enclave, in the system context, after the first unlock since
  boot (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`). `provision`
  excludes the `keks` folder from Time Machine; local APFS snapshots still
  hold it. A file that
  isn't root's, that anyone else can write, that others can read, that has
  an access control list allowing anything (even read: it would let
  accounts outside the `RunnerGroup` copy the key), or that this library
  didn't write is `-19` (`KEK_INVALID`). Of those, `retire
  --corrupt` deletes only a file whose content is bad; wrong ownership or
  permissions on a sound file are to be fixed, not retired.
- **Root is trusted.** Root can read the file and install a LaunchDaemon, so
  an admin who can `sudo` can ultimately use the key, as with every secret
  store on macOS. If admins reaching a Mac over SSH is a concern, turn off
  Remote Login through MDM, and forward the `com.hkdfguard` log to your SIEM.

### Verifying it on a Mac

`scripts/verify-machine-scope.sh` runs the whole flow against this repo's
builds, as root, once per KEK suite (ML-KEM-1024 by default, then P-256
through `KekSuite`):
- provisioning, with both role refusals, and the KEK file in its suite's
  format;
- wrapping in the system job, the payload naming the suite;
- a `nobody` LaunchDaemon unwrapping, while root in Terminal and an account
  outside the group are refused;
- for P-256, `RequirePostQuantum`: the KEK flagged by `status`, refused for
  wrap, provision and unwrap, and still retirable;
- `retire`.

Before macOS 26 the ML-KEM pass only checks that provisioning refuses
rather than creating a P-256 KEK.

It cleans up after itself, and refuses to run where a real policy exists.

```sh
sudo bash scripts/verify-machine-scope.sh
```

## Command-line tool: `hkdfguard`

Provisions, wraps, and retires KEKs for pipelines. Provisioning and
wrapping go through the C ABI above only; `retire` additionally deletes the
keychain item itself, since the library deliberately exports no delete;
`decrypt` decrypts one value (see [Decrypting a value](#decrypting-a-value));
`delivery-key` and `delivery-signer` are for
[delivering a DEK in an envelope](#delivering-a-dek-in-an-envelope);
`rewrap` re-wraps a key file in place (see [DEK age and re-wrapping](#dek-age-and-re-wrapping)).
Nine commands:

```
hkdfguard provision --service-name|-sn <name>

hkdfguard status --service-name|-sn <name>

hkdfguard wrap --key-file-path|-kf <path> \
                             --service-name|-sn <name> \
                             ( --dek-stdin | --dek-file <path> |
                               --dek-envelope-stdin | --dek-envelope-file <path> ) \
                             [--group|-g <name>] [--fingerprint|-fp <64 hex chars>] [--force|-f]

hkdfguard protect --service-name|-sn <name> --secret-name|-sid <name> \
                  ( --secret-stdin | --secret-file <path> |
                    --secret-envelope-stdin | --secret-envelope-file <path> ) \
                  ( --key-file-path|-kf <path> [--group|-g <name>] [--force|-f] | --stdout ) \
                  [--fingerprint|-fp <64 hex chars>] [--base64]

hkdfguard rewrap --key-file-path|-kf <path> --service-name|-sn <name> [--fingerprint|-fp <64 hex chars>]

hkdfguard retire --service-name|-sn <name> \
                               ( --fingerprint|-fp <64 hex chars> | --corrupt )

hkdfguard decrypt --key-file-path|-kf <path> --service-name|-sn <name> \
                  --algorithm|-alg <aesgcm256|chachapoly> \
                  ( --value|-v <base64> | --value-stdin | --value-file <path> ) \
                  ( --secret-name|-sid <name> [--purpose configuration|cache] |
                    --purpose none | --aad-hex <hex> ) [--raw | --base64]
```

- **`provision`** creates the KEK for `<name>` if it doesn't exist. The only
  command that creates keys; idempotent. As on Linux and Windows it always
  calls `hkdfguard_create_kek`, which for an existing KEK loads the keychain
  item and rebuilds the Secure Enclave key from it, so a KEK that exists but
  can't be used fails here, at deployment, not at the first wrap; a second
  run reports "already provisioned …; verified" and exits 0. Prints the
  keychain mode it used, the KEK's suite (`ML-KEM-1024`, or `P-256` where
  the policy's `KekSuite` opts in; see [KEK suites in the policy](#kek-suites-in-the-policy)),
  and its **fingerprint** (see [KEK suites](#kek-suites)) — record it. On "already provisioned", compare it with the
  recorded value: a mismatch means the KEK under that name is not the one
  you provisioned.
- **`protect`** is `wrap` for a [secret](#wrapping-a-secret), bound to
  `--secret-name`. It makes every check `wrap` makes, and `--force` replaces
  only a wrapped secret. One trailing newline of the input is ignored; give a
  secret that is binary, or that ends in a newline, as `--base64`. `--stdout`
  prints the payload as one line of base64 for you to store, and everything
  else on standard error. Machine-scoped services take a plaintext secret,
  with the deployment role, as `wrap` takes a plaintext DEK.
- **`status`** reports the keychain mode, the suite the policy provisions,
  whether a KEK exists for `<name>` (`present`, `absent`, or `corrupt`), and
  its fingerprint and suite -- flagging a P-256 KEK the policy's
  `RequirePostQuantum` refuses. Read-only: it
  never creates or deletes anything, so it is the safe way to check a
  service's KEK against its recorded fingerprint, or which keychain mode a
  build of the CLI runs in. Exits `0` when the keychain gave a definite
  answer and `1` when it could not (`-18`, `-100`, no enclave).
- **`rewrap`** re-wraps the key file at `<path>` in place under `<name>`'s
  KEK: the same DEK, with the same `dek_created_at`, a new salt and nonce.
  It reads the file with every check `hkdfguard_open_file` makes, unwraps
  and wraps again inside the library (the DEK never reaches the CLI), and
  replaces the file atomically, keeping its owner, group and mode; it
  refuses if the file changed while it worked. Prints the old and new KEK
  fingerprints (the same on macOS, where a service has one KEK) and the
  DEK's creation time; event 1016. `--fingerprint` makes it refuse unless
  the service's KEK is that one. Refuses machine-scoped services, and
  `wrap`'s DEK and ownership flags.
- **`retire`** deletes the KEK for `<name>`, but only if its current
  fingerprint equals `<hex>` exactly; a mismatch, a KEK that can't be read
  (`-18`, `-19`, `-100`), or no KEK at all deletes nothing. The only command
  that deletes keys, and the only supported way to remove a
  data-protection-mode KEK, which Keychain Access and `security` cannot see.
  It must run in the same keychain mode as the KEK (the bundled CLI for
  data-protection) and refuses if the library's mode and the executable's
  entitlements disagree. It deletes exactly one item: it lists every
  matching item and refuses if there is more than one (in legacy mode the
  search list can span several keychains), re-reads that item by its
  persistent reference, re-checks the fingerprint from the item's own stored
  blob, and deletes by that reference, so an item swapped in after the check
  cannot be the one removed. In **legacy** mode it can only delete an item
  the CLI binary itself created: the login keychain lets only an item's
  creator change or delete it, so a KEK that a `dlopen`/FFI host created
  through `hkdfguard_create_kek` is refused (`errSecInvalidOwnerEdit`,
  nothing deleted). Retire such a KEK from the creating application, or
  confirm its fingerprint with `status` and then remove it with
  `security delete-generic-password -s <name> -a kek-v1`; that command has
  no fingerprint check of its own, so run `status` first. See "If a KEK is
  compromised" above for when to retire at all.
- **`retire --corrupt`** removes an item the library reports as
  `kekCorrupted` (`-19`) — present but not reconstructable into a key, so
  it has no fingerprint to confirm. It deletes only when the status is
  exactly `-19`, and only after proving the Secure Enclave works in this
  session: it creates a throwaway, never-stored enclave key under the same
  access policy, reconstructs it from its data representation as the
  library does, and uses it once. Otherwise a healthy KEK that merely
  failed to load (locked session, SSH without a GUI login) could look
  corrupt and be deleted. A valid KEK, a missing one, or one the keychain
  won't let it read (`-18`, `-100`) is never deleted. Like `retire`, it
  acts on exactly one item, by persistent reference, after confirming that
  item's own blob is the unreconstructable one. Afterwards the service can
  be provisioned again. `--fingerprint` and `--corrupt` are mutually
  exclusive. For a **machine-scoped** service `-19` is not enough, because
  the library also reports it for a sound KEK file it refuses to trust (a
  stray `chmod`, an added ACL, a folder someone else can write). The file is
  deleted only if its own content is bad: it is not a KEK file, or it is a
  well-formed one whose key the Secure Enclave can't rebuild, or that isn't
  the key it records. That is judged by a one-off system job, the only
  place a machine KEK loads, with the enclave proven usable there, and the
  file deleted must still hold exactly the bytes that were judged. A file
  whose key loads is never deleted: restore its ownership and permissions,
  then use it or retire it with `--fingerprint`.
- **`wrap`** wraps the pipeline's existing 32-byte DEK — base64, read from
  **stdin** (`--dek-stdin`) or a **file** (`--dek-file`), exactly one of the
  two — under the already-provisioned KEK and writes the 133-byte payload to
  `<path>`. It never creates a KEK (an unprovisioned service is an error
  naming the `provision` command) and never generates a DEK. There is
  deliberately no `--dek <base64>` argument: an argv value is visible to
  every process via `ps` and lands in shell history. `--dek` is refused
  with an explanation.
  - *`--group|-g <name>` (as on Linux and Windows).* The file is written
    `0600` (owner read/write) by default. With `--group` it is `0640` and
    given that group, so the group's members can read it too. The group is
    set on the open file before a byte is written. Name a dedicated group
    for the service that unwraps the key, one you belong to (or run as
    root); a group name or a numeric gid both work. Groups that cover
    essentially every account or the administrators -- `staff`,
    `everyone`, `localaccounts`, `netaccounts`, `admin`, `wheel`, `nobody`,
    `nogroup`, and gid 0 -- are refused, by resolved gid, before the DEK is
    read.
  - *`--dek-file` rules (same as the Linux tool).* The file must be a
    regular file -- a symbolic link is refused, never followed, and a FIFO
    or device is refused without blocking -- owned by root or by the user
    running the CLI, and grant no access to group or others (for example
    mode `0400` or `0600`; the owner's bits aren't checked). This is
    stricter than what `hkdfguard_open_file` asks of a key file, which may
    be group- or world-readable: the DEK file holds the plaintext key, the
    key file only ciphertext. Every check is made on the opened descriptor,
    so it describes the file that is read. A file carrying an access
    control list is refused too, whatever its mode bits: an ACL can grant
    read to anyone. So is a file whose ACL can't be read at all, and a file
    on a volume mounted with ownership ignored (a disk image or removable
    media), where every file reports whoever asks as its owner, or on one
    mounted by another user.
  - *No symbolic link above a path (same as the Linux tool).* Neither
    `--key-file-path` nor `--dek-file` may be reached through a symlinked
    folder: whoever could plant one where the operator writes could redirect
    a `wrap --force` into overwriting a file elsewhere, or make `wrap` read a
    DEK they put somewhere else. `..` is resolved as text first, and the
    opened file is confirmed to be the one at the checked path. macOS's own
    root-owned links -- `/tmp`, `/var`, `/etc` into `/private` -- are
    accepted: a link owned by root in a root-owned folder no one else can
    write is followed to its real folder; any other link is refused.
  - *Input handling (same as the Linux tool).* At most 64 bytes are
    accepted -- base64 of a 32-byte DEK is 44 characters -- and anything
    longer is refused before it is read in full. One trailing newline (or
    CRLF) is ignored and nothing else: leading spaces, trailing spaces, or a
    second newline make the input invalid base64. A leading UTF-8
    byte-order mark (PowerShell, .NET) is skipped; UTF-16 input is refused
    with a message saying how to send UTF-8. `--dek-stdin` refuses an
    interactive terminal, where a typed or pasted DEK would be echoed and
    kept in the scrollback. Decoding is strict, padded standard base64, in
    constant time with respect to the text, and every malformed input gets
    the same fixed message, which quotes none of it. The text and the decoded DEK live in one
    fixed-size buffer locked into memory with `mlock` (a warning is printed
    if the lock is refused), are never held as a string, and are zeroed on
    every exit path.
  - *Output file.* Created with POSIX `0600` permissions set at creation
    (owner read/write, nothing for anyone else). Any access control list the
    folder would pass on to a new file is stripped before the payload is
    written -- a folder's inheritable ACE would otherwise make the file
    readable by principals the mode doesn't show -- and if it can't be
    stripped nothing is written. Then the file and its
    directory entry are flushed to the storage device (`F_FULLFSYNC`)
    before `wrap` exits `0`, so a pipeline may safely discard its plaintext
    DEK at that point. On any failure after creation the partial file is
    removed. `0600` fits the one-user model (see "Everything runs as one
    macOS user" above): the user who wraps owns the file and is the same
    user whose application unwraps it. If a deploy step later copies or
    `chown`s the file to another account, that account must also be the one
    holding the KEK.
- **`wrap --fingerprint`** pins the KEK. `wrap` is the one operation that
  commits a secret to a KEK, so it always prints the fingerprint of the KEK
  the payload was actually sealed to (bytes 0–31 of the payload), and with
  `--fingerprint <hex>` it refuses to write the file unless that value
  equals the one recorded at `provision` time. Without the pin, a keychain
  item swapped for a different enclave key before the wrap would be noticed
  only at unwrap (`-16`), after the DEK had already been sealed to the wrong
  key. The check is made on the returned payload, not through a separate
  fingerprint call, so there is no window between "which KEK?" and "wrap
  under it". It is the normal way to wrap: use it in every scripted
  pipeline, and always on a service's first wrap, which nothing else can
  check (see [A KEK item can be planted ahead of time](#a-kek-item-can-be-planted-ahead-of-time)).
  When a wrap has neither `--fingerprint` nor an existing key file to pin
  to, `wrap` prints a warning on stderr; it still exits `0`. ABI consumers
  get the same guarantee by comparing the first 32 bytes of the payload
  `hkdfguard_wrap_dek` returns against their recorded fingerprint before
  storing it.
- **`--force`** replaces an existing wrapped key at `<path>`, and nothing
  else. The file there must read as a wrapped key: 133 bytes, a suite this
  library implements, a fingerprint that isn't all zeros. Any other file is
  refused and left untouched, whoever runs the command; remove it yourself
  if it really should be replaced. (This is stricter than the Linux tool,
  which replaces any file up to 64 KiB. `wrap` is often run as root by
  admins whose `sudo` is limited to it, and must not double as a way to
  destroy some other file.)
  The replacement is atomic. The new key is written to a temporary file in
  the same folder (`.hkdfguard-<random>.tmp`), given its group and
  permissions and flushed, then renamed over the old one. Anything that
  fails before the rename (a `--group` you can't give, a full disk) leaves
  the old key file exactly as it was. Only then are the old file's contents
  securely overwritten: eight alternating zero/random passes, each flushed
  with `F_FULLFSYNC`. If that last step fails, the new key is in place and
  the command exits `1`, saying so.
  When `--fingerprint` is not given, the KEK the existing file was wrapped
  under is the pin. A wrap under a different KEK is
  refused, with both fingerprints named. To move a service to a deliberately
  replaced KEK (re-provisioned after `retire`), name the new KEK with
  `--fingerprint`. Either mismatch is detected before anything is written,
  so the existing file is left intact. It only ever
  touches a **regular file with a single link**: a symlink at `<path>` is
  refused rather than followed (`O_NOFOLLOW` + `fstat`), and so is a file
  with more than one hard link, since overwriting it would also destroy
  whatever other file shares its contents. A FIFO, device, or directory is
  refused too.
- **Reserved locations.** `wrap` never writes a key file among hkdfguard's
  own files: the machine KEK folder, the installed tool's folder
  (`/Library/Application Support/HkdfGuard/v1`), `/Library/Managed
  Preferences`, or directly in `/Library/Application Support/HkdfGuard`
  (where the local `policy.plist` and the production-mode marker live; a
  folder root made beneath it is fine). Run as root, it also refuses a
  `<path>` containing `..`, so a sudoers rule that pins `wrap` to a folder
  can't be walked out of. And whoever runs it, it refuses a `<path>`
  outside the folders key files may be in (see
  [Where key files may be](#where-key-files-may-be)).

Exit codes: `0` success, `1` runtime failure, `2` argument error (usage
printed). Nothing persistent is touched until every argument is validated.
Each flag may be given once, and a flag's value may not start with `-`:
`wrap -kf --force ...` is an argument error, not a key file named
`--force`. Write a path that starts with `-` as `./-name`.

The CLI ships in two builds of the same source, and the build decides the
keychain mode:

| Build | Keychain mode | Use it to |
|---|---|---|
| `hkdfguard` (plain executable) | legacy | provision and wrap for consumers that run in legacy mode — any `dlopen`/FFI host |
| `hkdfguard.app` (app bundle) | data-protection | provision, wrap, and retire for consumers that are Team-signed app bundles in the same `com.hkdfguard.keys` access group |

The installer package installs both (see
[Installing on a machine](#installing-on-a-machine)). The legacy-mode CLI is
on `PATH` as `/usr/local/bin/hkdfguard`; run the
data-protection build by the executable inside its bundle:

```sh
"/Library/Application Support/HkdfGuard/v1/hkdfguard.app/Contents/MacOS/hkdfguard" \
    status -sn com.example.ingest   # prints "keychain: data-protection"
```

Its access group is prefixed with the signing Team ID
(`<TeamID>.com.hkdfguard.keys`), so only apps signed by that same Team can
share the KEKs it provisions. An app signed by a different Team uses its own
group, and provisions either from inside that app through
`hkdfguard_create_kek`, or with a bundled CLI built from this source under
its own Team.

Example pipeline use:

```sh
hkdfguard provision -sn com.example.ingest      # prints "fingerprint: <hex>" -- record it
printf '%s' "$DEK_B64" | hkdfguard wrap -kf ~/.hkdfguard/ingest/ingest.key -sn com.example.ingest \
    --dek-stdin -fp <recorded fingerprint>                     # refuses if the KEK is not that one

# Later, after migrating everything to a new service name:
hkdfguard retire -sn com.example.ingest -fp <fingerprint printed by provision>
```

### Delivering a DEK in an envelope

`--dek-stdin` and `--dek-file` hand `wrap` the DEK in the clear: whatever
carried it to this Mac (a CI variable, an SSH session, a file on the way)
saw it. An **envelope** carries it encrypted to a key only this Mac's Secure
Enclave holds, signed by a key the policy names, valid for minutes and
accepted once. The format is the one the Linux and Windows tools read
(`docs/specs/dek-delivery-v1.md`): ML-KEM-1024, AES-256-GCM, ML-DSA-87.

It is for **user-scoped services on macOS 26 or later**. A Mac opens
envelopes and does not make them: a pipeline seals and signs with the Linux
`hkdfguard`, and `seal-dek`, `signer-key` and `attach-signature`
are refused here.

```
hkdfguard delivery-key create --service-name|-sn <name> --public-key-out <path>
hkdfguard delivery-key rotate --service-name|-sn <name> --public-key-out <path>
hkdfguard delivery-key retire --service-name|-sn <name> --fingerprint|-fp <64 hex chars>
hkdfguard delivery-key show   --service-name|-sn <name> ( --public-key-out <path> | --stdout ) [--previous]
hkdfguard delivery-signer fingerprint --public-key <path> [--service-name|-sn <name>]
```

Once, on the pipeline's side (Linux), make the signer key and
keep its private half where only the pipeline can use it:

```sh
hkdfguard signer-key create --private-key-out signer.key --public-key-out signer.pub
```

Once, on the Mac, as the user the service runs as:

```sh
hkdfguard provision -sn com.example.orders                  # the KEK, as before
hkdfguard delivery-key create -sn com.example.orders --public-key-out orders.ek
# prints the delivery key's fingerprint -- record it, and give orders.ek to the pipeline

hkdfguard delivery-signer fingerprint --public-key signer.pub -sn com.example.orders
# prints the <key>/<array> entry for DeliveryPinnedSigners; an administrator
# puts it in the policy (see "Envelope delivery in the policy")
```

For each delivery, the pipeline seals to that key and the Mac wraps:

```sh
# Pipeline (Linux):
printf '%s' "$DEK_B64" | hkdfguard seal-dek --service-name com.example.orders \
    --to orders.ek --to-fingerprint <fingerprint from delivery-key create> \
    --expires-in 15m --dek-stdin --sign-key signer.key --out dek.envelope

# Mac:
hkdfguard wrap -kf ~/.hkdfguard/orders/orders.key -sn com.example.orders \
    --dek-envelope-file dek.envelope -fp <KEK fingerprint from provision>
```

`wrap` checks the envelope in a fixed order and stops at the first failure,
naming it by reason code (exit 1, nothing written): well-formed; sealed for
this service; sealed to this service's current or previous delivery key;
signed by a pinned signer; the signature verifies; neither past its sender's
expiry nor older than the policy allows; not delivered before. Only then is the Secure Enclave asked to open it and the
DEK wrapped under the KEK. The DEK is decrypted inside the library, into a
locked page with guard pages either side, and is never in the CLI's own
memory, on its command line or in a file. `--fingerprint`, `--group` and
`--force` work as they do for a plaintext DEK. The envelope is recorded as
delivered once the key file is in place; if writing the key file fails, the
same envelope can be delivered again.

To change the delivery key, `rotate` makes a new one and keeps the old as
the *previous* key, so envelopes already sealed to it still open; once the
pipeline seals to the new key, `retire` removes the previous one by its
fingerprint. A service has at most two. `show` writes the public half
again; `hkdfguard retire` of the KEK removes the service's delivery keys
and replay state with it.

`--public-key-out` never replaces a file, and its folder is reached as
`wrap` reaches a key file's: with no symbolic link on the way but macOS's
own root-owned ones. The file is made 0644 within that folder. Any folder the
caller can write to will do, so a `sudoers` rule that allows `delivery-key`
should fix the whole command line, the path included.

Where things are kept: the delivery key is a Secure Enclave key whose
handle is a keychain item beside the service's KEK (same service, accounts
`delivery-key-v1` and `delivery-key-prev-v1`, same keychain mode); the
replay state and a lock are in `~/Library/Application
Support/HkdfGuard/delivery/` (mode 0700, files 0600).

What to know before relying on it:

- **Machine-scoped services can't receive envelopes.** Their `wrap` runs
  through a root LaunchDaemon job, and envelope delivery is built for a
  service that launches and runs as a logged-in user. They keep
  `--dek-stdin` and `--dek-file`.
- **`DeliveryRequireSigned` does not bind programs that call the C ABI**
  (see [Envelope delivery in the policy](#envelope-delivery-in-the-policy)).
- **Deliver a service's envelopes in the order they were sealed.** Accepting
  one refuses every envelope created before it. Two sealed in the same
  second are both accepted, in either order.
- **The replay state is the user's own file.** The user the service runs as
  can delete it, and an envelope that has not expired could then be
  delivered again -- by that user, to that user's own service, giving the
  DEK it already had. Lifetimes of minutes bound it; `--expires-in` is the
  pipeline's to keep short and `DeliveryMaxEnvelopeLifetimeSeconds` the
  policy's.
- **A signer key signs envelopes and nothing else.** Give it no other use.
- **In legacy keychain mode a delivery key can be planted**, as a KEK can
  ([A KEK item can be planted ahead of time](#a-kek-item-can-be-planted-ahead-of-time)):
  another process of the same user could create the item first, with a key
  it also holds. `create` says when it found a key instead of making one;
  pin the fingerprint it prints in the pipeline (`--to-fingerprint`).
- **A delivery key does not survive a restore to another Mac**, as a KEK
  does not: it is bound to this Secure Enclave. Create a new one and pin its
  fingerprint in the pipeline.
- **CryptoKit's own copies can't be wiped.** The shared secret, the derived
  key and the cipher's key schedule live in CryptoKit's memory until it
  releases them. The DEK's own page is wiped before the call returns.

### Delivering a secret sealed

A secret for `protect` can arrive the same way, sealed to the same delivery
key and signed by the same pinned signers (`docs/specs/secret-delivery-v1.md`):

```sh
# Pipeline (Linux); hosts.toml names each host's delivery key and its fingerprint:
printf '%s' "$CERT_PASSWORD" | hkdfguard-pipeline seal-secret \
    --service-name com.example.orders --secret-name ssl.certificate \
    --hosts hosts.toml --expires-in 15m --value-stdin --sign-key signer.key --out sealed

# Mac:
hkdfguard protect -sn com.example.orders -sid ssl.certificate \
    --secret-envelope-file ssl.certificate.sealed \
    -kf ~/.hkdfguard/orders/ssl.certificate.key -fp <KEK fingerprint from provision>
```

Everything above holds for it, with these differences:

- It is sealed for one service **and one secret name**, and is refused under
  any other (`ERR_ENVELOPE_WRONG_SECRET`).
- **Each secret has its own order.** An older version of a secret is refused
  after a newer one, but different secrets, and the DEK, can arrive in any
  order.
- `DeliveryRequireSignedSecrets`, not `DeliveryRequireSigned`, makes it the
  only way for a service.
- A DEK's envelope given to `protect`, or a sealed secret given to `wrap`, is
  refused with the command that takes it.

### Decrypting a value

`decrypt` decrypts one value, as `hkdfguard_encrypt` or a port writes it,
and prints the plaintext. It calls `hkdfguard_decrypt` like any
application, so it needs only what the application needs: to read the key
file and use the service's KEK, with no admin role. For a machine-scoped
service that means the service's own processes, or root itself: an admin
running it through `sudo` is refused whatever their role (event 2008),
including from cron, where there is no login session for the library to
refuse. Its audit trail is the
library's: event 1008 with the CLI as `exe`, and 2011 on an authentication
failure. Like the other commands it hardens itself before it parses
anything.

```sh
# A value from encrypted configuration: strip the port's prefix first.
hkdfguard decrypt -kf "/Library/Application Support/HkdfGuard/keys/orders/key.bin" -sn com.example.orders \
    -alg aesgcm256 -sid ConnectionStrings:Db -v "${VALUE#enc::v*::}"

# Straight into the program that needs it, as exact bytes.
printf '%s' "$VALUE" | hkdfguard decrypt -kf "/Library/Application Support/HkdfGuard/keys/orders/key.bin" \
    -sn com.example.orders -alg chachapoly --purpose none --value-stdin --raw | consumer
```

- `--algorithm` is `aesgcm256` (the ports' format) or `chachapoly`.
- The value comes from `--value`, `--value-stdin` or `--value-file` (a
  regular file, not opened through a symlink). It is ciphertext, so an
  argument is acceptable. One trailing newline (`\n` or `\r\n`) on stdin
  or in a file is ignored; input is at most 1 MiB. A value that isn't one
  (`-116`) fails before the key file is read.
- The AAD is the ports' own: `"HkdfGuard.EncryptedConfiguration:"`
  (`--purpose configuration`, the default) or `"HkdfGuard.Cache:"`
  (`--purpose cache`), followed by `--secret-name` with ASCII letters
  upper-cased. `--purpose none` binds nothing, and `--aad-hex` gives it
  outright (`--aad-hex ''` is an empty AAD).
- The output is the plaintext and a newline (it must be UTF-8 and, on a
  terminal, free of control characters that could rewrite it), `--raw` for
  the exact bytes, or `--base64`. The value, the AAD and the plaintext are
  held in locked memory and wiped once the output is written. Exit status 0 on success, 1 on any failure
  (nothing is written to stdout), 2 for a usage error.
- `--secret-name` and the service are bound as the bytes received, with no
  Unicode normalization. A program that starts the CLI through Foundation's
  `Process` should know that `Process` converts arguments to decomposed
  form (NFD): a secret name `Café` arrives as `Cafe\u0301` and authenticates
  as a different name. Pass such names through `posix_spawn`, or as
  `--aad-hex`.

> Capturing the plaintext in a shell variable (`X=$(hkdfguard decrypt …)`),
> and above all exporting it, hands the secret to every child process, and
> to anyone who can read that process's environment (`ps -E` as the same
> user or root). Prefer piping `--raw` straight into the consumer.

## Project layout

| Target / package | Product | Purpose |
|---|---|---|
| `HkdfGuardNativeMacOS` | `HkdfGuardNativeMacOS.framework` | Embed in a signed macOS app; carries the public header |
| `HkdfGuardNativeMacOSDylib` | `libhkdfguard.dylib` | Flat shared library for `dlopen`-based FFI from arbitrary, often unsandboxed, host processes |
| `HkdfGuardNativeMacOSTests` | `.xctest` | Swift Testing suites for the C entry points and for the CLI as a real subprocess |
| `hkdfguard-cli/` | `hkdfguard` | SwiftPM package for the CLI; links the dylib through its C ABI only. Bare Mach-O → legacy keychain mode |
| `hkdfguard-app` | `hkdfguard.app` | The same `main.swift` as an app bundle with the `com.hkdfguard.keys` access group in Release (`com.hkdfguard.tests.keys` in Debug/DebugHosted) and hardened runtime, embedding the dylib — the build of the CLI that runs in data-protection mode |
| `HkdfGuardNativeMacOSTestHost` | `HkdfGuardNativeMacOSTestHost.app` | Minimal entitled host app for the test bundle, so the suite can run in data-protection mode (see Tests) |

All library targets build from the same Swift sources in
`HkdfGuardNativeMacOS/`:

| File | Holds |
|---|---|
| `HkdfGuardNativeMacOS.swift` | The payload layout, and the C ABI entry points for setup, wrap and unwrap |
| `HkdfGuardStatus.swift` | The status codes |
| `HkdfGuardHashToCurve.swift` | RFC 9380 hash-to-curve and the P-256 field arithmetic |
| `HkdfGuardKEK.swift` | The KEK types (P-256, ML-KEM-1024 hybrid) and wrapping-key derivation |
| `HkdfGuardKeychain.swift` | User-scoped KEKs: keychain mode, the keychain item, service names, lookup and creation |
| `HkdfGuardPolicy.swift` | The production policy, the production-mode marker, and a service's scope |
| `HkdfGuardMachineKEK.swift` | Machine-scoped KEKs: the system context, the KEK file, runner groups |
| `HkdfGuardAudit.swift` | The audit trail |
| `HkdfGuardHardening.swift` | `hkdfguard_harden_process` |
| `HkdfGuardKeyFile.swift` | `hkdfguard_open_file`, `hkdfguard_open_secret_file` and the file and folder trust checks |
| `HkdfGuardAead.swift` | `hkdfguard_encrypt` and `hkdfguard_decrypt`, their wrapped-key forms and `hkdfguard_wrapped_key_release`, in the spec's order of checks |
| `HkdfGuardSecret.swift` | `hkdfguard_wrap_secret` and `hkdfguard_unwrap_secret`, secret names and the padded block |
| `HkdfGuardDekAge.swift` | `dek_created_at` and the wall clock, the DEK age limits, `hkdfguard_rewrap_dek`, and the Swift-only entry points the CLI's `rewrap` calls (not part of the C ABI) |
| `HkdfGuardDelivery.swift` | Envelope delivery: delivery keys, the envelope checks in the spec's order, and the Swift-only entry points the CLI calls (not part of the C ABI) |
| `HkdfGuardDeliveryFormat.swift` | The envelope, stored delivery key and replay state formats |
| `HkdfGuardDeliveryStore.swift` | Where delivery keys and replay state are kept: the keychain item, the Secure Enclave key, the state folder and its lock, the DEK's page |
| `HkdfGuardDeliveryTestSeams.swift` | Delivery's test seams; Debug and fuzz builds only |
| `HkdfGuardAeadFormat.swift` | The value format: seal and open, the ChaCha subkey, strict base64, encryption budgets, the session clock |
| `HkdfGuardSessionCache.swift` | Sessions: find-or-open, the reveal into a slot, idle eviction, fork |
| `HkdfGuardSessionRefresh.swift` | The refresher thread and its attempts |
| `HkdfGuardSecurePages.swift` | The protected slab, and the pthread locks and threads sessions use |
| `HkdfGuardSessionTestSeams.swift` | Test-only seams (a frozen clock and wall clock, a manual refresher, lowered limits, the reveal probe, a held open, a working directory that can't be read), compiled only into Debug and fuzz builds |

Requires a **Swift 6.2+** toolchain (compile-time `#error` guard). Every
target -- the framework, the dylib, both CLI builds, the test bundle, and
the test host -- targets **macOS 14.0+**, set explicitly rather than left
to Xcode's recommended value, which differs between Xcode versions (Xcode
26 recommends 11.0, too old for the library's `OSAllocatedUnfairLock` and
`Duration`).

Supporting scripts: `build-dist.sh` (signed, notarized build artifacts,
below), `build-pkg.sh` with `pkg/` (the installer package — the only way the
library is installed; see [Installing on a machine](#installing-on-a-machine)),
`bench/` (the encrypt and decrypt benchmark; see [Performance](#performance)),
`fuzz/` (libFuzzer harnesses; see `fuzz/README.md`), `docs/` (the
encrypt-and-decrypt spec, its vectors and [ADR-0001](docs/adr/0001-encrypt-decrypt.md)),
and `setup-hosted-test-kek.sh` (a one-time, per-developer provisioning of a
data-protection KEK in the test-only access group, under
`com.hkdfguard.fixture.hostedtests`; see Tests). `.github/` holds the CI
and release workflows (see [Continuous integration](#continuous-integration)).

## Building

```sh
# Framework, embeddable in a signed app:
xcodebuild -project HkdfGuardNativeMacOS.xcodeproj \
  -scheme HkdfGuardNativeMacOS -configuration Release build

# Standalone dylib for FFI:
xcodebuild -project HkdfGuardNativeMacOS.xcodeproj \
  -target HkdfGuardNativeMacOSDylib -configuration Release build

# CLI (links against build/Release by default; override with HKDFGUARD_DYLIB_DIR):
swift build -c release --package-path hkdfguard-cli

# Tests (real Secure Enclave required — see Tests):
xcodebuild test -scheme HkdfGuardNativeMacOSTests
```

### Distribution: `build-dist.sh`

Builds the signed artifacts the installer package is made from (see
[`build-pkg.sh`](#the-installer-package-build-pkgsh)) into `dist/osx-arm64/`
(dylib, header, CLI, `SHA256SUMS`) and `dist/osx-arm64-app/` (the
data-protection CLI app).
**arm64 (Apple silicon) is the only supported architecture**: there is no
Intel build, and the script refuses to run on an Intel Mac. It builds the
dylib and the CLI, rewrites the CLI's rpath to `@executable_path` so it finds the
dylib next to itself, signs both with the **hardened runtime and a secure
timestamp**, then verifies: strict signature check, runtime flag, timestamp,
`lipo` architecture, rpath, `@rpath` reference, and a `--help` launch smoke
test. Everything is assembled in a staging
directory and only moved into `dist/` once every check passes.

Every run is a clean build. The script deletes its own build folders
(`build-arm64/`, `hkdfguard-cli/.build-arm64/`) first and archives the app
with a temporary DerivedData, so nothing compiled by an earlier run is
reused. It runs itself again under `env -i`, keeping only an allow-list of
variables: `HOME`, `USER`, `LOGNAME`, `SHELL`, `TMPDIR`, `TERM`, `LANG`,
`LC_ALL`, `DEVELOPER_DIR` and the script's own `HKDFGUARD_*` inputs.
Everything else is dropped, `OTHER_SWIFT_FLAGS`, `XCODE_XCCONFIG_FILE`,
`SDKROOT` and proxy settings included, because `xcodebuild` reads every
environment variable as a build setting. `PATH` is pinned, and only
`DEVELOPER_DIR` chooses the toolchain.

What ships is compiled with `HKDFGUARD_RELEASE_BUILD`. The library refuses
to compile when that meets `DEBUG`, `HKDFGUARD_FUZZING` or
`HKDFGUARD_BENCH`, the conditions its test seams are compiled under, and
the script fails if a seam's symbol is in the dylib anyway. The dylib's
exports must match
[`HkdfGuardNativeMacOS/libhkdfguard.exports`](HkdfGuardNativeMacOS/libhkdfguard.exports)
exactly, and every function `hkdfguard.h` declares must be among them: a
symbol made `public` by mistake stops the release. A change that adds or
removes an export updates that list too;
`theReleaseDylibExportsNoDeliverySeamAndNoNewCFunction` checks the same
list against `build/Release/libhkdfguard.dylib`. The dylib embedded in
`hkdfguard.app` is a build of its own and gets every one of these checks
too; its symbols are read from the archive's dSYM, matched to it by UUID.

The dylibs and the CLIs are stripped before signing: no debug entries
(which record build-machine paths and file times) and no local symbols,
only the dylib's exports. The script fails if either remains.

```sh
./build-dist.sh        # local testing only: "Apple Development", not notarized

HKDFGUARD_RELEASE=1 \
HKDFGUARD_SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
HKDFGUARD_NOTARY_PROFILE=hkdfguard-notary \
./build-dist.sh        # a release: Developer ID everywhere, everything notarized
```

**Only a Developer ID, notarized build can be released.** Gatekeeper rejects
a development-signed dylib or CLI on any Mac but your own, and blocks an
unnotarized one once it has been downloaded. That includes the bare CLI,
which is the tool operators provision KEKs with. `HKDFGUARD_RELEASE=1`
refuses to start unless the signing identity is Developer ID, the app is
exported as Developer ID, and a notary profile is set. Without it, the
script prints that the build is not a release.

The script then checks that the dylib and
the CLI are signed by the build's Team (library validation requires it) and,
for a Developer ID build, by a Developer ID certificate. With a notary
profile it notarizes both files, confirms that each file's cdhash is in
the ticket Apple issued (from `notarytool log`), and then requires
Gatekeeper to report `source=Notarized Developer ID` for each, assessing
both by their own signature (`spctl --assess --type open --context
context:primary-signature`; `--type execute` never reports a source for a
bare executable). A bare dylib or executable cannot
carry a stapled ticket, so Gatekeeper looks the ticket up online the first
time a downloaded copy runs. Nothing is modified on disk, so the
signatures and `SHA256SUMS` stay valid.

Developer ID also gives the CLI a stable keychain identity. In legacy mode a
KEK's access approval is bound to the signature of the binary that
provisioned it. A Developer ID binary is identified by its Team, so
renewing the certificate does not invalidate that approval. A
development-signed binary is tied to one certificate, so every renewal
re-prompts, and a KEK provisioned by a development-signed CLI prompts once
for the Developer ID CLI and cannot be `retire`d by it.

Needs network access (timestamp server). The hardened runtime matters: it
disables `DYLD_*` environment overrides (which can otherwise redirect which
dylib a process loads) and enforces library validation, so the CLI only
loads dylibs signed by the same Team or by Apple.

It also builds the bundled CLI into `dist/osx-arm64-app/hkdfguard.app`
— an arm64 bundle with the dylib embedded. Xcode
archives and exports it, because only an export embeds the provisioning
profile that the `keychain-access-groups` entitlement requires. Before
anything reaches `dist/`, the script verifies:

- the signature, strictly and including the embedded dylib, with the
  hardened runtime;
- the Team ID on both the bundle and the embedded dylib (library validation
  only loads a same-Team dylib);
- that the executable and the embedded dylib are arm64;
- that the first `keychain-access-groups` entry is `<TeamID>.com.hkdfguard.keys`
  (the library stores KEKs under the first), and that the test-only
  `com.hkdfguard.tests.keys` group is absent -- or, for a `debugging`
  export, the reverse: that it carries the test-only group and not the
  production one (see below);
- the embedded profile: issued for that Team, granting that group, and of
  the expected type;
- a read-only smoke test on this Mac: `--help` launches, and `status`
  reports `keychain: data-protection`.

`HKDFGUARD_APP_EXPORT` picks how the bundle is signed:

| Value | Signing | Runs on |
|---|---|---|
| `developer-id` | Developer ID, secure timestamp; default when `HKDFGUARD_SIGN_IDENTITY` is a Developer ID identity | any Mac, once notarized |
| `debugging` | development; the default otherwise | only Macs registered to your developer account |

A `debugging` export is development-signed, and depending on the Xcode
version it carries `get-task-allow`: any process running as the same user
can then attach a debugger to it and use whatever keys it can. It is
therefore always built with the
test-only `com.hkdfguard.tests.keys` access group, like the Debug builds,
and never sees the KEKs a `developer-id` build stores under
`com.hkdfguard.keys`. KEKs it provisions are test KEKs: a `developer-id`
build can't use them, and the reverse.

**Credentials are never stored in the script or the repository.** Each
input only names something kept in your keychain or Xcode:

| Variable | What it names |
|---|---|
| `HKDFGUARD_SIGN_IDENTITY` | a signing certificate in your login keychain |
| `HKDFGUARD_TEAM_ID` | the Team to sign the bundle for (not secret; defaults to the project's `DEVELOPMENT_TEAM`) |
| `HKDFGUARD_ASC_KEY_PATH`, `HKDFGUARD_ASC_KEY_ID`, `HKDFGUARD_ASC_ISSUER_ID` | optional App Store Connect API key (path to the `.p8`, kept outside the repo) so `xcodebuild` can manage provisioning profiles without an Apple ID signed in to Xcode; otherwise it uses the account in Xcode → Settings → Accounts. Not used with `HKDFGUARD_APP_PROFILE` |
| `HKDFGUARD_APP_PROFILE` | optional name of an installed **Developer ID provisioning profile** for `com.hkdfguard.cli`. When set, `hkdfguard.app` is archived and exported with manual signing — the `HKDFGUARD_SIGN_IDENTITY` certificate and this profile — and `xcodebuild` never contacts Apple for a certificate or profile. Requires a Developer ID identity. Checked before building: exactly one installed, Developer ID, this team and bundle ID, the `com.hkdfguard.keys` access group, not expired |
| `HKDFGUARD_NOTARY_PROFILE` | optional `notarytool` keychain profile; when set, the dylib and CLI are notarized and checked with Gatekeeper, and the bundle is notarized, stapled, and checked (Developer ID only) |
| `HKDFGUARD_RELEASE` | `1` for a release: refuses to run without a Developer ID identity, a Developer ID app export, and a notary profile |

One-time setup for a distributable build:

1. Create a **Developer ID Application** certificate: Xcode → Settings →
   Accounts → your team → Manage Certificates → + → Developer ID
   Application (Account Holder role required). Its private key stays in
   your login keychain.
2. Store notarization credentials in your keychain under a profile name:
   `xcrun notarytool store-credentials hkdfguard-notary`. It prompts for
   your Apple ID, Team ID, and an **app-specific password** (created at
   account.apple.com), or accepts an App Store Connect API key instead.

Then:

```sh
HKDFGUARD_SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
HKDFGUARD_NOTARY_PROFILE=hkdfguard-notary \
./build-dist.sh
```

The script checks for the Developer ID certificate before building
anything, so a missing one fails in seconds. By default the Developer ID
provisioning profile is created by `xcodebuild` during export (automatic
signing, `-allowProvisioningUpdates`). To sign with a profile you made in
the developer portal instead — as `release.yml` does, with
`hkdfguard_app_profile` — install it with Xcode → Settings → Accounts →
Download Manual Profiles (double-clicking the file does not put it where
Xcode looks) and add
`HKDFGUARD_APP_PROFILE=hkdfguard_app_profile`.

## Continuous integration

Two GitHub Actions workflows, in `.github/workflows/`, both on
GitHub-hosted Apple silicon runners (`macos-26`, Xcode 26.6, and for one
job `macos-15`):

| Workflow | Runs on | Does | Credentials |
|---|---|---|---|
| `ci.yml` | every push to `main`, every pull request, by hand, and as the first job of `release.yml` | the unhosted test suite and the shipped Release configurations, all ad-hoc signed; then, on macOS 15, those Release binaries run and the test suite | none |
| `release.yml` | by hand, from `main`: with a version to release it, without one for a dry run | `ci.yml`, then `build-release.sh` — signed, notarized, stapled — and, with a version, the signed tag, the `release/<version>` branch and the GitHub Release | the `release` environment's secrets |

**macOS 15.** The library's deployment target is macOS 14, but ML-KEM is
macOS 26 only. An ML-KEM API reached without an availability check would
break the library on every older Mac, for P-256 too. The `test-macos-15`
job, on `macos-15` (the oldest macOS GitHub hosts), checks that in two ways:

- It loads the `macos-26` job's Release dylib and runs its CLI, the
  binaries a release ships. A missing symbol kills them at load. The
  unsigned strict-hardening CLI then refuses to go on, which is expected.
- It builds and runs the test suite with the newest Xcode 26 on that image.
  The tests can't be built on `macos-26` and moved, because a test bundle
  only loads under the Xcode that built it.

The job checks out the repositories in the same layout as the `macos-26`
job, because the CLI finds the dylib by an absolute path.

The `macos-15` image reports a Secure Enclave that can make P-256 keys, so
the tests that need one run there too. Before macOS 26 the in-process
wrap/unwrap suite runs each test under a KekSuite P-256 policy, as such a
Mac must be configured (the `ProvisionsP256BeforeMacOS26` trait); tests
that need ML-KEM are macOS 26 only. The CLI tests that provision are
macOS 26 only as well: the CLI reads its policy only from the root-owned
policy files, so a test can't opt it into P-256.

A stored ML-KEM KEK being refused with `-18`, never reported corrupt, needs
macOS 26 to create that KEK. On real hardware, the `withoutMLKEM` tests act
the older Mac out on macOS 26: a test-only switch,
`MachineScopeTestOverrides.withoutMLKEM`, makes the Secure Enclave neither
create nor load ML-KEM keys. Production never sets it.

**What CI can't test.** A macOS VM has no Secure Enclave, so every test
that wraps or unwraps skips itself there (see [Tests](#tests)), and the
hosted suite and `scripts/verify-machine-scope.sh` need a registered Mac,
root and LaunchDaemons. A green CI run proves the build, the argument
handling, the key file checks and the cross-platform ABI. It does not prove
the cryptography. Before starting a release, run the full suite on real
Apple silicon:

```sh
xcodebuild test -scheme HkdfGuardNativeMacOSTests
xcodebuild test -scheme HkdfGuardNativeMacOSTests-Hosted -allowProvisioningUpdates
sudo bash scripts/verify-machine-scope.sh
```

**Unsigned builds.** `ci.yml` sets `XCODE_XCCONFIG_FILE` to
`.github/ci/unsigned.xcconfig` (ad-hoc signing, no team, no profile). It
passes the same file as `TEST_RUNNER_XCODE_XCCONFIG_FILE`, so the
`xcodebuild` that `HkdfGuardCommandLineToolTests` runs inside the test
process builds unsigned too. To reproduce a CI run locally:

```sh
X="$PWD/.github/ci/unsigned.xcconfig"
XCODE_XCCONFIG_FILE="$X" TEST_RUNNER_XCODE_XCCONFIG_FILE="$X" \
  xcodebuild test -scheme HkdfGuardNativeMacOSTests -destination 'platform=macOS,arch=arm64'
```

`HkdfGuardCrossPlatformABITests` needs `hkdfguard-native-linux` checked
out beside this repository; `ci.yml` checks it out there. If that
repository is private, give the workflow a repository secret
`LINUX_REPO_TOKEN`: a fine-grained token with read-only *Contents* access to
`runsecure/hkdfguard-native-linux` and nothing else. Without one the
checkout fails, the run shows a warning, and those tests skip themselves.

### Setting up `release.yml`

The signing credentials are **environment** secrets, not repository
secrets, so no other workflow or job can read them. Set up once, in this
order:

1. **`release` environment** (*Settings > Environments*), for signing:
   - *Required reviewers*: you, as the holder of the Developer ID
     certificates. Every run waits for approval here.
   - *Deployment branches and tags*: *Selected branches and tags*, the
     branch `main` only. Remove the tag pattern `v*` if it is there: with
     it, an old commit's tag-triggered workflow could still sign.
   - *Allow administrators to bypass configured protection rules*: off.
2. **`publish` environment**, for the tag: the branch `main` only, no
   administrator bypass, no secrets and **no required reviewers**. A run
   gets here only after the approval above. A second approval would leave a
   signed, notarized package waiting where it can be downloaded without
   being a release; add a reviewer if you prefer that to a single approval.
3. **Main ruleset** (*Settings > Rules > Rulesets*): require a pull request
   and CI's status checks, block force pushes and deletion, and leave the
   bypass list empty. The environments and the release app trust `main` and
   the workflow file's *name*; this is what makes its contents reviewed.
4. **Release app.** In the organization's settings (*Developer settings >
   GitHub Apps*), register an app that can be installed only on this
   account, with no webhook and one repository permission: *Contents*, read
   and write. Give each repository its own app, and install this one only
   here. Under *Credentials > Workload federation*, add a policy for this
   repository, workflow file `.github/workflows/release.yml`, branch `main`,
   event `workflow_dispatch`, and the extra claim `environment` = `publish`.
   Set the repository variable `RELEASE_APP_CLIENT_ID` to its client ID.
   Don't create a private key: the workflow signs in without one. (Workload
   federation is in public preview, and needs the app to belong to an
   organization.)
5. **Tag rulesets** for `v*`, two of them: one that restricts creations,
   with the release app alone on its bypass list, and one that restricts
   updates and deletions and blocks force pushes, with an empty bypass list.
   A bypass covers a whole ruleset, so with only one the app could also move
   or delete a tag.
6. **Release branch ruleset** for `release/**`: block force pushes and
   deletion, with an empty bypass list.
7. **Immutable releases** (*Settings > General > Releases*): on, so a
   published Release's tag and files can't be changed or replaced.

**With a sole maintainer**, GitHub doesn't let you approve your own pull
requests, and nobody else can approve your releases. So leave the main
ruleset's required approvals at 0, and *Prevent self-review* off. That
still stops a mistake, a stray tag, an edited workflow that was never merged
and a replaced package. It does not stop someone who takes over the
maintainer's account, so protect that account with a passkey or hardware
security key. When a second maintainer joins, require one approval and code
owner review (`.github/CODEOWNERS`) on `main`, add them as a reviewer on
`release`, and turn on *Prevent self-review*.

The `release` environment's secrets:

| Secret | Value |
|---|---|
| `DEVELOPER_ID_APPLICATION_P12` | base64 of the *Developer ID Application* certificate and private key, exported from Keychain Access as `.p12` |
| `DEVELOPER_ID_INSTALLER_P12` | the same for the *Developer ID Installer* certificate |
| `SIGNING_P12_PASSWORD` | the password both `.p12` files were exported with |
| `DEVELOPER_ID_PROVISIONING_PROFILE` | base64 of the `hkdfguard_app_profile` Developer ID provisioning profile for `com.hkdfguard.cli`, downloaded from *Certificates, Identifiers & Profiles > Profiles*. The workflow refuses a profile with any other name (`HKDFGUARD_APP_PROFILE` in `release.yml`) |
| `ASC_KEY_P8` | the contents of an App Store Connect API key's `AuthKey_<id>.p8` (*Users and Access > Integrations > Team Keys*), used only to notarize. The **Developer** role is enough: `xcodebuild` signs with the installed profile and is never given the key |
| `ASC_KEY_ID` | that key's ID |
| `ASC_ISSUER_ID` | the team's issuer ID, shown above the keys list |

```sh
base64 -i DeveloperIDApplication.p12 | pbcopy   # paste as DEVELOPER_ID_APPLICATION_P12
base64 -i DeveloperIDInstaller.p12 | pbcopy     # paste as DEVELOPER_ID_INSTALLER_P12
base64 -i hkdfguard_app_profile.provisionprofile | pbcopy   # paste as DEVELOPER_ID_PROVISIONING_PROFILE
```

The installing step prints the profile's expiration date. Regenerating or
renewing it in the portal gives a new file, so update the secret then too;
`build-dist.sh` refuses an expired profile before anything is built.

The workflow imports the certificates into a throwaway keychain, which it
makes the default for the job, and installs the provisioning profile. It
stores the API key in that keychain as the `hkdfguard-notary` notarytool
profile, runs `build-release.sh` with
`HKDFGUARD_APP_PROFILE=hkdfguard_app_profile`, and deletes the keychain,
key and profile whether or not the build succeeded.

Run it without a version first (`gh workflow run release.yml --ref main`):
that dry run does everything except publish, so you can test the signing
setup without making a release. The package it builds is signed and
notarized like a release, so it never leaves the runner: the run uploads
only `DRY-RUN-report-<commit>`, what `pkgutil`, `spctl` and `stapler` say
about it, its checksum and its file list. A dry run doesn't test the release
app or the tag rulesets.

`build` is the only job with the signing secrets, and its token can only
read the repository; it imports the certificates with `-x`, so their private
keys can sign but never be exported. The jobs after it have no secret. Each
takes the package by its artifact's id and checks it against the checksum
`build` computed.

## Publishing a release

The only distribution is a signed, notarized **installer package** attached
to a tagged GitHub Release. There are no zips, no NuGet package, and no
install scripts: a Mac gets the library by installing the package, and
nothing else puts it in place. Every machine trusts exactly one signed
artifact, built by `release.yml` from `main`. The signing
keys live only in the protected `release` environment (see
[Setting up `release.yml`](#setting-up-releaseyml)).

That moves the trust boundary from one Mac to GitHub. Anyone who can
approve a run in the `release` environment, or change `release.yml` or the
build scripts on `main`, can ship code that every installed Mac trusts.
Keep its reviewers to the people who hold the Developer ID certificates,
and require reviews on `main`.

To release:

1. In a pull request to `main`, set `MARKETING_VERSION` and
   `DYLIB_CURRENT_VERSION` to the new version in every target of the Xcode
   project. Merge it once CI passes.
2. Run the full suite on real hardware, from that commit (see
   [Continuous integration](#continuous-integration)).
3. Start the workflow, on GitHub (*Actions > Release > Run workflow*) or
   with:

   ```sh
   gh workflow run release.yml --ref main -f version=0.9.5
   ```

4. Approve the `release` environment when asked. Check the version and
   commit first: once it is approved, the package is signed, notarized and
   published without asking again.

Never create the `v<version>` tag or the `release/<version>` branch by hand.
The workflow refuses a version other than the project's, or one that already
has a tag. After the build it attests the package's provenance, then creates
the signed tag and the `release/<version>` branch, both on the released
commit and in one push, so there is never one without the other. Last, it
publishes the Release: the package, its SHA-256 in the release notes, and
`release-record.json`, which names the commit, the tag, the branch, the
package's SHA-256 and who approved the run.

The `release/<version>` branch marks what was released, and is a place to
prepare a fix for it. Releases themselves are only ever cut from `main`, so
bring the fix there to publish it.

Anyone can check where a package came from:

```sh
gh attestation verify hkdfguard-native-macos-0.9.5-osx-arm64.pkg \
  --repo runsecure/hkdfguard-native-mac \
  --signer-workflow runsecure/hkdfguard-native-mac/.github/workflows/release.yml \
  --source-ref refs/heads/main
```

Keep the last two options: with `--repo` alone, an attestation made by any
workflow on any branch of the repository passes. Add `--source-digest
<commit>` to pin the commit the version's tag points at. Versions up to
0.9.4 were released from their tag: use `--source-ref refs/tags/v<version>`
for those. A package built by hand has no attestation.

The tag is signed by the release workflow's own identity, through Sigstore.
GitHub may label it "Unverified", because it doesn't check Sigstore
signatures. Check it with [gitsign](https://github.com/sigstore/gitsign):

```sh
gitsign verify-tag v0.9.5 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/runsecure/hkdfguard-native-mac/.github/workflows/release.yml@refs/heads/main
```

### If a release fails

Use *Re-run failed jobs* on the same run, within 7 days: that keeps the
package already signed and approved, which GitHub stores for 7 days. A new
run for the same version is refused once its tag exists.

| Failed in | What exists | What to do |
|---|---|---|
| Check the version, tests, build | Nothing public | Re-run the failed jobs, or fix `main` and start a new run. |
| Attest and tag, before the tag | Nothing published | The same. If GitHub refuses the tag because `main`'s workflows have changed since the run started, start a new run. |
| Attest and tag, after the tag | The tag and the branch | Re-run the failed jobs. The tag and branch are checked and kept, never replaced. |
| Publish the Release | The tag and the branch | Re-run the failed jobs. |

If a tagged version can't be completed, leave its tag and release a new
version.

### Building one by hand

`build-release.sh` runs the same build on a developer's Mac, with the
certificates in its login keychain, and can install the result there
(`--install`). Such a package is for testing: only the workflow can create a
release's tag.

`build-pkg.sh` refuses anything but a `HKDFGUARD_RELEASE=1` build. The
package carries a Developer ID Installer signature and a stapled
notarization ticket, but nothing forces a machine to check them: Finder
and MDM tools do, while `sudo installer -pkg` installs an unsigned or
re-signed package without a word. That is why the
[install commands](#installing) check the checksum, the signing Team and
Gatekeeper's verdict themselves, and stop on any failure.

### The installer package: `build-pkg.sh`

Builds `dist/hkdfguard-native-macos-<version>-osx-arm64.pkg` and its
`.sha256` from `build-dist.sh`'s output. The version is the app's
`CFBundleShortVersionString`, i.e. `MARKETING_VERSION` in the Xcode project —
the one place it is set.

Signing a package needs a **Developer ID Installer** certificate, separate
from the Developer ID Application certificate that signs the code: Xcode →
Settings → Accounts → your team → Manage Certificates → **+** → Developer ID
Installer (Account Holder role). Check with `security find-identity -v`
(without `-p codesigning`, which hides installer identities). Notarization
uses the same `notarytool` profile as `build-dist.sh`.

Before anything reaches `dist/`, the script checks:

- **its input**: the dylib, CLI, and app Developer ID signed by the
  project's Team, arm64, matching `SHA256SUMS`; the bare dylib and CLI
  notarized (checked against Apple's ticket service, like `build-dist.sh`);
  the app stapled;
- **the package**: signed with Developer ID Installer by that Team,
  timestamped, notarized, stapled, and accepted by Gatekeeper
  (`spctl --assess --type install`);
- **its contents**: exactly the expected files, byte-for-byte identical to
  `dist/`, the app's signature intact, every entry `root:wheel` and writable
  only by its owner, the CLI `0755`, the `postinstall` script present, and
  the arm64 restriction in the distribution.

The app bundle is marked non-relocatable. Without that, Installer looks for
another copy of the same bundle ID anywhere on disk — the one in `dist/`, a
download folder — and "upgrades" that copy in place instead of installing
to the target path.

| Variable | Meaning |
|---|---|
| `HKDFGUARD_NOTARY_PROFILE` | required: the `notarytool` keychain profile |
| `HKDFGUARD_PKG_VERSION` | optional: must equal the built app's version if given |
| `HKDFGUARD_INSTALLER_IDENTITY` | optional: defaults to the "Developer ID Installer" identity for the project's Team |
| `HKDFGUARD_TEAM_ID` | optional: defaults to the project's `DEVELOPMENT_TEAM` |
| `HKDFGUARD_PKG_UNSIGNED` | `1` for a local layout test only: no signing or notarization, output named `-UNSIGNED`; Gatekeeper and MDM tools refuse it |

## Installing on a machine

The installer package is the **only** supported way to install the library.
It installs, all `root:wheel`, into
`/Library/Application Support/HkdfGuard/v1/`:

```
libhkdfguard.dylib          0644   the library
hkdfguard.h                    0644   its C header
hkdfguard        0755   the CLI, legacy keychain mode
hkdfguard.app           the CLI, data-protection keychain mode
SHA256SUMS                     0644   checksums of the first three
uninstall.sh                   0755   removes all of it
```

and a root-owned symlink `/usr/local/bin/hkdfguard` → the
legacy-mode CLI. It installs only on **Apple silicon** running **macOS 14 or
later**, only to a system volume (never a user's home folder), with no
customization. Consumers must run on a native arm64 runtime: an x64 .NET,
Python, or Java runtime under Rosetta cannot load the arm64 dylib.

### Installing

`sudo installer -pkg` checks nothing on its own: it installs an unsigned
package, or one re-signed by anyone, without a warning. So check the
package first, and install only if every check passes:

```sh
set -e
VERSION=v0.9.4
TEAM_ID=MFW3T8R8J3                        # the Team that signs this project's releases
EXPECTED=<the SHA-256 from the release notes>
PKG="hkdfguard-native-macos-${VERSION#v}-osx-arm64.pkg"

gh release download "$VERSION" --pattern "$PKG"
echo "$EXPECTED  $PKG" | shasum -a 256 -c                             # the bytes released
pkgutil --check-signature "$PKG" | grep -q "Developer ID Installer: .* ($TEAM_ID)$"  # signed by that Team
spctl --assess --type install -v "$PKG"                               # Gatekeeper: notarized, not revoked
sudo installer -pkg "$PKG" -target /
pkgutil --pkg-info com.hkdfguard.native   # the receipt, with the installed version
```

Each check exits non-zero on failure, and `set -e` stops before
`installer` runs. Take `EXPECTED` from the release notes, not from a
`.sha256` file downloaded beside the package: whoever could replace the
package could replace that too.

Double-clicking the package in Finder works too. For a fleet, upload the
package to your MDM (Jamf, Intune, Kandji, …) and scope the policy to Apple
silicon Macs; MDM tools verify the Developer ID Installer signature
themselves. Installing a newer package over an older one upgrades `v1/` in
place. Installer does not refuse an *older* package over a newer one — it
replaces `v1/` as a whole, so the result is a consistent downgrade, not a
mix — so have the MDM policy or the operator compare
`pkgutil --pkg-info com.hkdfguard.native` first.

### The `PATH` symlink

The package's `postinstall` script creates
`/usr/local/bin/hkdfguard`, rather than shipping it in the
payload: a payload containing `/usr/local/bin` would let Installer reset the
owner and mode of a folder that already exists (Homebrew on Intel Macs owns
it). The script creates `/usr/local` and `/usr/local/bin` only if missing
(`root:wheel 0755`) and only in a folder that root alone can write, never changes an existing folder, never overwrites a
real file at that path, and never fails the install. It creates the symlink
**only when `/usr/local/bin` is a real folder owned by root and writable by
root alone**: anyone else who could write that folder could repoint the
symlink at their own program, which an operator would then run while
provisioning keys. Otherwise it logs a warning to `/var/log/install.log`
and links nothing; call the CLI by its full path in that case. The
data-protection build is never on `PATH`; call it by its full path (see the
CLI section above).

### Uninstalling

```sh
sudo "/Library/Application Support/HkdfGuard/v1/uninstall.sh"
```

Removes `v1/`, the `PATH` symlink (only if it still points at this CLI), and
the package receipt. **KEKs are not touched**: user-scoped ones live in each
user's keychain, and machine-scoped ones in
`/Library/Application Support/HkdfGuard/keks`, outside `v1/`, as do a local
`policy.plist` and the [production-mode marker](#when-the-policy-goes-away).
Retire any that should go *before*
uninstalling, while the CLI still exists (see `retire` above).

### Why this location

Every folder from `/` down to `/Library/Application Support` is owned by
root and writable only by root, so no other user can substitute a library or
a folder above it. It is outside SIP, so a package can write it, and it is
Apple's documented place for machine-wide support files.
`/usr/local/lib` is avoided because Homebrew on Intel Macs makes
`/usr/local`'s subfolders writable by a user; `/usr/lib` is protected by
SIP; `/Users/Shared` and `/tmp` are writable by everyone.

### Loading the installed library

There is exactly one place to load the library from:

```
/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib
```

Load it by that absolute path. Do not search other folders, and do not take
a path or search folder from an environment variable or config file. A
hardened consumer also re-checks what the package guarantees before loading:
resolve the path with `realpath` and confirm it is still exactly the path
above, then check that every folder from `/` down and the dylib itself are
owned by root and not group- or world-writable, and that the dylib's code
signature satisfies this requirement:

```
identifier "libhkdfguard" and anchor apple generic
  and certificate 1[field.1.2.840.113635.100.6.2.6] exists
  and certificate leaf[field.1.2.840.113635.100.6.1.13] exists
  and certificate leaf[subject.OU] = "MFW3T8R8J3"
```

That is: Apple-issued Developer ID Application signature, from the Team
that signs this project's releases, on the library itself. A fork signs
with its own Team ID. Checking validity with no requirement proves only
that *someone's* valid signature is there, which anyone with any Apple
certificate could supply. A `dotnet`, `python`, or `java` host has no
library validation of its own, so this check is the only one that runs.

**C#.** Route the `DllImport` name to the checked path with a resolver, so
the existing `[DllImport("hkdfguard")]` declarations stay unchanged:

```csharp
NativeLibrary.SetDllImportResolver(typeof(HkdfGuardInterop).Assembly, (name, assembly, searchPath) =>
    name == "hkdfguard"
        ? NativeLibrary.Load(HkdfGuardInstall.ResolveVerifiedPath())
        : IntPtr.Zero);
```

`HkdfGuardInstall` makes the three checks above and throws if any fails;
it never falls back to another location:

```csharp
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class HkdfGuardInstall
{
    public const string LibraryPath = "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib";

    public const string CodeRequirement =
        "identifier \"libhkdfguard\" and anchor apple generic" +
        " and certificate 1[field.1.2.840.113635.100.6.2.6] exists" +     // Developer ID CA
        " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" + // Developer ID Application
        " and certificate leaf[subject.OU] = \"MFW3T8R8J3\"";            // the publisher's Team ID

    public static string ResolveVerifiedPath()
    {
        // 1. No symlink anywhere in the path: it resolves to itself.
        var resolved = RealPath(LibraryPath);
        if (resolved != LibraryPath)
            throw new InvalidOperationException($"{LibraryPath} resolves to {resolved}; refusing to load it");

        // 2. The dylib and every folder above it: root-owned, not a
        //    symlink, not group- or world-writable.
        for (var p = LibraryPath; ; p = Path.GetDirectoryName(p)!)
        {
            var (uid, mode) = LStat(p);
            if (uid != 0 || (mode & 0x12) != 0 || (mode & 0xF000) == 0xA000) // S_IWGRP|S_IWOTH, S_IFLNK
                throw new InvalidOperationException($"{p} is not root-owned and writable by root alone; refusing to load the library");
            if (p == "/") break;
        }

        // 3. The code signature, against the requirement above.
        CheckSignature(LibraryPath, CodeRequirement);
        return LibraryPath;
    }

    [DllImport("libc", SetLastError = true)] private static extern IntPtr realpath(string path, IntPtr resolved);
    [DllImport("libc")] private static extern void free(IntPtr p);
    [DllImport("libc", SetLastError = true)] private static extern int lstat(string path, byte[] buf);

    private static string RealPath(string path)
    {
        var p = realpath(path, IntPtr.Zero);
        if (p == IntPtr.Zero)
            throw new FileNotFoundException($"{path}: errno {Marshal.GetLastPInvokeError()}");
        try { return Marshal.PtrToStringUTF8(p)!; } finally { free(p); }
    }

    // macOS arm64 struct stat: 144 bytes; st_mode is a uint16 at offset 4,
    // st_uid a uint32 at offset 16.
    private static (uint uid, int mode) LStat(string path)
    {
        var buf = new byte[144];
        if (lstat(path, buf) != 0)
            throw new IOException($"{path}: errno {Marshal.GetLastPInvokeError()}");
        return (BitConverter.ToUInt32(buf, 16), BitConverter.ToUInt16(buf, 4));
    }

    private const string CF = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private const string Sec = "/System/Library/Frameworks/Security.framework/Security";
    private const uint kCFStringEncodingUTF8 = 0x08000100;
    private const uint kSecCSCheckAllArchitectures = 1 << 0;
    private const uint kSecCSCheckNestedCode = 1 << 3;
    private const uint kSecCSStrictValidate = 1 << 4;

    [DllImport(CF)] private static extern IntPtr CFStringCreateWithCString(IntPtr alloc, string s, uint encoding);
    [DllImport(CF)] private static extern IntPtr CFURLCreateWithFileSystemPath(IntPtr alloc, IntPtr path, long style, byte isDir);
    [DllImport(CF)] private static extern void CFRelease(IntPtr cf);
    [DllImport(Sec)] private static extern int SecStaticCodeCreateWithPath(IntPtr url, uint flags, out IntPtr code);
    [DllImport(Sec)] private static extern int SecRequirementCreateWithString(IntPtr text, uint flags, out IntPtr req);
    [DllImport(Sec)] private static extern int SecStaticCodeCheckValidity(IntPtr code, uint flags, IntPtr req);

    private static void CheckSignature(string path, string requirement)
    {
        IntPtr cfPath = IntPtr.Zero, url = IntPtr.Zero, cfReq = IntPtr.Zero, code = IntPtr.Zero, req = IntPtr.Zero;
        try
        {
            cfPath = CFStringCreateWithCString(IntPtr.Zero, path, kCFStringEncodingUTF8);
            url = CFURLCreateWithFileSystemPath(IntPtr.Zero, cfPath, 0 /* POSIX */, 0);
            cfReq = CFStringCreateWithCString(IntPtr.Zero, requirement, kCFStringEncodingUTF8);
            int status = SecStaticCodeCreateWithPath(url, 0, out code);
            if (status == 0) status = SecRequirementCreateWithString(cfReq, 0, out req);
            if (status == 0) status = SecStaticCodeCheckValidity(code,
                kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode, req);
            if (status != 0)
                throw new InvalidOperationException($"{path} failed its code-signature check (OSStatus {status}); refusing to load it");
        }
        finally
        {
            foreach (var cf in new[] { req, code, cfReq, url, cfPath })
                if (cf != IntPtr.Zero) CFRelease(cf);
        }
    }
}
```

**Other languages.** Python, Node and Java make the same checks before
loading; the signature check can run `/usr/bin/codesign` with the
requirement (it exits non-zero if the requirement isn't met):

```sh
/usr/bin/codesign --verify --strict -R='=identifier "libhkdfguard" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "MFW3T8R8J3"' \
    "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib"
```

The Python example below shows all three checks; the Node and Java
examples load the same absolute path, after the same checks.

## Consuming this library

Every consumer uses the files the installer package puts in
`/Library/Application Support/HkdfGuard/v1/`: `libhkdfguard.dylib`,
loaded by that absolute path (see
[Loading the installed library](#loading-the-installed-library));
`hkdfguard.h`, for the exact signatures (see [C ABI](#c-abi)); and, for
provisioning, the `hkdfguard` CLI.

A `dlopen`/FFI host in any of these languages runs in **legacy keychain
mode** (see [Keychain modes](#keychain-modes-hybrid)) unless the host
process is itself a Team-signed app bundle carrying the
`keychain-access-groups` entitlement — which a stock `python`, `node`,
`java`, or `dotnet` binary is not. In legacy mode its KEKs live in the login
keychain, gated by the login session being unlocked, not by an access group
shared with a signed app bundle.

**Legacy mode is the production mode for these consumers**, and its
boundary is the user account plus the login keychain's per-item ACL. That
ACL identifies the *main executable* that asks for the item, so what the
operator's one-time "Always Allow" is granted to depends on how the
consumer is launched:

- Run as `dotnet MyApp.dll`, `python3 app.py`, `java -jar …`, the
  executable is the shared runtime. The approval then covers **every**
  program that runtime runs as that user, with no further prompt.
- Run as **its own executable** — a .NET apphost (`./MyApp`, the default
  `UseAppHost=true` build, or a self-contained single-file publish), a
  PyInstaller/Nuitka binary, a Go binary — the approval covers that program
  alone.

So ship the consumer as its own executable and **sign it with your
Developer ID** (a .NET apphost needs the `com.apple.security.cs.allow-jit`
entitlement if you also enable the hardened runtime). A Developer ID
signature is identified by its Team, so rebuilds and certificate renewals
keep the approval; an ad-hoc signature is identified by the binary's hash,
so every rebuild re-prompts — the same rule the CLI section gives for the
CLI. The first unwrap on a machine is interactive (the "Always Allow"
prompt) and needs the login keychain unlocked; run headless consumers as a
LaunchAgent in a logged-in session (see "Access policy and headless use").

Data-protection mode remains available for a consumer that *is* a
Team-signed app bundle: there, access follows the signed identity with no
prompt at all. It is not required.

**Python** (`ctypes`, standard library):

```python
import ctypes, os, stat, subprocess

HKDFGUARD_DYLIB = "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib"
HKDFGUARD_REQUIREMENT = (
    'identifier "libhkdfguard" and anchor apple generic'
    ' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
    ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
    ' and certificate leaf[subject.OU] = "MFW3T8R8J3"'
)

def load_hkdfguard():
    """Loads the installed library after re-checking what the package guarantees."""
    if os.path.realpath(HKDFGUARD_DYLIB) != HKDFGUARD_DYLIB:
        raise RuntimeError(f"{HKDFGUARD_DYLIB} is reached through a symlink")
    p = HKDFGUARD_DYLIB
    while True:
        st = os.lstat(p)
        if st.st_uid != 0 or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            raise RuntimeError(f"{p} is not root-owned and writable by root alone")
        if p == "/":
            break
        p = os.path.dirname(p)
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict",
                    "-R", "=" + HKDFGUARD_REQUIREMENT, HKDFGUARD_DYLIB],
                   check=True, capture_output=True)
    return ctypes.CDLL(HKDFGUARD_DYLIB)

lib = load_hkdfguard()
lib.hkdfguard_create_kek.argtypes = [ctypes.c_char_p]
lib.hkdfguard_create_kek.restype = ctypes.c_int

status = lib.hkdfguard_create_kek(b"com.example.ingest")
```

Encrypting and decrypting a value with a key file
(see [Encrypt and decrypt](#encrypt-and-decrypt)), with `lib` as above:

```python
AES_256_GCM = 1  # HKDFGUARD_AEAD_AES_256_GCM
u8p = ctypes.POINTER(ctypes.c_uint8)
for f, value_t in ((lib.hkdfguard_encrypt, u8p), (lib.hkdfguard_decrypt, ctypes.c_char_p)):
    f.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, u8p, ctypes.c_int,
                  value_t, ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    f.restype = ctypes.c_int

def as_bytes(data):
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data), len(data)

SERVICE, KEY_FILE = b"com.example.orders", b"/Library/Application Support/HkdfGuard/keys/orders/key.bin"
aad, aad_len = as_bytes(b"HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:DB")

def encrypt(plaintext: bytes) -> str:
    data, n = as_bytes(plaintext)
    out_len = ctypes.c_int(4 * ((n + 30) // 3) + 1)  # HKDFGUARD_AEAD_VALUE_LEN(n) + 1
    out = ctypes.create_string_buffer(out_len.value)
    rc = lib.hkdfguard_encrypt(SERVICE, KEY_FILE, AES_256_GCM, aad, aad_len,
                               data, n, out, ctypes.byref(out_len))
    if rc != 0:
        raise RuntimeError(f"hkdfguard_encrypt: {rc}")
    return out.value.decode("ascii")

def decrypt(value: str) -> bytes:
    encoded = value.encode("ascii")
    out_len = ctypes.c_int(len(encoded))  # always enough: the plaintext is shorter
    out = (ctypes.c_uint8 * max(out_len.value, 1))()
    rc = lib.hkdfguard_decrypt(SERVICE, KEY_FILE, AES_256_GCM, aad, aad_len,
                               encoded, len(encoded), out, ctypes.byref(out_len))
    if rc != 0:
        raise RuntimeError(f"hkdfguard_decrypt: {rc}")  # -117: wrong key, AAD or algorithm
    return bytes(out[:out_len.value])

assert decrypt(encrypt(b"Server=db;Password=...")) == b"Server=db;Password=..."
```

**Node** (`koffi`):

```js
const koffi = require("koffi");
// After the path, owner and signature checks above:
const lib = koffi.load("/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib");
const hkdfguard_create_kek = lib.func("int hkdfguard_create_kek(const char *service)");

const status = hkdfguard_create_kek("com.example.ingest");
```

**Java** (JNA):

```java
public interface HkdfGuard extends Library {
    // After the path, owner and signature checks above:
    HkdfGuard INSTANCE = Native.load("/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib", HkdfGuard.class);
    int hkdfguard_create_kek(String service);
}

int status = HkdfGuard.INSTANCE.hkdfguard_create_kek("com.example.ingest");
```

**Go** (`cgo`, built against the installed header and library):

```go
/*
#cgo CFLAGS: "-I/Library/Application Support/HkdfGuard/v1"
#cgo LDFLAGS: "-L/Library/Application Support/HkdfGuard/v1" -lhkdfguard "-Wl,-rpath,/Library/Application Support/HkdfGuard/v1"
#include "hkdfguard.h"
*/
import "C"

status := C.hkdfguard_create_kek(C.CString("com.example.ingest"))
```

The binary's only search path for the library is then the root-owned
install folder (check with `otool -l`: one `LC_RPATH`). dyld loads the
library at launch, before any of the program's code runs, so the program
can't check the signature first; the root-owned folder chain is what
protects it. Run the `codesign` check above when deploying, or load the
library with `dlopen` after the checks instead of linking it.

(A `cgo`-free option exists too: [`purego`](https://github.com/ebitengine/purego)
`dlopen`s the dylib and calls it by symbol name, like the other
non-`cgo` bindings above.)

**C#** (P/Invoke):

```csharp
[DllImport("hkdfguard", CallingConvention = CallingConvention.Cdecl)]
static extern int hkdfguard_create_kek(string service);

int status = hkdfguard_create_kek("com.example.ingest");
```

`hkdfguard` is the platform-neutral library name: .NET resolves it to
`libhkdfguard.dylib` here by adding the platform's `lib` prefix and
extension, so the same `DllImport` works wherever the library follows the
standard naming -- including Linux, where the same name resolves to
`libhkdfguard.so`. (The name carries no version; the ABI's major version is
carried by the install folder `HkdfGuard/v1/` here and by the
`libhkdfguard.so.1` SONAME on Linux.)

## Signing and entitlements

- The **framework** target declares no entitlements that take effect: the
  app sandbox and `keychain-access-groups` are both the main executable's,
  not the frameworks it loads. They belong on the app that embeds the
  framework.
- The **dylib** target has no entitlements, on purpose: it loads into
  arbitrary host processes.
- The **bundled CLI** has two entitlement files: the Release build (what
  `build-dist.sh` ships) carries the production `com.hkdfguard.keys` group;
  Debug and DebugHosted, and `build-dist.sh`'s debuggable `debugging`
  export, carry the test-only `com.hkdfguard.tests.keys` group. The **test host** carries only the test group, and has no hardened
  runtime (see Tests).
- **Data-protection mode** requires the *consuming process* to be a
  Team-signed app bundle with an embedded provisioning profile carrying
  `keychain-access-groups` (Xcode: Signing & Capabilities → Keychain
  Sharing). A bare executable cannot carry that entitlement — AMFI kills it
  at launch — which is why bare consumers run in legacy mode.
- The project carries a specific `DEVELOPMENT_TEAM` and bundle identifiers;
  replace them with your own before building under your account.

## Concurrency

- `hkdfguard_create_kek`, `hkdfguard_kek_exists` and (macOS-only)
  `hkdfguard_kek_fingerprint` are setup calls, meant to run once per
  application startup. Each takes at least 1000 ms of
  wall-clock time whatever its outcome, and they are serialized with each
  other across threads, so a process can make at most about one per
  second -- the same floor as the Linux and Windows builds. On macOS it is
  fixed (Linux reads `startup_behavior.setup_min_delay_ms` from its policy
  file, Windows `HKLM\Software\Policies\HkdfGuard\SetupMinDelayMs`).
  A NULL pointer, an invalid service name, or `kek_fingerprint`'s size
  probe returns immediately. `kek_fingerprint` is gated because "found" and
  "not found" tell a caller which services have a KEK, the same thing
  `kek_exists` does. Call them
  once at startup, then use `hkdfguard_wrap_dek` / `hkdfguard_unwrap_dek`,
  which are not gated.
- `hkdfguard_create_kek` is safe under concurrent first use: the keychain's
  unique index on (service, account) lets exactly one creation win and the
  others load the winner's key.
- The Secure Enclave / `securityd` IPC layer has limited real concurrency.
  A handful of simultaneous enclave operations from one process is fine;
  dozens cause severe contention (the test suite runs serialized for that
  reason).
- `hkdfguard_encrypt` and `hkdfguard_decrypt` are thread-safe and meant to
  be called often, from any number of threads. Only a session's first call
  and its refreshes reach the keychain or the enclave, once per key file
  however many threads ask; every other call holds the session's key lock
  for reading around the cipher call only, so calls on one key file run
  side by side. A refresh holds it for writing just long enough to swap
  the keys in. See [Performance](#performance) for what they cost.
- The refresher is one pthread, `hkdfguard-refresh`, started with the
  process's first session, and a short-lived `hkdfguard-refresh-attempt`
  thread per attempt. Neither uses GCD (see "Fork" in
  [Memory protection](#memory-protection)).

## Tests

Thirteen Swift Testing suites. The four largest:

- **`HkdfGuardNativeMacOSWrapUnwrapTests`** (`.serialized`) exercises
  every C entry point in-process: provisioning, idempotence and the first-use race,
  service-name rules (ASCII bytes, case-insensitivity, length), round trips,
  payload length, nonce/ephemeral uniqueness, per-service isolation,
  fingerprint and ciphertext tamper detection, buffer sizing before any
  enclave work, NULL-pointer handling, corrupt-item reporting, and the
  keychain-mode decision (including that data-protection mode from an
  unentitled process is reported as `-18`, never as "no key"), a
  wrap → write file → `hkdfguard_open_file` → unwrap round trip, and the KEK
  suites: ML-KEM-1024 provisioned by default and stored in its keychain item
  format, the `KekSuite` P-256 opt-in, `hkdfguard_kek_suite`, and
  `RequirePostQuantum` refusing a P-256 KEK while still letting it be found.
- **`HkdfGuardOpenFileTests`** covers `hkdfguard_open_file` without the
  enclave: exact-length success, too short/too long, plaintext DEKs in
  every accepted encoding (`-37`, never copied out) versus short text that
  is not a key, malformed payloads (zero
  fingerprint, unknown suite bytes: -38), missing and unreadable files, symlink (-39)
  and directory/FIFO refusal, ownership rules (group/world-writable files
  refused; 0600/0644/0400, root-owned and hard-linked files accepted), buffer sizing
  before the file is
  opened, and NULL pointers.
- **`HkdfGuardCommandLineToolTests`** (`.serialized`) builds and runs the real CLI as a
  subprocess: `provision`/`wrap`/`status`/`retire` semantics, DEK sources
  and their bounds (whitespace, oversized, non-ASCII, missing file),
  rejected arguments, `wrap --fingerprint` (match, mismatch leaves an
  existing file untouched, malformed, the unpinned-wrap warning), `wrap
  --force` pinned to the replaced key file's KEK, `retire` by fingerprint and
  `--corrupt`, `--force` symlink/hard-link/FIFO refusal, its refusal of any
  file that isn't a wrapped key, the atomic replacement (a failed write
  leaves the old key) and the overwrite of the replaced file, the reserved
  locations, file permissions, exit codes, and —
  hosted — the bundled CLI's data-protection provision/wrap/retire with
  this host unwrapping. It runs the Release tool and library, which read
  key files only from the folders key files may be in, so it keeps its key
  files in `~/.hkdfguard/cli-tests-<uuid>` (created `0700`; run folders more
  than a day old are removed) and expects development mode (no policy).
  The library's own suites run on its Debug build, whose test seam
  (`KeyFileRootsTestSeam`) adds the process's temporary folder.

- **`HkdfGuardSessionTests`** (`.serialized`) covers encrypt and decrypt
  (spec §11) with software KEKs, so it runs on CI without a Secure Enclave
  (macOS 26 or later): the known-answer vectors through the C ABI, lengths
  and capacities, nonce freshness, overlap, malformed values, caching and
  the single-flight first call, the session limit, idle eviction, key file
  replacement and removal, encryption budgets, refresh failures, suspension
  and resumption, a hung attempt, hard expiry, policy changes, fail-open, a
  substituted DEK and a revoked KEK, locked memory and its failure, every
  reveal buffer inside the slab, the reveal path failing exactly as unwrap
  does, a forked child, and a multi-threaded stress run
  (`HKDFGUARD_STRESS_SECONDS`, default 3). Its companions check the value
  format against the vectors without a KEK (`HkdfGuardAeadKnownAnswerTests`)
  and the session policy (`HkdfGuardSessionPolicyTests`).
  `HkdfGuardWrappedKeyTests.swift` adds the wrapped-key functions (round
  trips with key files, the separate limit and its chunks, release during
  calls and during a first open, refresh and suspension), DEK age (each
  limit at its boundary, at open, at a call and at a refresh, the
  future-date rule, the clock floor) and `hkdfguard_rewrap_dek` in its
  order of checks; `HkdfGuardRelativePathTests.swift` a relative path's
  session per working directory and its `cwd=` in audit records. The CLI suite
  runs `decrypt` over the vectors' `cli` section from an argument, stdin
  and a file, and on a pseudo-terminal, and `rewrap` replacing a key file while keeping its
  DEK age, owner, group and mode, or leaving it when it can't give the group back.
- **Envelope delivery** (`HkdfGuardDeliveryTests.swift`, spec
  `docs/specs/dek-delivery-v1.md` §12) runs on macOS 26 with software
  delivery keys in memory, so the checks need no Secure Enclave: the Linux
  repository's envelope vectors (every valid one opens to its DEK, every
  invalid one is refused with its reason), the check order and its audit
  records, proof by counters that no refusal before the decryption touches
  the delivery key or the KEK, the three time conditions at their
  boundaries, the replay state, the stored formats, the policy's settings
  and invalidating rules, and the DEK's page. `HkdfGuardDeliveryEnclaveTests`
  adds what needs a real KEK (a full delivery, a delivery key's life, and a
  delivery key in the Secure Enclave itself), and
  `HkdfGuardDeliveryAlgorithmTests` runs the operating system's ML-KEM-1024
  and ML-DSA-87 against the ACVP files in `hkdfguard-native-linux`, when it
  is checked out beside this repository. A whole delivery through the CLI
  needs a policy that pins a signer, and the policy is root's: that
  walk-through is run by hand, as in
  [Delivering a DEK in an envelope](#delivering-a-dek-in-an-envelope).
- **Secrets** (`HkdfGuardSecretTests.swift`): wrapped secrets of every edge
  length, their binding to name, service and kind, and the two file
  functions; then sealed secrets (`docs/specs/secret-delivery-v1.md`) against
  the Linux repository's vectors, with the refusal order, the replay state of
  each secret, the policy setting and the audit records. The CLI suite covers
  `protect` with plaintext secrets and with input that is not a sealed one.

Smaller suites cover the audit records (`HkdfGuardAuditTests`), process
hardening (`HkdfGuardHardenProcessTests`), the setup gate
(`HkdfGuardSetupGateTests`), the salt-to-point hash
(`HkdfGuardPayloadPointTests`), the ML-KEM-1024 suite's payload crypto, its
refusals and its keychain item format, with software ML-KEM keys so they run
on CI too (`HkdfGuardMLKEMKEKTests`), the production policy, its suite
settings and both machine KEK file formats (`HkdfGuardMachineScopeTests`),
and the shared C ABI against the Linux header (`HkdfGuardCrossPlatformABITests`).

The wrap/unwrap suite needs a real Secure Enclave and is skipped as a whole on
CI/VM runners; `HkdfGuardOpenFileTests` runs everywhere; in the CLI suite only the tests that reach the enclave are
skipped there, so its argument-handling tests still run. Every test that
provisions a key deletes its keychain item afterward — in whichever keychain
the host process's mode uses — so a run leaves the keychain clean. No test
reads the persistent fixture KEK that `setup-hosted-test-kek.sh`
provisions; it exists for ad-hoc experiments in the hosted configuration.

### Two ways to run the suite

**Unhosted (legacy mode) — the default.** `xcodebuild test -scheme
HkdfGuardNativeMacOSTests` runs the bundle in the plain `xctest`
agent, which has no keychain entitlement, so the library runs in legacy mode
and the data-protection-only tests are skipped. Needs no provisioning
profile. The legacy cross-process round trips (this process reading an item
the bare CLI created) trigger a one-time interactive keychain prompt and are
opt-in. From the command line, `xcodebuild` only forwards variables with a
`TEST_RUNNER_` prefix to the test process, so run
`TEST_RUNNER_HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS=1 xcodebuild test -scheme
HkdfGuardNativeMacOSTests` (a bare `HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS=1`
is silently dropped and the tests stay skipped). In Xcode, enable the
pre-defined but disabled `HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS` variable
in the scheme's Test action. Be present to click Allow.

**Hosted (data-protection mode).** `xcodebuild test -scheme
HkdfGuardNativeMacOSTests-Hosted -allowProvisioningUpdates` uses
the `DebugHosted` configuration, which sets `TEST_HOST` to
`HkdfGuardNativeMacOSTestHost.app` — a Team-signed app entitled for the
**test-only** `com.hkdfguard.tests.keys` access group — so the whole suite
runs in data-protection mode, and additionally builds the bundled CLI
(`hkdfguard.app`, same test group). That enables the test
that matters most: the bundled CLI provisions a KEK and wraps a DEK, and
this differently-signed host unwraps it through the library **with no
interactive prompt** — the production topology, with access granted by
securityd from the two signed identities alone.

The test host runs without the hardened runtime, because Xcode's test
injection relies on `DYLD_*` variables, so any code can be injected into it.
That is why it never gets the production group. The bundled CLI uses the
test group in its Debug and DebugHosted builds and the production
`com.hkdfguard.keys` group only in Release, the configuration `build-dist.sh`
ships. `build-dist.sh` fails if a shipped bundle carries the test group, and
`setup-hosted-test-kek.sh` accepts only `--configuration Debug` or `DebugHosted`, the configurations signed with the test group; anything else, `release` included, is refused. KEKs in the two
groups are disjoint: a fixture provisioned for tests is invisible to
production builds, and the reverse.

On real Secure Enclave hardware, each way of running skips some tests by
design:

- unhosted (legacy mode): the four data-protection-only tests and the five
  interactive legacy tests;
- hosted (data-protection mode, test group): the five interactive legacy
  tests (legacy-only by construction) and the one test that only makes
  sense in an unentitled host. This run includes
  `dataProtectionModeStoresItemsOnlyInTheDataProtectionKeychain`,
  `bundledCliProvisionsAndWrapsInDataProtectionModeAndEntitledHostUnwraps`
  (the end-to-end cross-process round trip), `bundledCliRetiresDataProtectionKek`,
  and `bundledCliRetiresCorruptDataProtectionItem`;
- unhosted with the interactive opt-in: only the four data-protection
  tests. All five legacy cross-process tests run (including `cliRetireCorruptDeletesOnlyACorruptItem`, which plants a
  corrupt item from another process). The first of them waits on the
  keychain prompt; once approved, the rest complete in seconds.

Every test that provisions a key is paired with a `defer` that deletes it,
so a failing assertion still leaves the keychain clean.

The CLI suite runs an incremental build of the dylib and the CLI once per
test run, so it always tests the current source rather than whatever
binary happens to be on disk.

Both app targets need a **Mac App Development provisioning profile**, which
Xcode's automatic signing creates once this Mac is registered as a device in
your developer account (Certificates, Identifiers & Profiles → Devices →
macOS, using the Provisioning UDID from *About This Mac → System Report →
Hardware*; or open the project in Xcode, select `HkdfGuardNativeMacOSTestHost`, and let
Signing & Capabilities register it). Until then the hosted scheme fails at
provisioning and the unhosted scheme is unaffected.

## Differences from the Linux tool

Shared with the Linux tool (`hkdfguard-native-linux/src/bin/hkdfguard.rs`):
the `provision` and `wrap` commands, `--key-file-path`, DEK input from stdin
or a file only, `0600` output, and process hardening at startup. Mac-only:
the `retire` and `status` commands, `wrap` printing the KEK fingerprint
it used and accepting `--fingerprint` to pin it, and, for now, the
ML-KEM-1024 KEK suite with the policy's `KekSuite` and `RequirePostQuantum`
(the Linux and Windows tools provision only the P-256 construction).
`decrypt` is shared, with the same flags, AAD rules, output modes, exit
codes and messages.

Envelope delivery ([Delivering a DEK in an envelope](#delivering-a-dek-in-an-envelope))
reads the same envelopes, with the same checks in the same order, reason
codes, audit events and policy settings. It differs where macOS does:

- **The delivery key is a Secure Enclave key**, not a seed wrapped under the
  KEK, so its private half never exists in the process's memory. It is kept
  as a keychain item beside the KEK, not as a file.
- **User scope only.** Linux delivers to machine services; here a
  machine-scoped service named in a delivery setting invalidates the policy.
- **No sealing commands.** `seal-dek`, `signer-key` and `attach-signature`
  are not here, nor is `hkdfguard-pipeline`; a Mac receives.
- **Fixed locations, one lock.** The state folder is under the user's
  Library folder, with one lock per user where Linux has two.
- **No build feature.** Delivery is always compiled in, and needs macOS 26
  at run time; before that every delivery command answers
  `DELIVERY_UNSUPPORTED` and plaintext delivery works as before.
- **No dedicated stack.** Linux runs the cryptography on a stack it wipes;
  CryptoKit's own copies of the shared secret and derived key can't be wiped
  from outside it.

Encrypt and decrypt in the library differ from Linux's only where macOS
does:

- **No isolated memory.** macOS has nothing like Linux's `memfd_secret` or
  Windows's VBS enclaves, so there is no such policy setting and event 1008
  never reports isolated (0x08).
- **No no-dump bit.** macOS can't exclude one mapping from a core dump, so
  event 1008 never reports 0x02. Core dumps are off only in a process that
  called `hkdfguard_harden_process`.
- **Not inherited by `fork()`** through `minherit(VM_INHERIT_NONE)` (the
  child has no mapping) rather than `MADV_WIPEONFORK` (a zeroed one).
- **CryptoKit's key copies.** CryptoKit keeps the wrapping key, the shared
  secrets and each call's `SymmetricKey` in memory it owns and can't wipe
  (see [the reveal path](#encrypt-and-decrypt-reveal-path)). Linux's
  RustCrypto ciphers wipe theirs.
- **The refresher is plain pthreads**, where the spec's macOS row suggests
  a `DispatchSourceTimer`: libdispatch won't run in a forked child, and a
  child must be able to open and refresh sessions of its own.
- **The clock** is `mach_continuous_time`, Linux's `CLOCK_BOOTTIME`: both
  count sleep.
- **The caller identity includes the supplementary groups**, as on Linux,
  where the spec's macOS row names the effective uid and gid alone. A
  machine KEK's file is readable by root and its `RunnerGroup`, and an
  account is usually in that group through a supplementary one.
- **Nothing pins the library.** Linux links with `-z nodelete`; dyld
  already refuses to unload an image that holds Swift code, which
  `scripts/verify-unload.sh` checks.

Wrapped keys, DEK age and re-wrapping (0.9.4, the Linux ADR-0005) are
the same functions, codes, events and policy settings, with these
differences:

- **One KEK per service,** so `hkdfguard_rewrap_dek` and `rewrap` change
  only the wrapped output: the same DEK under the same KEK, never a move
  to another KEK (see [DEK age and re-wrapping](#dek-age-and-re-wrapping)).
  So `rewrap` always re-wraps: the amended spec §17.6 step 4 has Linux
  change nothing and exit 1 when a file is already under the current KEK
  (exit 0 with a matching `--fingerprint`), because there a re-wrap that
  moves no DEK usually means a KEK that was never created. On the Mac every
  file is under its service's one KEK, so the check is that it is, and
  `--fingerprint` only names which KEK that must be. Event 1016's
  `old_provider` always equals `provider`, at info.
- **`rewrap` is user scope only,** as delivery is: a machine KEK is the
  LaunchDaemons'.
- **The payload is 133 bytes** (Linux 140–284), `dek_created_at` after the
  nonce.
- **Wrapped-key slots are page-sized chunks** of 128-byte slots, mapped on
  first use with the slab's protections (no isolated memory, as above).
