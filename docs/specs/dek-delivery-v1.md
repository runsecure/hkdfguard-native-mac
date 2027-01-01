# Specification: signed, ML-KEM-encrypted DEK delivery, version 1 (macOS)

**Status:** Implemented in 0.9.4 · **Date:** 2026-12-15, amended 2026-12-18 (an envelope older than the newest accepted is refused, §5.3), and 2026-12-28 (the time rule, §7.1 step 6), both following the Linux spec
**Decision record:** [hkdfguard-native-linux ADR-0004](../../../hkdfguard-native-linux/docs/adr/0004-signed-ml-kem-dek-delivery.md)
**Reference spec:** [hkdfguard-native-linux `docs/specs/dek-delivery-v1.md`](../../../hkdfguard-native-linux/docs/specs/dek-delivery-v1.md)
**Applies to:** hkdfguard-native-mac.
**Shared contract:** §4 (the envelope), the meaning of the §6 settings, §10 (reason codes)
and §11 (audit IDs and fields) are the Linux spec's, reproduced here. If this document and
the Linux spec differ in any of them, the Linux spec is right: stop and report it. The rest
is how macOS does it. Sections keep the Linux spec's numbers, so §n here answers §n there.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

---

## 1. Purpose and scope

Today a pipeline hands the Mac a plaintext DEK and `hkdfguard wrap --dek-stdin` or
`--dek-file` wraps it. This spec adds a second way to hand it over: an **envelope**, in
which the DEK is encrypted to an ML-KEM-1024 key held in this Mac's Secure Enclave and
signed with an ML-DSA-87 key the policy pins. The Mac checks the signature before it uses
the Secure Enclave, decrypts inside the library, and wraps the DEK exactly as it does
today.

A Mac **opens** envelopes. It does not make them: pipelines seal on Linux
servers, with that platform's `hkdfguard seal-dek` or `hkdfguard-pipeline`.

In scope:

- the envelope format (§4);
- the Mac's delivery keys, replay state, and where each is kept (§5);
- the `Delivery*` policy settings (§6);
- how `wrap` opens an envelope, and when it refuses a plaintext DEK (§7);
- the command line (§8);
- the library's interface for the CLI (§9);
- reason codes (§10), audit events (§11), tests (§12), documentation (§13) and packaging
  (§14).

Out of scope for v1:

- any C function. Envelope delivery adds none (§3, R2);
- any change to the wrapped-payload, key-file, KEK-item or machine-KEK-file format;
- **machine-scoped services.** Envelope delivery is for user-scoped services, the ones
  an application running as a logged-in user can use. A machine-scoped service keeps
  plaintext delivery, and an envelope for one is refused (§7.4);
- **sealing.** `seal-dek`, `signer-key create` and `attach-signature` do not exist on
  macOS (§8);
- delivering anything but a 32-byte DEK. (Secrets have their own format:
  [secret-delivery-v1](secret-delivery-v1.md).)
- hybrid suites, and attestation of the delivery key;
- macOS before 26, where the operating system has no ML-KEM or ML-DSA (§7.4).

### 1.1 Sources of truth

| What | Where |
|---|---|
| This spec | `docs/specs/dek-delivery-v1.md` |
| Envelope vectors | `docs/specs/dek-delivery-v1-vectors.json` and `dek-delivery-v1-vectors.mjs`, byte-for-byte copies of the Linux repository's, as the AEAD vectors are (§12.2) |
| ML-KEM-1024 and ML-DSA-87 known answers | NIST ACVP vectors, read from the Linux repository's `tests/data/acvp/` when it is checked out beside this one (§12.1) |
| Reason-code numbers | `HkdfGuardNativeMacOS/hkdfguard.h`, `HkdfGuardStatus.swift`, and the CLI's `statusDescriptions` and `statusNames` (§10) |

If this spec and the vectors disagree, stop and report it. Do not change either one to
match the implementation.

### 1.2 What this spec decides for macOS

The ADR left each platform's route and storage to its own spec.

1. The delivery code lives in the library, behind Swift-only entry points that are not
   part of the C ABI. The CLI calls them. It is not implemented in the CLI, as `retire`
   is (§9.1).
2. A delivery key is a Secure Enclave ML-KEM-1024 key. Nothing is wrapped under the KEK
   and there is no seed (§5.2).
3. Only user-scoped services have delivery keys. The key is a keychain item beside the
   KEK, and the replay state is a file in the user's own Library folder (§5.1).
4. The settings are top-level `Delivery*` keys of the policy. There is no `key_dir`
   (§6).
5. Pinned signers come only from a policy, so envelope delivery works only on a Mac that
   has one (§6).
6. There is no build switch. Support is decided at run time from the OS version (§7.4).
7. The Mac has no sealing commands, so nothing here signs or encapsulates outside the
   tests (§8).
8. There is one lock, per user, not Linux's two (§5.4).
9. Cryptographic calls do not run on a stack of the library's own, as Linux's do (§7.2).

---

## 2. Terms

| Term | Meaning |
|---|---|
| DEK | The 32-byte data encryption key a key file holds, wrapped. |
| Envelope | The signed, encrypted form of one DEK for one service on one Mac (§4). |
| Delivery key | A service's ML-KEM-1024 key pair on a Mac. Its public half is the *encapsulation key* (`ek`, 1568 bytes). Its private half is a Secure Enclave key. |
| Delivery key ID | `SHA-256(ek)`, 32 bytes. Also called the delivery key's fingerprint, written as 64 lower-case hex characters. |
| Blob | A Secure Enclave key's `dataRepresentation`: the form in which the key is stored. Only this Mac's Secure Enclave can use it. |
| Signer | An ML-DSA-87 key pair whose private half signs envelopes. Its public key is 2592 bytes. |
| Signer fingerprint | `SHA-256(signer public key)`, as 64 hex characters. |
| Pinned | Listed for a service in the policy's `DeliveryPinnedSigners` (§6). |
| Scope | Where a service's KEK lives: *machine* when the policy lists the service in `MachineServices`, *user* otherwise. |
| Pipeline | Whatever generates the DEK and seals it, on a Linux server. |
| T | The policy's `DeliveryMaxEnvelopeLifetimeSeconds`: the greatest age the Mac accepts. |
| S | The policy's `DeliveryClockSkewSeconds`. |

---

## 3. Requirements carried from ADR-0004 §0

These are normative. Each is also a line of the definition of done.

- **R1. The plaintext path is unchanged.** `wrap --dek-stdin` and `--dek-file` keep their
  flags, input rules, output, exit codes, messages, role checks and audit event (1002,
  which gains one field: §11).
- **R2. Envelope delivery adds nothing to the C ABI but codes.** It adds, removes and
  alters no function in `hkdfguard.h`, and gives `libhkdfguard.dylib` no C symbol. The
  header gains only the `#define`s of §10. `hkdfguard_machine_policy` reports what it
  reports today. (The three functions for secrets, `hkdfguard_wrap_secret`,
  `hkdfguard_unwrap_secret` and `hkdfguard_open_secret_file`, are not delivery's: they
  wrap, unwrap and read a protected secret however it arrived. The dylib's exports are
  listed in `HkdfGuardNativeMacOS/libhkdfguard.exports`.)
- **R3. Same result either way.** A DEK from an envelope is wrapped by the same code,
  into the same 133-byte payload, and written by the same `writeWrappedKeyFile`, as a
  plaintext one.
- **R4. One source per invocation.** `wrap` takes exactly one of `--dek-stdin`,
  `--dek-file`, `--dek-envelope-stdin`, `--dek-envelope-file`.
- **R5. Both paths work by default.** With no `Delivery*` setting, and with no policy at
  all, plaintext delivery works as before and every envelope is refused for want of a
  pinned signer.
- **R6. Only the policy turns plaintext off**, per service, through
  `DeliveryRequireSigned` (§6, §7.3). The C ABI never consults it.
- **R7. Nothing is deprecated.** No warning is printed for plaintext delivery.
- **R8. Both paths are tested** (§12.3).

---

## 4. The envelope

This section is the shared contract. It is the Linux spec's §4.

### 4.1 Layout

Version 1, suite 1: ML-KEM-1024 (FIPS 203), an SP 800-108 HMAC-SHA-256 KDF, AES-256-GCM,
ML-DSA-87 (FIPS 204). Multi-byte integers are little-endian. There is no padding and no
text encoding: an envelope is these bytes and nothing else.

| Field | Bytes | Contents |
|---|---|---|
| `magic` | 4 | `"HKDE"` (`48 4B 44 45`) |
| `version` | 1 | `0x01` |
| `suite` | 1 | `0x01` |
| `service_len` | 2 | n, 1 to 128 |
| `service` | n | the normalized service name |
| `delivery_key_id` | 32 | `SHA-256(ek)` of the delivery key it is sealed to |
| `signer_pubkey` | 2592 | the signer's ML-DSA-87 public key |
| `envelope_id` | 16 | random |
| `created_at` | 8 | Unix seconds, UTC |
| `expires_at` | 8 | Unix seconds, UTC |
| `kem_ciphertext` | 1568 | ML-KEM-1024 encapsulation to `ek` |
| `nonce` | 12 | random |
| `encrypted_dek` | 48 | AES-256-GCM ciphertext of the DEK (32), then the tag (16) |
| `signature` | 4627 | ML-DSA-87 signature over `M` (§4.3) |

An envelope is exactly `8919 + n` bytes: 8920 to 9047.

### 4.2 Encryption

```text
header = every byte from magic through kem_ciphertext
(kem_ciphertext, ss) = ML-KEM-1024.Encaps(ek)
K      = HMAC-SHA-256(key = ss, [1]_32 || "hkdfguard-delivery-v1" || 0x00 || SHA-256(header) || [256]_32)
AAD    = every byte from magic through nonce
encrypted_dek = AES-256-GCM(K, nonce, AAD, DEK)        ciphertext || tag
```

`[1]_32` and `[256]_32` are the counter and length of the SP 800-108 framing the Linux
wrapping suite uses: four bytes each, **big-endian** (`00 00 00 01`, `00 00 01 00`),
unlike every other integer here. The vectors give the whole 62-byte KDF input.

### 4.3 Signature

```text
M  = "hkdfguard-dek-delivery-v1" || 0x00 || every byte from magic through encrypted_dek
signature = ML-DSA-87.Sign(sk, M, ctx = "")
```

- The signature is pure ML-DSA-87 (FIPS 204 Algorithm 2), never HashML-DSA.
- The FIPS 204 context string is **empty**, always. The label is the first 26 bytes of
  `M`.
- Verification is `ML-DSA-87.Verify(signer_pubkey, M, signature, ctx = "")`. A signature
  a pipeline made from the message representative `mu` verifies as any other, and a
  verifier never accepts a `mu` from outside: it computes everything from the envelope's
  bytes.

### 4.4 Parsing

A parser MUST refuse, as `ENVELOPE_MALFORMED`, any input for which one of these fails. It
checks them in this order and reads no field it has not bounded:

1. the length is from 8920 to 9047 bytes;
2. `magic` is `"HKDE"`, `version` is 1 and `suite` is 1. An unknown version or suite is
   named in the message;
3. `service_len` is from 1 to 128, and the total length is exactly
   `8919 + service_len`;
4. `service` is a valid service name (`validServiceName`) and is already in normalized
   form: it holds no upper-case letter;
5. `created_at` and `expires_at` are at most `Int64.max`, and `expires_at > created_at`.

The parser is pure: no file, keychain, policy, clock or key. It is the fuzz target of
§12.5. Like every export path of this library, it MUST NOT trap on any input.

---

## 5. Delivery keys and replay state

### 5.1 Where they are kept

Only a user-scoped service has a delivery key. The service's scope is read from the
policy on each call, and every operation of this section refuses a machine-scoped
service with `DELIVERY_UNSUPPORTED`.

- The delivery key is a keychain item in the keychain the KEK is in: the same keychain
  mode, service, access group and `kSecAttrAccessible` as the KEK's item, under the
  account `delivery-key-v1` (current) or `delivery-key-prev-v1` (previous). The KEK's
  account is `kek-v1`.
- The lock and the replay state are files in the caller's own Library folder:

  ```text
  <home>/Library/Application Support/HkdfGuard/delivery/     <user> 0700
      .lock                                                  <user> 0600
      <service>.state                                        <user> 0600
  ```

  `<home>` is the home folder of the effective user from the directory (`getpwuid`),
  never `$HOME`. The library makes the `HkdfGuard` and `delivery` folders when they are
  first needed, with their mode set on the descriptor and not by the umask. The folder
  chain is held to the rule `hkdfguard_open_file` applies to a key file's folders, and
  each file must be a regular file owned by the effective user, with one link, no access
  for group or others and no ACL entry that allows anything, opened without following a
  link. Anything else is `FILE_UNTRUSTED`.
- A service name holds only letters, digits and dots and cannot start with a dot, so
  `<service>.state` cannot collide with `.lock` or with another service's file.

What this does not protect against is what user scope never has: in legacy keychain mode
any process running as the same user can create the delivery-key item before
`delivery-key create` does, as it can the KEK's (README, "A KEK item can be planted ahead
of time"), and any such process can delete the state file. `delivery-key create` says
whether it created the key or found one, and the pipeline pins the fingerprint.

### 5.2 The delivery key

The private key is a `SecureEnclave.MLKEM1024.PrivateKey`, generated in the Secure
Enclave and never outside it, under the access control of a user-scoped KEK:
`WhenUnlockedThisDeviceOnly` with `privateKeyUsage` only.

What is stored, as the keychain item's value, is:

```text
magic       4     "HKDK"
version     1     0x01
suite       1     0x01
created_at  8     Unix seconds
ek          1568  ML-KEM-1024 encapsulation key
blob_len    2
blob        n     the Secure Enclave key's dataRepresentation
```

- Integers are little-endian, as in the envelope.
- The length MUST be exactly `1584 + blob_len`, with `blob_len` at least 1 and the whole
  at most 8192 bytes. Anything else is `FILE_MALFORMED`. (A Secure Enclave ML-KEM-1024
  blob is about 1.8 KB.)
- This is a macOS format. The Linux file has the same magic and a wrapped seed where
  this one has a blob. Neither is ever read on the other platform.
- `ek` is public. Steps 1 to 7 of §7.1 use it and never use the Secure Enclave.
- When the key is loaded (§7.1 step 8), the implementation MUST check that the public
  key of the loaded Secure Enclave key equals `ek`. A mismatch is `FILE_MALFORMED`, and
  nothing is decapsulated.
- A blob the Secure Enclave will not load is judged as a KEK's is: `FILE_MALFORMED` when
  a throwaway key made under the same access control loads in this session, and
  `KEK_ACCESS_DENIED` when it does not (keybag locked, or no usable enclave session).
- A keychain that will not hand the item over is `KEK_ACCESS_DENIED`. In legacy mode
  more than one keychain holding the item is `MAC_KEYCHAIN_READ_FAILED`, as for a KEK.

Unlike Linux and Windows, nothing here depends on the KEK: the delivery key is its own
Secure Enclave key. It is no more exportable than the KEK and is bound to the same Mac.

### 5.3 The replay state file

This is the Linux spec's format and rule.

```text
magic       4     "HKDS"
version     1     0x01
count       2     c, 1 to 255
floor       8     no envelope created before this time is accepted any more
entries     24c   each: created_at (8), envelope_id (16)
```

The file's length MUST be exactly `15 + 24c`, and every entry's `created_at` MUST be at
least `floor`. A missing file means nothing has been accepted. A file that exists and is
not this is `FILE_MALFORMED`.

`floor` is the latest, over every envelope accepted, of the earlier of its `created_at`
and the Mac's clock when it was accepted: the one reading steps 6 and 7 of §7.1 use. The
state to record is computed at step 7, and step 11 writes it as it is, without reading the
clock again. For a sender whose clock is right that is the
latest `created_at` accepted. `entries` holds every accepted envelope whose `created_at`
is not before the floor: those the floor does not refuse by itself.

An envelope passes the replay check when all three hold:

- its `created_at` is at least `floor`;
- its `created_at` is not earlier than the latest `created_at` in `entries` (equal is
  allowed);
- its `envelope_id` is not in `entries`.

Otherwise it is refused as `ENVELOPE_REPLAYED`, as it is when accepting it would mean
more than 255 entries. Recording an accepted envelope replaces the file (a temporary
file in the same folder, `F_FULLFSYNC`, `rename`, then a sync of the folder): the floor
becomes the later of the old floor and `min(created_at, now)`, entries older than the
new floor are dropped, and the envelope is added.

Raising the floor only to `min(created_at, now)` keeps a sender whose clock runs ahead,
within S, from shutting out envelopes sealed after it by a correct clock for longer than
that lead: its own envelope stays in `entries`, and so is still never accepted twice,
until the floor passes it. The second rule is what stops an older envelope, never
delivered and dated between the floor and that envelope's `created_at`, from being
accepted afterwards and replacing the newer DEK. Its cost is a bounded lockout: after an
envelope dated up to S ahead, a correctly dated envelope is refused as
`ENVELOPE_REPLAYED` until the Mac's clock passes the newer `created_at`, at most S
seconds, and then accepted. The refusal's message names the time deliveries resume.
Nothing in the state or its file format changes: the newest accepted envelope is always
in `entries` until the floor passes it.

A floor, or any entry's `created_at`, more than S ahead of the Mac's clock is not one a
delivery on this Mac wrote: a floor is never later than the clock was when it was set,
and an envelope is accepted at most S ahead of it. (A clock set back since looks the
same.) Exactly S ahead is allowed. Past it, the state is refused as `FILE_MALFORMED`, with
a message saying to check the clock and, if it is right, to delete the file. It is never
obeyed as a replay verdict (it would refuse every envelope for as long as it claims) and
never ignored (whoever planted it could then replay).

What this does and does not stop:

- An envelope is never accepted twice, and an envelope created before the floor is never
  accepted. That is what stops a recorded envelope being replayed to put a retired DEK
  back.
- Envelopes for one service MUST be delivered in the order they were sealed, except that
  those sealed in the same second may arrive in any order.
- The state is per service, not per key file.
- The user, and any process running as the user, can delete or rewrite the state.
  Restoring the file from a backup has the same effect. The protection then falls back
  to the time rule (§7.1 step 6): only an envelope that still passes it can be
  replayed, one hour at most by default.

### 5.4 Locking

One exclusive `flock` on the user's `.lock` file serializes every operation of this spec
for that user:

- `delivery-key create`, `rotate` and `retire`, for the whole call;
- a wrap from an envelope, from before step 3 of §7.1 until the envelope is recorded or
  the attempt is abandoned;
- the removal of a service's delivery keys and replay state by `hkdfguard retire`, for all
  of it. If the user has no delivery folder there is nothing to serialize with, and none
  is made. If the lock cannot be taken, or the folder cannot be trusted, `retire` reports
  it and removes the delivery keys all the same: the KEK is already gone, so they open
  nothing, and there is no KEK left for a second `retire` to be run on.

Waiting is bounded at 30 seconds, and a timeout fails the command with `FILE_IO` and a
message naming the lock file. `delivery-key show` takes no lock.

Linux has two locks, so that a deployer who can only deliver cannot hold a lock against
root's key management. On macOS both are the same user's, so there is one.

### 5.5 Lifecycle

Create, rotate and retire are setup calls: each goes through the setup gate
(`gatedSetup`), with its 1000 ms floor, and each requires the service's KEK to exist
(`KEK_NOT_FOUND` otherwise). They are run by the user the service belongs to.

- **Create.** If a current delivery key exists and is well formed, nothing is generated:
  the call returns its public key and says it already existed. Otherwise it generates a
  Secure Enclave key, checks that a ciphertext encapsulated to its public key
  decapsulates to the same secret (as `newMLKEM1024KEK` does), stores it without ever
  replacing one, and reads it back. Event 1013, only when a key was created.
- **Rotate.** Refused while a previous key exists: the message says to retire it first.
  Otherwise the current key becomes the previous one and a new current key is stored. A
  crash at any point MUST leave the service with at least one accepted key, and running
  `rotate` again MUST complete the work. Event 1014.
- **Retire.** `delivery-key retire --fingerprint <id>` removes the previous key when its
  delivery key ID equals the fingerprint, and refuses anything else, including the
  current key. It does not use the delivery key's private half. Event 1014.
- **`hkdfguard retire`** (the KEK), with `--fingerprint` or `--corrupt`, also removes the
  service's current and previous delivery keys and its replay state, after the KEK is
  retired. A failure to remove one is reported and does not undo the retirement.

A service therefore has at most two accepted delivery keys.

---

## 6. Policy

The settings are top-level keys of the existing policy: the MDM profile for the
`com.hkdfguard` domain, or `/Library/Application Support/HkdfGuard/policy.plist`. They
are read by the existing loader, with every existing ownership, folder and fail-closed
rule, and the production-mode marker applies as it does to any policy.

```xml
<key>DeliveryMaxEnvelopeLifetimeSeconds</key><integer>3600</integer>
<key>DeliveryClockSkewSeconds</key><integer>300</integer>
<key>DeliveryRequireSigned</key>
<array><string>com.company.orders</string></array>
<key>DeliveryPinnedSigners</key>
<dict>
    <key>com.company.orders</key>
    <array><string>64 hex characters</string><string>64 hex characters</string></array>
</dict>
```

| Key | Linux's | Type | Default | Allowed | Meaning |
|---|---|---|---|---|---|
| `DeliveryMaxEnvelopeLifetimeSeconds` | `max_envelope_lifetime_seconds` | integer | 3600 | 60 to 86400 | T: the greatest age accepted, counted from `created_at`. It applies as well as the envelope's own `expires_at`. One setting for the Mac. |
| `DeliveryClockSkewSeconds` | `clock_skew_seconds` | integer | 300 | 0 to 3600 | S: how far in the future `created_at` may be |
| `DeliveryRequireSigned` | `require_signed_delivery` | boolean, or array of strings | absent (nobody) | `true`, `false`, or service names | the services for which `wrap` refuses a plaintext DEK |
| `DeliveryPinnedSigners` | `[delivery.pinned_signers]` | dictionary: service name → array of strings | empty | per service: 1 to 16 signer fingerprints, each 64 hex characters, either case | who may sign envelopes for the service |

There is no counterpart of Linux's `key_dir`: the locations of §5.1 are fixed.

Types are checked as the `Session*` settings are: a plist `<integer>` only for the two
numbers, and a real boolean or an array for `DeliveryRequireSigned`.

Rules, each of which makes the **whole policy invalid** (`POLICY_INVALID`, event 2004)
when broken, with a reason naming the key and the service:

1. a wrong type, or a value out of range. (An unknown key anywhere in the policy already
   makes it invalid.);
2. a service name, in either place, that is not a valid service name. Names are
   normalized as `MachineServices` names are, and two names that normalize to the same
   service are a duplicate;
3. a fingerprint that is not 64 hex characters, an empty array, an array longer than
   16, or the same fingerprint twice for one service, compared as bytes;
4. a service in the `DeliveryRequireSigned` array with no entry in
   `DeliveryPinnedSigners`;
5. `DeliveryRequireSigned` `true` with `DeliveryPinnedSigners` absent or empty;
6. `DeliveryRequireSigned` `true`, or a non-empty array, on a Mac that cannot open
   envelopes (§7.4). The reason says that this macOS cannot open envelopes and that
   macOS 26 or later can;
7. a machine-scoped service (one listed in `MachineServices`) named in
   `DeliveryRequireSigned` or in `DeliveryPinnedSigners`, or `DeliveryRequireSigned`
   `true` while `MachineServices` lists any service. Such a service could never be
   provisioned: it cannot receive an envelope (§7.4). The reason says to list the
   user-scoped services by name.

Further:

- Under `DeliveryRequireSigned` `true`, a service with no pinned signer can receive
  nothing: plaintext is refused (§7.3) and so is every envelope (§7.1 step 4).
- The settings are parsed and validated on every macOS version, so one profile serves a
  fleet. Rules 1 to 5 and 7 apply everywhere. On a Mac that cannot open envelopes, a
  policy that only pins signers, or sets the two numbers, is valid and has no effect.
- The policy is read once per call, as today. A pin added or removed takes effect at the
  next `wrap`.
- **The library never writes the policy.** `delivery-signer fingerprint` prints the
  lines to add (§8.4).
- A library older than this spec treats these keys as unknown settings, so the policy is
  invalid to it. Upgrade the library on every Mac before the profile carries them. The
  docs say so.
- **Envelope delivery needs a policy.** Signers are pinned nowhere else, so on a Mac
  with no policy (development mode) every envelope is refused as
  `ENVELOPE_SIGNER_UNTRUSTED`. A policy that holds only `Delivery*` settings leaves
  every service user-scoped, as one holding only the suite settings does. It is still a
  policy: the first root process that reads it records production mode, and removing it
  afterwards fails every call until it is restored or root deletes the marker (README,
  "When the policy goes away").
- `hkdfguard_machine_policy` does not report these settings (R2). The CLI learns what it
  needs through §9.1.

---

## 7. Processing on the Mac

### 7.1 `wrap` with an envelope

`runWrap` does what it does today before reading a DEK, in today's order: it validates
the service name, loads the policy, and checks the key file's folder, the name or the
file it would replace, hkdfguard's own locations, and `--group`.

Then, in place of `withSuppliedDek`, it reads the envelope (§8.2) and the library runs
these steps. The first failure ends the call with the reason shown and one audit record
(§11).

| Step | Check | Refusal |
|---|---|---|
| 0 | The policy is valid. The service is user-scoped and this Mac can open envelopes (§7.4). | `POLICY_INVALID`, `DELIVERY_UNSUPPORTED` |
| 1 | **Structure.** The envelope parses (§4.4). | `ENVELOPE_MALFORMED` |
| 2 | **Service.** `service` equals the normalized `--service-name`. | `ENVELOPE_WRONG_SERVICE` |
| 3 | **Delivery key.** Take the lock (§5.4). The service has a delivery key, and `delivery_key_id` is the ID of its current or previous one. | `DELIVERY_KEY_NOT_FOUND`, `ENVELOPE_WRONG_DELIVERY_KEY` |
| 4 | **Signer.** `SHA-256(signer_pubkey)` is pinned for this service. | `ENVELOPE_SIGNER_UNTRUSTED` |
| 5 | **Signature.** It verifies over `M` (§4.3). | `ENVELOPE_SIGNATURE_INVALID` |
| 6 | **Time.** With `now` from `CLOCK_REALTIME`: `created_at ≤ now + S`; `now < expires_at`; `now < created_at + T`. | `ENVELOPE_EXPIRED` |
| 7 | **Replay.** The replay check of §5.3 passes. | `ENVELOPE_REPLAYED`; `FILE_MALFORMED` for a floor or an entry more than S ahead of the clock |
| 8 | **Decrypt.** Load the delivery key, check it against `ek` (§5.2), decapsulate in the Secure Enclave, derive `K`, decrypt the DEK. | `ENVELOPE_AUTH_FAILED`, or the key's own code (§5.2) |
| 9 | **Wrap.** Seal the DEK under the service's KEK with the code `hkdfguard_wrap_dek` uses, policy checks included. | the wrap's own code |
| 10 | **Write.** The CLI checks the payload's fingerprint against `--fingerprint` or the replaced file, and writes the key file, exactly as today. | the check's or the write's own error |
| 11 | **Record.** The CLI tells the library the key file is written. The library records the envelope (§5.3), writes event 1015 and releases the lock. | reported, exit 1 |

Rules:

- **Steps 1 to 7 never use the Secure Enclave or the KEK.** A failure there never loads a
  private key. A test proves it (§12.3). Step 3 does read the delivery-key keychain
  item, for its `ek`. In legacy keychain mode that read is subject to the item's access
  rules like any other, and a denial is `KEK_ACCESS_DENIED`.
- **Steps 0 to 9 are one library operation**, so no caller can have an unverified
  envelope decapsulated.
- A delivery key or state that exists but is untrusted or malformed is `FILE_UNTRUSTED`
  or `FILE_MALFORMED`, never "not found".
- The time message says which of the three failed: not yet valid, past the sender's expiry,
  or older than the policy allows. A lifetime longer than T is not refused for that alone.
- ML-KEM rejects implicitly, so a damaged `kem_ciphertext` under a valid signature
  surfaces as `ENVELOPE_AUTH_FAILED`, never as a wrong DEK.
- If step 10 fails, including a fingerprint mismatch, or the process dies before step
  11, the envelope is **not** recorded and may be delivered again.
- If step 11 fails after the key file is written, the CLI exits 1 and says that the key
  file was written but the envelope was not recorded. The key file is not removed.
- The plaintext DEK never leaves the library: step 9's output, the wrapped payload, is
  all the CLI's own code receives.

### 7.2 Memory

There is no seed on macOS, so less is revealed than on Linux. Step 8 reveals:

- the ML-KEM shared secret, which the Secure Enclave returns as a CryptoKit
  `SymmetricKey`;
- `K`;
- the DEK, until step 9 has sealed it.

The implementation MUST:

- hold the DEK in one mapping made for the call with the session slab's protections:
  `mlock`, `minherit(VM_INHERIT_NONE)`, a guard page on each side, and `memset_s` before
  `munlock` and `munmap`, whatever the outcome. If the mapping cannot be made or locked
  the call fails with `MEMORY_PROTECTION_FAILED`. This is not subject to
  `SessionRequireLockedMemory`;
- copy the DEK there from `AES.GCM.open`'s `Data` at once and wipe that `Data` in place
  (`secureZero`), as a session reveal does;
- hand the DEK to the wrap from that mapping, and wipe it as soon as the payload exists.

CryptoKit owns the rest and offers no way to wipe it: the shared secret, the HMAC that
derives `K`, `K` as a `SymmetricKey`, and the cipher's key schedule. They are released at
the end of step 8, and listed in the README's reveal-path table as the remaining copies.

Linux runs each of these calls on a stack of the library's own, wiped afterwards,
because its crates pass secrets through their stack frames. macOS does not: the
decapsulation happens in the Secure Enclave, and the copies CryptoKit makes on the heap
are out of reach whatever stack the call runs on.

`delivery-key create` and `rotate` reveal nothing but the throwaway shared secret of
their self-check.

### 7.3 Refusing a plaintext DEK

When `wrap` is given `--dek-stdin` or `--dek-file` for a service that
`DeliveryRequireSigned` covers, the CLI MUST refuse with `SIGNED_DELIVERY_REQUIRED`:

- after hardening and argument parsing;
- **before** the DEK is read from standard input or the file, before the keychain or the
  Secure Enclave is reached, and before the key file or its folder is examined or
  changed;
- with exit status 1, not 2;
- with a message naming the service, `DeliveryRequireSigned`, and
  `--dek-envelope-stdin` and `--dek-envelope-file`;
- with audit event 2013.

For a service the setting does not cover, plaintext `wrap` proceeds exactly as before,
with no extra output. The setting never covers a machine-scoped service (§6, rule 7).

The C functions do not consult the setting (R6). `hkdfguard_wrap_dek` called by an
application keeps working for every service. The docs say that the setting governs the
deployment workflow and is not a boundary against a local process allowed to call the
library.

### 7.4 What cannot receive an envelope

**A Mac before macOS 26.** CryptoKit has `MLKEM1024`, `MLDSA87` and
`SecureEnclave.MLKEM1024` from macOS 26. The deployment target stays macOS 14, and the
code is guarded with `#available(macOS 26.0, *)`, as the ML-KEM KEK suite is. There is no
build setting. On an earlier macOS:

- `wrap --dek-envelope-*` and every `delivery-key` command are recognized, and fail with
  `DELIVERY_UNSUPPORTED` (exit 1) and a message naming macOS 26;
- `delivery-signer fingerprint` works: it needs only SHA-256;
- plaintext `wrap` works as before;
- rule 6 of §6 applies.

`MachineScopeTestOverrides.withoutMLKEM` MUST produce the same behaviour on a macOS 26
Mac, so the path is tested there too.

**A machine-scoped service.** `wrap --dek-envelope-*` and every `delivery-key` command
fail with `DELIVERY_UNSUPPORTED` (exit 1) and a message saying that envelope delivery is
for user-scoped services. For `wrap`, that comes after the deployment admin's role
check, as every refusal for a machine-scoped service does. Plaintext `wrap` works as
before.

At run time, removing a service's pinned signers turns envelope delivery off for it.

---

## 8. Command line

The existing flag rules apply to every command here: each flag at most once (`setOnce`),
a value cannot start with `-` (`flagValue`), unknown flags are refused, and another
command's flags are refused. Usage errors exit 2 and print the usage text. Every other
failure exits 1 with a message starting `error: `. Nothing but a command's stated result
is written to standard output.

Flags, formats, output and exit codes of the commands below are the Linux tool's.
`seal-dek`, `signer-key create` and `attach-signature` are not macOS commands: each is
refused as an unknown subcommand, with a message saying that envelopes are sealed on
Linux.

### 8.1 Which commands need what

| Command | Needs a policy, keychain or Secure Enclave | Who may run it |
|---|---|---|
| `wrap --dek-envelope-*` | yes | the user the service belongs to |
| `delivery-key create`, `rotate`, `retire` | yes | the user the service belongs to |
| `delivery-key show` | the policy and the keychain item | the user the service belongs to |
| `delivery-signer fingerprint` | no | anyone |

`delivery-signer fingerprint` MUST work on a Mac with no policy, no KEK and no Secure
Enclave, MUST NOT read the policy or the keychain, and MUST still work when the policy
is invalid. It runs behind the same startup checks as every command: `rootOwnedSelf` as
root, then hardening.

`subcommandList` and the usage text gain the new commands.

### 8.2 `wrap`

```text
hkdfguard wrap
    --key-file-path | -kf <path>
    --service-name  | -sn <name>
    one DEK source, required:
      --dek-stdin                     unchanged
      --dek-file <path>               unchanged
      --dek-envelope-stdin            read an envelope from stdin
      --dek-envelope-file <path>      read an envelope from a file
    [--force | -f] [--group | -g <group>] [--fingerprint | -fp <64 hex>]
```

- Two or more sources, or none, is a usage error.
- An envelope is read as raw bytes with a bounded read of 9048 bytes. It is not base64
  and no trailing newline is stripped. Standard input may be a pipe or a file, never a
  terminal.
- `--dek-envelope-file` is opened with `O_NOFOLLOW` and `O_NONBLOCK` and must be a
  regular file. Its owner, mode and folders are not checked: it holds ciphertext, and
  the signature is what authenticates it.
- On success the output is what `wrap` prints today, fingerprint lines and the
  unpinned-wrap warning included.
- A refusal names the reason code of §10. No message contains envelope bytes other than
  the service name, the envelope ID and the two fingerprints.

### 8.3 `delivery-key`

```text
hkdfguard delivery-key create --service-name | -sn <name> --public-key-out <path>
hkdfguard delivery-key rotate --service-name | -sn <name> --public-key-out <path>
hkdfguard delivery-key retire --service-name | -sn <name> --fingerprint | -fp <64 hex>
hkdfguard delivery-key show   --service-name | -sn <name> (--public-key-out <path> | --stdout) [--previous]
```

- `create` and `rotate` write the current encapsulation key, 1568 raw bytes, to
  `--public-key-out` (mode `0644`, never replacing a file), and print its fingerprint on
  standard output as 64 hex characters and a newline. On standard error `create` says
  whether it created the key or found it, and `rotate` prints the previous key's
  fingerprint and the `retire` command that will remove it.
- `create` on a service that already has a delivery key generates nothing and returns
  the existing one.
- The path is checked before the key is made: its folder must exist and the name must
  be free. The public key file is written only after the key exists. If writing it
  fails, the key stays, and `show` returns it.
- The file may be made in any folder the caller can write to, root included. That is
  accepted, as on Linux: it is never a replacement, it is reached through no symbolic link
  but macOS's own, and its contents are a public key the caller does not choose. A
  `sudoers` rule that allows `delivery-key` should therefore fix the whole command line,
  the path included.
- `show` reveals the encapsulation key the service already has: the current one, or
  with `--previous` the one a rotation kept. It reads the policy and the one keychain
  item, and nothing else: no Secure Enclave, no KEK, no lock, no setup gate and no audit
  record, and it creates and changes nothing. Exactly one output is required:
  `--public-key-out` writes the key as `create` does and prints the fingerprint on
  standard output; `--stdout` prints the key as one line of standard padded base64 on
  standard output, and the fingerprint on standard error. A service with no such key is
  `DELIVERY_KEY_NOT_FOUND`; an item that is malformed is `FILE_MALFORMED`, never shown.
- The fingerprint is what the pipeline pins (`seal-dek --to-fingerprint`). It should
  reach the pipeline by a channel other than the one that carries the file.

### 8.4 `delivery-signer fingerprint`

```text
hkdfguard delivery-signer fingerprint --public-key <path> [--service-name | -sn <name>]
```

Reads a signer's public key and prints its fingerprint. With `--service-name` it prints
the policy entry instead, ready to go inside the `DeliveryPinnedSigners` dictionary:

```xml
<key>com.company.orders</key>
<array><string>64 hex characters</string></array>
```

Two forms of the key are accepted, told apart by length: 2592 raw bytes, or the
2614-byte DER `SubjectPublicKeyInfo` for `id-ml-dsa-87`, which is the fixed 22-byte
prefix below followed by the key. Any other length or prefix is refused.

```text
30 82 0A 32 30 0B 06 09 60 86 48 01 65 03 04 03 13 03 82 0A 21 00
```

The vectors carry a key in both forms (`signer.public_key`, `signer.public_key_der`).

The docs state that a signer key must be used for delivery envelopes and nothing else,
and that a key with any other use must not be pinned (ADR-0004 §2).

### 8.5 to 8.7 Not on macOS

`signer-key create`, `seal-dek` and `attach-signature` are the Linux spec's §8.5 to
§8.7. They are pipeline commands, and pipelines do not run on a Mac.

---

## 9. Library interface

### 9.1 The route from the CLI

The CLI reaches the library only through its C ABI today, and `retire` is implemented in
the CLI for that reason. Delivery cannot follow `retire`:

- step 9 must wrap without writing event 1002, and write 1015 instead. Through
  `hkdfguard_wrap_dek` the library would record a plaintext delivery for every envelope;
- the DEK must be revealed into the library's protected memory, not the CLI's;
- the policy settings must be validated by the library, which is what fails every call
  on an invalid policy;
- the parser, the checks and the clock need unit tests, vector tests and fuzz targets,
  which reach the library (`@testable import`, the fuzz build) and not the CLI.

So the delivery code is in the library, in `HkdfGuardDelivery*.swift`, and the CLI
reaches it through **Swift-only entry points**:

- they are Swift functions with the Swift calling convention, not `@_cdecl`, and they
  are not declared in `hkdfguard.h`;
- each is exported under a name that is not a C identifier, `hkdfguard.delivery.<name>`
  (`@_silgen_name`), and the CLI declares the same name. `libhkdfguard.dylib` therefore
  exports no new `_hkdfguard_*` symbol: that set equals the header's functions, before
  and after. A test holds this (§12.4);
- their parameters and results are plain values (pointers, lengths, integers), so
  nothing but the symbol crosses the dylib boundary. The CLI still does not import the
  library's Swift module;
- the framework target gets the same code, and the same rule.

This is the counterpart of the Linux library's Rust-only `admin` module, and has the same
limit: it is not a security boundary against code that sets out to call it. A C, Python,
.NET or Go application using the header cannot. What protects each operation is what it
checks itself: steps 0 to 7 of §7.1.

The entry points:

| Entry point | Does | Notes |
|---|---|---|
| `plaintext_allowed` | says whether plaintext delivery is allowed for a service, recording event 2013 when it is not | reads the policy and nothing else |
| `key_create` | creates a delivery key, returning `ek` and whether it was created | gated setup call |
| `key_rotate` | rotates, returning the new `ek` and the previous ID | gated setup call |
| `key_retire` | retires the previous delivery key by ID | gated setup call |
| `key_show` | returns a delivery key's `ek`, current or previous | not gated, not audited |
| `remove_service` | removes a service's delivery keys and state | for `hkdfguard retire` |
| `wrap_envelope` | steps 0 to 9 of §7.1 | returns the wrapped payload and a handle that holds the lock; writes 2012 on refusal |
| `commit` | step 11, for a handle | records the envelope, writes 1015, releases the lock |
| `abandon` | gives a handle up | records nothing and releases the lock. A process that exits without either releases it too |
| `detail` | the last failure's message, for the CLI to print | text only |

The delivery key behind step 8 is an `any KEMPrivateKey`, as a suite 0x02 KEK's is, so
tests can use a software key built from a vector seed.

### 9.2 The system job

Unchanged. Envelope delivery never runs in it.

### 9.3 Cryptography

Everything is CryptoKit and the Secure Enclave. Nothing is vendored or hand-written, and
`Package.swift` and the Xcode project gain no dependency.

| Need | API |
|---|---|
| the delivery key | `SecureEnclave.MLKEM1024.PrivateKey` |
| a software delivery key in tests | `MLKEM1024.PrivateKey(seedRepresentation:publicKey:)` |
| `K` | `HMAC<SHA256>` keyed with the shared secret |
| the DEK | `AES.GCM` |
| verifying | `MLDSA87.PublicKey(rawRepresentation:)`, `isValidSignature(_:for:)` |
| fingerprints | `SHA256` |

Confirmed on macOS 27.3 against the vectors, and held by the tests of §12.2:

- `isValidSignature(_:for:)`, the form without a context, verifies under an empty
  FIPS 204 context, and a signature made from `mu` verifies;
- an ML-KEM-1024 key built from the vector's 64-byte seed has the vector's `ek`, and
  decapsulates the vectors' ciphertexts to the vectors' shared secrets;
- an ML-DSA-87 key built from the vector's 32-byte seed has the vector's public key.

`MLKEM1024.PublicKey(rawRepresentation:)` checks the length of an encapsulation key but
not that its coefficients are in range (FIPS 203's modulus check). Nothing here seals,
so nothing here relies on it; the tests' own sealer uses keys the Secure Enclave or
CryptoKit made.

---

## 10. Reason codes

The shared band, `-128` to `-143`. **No C function returns any of them.** They exist so
that the CLI's messages and the audit records use the same names and numbers on every
platform.

| Code | Name | Meaning on macOS |
|---|---|---|
| -128 | `DELIVERY_UNSUPPORTED` | this macOS has no ML-KEM or ML-DSA (before 26), or the service is machine-scoped |
| -129 | `DELIVERY_KEY_NOT_FOUND` | the service has no delivery key |
| -130 | `ENVELOPE_MALFORMED` | not an envelope this version understands (§4.4) |
| -131 | `ENVELOPE_WRONG_SERVICE` | sealed for another service |
| -132 | `ENVELOPE_WRONG_DELIVERY_KEY` | sealed to a key that is not this service's current or previous one |
| -133 | `ENVELOPE_SIGNER_UNTRUSTED` | the signer is not pinned for this service |
| -134 | `ENVELOPE_SIGNATURE_INVALID` | the signature does not verify |
| -135 | `ENVELOPE_EXPIRED` | not yet valid, past the sender's expiry, or older than the policy allows |
| -136 | `ENVELOPE_REPLAYED` | already accepted, or older than one already accepted |
| -137 | `ENVELOPE_AUTH_FAILED` | the DEK failed AES-GCM authentication after decapsulation |
| -138 | `SIGNED_DELIVERY_REQUIRED` | a plaintext DEK was refused by `DeliveryRequireSigned` |
| -139 | `ENVELOPE_WRONG_SECRET` | assigned by [secret-delivery-v1](secret-delivery-v1.md) §10 |
| -140 to -143 | reserved | |

- `hkdfguard.h` gains the matching `#define HKDFGUARD_ERR_*` lines, each commented "CLI
  reason code: no function returns it", and the band is added to the comment that lists
  the bands.
- The library's `HKDFGuardStatus` gains the cases. The CLI's `statusDescriptions` and
  `statusNames` gain the entries. The tests that hold the header, the two Swift tables
  and the Linux header in step require all of them.
- Existing codes are used wherever they already describe the failure: `POLICY_INVALID`,
  `KEK_NOT_FOUND`, `KEK_ACCESS_DENIED`, `FILE_UNTRUSTED`, `FILE_MALFORMED`, `FILE_IO`,
  `MEMORY_PROTECTION_FAILED`, `CRYPTO_ERROR`, the keychain codes, and the wrap's own.
- The lock timeout of §5.4 is `FILE_IO` (-34), where Linux uses `PROVIDER_ERROR`: macOS
  never reports `PROVIDER_ERROR`.

---

## 11. Audit events

New IDs, written to the unified log (subsystem `com.hkdfguard`, category `audit`) through
`auditEmit`, with the usual caller fields. Info is logged as `default`, warning as
`error` and error as `fault`, as for every other event.

| ID | Severity | When | Extra fields |
|---|---|---|---|
| 1013 | info | delivery key created | `service`, `delivery_key_id`, `provider`, `kek_fingerprint` |
| 1014 | warning | delivery key rotated or retired | `service`, `action=rotated\|retired`, `delivery_key_id` (the new current key, or the one retired), `previous_delivery_key_id` (rotation only) |
| 1015 | info | DEK wrapped from an envelope, once the envelope is recorded | `service`, `delivery=envelope`, `envelope_id`, `signer` (fingerprint), `delivery_key_id`, `created_at`, `expires_at`, and `provider`, `kek_fingerprint` and `payload_sha256` as 1002 has them |
| 2012 | see below | envelope refused | `service` (the one asked for), `reason` (the §10 name), and every public field that parsed: `envelope_service`, `envelope_id`, `signer`, `delivery_key_id`, `created_at`, `expires_at` |
| 2013 | warning | plaintext DEK refused by `DeliveryRequireSigned` | `service` |

- `op=` is `wrap_envelope`, `delivery_key_create`, `delivery_key_rotate`,
  `delivery_key_retire`, or `wrap_plaintext_refused`.
- `provider` is `SECURE_ENCLAVE`. 1013 and 1014 also carry `keychain=legacy` or
  `data-protection`, after the shared fields, as 1000 does.
- 2012 is **error** for `ENVELOPE_SIGNER_UNTRUSTED`, `ENVELOPE_SIGNATURE_INVALID`,
  `ENVELOPE_REPLAYED` and `ENVELOPE_AUTH_FAILED`, and **warning** for the other envelope
  reasons, `DELIVERY_UNSUPPORTED` and `DELIVERY_KEY_NOT_FOUND` included. It carries the
  signer's fingerprint even when that signer is not pinned.
- Field values taken from an envelope that has not passed step 5 are untrusted. They are
  written as hex or as numbers, and `envelope_service` goes through `auditQuote`.
- A failure at step 0, 3, 7, 8, 9 or 11 that is not an envelope reason is audited with
  the existing failure events (2000, 2002, 2003, 2004, 2005) and `op=wrap_envelope`. A
  malformed or untrusted delivery key or state is 2003.
- **1002 gains one field.** A wrap of a DEK supplied by the caller, through
  `hkdfguard_wrap_dek`, carries `delivery=plaintext`, appended after `payload_sha256`.
  That is true whether the caller is the CLI or an application: `exe=` tells them apart.
  A wrap from an envelope writes 1015 and **not** 1002. Records for
  `hkdfguard_generate_and_wrap_dek` are unchanged.
- No record contains a DEK, a shared secret, `K`, a blob, or a signing key.

---

## 12. Testing

The feature is not done until all of this passes in the normal test run and in CI, on
both macOS versions CI runs (26 and 15).

Tests are Swift Testing suites in `HkdfGuardNativeMacOSTests`, with `auditCapture`, the
task-local `MachineScopeTestOverrides`, and delivery seams of the same kind
(`DeliveryTestSeams`): the clock, a delivery-key store in memory holding software keys,
the state folder, and counters for decapsulations and KEK uses. Seams exist only under
`#if DEBUG || HKDFGUARD_FUZZING`, as the session seams do, and a test checks the Release
dylib for them.

Tests that need a real Secure Enclave are skipped where there is none, as today. The
checks, the formats and the state logic run everywhere, on the software key.

### 12.1 Algorithm known answers

The operating system's implementation is what is tested, through the API it offers, with
the ACVP files the Linux repository vendors, when it is checked out beside this one:

- **ML-KEM-1024:** key generation from `d` and `z` gives the vector's encapsulation key,
  and decapsulation with a key built from `d` and `z` gives the vector's shared secret
  where the vector supplies the seed.
- **ML-DSA-87:** key generation from a seed gives the vector's public key, and signature
  verification (pure, external interface, with empty and non-empty contexts) gives each
  vector's verdict.

CryptoKit cannot run encapsulation with a given `m`, decapsulation from an expanded
decapsulation key alone, or deterministic signature generation. Those ACVP groups are
not run on macOS, and the test says which and why. Decapsulation, including implicit
rejection, is also covered by the envelope vectors.

All of it is skipped before macOS 26.

### 12.2 Envelope vectors

`docs/specs/dek-delivery-v1-vectors.json` is the Linux repository's file, unmodified. A
test compares the two when the Linux repository is checked out beside this one, as the
header tests do.

1. `M` and the KDF input computed by the library from each valid envelope match the
   vector, and `K` computed from the vector's shared secret matches.
2. With a software delivery key built from the vector seed, the signer pinned, and the
   clock set to the vector's `host.now`, every valid envelope opens to the DEK
   `00 01 … 1f` and every invalid one is refused with its reason. That includes the
   envelope whose signature was made from `mu` alone.
3. The vector's signature verifies on this platform under an empty context and fails
   under any other. This is the check that the OS's ML-DSA is final FIPS 204.
4. Both forms of the signer's public key, raw and DER, give the vector's fingerprint.

There is no sealing to test byte for byte: macOS does not seal.

### 12.3 Behaviour

**Both paths (R1, R3, R8)**

- Every existing `wrap --dek-*` test passes without edits. The one permitted edit is to a
  test that compares a whole 1002 record, for its new field.
- The same DEK delivered as plaintext and as an envelope gives two payloads that open to
  the same DEK.

**The check order (§7.1)**

- One test per refusal, asserting the reason code, the 2012 record and its severity.
- An envelope wrong in two ways is refused for the earlier step.
- With the counting seams, a refusal at any of steps 1 to 7 makes **no** decapsulation
  and **no** use of the KEK.
- Time: each of the three conditions at its boundary (`now + S`, `expires_at`,
  `created_at + T`). A lifetime longer than T is accepted while the envelope is younger
  than T.
- Replay: the same envelope twice; an older envelope after a newer one, including one
  dated above the floor but before a fast-clock envelope accepted earlier; after an
  envelope dated ahead of the clock, a correctly dated one refused until the clock passes
  it and accepted after; two envelopes of the same second in both orders; the 256th
  envelope of one second; a missing, a malformed and an untrusted state file; a floor, and
  an entry alone, exactly S ahead of the clock (obeyed) and one second more
  (`FILE_MALFORMED`).
- An abandoned delivery leaves the envelope deliverable. A committed one makes it
  undeliverable.
- A second delivery waits for the lock the first holds.

**Delivery keys (§5)**

- `create` is idempotent and returns the same `ek`. Without a KEK it fails with
  `KEK_NOT_FOUND`.
- A stored key whose `ek` does not match its blob's key is refused before
  decapsulation.
- Rotation: envelopes to the current and to the previous key are both accepted; after
  `retire` the previous one is `ENVELOPE_WRONG_DELIVERY_KEY`; a second `rotate` before
  `retire` is refused; `retire` refuses the current key's fingerprint; a rotation
  interrupted after its first step is completed by running it again.
- Removing a service removes its delivery keys and state.
- The stored format: every length rule of §5.2 and §5.3.
- On a Mac with a Secure Enclave and macOS 26: a real delivery key is created, an
  envelope sealed to it by the tests opens, and the key is removed.

**Policy (§6)**

- Defaults when the settings are absent. Each range at and beyond its limits. Each wrong
  type, including a real for an integer and an integer for the boolean.
- Each of the seven invalidating rules, with a reason naming the service.
- `DeliveryRequireSigned` as an array refuses plaintext for the named services only, and
  as `true` for all, with event 2013.
- `hkdfguard_wrap_dek` through the C ABI succeeds for a service that requires signed
  delivery.
- A pin removed between two deliveries takes effect at the second.
- With no policy, every envelope is `ENVELOPE_SIGNER_UNTRUSTED` and plaintext works.

**Memory and hygiene**

- The DEK's mapping is locked, guarded and not inherited, and reads as zeros once the
  call is over.
- The DEK never appears in an audit record.

**What cannot receive an envelope (§7.4)**

- With `withoutMLKEM`, and for real on the macOS 15 runner: envelopes and delivery-key
  operations return `DELIVERY_UNSUPPORTED`, plaintext wrap works, a policy that only
  pins signers is valid, and one that requires signed delivery is invalid.
- A machine-scoped service: the same refusals, and the two policy errors of rule 7.

**Command line**, in `HkdfGuardCommandLineToolTests.swift`, driving the built CLI:

- the four DEK sources are mutually exclusive, and the existing messages for the two
  plaintext sources are unchanged;
- `delivery-signer fingerprint` gives the vector's fingerprint from both key forms, and
  the policy entry with `--service-name`;
- `seal-dek`, `signer-key` and `attach-signature` are refused with the message of §8;
- an envelope that is not one is refused as `ENVELOPE_MALFORMED` with exit 1, and leaves
  no key file;
- on a Mac with a Secure Enclave and macOS 26: `delivery-key create`, `show`, `rotate`
  and `retire` on a real key, and `hkdfguard retire` removing it.

A full CLI delivery needs a policy that pins a signer, and the policy is root's. That
walk-through is in the README and is run by hand on a real Mac; the library tests cover
the same steps through the entry points.

### 12.4 Unchanged interfaces

- A test lists the Release dylib's exported `_hkdfguard_*` symbols and requires them to
  be exactly the functions `hkdfguard.h` declares, and requires every delivery entry
  point's symbol to be one a C identifier cannot name.
- The header tests pass with the new constants, against the Swift tables and the Linux
  header.
- `hkdfguard-interop-tests`, which drives `wrap --dek-stdin`, passes unchanged.

### 12.5 Fuzzing

- A new target, `envelope`, feeds arbitrary bytes to the parser and then to steps 1 to 7
  with a fixed software delivery key and policy. Seeds come from the vectors
  (`fuzz/make-seeds.sh`).
- New targets `delivery_key_file` and `delivery_state_file` feed arbitrary bytes to those
  two parsers.
- `fuzz/policy.dict` gains the `Delivery*` keys.
- All are added to `fuzz/campaign.sh`, the fuzz workflow, and `fuzz/finding_sarif.py`'s
  table of sources.

---

## 13. Documentation

- `README.md`:
  - a "Delivering a DEK in an envelope" section under "Command-line tool", with the
    walk-through for a user-scoped service: the Mac's commands, and the pipeline's on
    Linux;
  - "Envelope delivery in the policy" under "Production mode", with the order "upgrade
    the library, then the profile";
  - the status-code, audit and reveal-path tables;
  - "Differences from the Linux tool": the Secure Enclave delivery key in place of a
    wrapped seed, user scope only, the keychain item, the fixed locations, no sealing
    commands, no build feature, and macOS 26.
- The limits, stated plainly:
  - `DeliveryRequireSigned` does not bind applications calling the C ABI;
  - envelope delivery needs a policy, and a policy puts the Mac in production mode;
  - machine-scoped services cannot receive envelopes;
  - the user can reset replay state, and what bounds the damage;
  - envelopes for a service must be delivered in sealing order;
  - a signer key must have no other use;
  - a delivery key can be planted in legacy keychain mode, as a KEK can;
  - a delivery key does not survive a restore to another Mac, and the pipeline must then
    pin a new one.
- `hkdfguard.h`: the constants and the band.
- The CLI's header comment and usage text.

---

## 14. Packaging and build

- The installer package creates nothing new. `pkg/uninstall.sh` does not touch a user's
  `~/Library/Application Support/HkdfGuard/delivery` folder or keychain items, as it
  does not touch KEKs.
- The version is 0.9.4, with the other libraries.
- `build-dist.sh`'s checks (stripped, signed, entitlements) pass unchanged.
  `assert_stripped` forbids local symbols, not exported ones, so the Swift-only entry
  points do not trip it.

---

## 15. Decisions

Resolved by ADR-0004, and adopted here unchanged:

- Envelope delivery is a feature of the command line only. The C ABI does not change.
- Both delivery paths are supported, and only the policy can require envelopes.
- Requiring signed delivery without a pinned signer, or on an OS that cannot open
  envelopes, is an invalid policy.
- macOS uses the operating system's ML-KEM and ML-DSA. Nothing is vendored for macOS
  before 26.
- The delivery private key is a Secure Enclave ML-KEM-1024 key.
- The signature uses an empty FIPS 204 context, with the label in the signed bytes.

Decided by the maintainers for macOS (2026-12-15):

1. **The code is in the library, behind Swift-only entry points** (§9.1), not in the
   CLI.
2. **User-scoped services only** (§5.1, §7.4). The applications that use these keys run
   as a logged-in user, and a machine-scoped KEK can only be used by a LaunchDaemon.
   Machine scope can be added later without changing the envelope.
3. **No sealing on macOS** (§8). Pipelines seal on Linux servers.
4. **No stack of the library's own for the cryptographic calls** (§7.2). The copies
   CryptoKit keeps are accepted and documented.

Decided in this spec:

5. **One lock per user** (§5.4), and `FILE_IO` for its timeout (§10).
6. **A machine-scoped service named in a `Delivery*` setting is an invalid policy**
   (§6, rule 7), so that nobody configures a service that cannot be provisioned.
7. **`delivery-signer fingerprint` works on every macOS version** (§7.4).
8. **The ACVP files are read from the Linux repository** and not vendored a second time
   (§12.1).
9. **`hkdfguard status` is unchanged.** `delivery-key show` reports a service's delivery
   key.
