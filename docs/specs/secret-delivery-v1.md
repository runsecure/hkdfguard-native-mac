# Specification: sealed secret delivery, version 1 (macOS)

**Status:** Implemented after 0.9.5, unreleased · **Date:** 2026-12-28
**Decision record:** [hkdfguard-native-linux ADR-0008](../../../hkdfguard-native-linux/docs/adr/0008-sealed-secrets.md)
**Reference spec:** [hkdfguard-native-linux `docs/specs/secret-delivery-v1.md`](../../../hkdfguard-native-linux/docs/specs/secret-delivery-v1.md)
**Builds on:** [dek-delivery-v1](dek-delivery-v1.md), this repository's, written "DD" below
**Applies to:** hkdfguard-native-mac.
**Shared contract:** §4 (the format), §6 (the time rule and the setting), §10 (reason codes)
and §11 (audit IDs and fields) are the Linux spec's and are not restated here. If this
document or the code differs from the Linux spec in any of them, the Linux spec is right:
stop and report it. The rest is how macOS does it. Sections keep the Linux spec's numbers.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

---

## 1. Purpose and scope

A **sealed secret** carries one named secret of 1 to 256 bytes, such as a certificate's
password, to one service on one Mac. It is encrypted to the service's ML-KEM-1024 delivery
key, whose private half is in this Mac's Secure Enclave, and signed with ML-DSA-87.
`hkdfguard protect` checks it, decrypts it inside the library and wraps it under the KEK.

A Mac **opens** sealed secrets. It never makes them: pipelines seal on Linux, with
`hkdfguard-pipeline seal-secret`. Nothing in this repository that ships can seal, and
`seal-secret` is refused with a message that says so.

macOS had no wrapped secrets before this spec, so §3 adds them.

| What | Where |
|---|---|
| Vectors | `docs/specs/secret-delivery-v1-vectors.json`, the Linux repository's file, unmodified. A test compares the two when that repository is checked out beside this one |
| Tests | `HkdfGuardNativeMacOSTests/HkdfGuardSecretTests.swift`, `HkdfGuardCommandLineToolTests.swift` |
| Fuzz targets | `sealed_secret`, `wrap_secret` (`fuzz/README.md`) |

---

## 3. Wrapped secrets

`hkdfguard_wrap_secret`, `hkdfguard_unwrap_secret` and `hkdfguard_open_secret_file` are the
Linux functions, with the same arguments, limits and status codes (`hkdfguard.h`).

- **Payload.** A wrapped DEK's layout, with a 258-byte block in place of the DEK: the
  secret's length (2 bytes, little-endian), the secret, and zeros to 256 bytes. It is
  always 133 − 32 + 258 = **359 bytes** (`HKDFGUARD_SECRET_WRAPPED_MAX_LEN`), so its size
  says nothing about the secret's.
- **Binding.** The wrapping key's HKDF `info` starts with `hkdfguard-secret-v1/<name>:`
  where a DEK's starts with `hkdfguard-wrap-v1:`. What follows, the service name included,
  is the same. A payload therefore opens only as that secret of that service: another name
  is `PAYLOAD_AUTH_FAILED`, indistinguishable from tampering.
- **Kinds are told apart by length.** A wrapped DEK given to `hkdfguard_unwrap_secret`, or
  the reverse, is `PAYLOAD_MALFORMED` before the keychain is reached. In a file, a wrapped
  DEK is `FILE_TOO_SHORT` to `hkdfguard_open_secret_file` and a wrapped secret is
  `FILE_TOO_LONG` to `hkdfguard_open_file`.
- **No age limit.** `PayloadMaxAgeSeconds` and `PayloadEncryptMaxAgeSeconds` are a DEK's.
- **Names** are 1 to 64 bytes of `a`–`z`, `0`–`9`, `.`, `_` and `-`, and are never
  normalized.

---

## 5. Delivery keys and replay state

A service's delivery keys are DD §5's: one that can receive DEKs needs no new key. Each
secret has its own replay state in the state folder of DD §5.1, in the format and under the
rules of DD §5.3:

```text
<service>.state                 the DEK's, unchanged
<service>@<secret name>.state   one per secret
.lock                           the user's one delivery lock, shared by all
```

`@` can appear in neither name, so no two items share a file. `hkdfguard retire` also
removes every `<service>@<secret name>.state`, matching the service exactly.

---

## 6. Time and policy

The time rule is the Linux spec's §6.1, with `DeliveryClockSkewSeconds` as S and
`DeliveryMaxEnvelopeLifetimeSeconds` as T. One function (`deliveryTimeProblem`) applies it to
DEK envelopes and sealed secrets alike.

| Key | Linux's | Type | Default | Meaning |
|---|---|---|---|---|
| `DeliveryRequireSignedSecrets` | `require_signed_secrets` | boolean, or array of strings | absent (nobody) | the services for which `protect` refuses a plaintext secret |

It follows the rules `DeliveryRequireSigned` does (DD §6), so naming a service with no pinned
signer or a machine-scoped service, or setting it on a Mac before macOS 26, makes the whole
policy invalid. The two settings are independent. An older library treats it as an unknown
setting, which is also invalid: upgrade the library first.

---

## 7. Processing on the Mac

The steps are the Linux spec's §7.1, run by the code that opens a DEK's envelope (DD §7.1),
with these differences from a DEK's:

- step 2 checks the service, then the secret name (`ENVELOPE_WRONG_SECRET`);
- step 7 uses the secret's own replay state (§5);
- step 8 decrypts the 258-byte block into the locked, guarded page of DD §7.2 and checks its
  length and padding: a bad block under a valid signature is `ENVELOPE_MALFORMED`, and the
  message says nothing about what it held;
- step 9 encrypts the block from that page, with no other copy, under the KEK and the name;
- step 10 writes the key file, or with `--stdout` prints the payload; step 11 writes event
  1017, and **not** 1002.

Steps 1 to 7 never use the Secure Enclave or the KEK. A test proves it by counting.

**What cannot receive a sealed secret** is DD §7.4's: a Mac before macOS 26, and a
machine-scoped service (`DELIVERY_UNSUPPORTED`). Both still take a plaintext secret. For a
machine-scoped service that needs the deployment role, as `wrap` does, and the secret is
wrapped by the one-off LaunchDaemon job that wraps a DEK there, handed over by the same
FIFO: always as the 258-byte block, so its length is not visible.

A plaintext secret for a service `DeliveryRequireSignedSecrets` covers is refused with
`SIGNED_DELIVERY_REQUIRED`, exit 1 and event 2013, before it is read and before the key
file's path is looked at. The C functions do not consult the setting.

---

## 8. Command line

```text
hkdfguard protect
    --service-name | -sn <name>
    --secret-name | -sid <name>
    one source, required:   --secret-stdin | --secret-file <path>
                            --secret-envelope-stdin | --secret-envelope-file <path>
    one output, required:   --key-file-path | -kf <path>  |  --stdout
    [--force | -f] [--group | -g <group>] [--fingerprint | -fp <64 hex>] [--base64]
```

Flags, input rules, messages and exit codes are the Linux tool's. `protect` runs the code
`wrap` runs, so its folder, `--force`, `--group` and fingerprint checks are the same ones.

- A plaintext secret is read as Linux reads it: at most one trailing newline is dropped, a
  UTF-8 byte-order mark is skipped, UTF-16 is refused, and a terminal is refused. `--base64`
  is for a secret that is binary or ends in a newline, and goes with these sources only.
- A sealed secret is raw bytes, read with a bound of 9339 bytes. The file rules are DD §8.2's.
- `--force` replaces only a wrapped secret, as `wrap --force` replaces only a wrapped key.
- With `--stdout` the payload is the only thing on standard output, as one line of base64.
  Everything else goes to standard error. A payload that cannot be printed is an error, and a
  sealed secret is then not recorded as delivered.

---

## 9. Interfaces

The library's Swift-only entry points (DD §9.1) gain two, exported under names C cannot
spell: `hkdfguard.delivery.plaintext_secret_allowed` and
`hkdfguard.delivery.wrap_sealed_secret`. `commit` and `abandon` serve both kinds.

---

## 10 and 11. Reason codes and audit events

The Linux spec's: `-139 ENVELOPE_WRONG_SECRET`, event 1017, and `secret` on 2012 and 2013,
with `envelope_secret` on 2012. `op=` is `protect_envelope` or `protect_plaintext_refused`.
Wrapping and unwrapping a secret are 1002 and 1003 with a `secret` field, as on Linux. No
record holds a secret.
