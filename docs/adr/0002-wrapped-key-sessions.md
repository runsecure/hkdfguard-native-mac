# ADR-0002: Encrypt and decrypt with a caller-held wrapped DEK (macOS)

**Status:** Proposed
**Date:** 2026-12-16
**Decision of record:** [hkdfguard-native-linux ADR-0005: Encrypt and decrypt with a caller-held wrapped DEK](../../../hkdfguard-native-linux/docs/adr/0005-wrapped-key-sessions.md)
**Amends:** [ADR-0001](0001-encrypt-decrypt.md), as ADR-0005 amends the Linux ADR-0003
**Specification:** [docs/specs/aead-sessions-v1.md](../specs/aead-sessions-v1.md) §16 and §17, a copy of the Linux library's, which is normative

This library adopts the Linux library's ADR-0005. It adds
`hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped` and
`hkdfguard_wrapped_key_release`, which keep a DEK the caller holds as a
payload in a session of its own, as a key file's is kept. It records in
every payload when its DEK was first wrapped (`dek_created_at`), enforces
the policy's optional age limits, and adds `hkdfguard_rewrap_dek` and the
CLI's `rewrap`. The context, the alternatives and the decision are recorded
there and not repeated here. The macOS implementation differs where macOS
does, as the README's "Differences from the Linux tool" lists.

## Decisions on macOS

**Decision 11, the payload.** The payload grows from 125 to 133 bytes, with
`dek_created_at` after the nonce, in the header that is bound into the
wrapping key's derivation and authenticated as the AEAD's additional data.
As on Linux, the format changes in place: a payload from an earlier build
is refused (`PAYLOAD_MALFORMED`, or `FILE_TOO_SHORT` as a key file) and is
wrapped again. The wall clock is `CLOCK_REALTIME`, and a first wrap on a
clock before 2026-01-01 fails with `INTERNAL_ERROR`. The age limits are the
plist keys `PayloadEncryptMaxAgeSeconds` and `PayloadMaxAgeSeconds`, top
level as every other setting, in place of Linux's `[payloads]` table, and
`hkdfguard_machine_policy` reports them when set.

**Decision 12, a re-wrap changes only the wrapped output.** The DEK
stays the same and so does the KEK. A macOS service has exactly one KEK,
its keychain item, so `hkdfguard_rewrap_dek` wraps the DEK again under it,
with a new salt and nonce, keeping the KEK fingerprint, the suite and
`dek_created_at`; event 1016's `old_kek_fingerprint` and `kek_fingerprint`
are equal, and a KEK replaced while a re-wrap runs is refused as `-16`
(`KEK_FINGERPRINT_MISMATCH`) rather than moved to. Otherwise it has the
spec's checks, codes and event. A re-wrap is not KEK
rotation, unlike the Linux spec's §17.5, which describes it as moving a DEK
to the service's current KEK; rotating a KEK on macOS remains a new
service name. The CLI's `rewrap` refuses machine-scoped services, whose KEK
is the LaunchDaemons', as envelope delivery does. It reaches the library
through two Swift-only entry points, not the C ABI, as delivery does: one
re-wraps the key file's payload without auditing, and the other writes
event 1016 once the file has been replaced.

**Decision 7, the separate limit.** `SessionMaxWrappedSessions` (default
16, 1 to 256). Wrapped-key slots are page-sized chunks of the slab's
128-byte slots, mapped on the first wrapped-key session with the slab's
protections (locked, guard pages, not inherited by `fork()`), up to twice
the ceiling. A process that never uses a wrapped key maps none.

## The Linux review

A review of the Linux implementation found five issues. The macOS
implementation avoids each:

- **A session's open checks the payload as unwrap does:** length and suite
  byte before any memory is taken or the KEK is reached, with unwrap's codes.
- **Event 1016 for a key file is written after the file is replaced,** not
  when the payload is re-wrapped, so a failed replacement leaves no record
  of a re-wrap that did not happen.
- **`rewrap` refuses to replace a key file that changed while it worked,**
  comparing the bytes it re-wrapped with the file it is about to replace,
  so a concurrent `wrap --force` is not lost.
- **A release during the first call's open ends that session** once it
  opens, rather than returning while the session stays cached.
- **Event 2014 is written once per payload and limit,** including when a
  payload is refused as future-dated and later as too old.

## The working directory

The spec's §5.1 also requires, since the Linux ADR-0003's revision, that a
relative key file path's session belong to its working directory. ADR-0001
did not carry that over. It is adopted with this ADR: the session key adds
the working directory's device and inode (one `stat(".")` per call, for a
relative path only), and an audit record that names a relative path adds
`cwd=`. Before, the same relative spelling after a `chdir` found the session
of the file it had named before, and encrypted with that file's DEK.
