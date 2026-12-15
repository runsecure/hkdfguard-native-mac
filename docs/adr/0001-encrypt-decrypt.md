# ADR-0001: Native encrypt and decrypt (macOS)

**Status:** Proposed
**Date:** 2026-12-14, revised 2026-12-14 (decisions 9 and 10)
**Decision of record:** [hkdfguard-native-linux ADR-0003: Native encrypt and decrypt with a key file's DEK cached in protected memory](../../../hkdfguard-native-linux/docs/adr/0003-native-aead-sessions.md)
**Specification:** [docs/specs/aead-sessions-v1.md](../specs/aead-sessions-v1.md), a copy of the Linux library's, which is normative

This library adopts the Linux library's ADR-0003 unchanged. It adds
`hkdfguard_encrypt` and `hkdfguard_decrypt`, which keep a key file's DEK in an
implicit session, in locked, guard-paged pages that are not inherited by
`fork()`. They encrypt and decrypt with it without the DEK crossing the C ABI,
and the CLI gains `decrypt`. The context, the alternatives, and the decision
are recorded there and not repeated here. The macOS implementation differs
only where macOS does, as the README's "Differences from the Linux tool"
lists:

- no isolated-memory mode, and no no-dump bit;
- `minherit(VM_INHERIT_NONE)` in place of `MADV_WIPEONFORK`;
- CryptoKit's own key copies, which can't be wiped (the README's "Encrypt and
  decrypt: reveal path");
- a pthread refresher in place of the spec's suggested `DispatchSourceTimer`,
  so that a forked child can refresh its own sessions.

## Decisions 9 and 10 on macOS

The Linux ADR's revision added two decisions. Both are adopted.

**Decision 9: a session belongs to the identity that opened it.** The
session key is (caller identity, service, key file path), the identity is
read on every call, and a refresh attempt whose process credentials are no
longer the session's fails as `KEK_ACCESS_DENIED` (`last_result`
`IDENTITY_CHANGED`) without reading the key file or reaching the KEK.
Records written for a session carry `session_euid` and `session_egid`.

The spec's macOS row gives the identity as `(euid, egid)` and asks this
implementation to confirm that nothing else applies. Something else does,
so the identity here is `(euid, egid, supplementary groups)`, as on Linux.
What each check depends on:

| Check a reveal makes | Depends on |
|---|---|
| Key file trust (`hkdfguard_open_file`'s rules) | the effective uid: the file and its folders must be the caller's or root's |
| User-scoped KEK | the process's code identity (keychain access control) and the keychain the session searches, not the uid alone; unchanged by this decision |
| Machine-scoped KEK | whether the caller can read the KEK file, which is `root:<RunnerGroup>` mode 0640: root, or a member of the runner group, usually through a **supplementary group** |

With `(euid, egid)` alone, a process that opened a session as a member of a
runner group and then left the group (`setgroups`, keeping its uid and
gid) would go on using and refreshing that session's identity as if it
still could read the KEK file. Adding the groups is strictly narrower than
the spec's row: two calls that share a session here would share one there.
It costs nothing else, and one difference is worth knowing: macOS resolves
membership beyond the 16 groups a process carries through Open Directory,
and that part is not in the identity. The refresh's own read of the KEK
file is what catches a change there, within the suspension bound.

A thread that assumes a per-thread identity (`pthread_setugid_np`) gets its
own session, since `geteuid` and `getegid` answer for the thread. The
refresher runs with the process's credentials, so that session can never
be refreshed and is suspended. This is documented as unsupported, as
Linux documents `setfsuid`.

**Decision 10: the library cannot be unloaded once it has background
work.** No pin is needed on macOS. dyld does not unload an image that
holds Swift code, so `dlclose` leaves `libhkdfguard.dylib` mapped whether
or not a session is open. The spec (§5.10) asks for a test of that and a
pin if it fails: `scripts/verify-unload.sh` loads a built dylib, calls it,
closes it and asks dyld whether it is still loaded, with a plain C dylib
as the control that does get unloaded. CI runs it against the Release
dylib on both macOS versions it tests. If it ever fails, the library must
pin itself (`dlopen` of its own path with `RTLD_NODELETE`) when the first
session opens.

## The Linux fuzz fixes

The Linux commit that followed its first fuzz campaign made three changes.
Their state here:

- **A reveal that unwinds must release its claim on the pair.** Not
  applicable: nothing in this library throws or unwinds across a reveal
  (the no-trap rule), so an open always settles its claim.
- **A slab that can't be mapped is audited as a failed open.** Already the
  case here.
- **Keys and commitments are compared with a library's constant-time
  comparison, not a hand-written loop.** Adopted: `timingsafe_bcmp`.
