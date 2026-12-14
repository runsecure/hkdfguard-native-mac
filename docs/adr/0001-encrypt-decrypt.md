# ADR-0001: Native encrypt and decrypt (macOS)

**Status:** Proposed
**Date:** 2026-12-14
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
