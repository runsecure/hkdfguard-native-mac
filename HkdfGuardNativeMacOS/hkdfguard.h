//
//  hkdfguard.h
//  HkdfGuardNativeMacOS
//
//  Public C ABI of the HkdfGuard macOS key-protection library: wraps and
//  unwraps 32-byte Data Encryption Keys (DEKs) under a per-service Key
//  Encryption Key (KEK) held in the Secure Enclave, using the Linux and
//  Windows construction: ECDH(KEK, a P-256 point hashed from a per-payload
//  salt) in the Secure Enclave, HKDF-SHA512, and AES-256-GCM. With a key
//  file's DEK cached in protected memory, also encrypts and decrypts
//  caller data (hkdfguard_encrypt / hkdfguard_decrypt, at the end).
//
//  Plain C. Includable from C, C++, Objective-C, and any FFI layer
//  (P/Invoke, ctypes, cgo, JNA) without Foundation; the Objective-C-only
//  framework version symbols are guarded below so they never get in a C
//  consumer's way.
//

#ifndef HKDFGUARD_MACOS_H
#define HKDFGUARD_MACOS_H

#ifdef __OBJC__
#import <Foundation/Foundation.h>

//! Project version number for HkdfGuardNativeMacOS.
FOUNDATION_EXPORT double HkdfGuardNativeMacOSVersionNumber;

//! Project version string for HkdfGuardNativeMacOS.
FOUNDATION_EXPORT const unsigned char HkdfGuardNativeMacOSVersionString[];
#endif

#include <stdint.h>

// Every pointer parameter marked HKDFGUARD_NONNULL is required. Under clang
// that is checked at the call site; elsewhere these macros are
// documentation. At run time a NULL is never dereferenced: it is reported
// as HKDFGUARD_ERR_INVALID_ARGUMENT, or as HKDFGUARD_ERR_INVALID_SERVICE_NAME
// when it is `service`. A NULL or empty `path` is
// HKDFGUARD_ERR_INVALID_ARGUMENT.
//
// The one HKDFGUARD_NULLABLE pointer is `out` on hkdfguard_wrap_dek,
// hkdfguard_unwrap_dek, hkdfguard_generate_and_wrap_dek,
// hkdfguard_wrap_secret, hkdfguard_unwrap_secret, hkdfguard_open_file and
// hkdfguard_open_secret_file, as on Linux (and on the macOS-only
// hkdfguard_machine_policy, whose size is the JSON's length): a size probe passes `out = NULL` with
// `*out_len = 0` and gets HKDFGUARD_ERR_BUFFER_TOO_SMALL with the size to
// allocate in `*out_len` (133 for a wrapped DEK, 32 for a DEK, 359 for a wrapped secret, 256 for a
// secret), without the
// keychain, the Secure Enclave, or the file being touched. A NULL `out` with
// a positive `*out_len` is HKDFGUARD_ERR_INVALID_ARGUMENT, and so is a
// negative `*out_len` on any of them.
//
// hkdfguard_encrypt and hkdfguard_decrypt (at the end) follow the same
// rule for `out`, and also take NULL for `aad`, `plaintext` and `value`
// when their length is 0.
#if defined(__clang__)
#  define HKDFGUARD_NONNULL _Nonnull
#  define HKDFGUARD_NULLABLE _Nullable
#else
#  define HKDFGUARD_NONNULL
#  define HKDFGUARD_NULLABLE
#endif

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// Constants and status codes
// ---------------------------------------------------------------------------

/* Required length of a DEK, in bytes. */
#define HKDFGUARD_DEK_LEN 32

/* Largest wrapped payload hkdfguard_wrap_dek / hkdfguard_generate_and_wrap_dek
 * can produce, for any valid service name. A buffer of this size never needs
 * a retry. Shared name with every platform's header; the value is
 * per-platform (Linux: 284). On macOS every payload is exactly this long
 * (see "Buffer contract" below). */
#define HKDFGUARD_WRAPPED_MAX_LEN 133

/* Longest secret hkdfguard_wrap_secret takes, and longest secret name, in
 * bytes. Shared values. */
#define HKDFGUARD_SECRET_MAX_LEN 256
#define HKDFGUARD_SECRET_NAME_MAX_LEN 64

/* Largest payload hkdfguard_wrap_secret can produce. Shared name with every
 * platform's header; the value is per-platform (Linux: 510). On macOS every
 * wrapped secret is exactly this long, whatever the secret's length. */
#define HKDFGUARD_SECRET_WRAPPED_MAX_LEN 359

/*
 * Status codes returned by every hkdfguard_* function.
 *
 * This table is shared by all three platform implementations of this C ABI
 * (Linux, Windows, macOS): a name always has the same number everywhere, and
 * every platform's header defines every code, including ones that platform
 * never returns (marked below). Codes are grouped in bands:
 *
 *      0 ..   -8   general
 *     -9           policy
 *    -10 ..  -15   wrapped payload
 *    -16 ..  -31   KEK
 *    -32 ..  -63   key file (hkdfguard_open_file, hkdfguard_open_secret_file); -41..-63 reserved
 *    -64 ..  -79   Windows-specific
 *    -80 ..  -95   Linux-specific
 *    -96 .. -111   macOS-specific
 *   -112 .. -127   encrypt and decrypt (common to all platforms; -121..-127 reserved)
 *   -128 .. -143   envelope delivery (the command-line tool's reason codes: no
 *                  function returns one; -140..-143 reserved)
 *
 * Every code in a platform band refines one common code, named in its
 * comment: a caller that doesn't care about the detail can treat it as that
 * common code. Numbers not listed are reserved: a number is never reused
 * for a different meaning.
 */

/* General */
#define HKDFGUARD_OK 0
#define HKDFGUARD_ERR_INVALID_ARGUMENT (-1)     /* null pointer, wrong DEK length, negative capacity, etc. -- never a service-string problem, see HKDFGUARD_ERR_INVALID_SERVICE_NAME */
#define HKDFGUARD_ERR_BUFFER_TOO_SMALL (-2)     /* `out` is too small; *out_len says what to retry with */
#define HKDFGUARD_ERR_PROVIDER_UNAVAILABLE (-3) /* no KEK provider could be reached at all */
#define HKDFGUARD_ERR_PROVIDER_ERROR (-4)       /* a provider was reachable but failed to create, load, or use the KEK */
#define HKDFGUARD_ERR_CRYPTO_ERROR (-5)         /* a cryptographic operation failed for a reason other than authentication: RNG, hash-to-curve, HKDF, or encryption */
#define HKDFGUARD_ERR_INTERNAL_ERROR (-6)       /* an internal failure the library detected (see below) */
/* -7 is reserved and never returned. A `service` string that isn't valid
 * UTF-8 is one more way for it to be invalid, reported as
 * HKDFGUARD_ERR_INVALID_SERVICE_NAME below. */
#define HKDFGUARD_ERR_INVALID_SERVICE_NAME (-8) /* service is null, empty, not valid UTF-8, over 128 bytes, contains a character other than an ASCII letter, digit, or '.', starts with '.', or contains ".." */

/* Policy */
#define HKDFGUARD_ERR_POLICY_INVALID (-9)       /* the policy file can't be used: unparsable, an invalid or contradictory setting, insecure ownership/permissions of it or its directory, or it requires a provider this build lacks */

/* Wrapped payload */
#define HKDFGUARD_ERR_PAYLOAD_MALFORMED (-10)   /* structurally invalid: truncated, trailing bytes, unknown provider type, or a field length no wrap produces */
#define HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED (-11) /* AES-GCM authentication failed: tampered, wrong service, or wrong KEK */
#define HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED (-12) /* unknown payload version */
/* -13..-15 reserved. */

/* KEK */
#define HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH (-16) /* the payload was wrapped under a different KEK than `service` resolves to now */
#define HKDFGUARD_ERR_KEK_NOT_FOUND (-17)       /* no KEK exists yet for this service; call hkdfguard_create_kek first */
#define HKDFGUARD_ERR_KEK_ACCESS_DENIED (-18)   /* the keychain would not say whether the KEK exists: locked, no UI session to prompt in, ACL denial or declined prompt, a missing entitlement, or a Secure Enclave that won't load keys in this session (keybag locked). A KEK very likely DOES exist: do not create a replacement or delete anything */
#define HKDFGUARD_ERR_KEK_INVALID (-19)         /* a keychain item exists for this service but can't be reconstructed into a usable key although the Secure Enclave works in this session -- a corrupt or foreign entry; never "healed" by generating a replacement */
#define HKDFGUARD_ERR_PROCESS_HARDENING_FAILED (-20) /* hkdfguard_harden_process could not disable core dumps or ptrace access, or (with HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE) the process can still be debugged by its own user */
/* -21..-31 reserved. */

/* Key file: hkdfguard_open_file's refusals. */
#define HKDFGUARD_ERR_FILE_NOT_FOUND (-32)      /* key file, or a directory in its path, does not exist */
#define HKDFGUARD_ERR_FILE_ACCESS_DENIED (-33)  /* the OS refused to let this process open the key file (e.g. EACCES) */
#define HKDFGUARD_ERR_FILE_IO (-34)             /* key file is not a regular file, or reading it failed */
#define HKDFGUARD_ERR_FILE_TOO_SHORT (-35)      /* key file is shorter than a wrapped DEK, or than its own header declares */
#define HKDFGUARD_ERR_FILE_TOO_LONG (-36)       /* key file is longer than a wrapped DEK, or than its own header declares */
#define HKDFGUARD_ERR_FILE_PLAINTEXT_KEY (-37)  /* key file looks like an UNWRAPPED DEK (32 raw bytes, or its base64 or hex): treat as a key exposure */
#define HKDFGUARD_ERR_FILE_MALFORMED (-38)      /* key file is the right length but not a well-formed wrapped DEK */
#define HKDFGUARD_ERR_FILE_UNTRUSTED (-39)      /* key file, or a directory deciding what its path names, is owned by another user, writable by group/others (by mode or ACL), or on a volume ignoring ownership: someone else could have replaced it */
#define HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS (-40) /* key file's folder (symlinks followed) is not at or beneath a folder key files may be in (the policy's KeyFileRoots; default /Library/Application Support/HkdfGuard/keys, and ~/.hkdfguard in development mode): it was not opened */
/* -41..-63 reserved for future common codes. */

/* Windows-specific (-64..-79). Not returned on macOS. */
#define HKDFGUARD_ERR_WIN_GROUP_INVALID (-64)   /* refines HKDFGUARD_ERR_POLICY_INVALID; Windows only */

/* Linux-specific (-80..-95). Not returned on macOS. */
#define HKDFGUARD_ERR_LINUX_GROUP_INVALID (-80) /* refines HKDFGUARD_ERR_POLICY_INVALID; Linux only */

/* macOS-specific (-96..-111). Each refines HKDFGUARD_ERR_PROVIDER_ERROR. */
#define HKDFGUARD_ERR_MAC_ACCESS_CONTROL_CREATION_FAILED (-96) /* failed to set up the access policy for a new KEK, before any Secure Enclave key was requested */
#define HKDFGUARD_ERR_MAC_KEY_GENERATION_FAILED (-97)          /* the Secure Enclave refused to generate a new key */
#define HKDFGUARD_ERR_MAC_KEYCHAIN_WRITE_FAILED (-98)          /* SecItemAdd failed persisting a new KEK, other than a concurrent creator winning the race or an access denial */
#define HKDFGUARD_ERR_MAC_KEK_VERIFICATION_FAILED (-99)        /* a new KEK was stored but could not be reloaded immediately afterward; should not happen */
#define HKDFGUARD_ERR_MAC_KEYCHAIN_READ_FAILED (-100)          /* SecItemCopyMatching failed other than not-found or an access denial */

/* Encrypt and decrypt (-112..-127). Common to all platforms. See
 * hkdfguard_encrypt at the end of this header. */
#define HKDFGUARD_ERR_SESSION_SUSPENDED (-112)        /* the key file's cached keys are wiped: refreshes have failed; retry later */
#define HKDFGUARD_ERR_SESSION_LIMIT_REACHED (-113)    /* this process already holds the policy's maximum number of key files */
#define HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED (-114) /* this key has reached its encryption limit in this process and must be rotated; decryption still works */
#define HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED (-115)    /* `algorithm` is not an HKDFGUARD_AEAD_* value this build supports */
#define HKDFGUARD_ERR_CIPHERTEXT_MALFORMED (-116)     /* the value is not strict, padded, standard base64, or decodes to fewer than 28 bytes */
#define HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED (-117)   /* tag check failed: tampered, truncated, wrong AAD, wrong algorithm, or another DEK */
#define HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED (-118) /* key memory could not be locked, or put in isolated memory (secretmem / VBS enclave), and the policy requires it; on macOS: mlock failed and SessionRequireLockedMemory is true */
#define HKDFGUARD_ERR_KEY_ROTATION_REQUIRED (-119)    /* the DEK is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new DEK; decryption still works */
#define HKDFGUARD_ERR_PAYLOAD_EXPIRED (-120)          /* the DEK is older than the policy's PayloadMaxAgeSeconds (or dated in the future while a limit is set) and can't be used */
/* -121..-127 reserved. */

/* ---- Envelope delivery (-128..-143), common to all platforms ----
 * Reason codes of the `hkdfguard` command-line tool's signed, ML-KEM-
 * encrypted delivery of DEKs and secrets (`wrap --dek-envelope-*`, `protect
 * --secret-envelope-*`, `delivery-key`; docs/specs/dek-delivery-v1.md,
 * docs/specs/secret-delivery-v1.md). NO FUNCTION IN THIS HEADER RETURNS ANY OF
 * THEM: envelope delivery is a feature of the tool, not of the C ABI. They
 * are defined here so that the tool's messages and the audit records (the
 * `reason` of event 2012) use one name and one number on every platform. */
#define HKDFGUARD_ERR_DELIVERY_UNSUPPORTED (-128)        /* CLI reason code: no function returns it. This macOS cannot do envelope delivery (before 26), or the service is machine-scoped */
#define HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND (-129)      /* CLI reason code: no function returns it. The service has no delivery key */
#define HKDFGUARD_ERR_ENVELOPE_MALFORMED (-130)          /* CLI reason code: no function returns it. Not an envelope this version understands */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE (-131)      /* CLI reason code: no function returns it. Sealed for another service */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY (-132) /* CLI reason code: no function returns it. Sealed to a key that is not this service's current or previous one */
#define HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED (-133)   /* CLI reason code: no function returns it. The signer is not pinned for this service */
#define HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID (-134)  /* CLI reason code: no function returns it. The signature does not verify */
#define HKDFGUARD_ERR_ENVELOPE_EXPIRED (-135)            /* CLI reason code: no function returns it. Past the sender's expiry, not yet valid, or older than the policy allows */
#define HKDFGUARD_ERR_ENVELOPE_REPLAYED (-136)           /* CLI reason code: no function returns it. Already accepted, or older than one already accepted */
#define HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED (-137)        /* CLI reason code: no function returns it. The DEK or secret failed AES-GCM authentication after decapsulation */
#define HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED (-138)    /* CLI reason code: no function returns it. A plaintext DEK or secret was refused by the policy's DeliveryRequireSigned or DeliveryRequireSignedSecrets */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET (-139)       /* CLI reason code: no function returns it. Sealed under another secret name */
/* -140..-143 reserved. */

/*
 * How macOS reports the common codes:
 *   PROVIDER_UNAVAILABLE (-3)  no Secure Enclave on this machine; or, from
 *                              hkdfguard_create_kek, one that can't create
 *                              the KEK suite the policy asks for (ML-KEM-1024
 *                              needs macOS 26 or later) -- never answered by
 *                              quietly creating a P-256 KEK instead.
 *   CRYPTO_ERROR (-5)          the RNG failed, the Secure Enclave refused the
 *                              key agreement, or AES-GCM sealing failed.
 *   INTERNAL_ERROR (-6)        an internal failure the library detected: output
 *                              of an impossible length, or a buffer that should
 *                              exist not existing (a bug here, not a caller
 *                              error). Unlike Linux, never "a caught panic": a
 *                              Swift runtime trap can't be caught, so the
 *                              library has none on its export paths, and a
 *                              failure that "can't happen" is returned as -6
 *                              rather than ending the host process.
 *   PAYLOAD_MALFORMED (-10)    wrapped_len is not 133 (for a wrapped secret,
 *                              359).
 *   PAYLOAD_AUTH_FAILED (-11)  AES-GCM authentication failed: the payload or
 *                              its fingerprint was altered, or it was wrapped
 *                              for a different service under the same KEK.
 *   PAYLOAD_UNSUPPORTED (-12)  the payload's suite byte names a ciphersuite
 *                              this build does not implement (unwrap; the
 *                              same file read by hkdfguard_open_file is
 *                              FILE_MALFORMED, as on Linux and Windows), or
 *                              one the policy refuses (RequirePostQuantum,
 *                              and suite 0x01).
 *   KEK_NOT_FOUND (-17)        no keychain item for this service in this
 *                              process's keychain mode -- including a
 *                              provisioner/consumer keychain-mode mismatch.
 *   FILE_IO (-34)              also: the path names a directory, FIFO,
 *                              socket, or device.
 *   FILE_UNTRUSTED (-39)       also: the path's last component is a symbolic
 *                              link (refused, never followed), or a link
 *                              to a folder in the path is one someone
 *                              else could retarget.
 * PROVIDER_ERROR (-4) itself is never returned: macOS always reports one of
 * its refinements (-96..-100) instead.
 */

// ---------------------------------------------------------------------------
// `service`
// ---------------------------------------------------------------------------
// A null-terminated string of 1-128 bytes, each an ASCII letter, digit, or
// '.', not starting with '.' and with no two consecutive dots (".."),
// identifying the calling application -- typically reverse-DNS. So a name
// can never be ".", "..", or a hidden dot-name. At most 129 bytes are read
// looking for the terminator. It is matched case-insensitively: every
// function validates it and then lowercases it before storage or lookup, so "Com.Example.App" and "com.example.app"
// refer to the same KEK. Each distinct service gets its own, independent
// Secure Enclave key; wrapping under one service and unwrapping under
// another fails by design.
//
// The payload format below is macOS's own. Like the Linux and Windows
// libraries, this one shares the function names and signatures, status
// codes, flags, and call semantics. Two functions here are macOS-only, with
// no Linux or Windows counterpart, so a cross-platform caller must not rely
// on them: hkdfguard_keychain_mode and hkdfguard_machine_policy. Two
// Linux functions have no macOS counterpart and are not declared here:
// hkdfguard_security_model and hkdfguard_key_file_principal_trusted. Not
// shared either: the payload layout, which is per-platform (Linux's carries a
// version byte, a provider tag and a key id, 132..276 bytes). The
// construction is the same on all three -- ECDH against a hashed
// per-payload point, HKDF-SHA512, AES-256-GCM -- so on every platform only
// the KEK's holder can CREATE a payload, not merely open one: knowing the
// KEK's public key is not enough. HKDFGUARD_WRAPPED_MAX_LEN has the same
// name everywhere and a per-platform value. A payload is only ever opened
// on the Mac whose Secure Enclave KEK wrapped it, so treat it as opaque
// bytes and never parse it; moving a service to another platform means
// re-wrapping its DEKs there.

// ---------------------------------------------------------------------------
// Buffer contract
// ---------------------------------------------------------------------------
// Lengths are trusted: `dek_len`, `wrapped_len`, and `*out_len` on entry
// must describe real, readable/writable memory of exactly that size. A
// wrapped payload is always exactly 133 bytes:
//
//   [ 32-byte KEK fingerprint (P-256: SHA-256 of the public key, 0x04||x||y)]
//   [  1-byte suite id: HKDFGUARD_KEK_SUITE_*, the KEK's                    ]
//   [ 32-byte random salt                                                   ]
//   [ 12-byte random AES-GCM nonce                                          ]
//   [  8-byte dek_created_at: seconds since 1970 (UTC), little-endian       ]
//   [ 32-byte AES-256-GCM ciphertext || 16-byte tag                         ]
//
// A wrapped secret (hkdfguard_wrap_secret) has the same layout, with the
// ciphertext of the secret padded to 258 bytes in place of the DEK's: always
// exactly 359 bytes. Its key is derived under a label that names the secret,
// so it opens neither as a DEK nor as a secret of another name.
//
// dek_created_at is when the DEK was first wrapped, on this Mac's wall
// clock: set by hkdfguard_wrap_dek and hkdfguard_generate_and_wrap_dek (a
// clock earlier than 2026-01-01 is HKDFGUARD_ERR_INTERNAL_ERROR, nothing
// written), and carried unchanged by hkdfguard_rewrap_dek. Payloads made
// before 0.9.4 (125 bytes) are HKDFGUARD_ERR_PAYLOAD_MALFORMED: wrap their
// DEKs again.
//
// The suite id names the construction, which is the KEK's: a KEK has one.
// 0x01 (P-256): the Secure Enclave computes ECDH(KEK, H(salt)), where H
// hashes the salt to a P-256 point. 0x02 (ML-KEM-1024), a hybrid of two
// Secure Enclave keys: the enclave decapsulates the ciphertext stored with
// the KEK at provisioning, and also computes ECDH(the KEK's P-256 key,
// H(salt)) as suite 0x01 does. The key needs both, so the decapsulated
// secret -- one per KEK -- opens nothing without the enclave. The
// fingerprint is then SHA-256 of the ML-KEM-1024 public key, that
// ciphertext and the P-256 public key, so a KEK whose stored ciphertext
// was swapped or damaged is a different KEK to every payload and recorded
// fingerprint. Either way HKDF-SHA512 (salt = the salt) derives the
// AES-256 key (suite 0x02: over the ECDH secret, whose output then salts
// HKDF-SHA512 over the decapsulated one).
// Any other suite id is HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED. The header -- every
// byte before the ciphertext -- is bound into both the derived key (HKDF
// `info`, with the service name) and the tag (AES-GCM additional data), so a
// payload is bound to its KEK, its suite, and its service.
//
// On return, `*out_len` is always set: to the bytes written on success, or
// to the required size on outputBufferTooSmall.

// ---------------------------------------------------------------------------
// Keychain mode (hybrid)
// ---------------------------------------------------------------------------
// The KEK's keychain item lives in one of two keychains, chosen once per
// process from that process's own code-signing entitlements -- never from
// configuration:
//
//   data-protection (mode 1): the process carries a `keychain-access-groups`
//       entitlement, which on macOS requires a Team-signed app bundle with
//       an embedded provisioning profile. Items are stored under the FIRST
//       listed access group, and access is decided by securityd from the
//       caller's signed identity: no prompts, no per-item ACLs, and any
//       Team-signed bundle listing the same group shares the item. This is
//       the hardened mode -- put the shared HkdfGuard group first (or make
//       it the only one) in every participating bundle's entitlement.
//   legacy (mode 0): no such entitlement -- a bare executable (the
//       hkdfguard CLI as a plain Mach-O, a .NET/Python/Go
//       host that dlopens this library). Items are stored in the login
//       keychain, protected by its lock and a per-item ACL keyed to the
//       creating binary's signature; other identities get an interactive
//       prompt, or, headless, HKDFGUARD_ERR_KEK_ACCESS_DENIED (-18). The
//       ACL identifies the process's MAIN EXECUTABLE, never this library or
//       the calling script: approving `python3`, `node`, `java` or `dotnet`
//       approves every program that interpreter runs as the same user.
//       Prefer data-protection mode, or a service shipped as its own signed
//       executable (see the README's "What the legacy-mode ACL checks").
//       The ACL also does not control who creates the item: any process
//       running as the same user can plant a KEK item of its own under a
//       service name before hkdfguard_create_kek runs, and the library
//       then uses it. Legacy mode trusts every process running as that
//       user. Record the fingerprint at provisioning, and compare it with
//       the first 32 bytes of every payload hkdfguard_wrap_dek returns
//       before storing it (see the README's "A KEK item can be planted
//       ahead of time").
//
// The two keychains are disjoint, so the process that provisions a
// service's KEK and every process that unwraps under it MUST run in the
// same mode; a mismatch surfaces as HKDFGUARD_ERR_KEK_NOT_FOUND (-17). Query the mode with
// hkdfguard_keychain_mode and surface it wherever KEKs are provisioned
// (the CLI prints it).

// ---------------------------------------------------------------------------
// Access policy (fixed) and headless use
// ---------------------------------------------------------------------------
// Every KEK is created with kSecAttrAccessibleWhenUnlockedThisDeviceOnly and
// privateKeyUsage only -- no user-presence or biometric requirement, so no
// Touch ID/password prompt is ever needed to use it (this library serves
// unattended services). Consequences:
//
//   - The key can never leave this device: no backup or restore carries it.
//   - "Unlocked" is the login user's keybag. A LaunchDaemon or SSH session
//     on a Mac with no unlocked GUI session may find the key unavailable,
//     surfacing as keyGenerationFailed/decryptionFailed from the enclave or
//     keychainAccessDenied from a locked keychain. Run headless consumers
//     as a LaunchAgent inside a logged-in session, or otherwise ensure the
//     login keychain is unlocked.
//   - The protection boundary is "which processes may read the keychain
//     item" (the keychain mode's job), not "a human approved this use".
//
// That is the user scope, and with no policy it is the only one
// (development mode). A production policy can make services machine-scoped
// instead -- see "Machine scope" below.

// ---------------------------------------------------------------------------
// Machine scope (production mode)
// ---------------------------------------------------------------------------
// A production policy is an MDM configuration profile for the preference
// domain com.hkdfguard (read from /Library/Managed Preferences/
// com.hkdfguard.plist) or, on a Mac without MDM, the file
// /Library/Application Support/HkdfGuard/policy.plist. Either must be
// root's and writable by root alone, as must every folder above it; the
// managed one wins when both exist. Settings:
//
//   MachineServices       dictionary: service name -> { RunnerGroup }
//   SecurityAdminGroup    who may provision and retire machine KEKs (CLI)
//   DeploymentAdminGroup  who may wrap DEKs under them (CLI)
//   KekSuite              "ML-KEM-1024" (the default, with or without a
//                         policy) or "P-256": what hkdfguard_create_kek
//                         creates, for every service. P-256 is the opt-in
//                         to a classical KEK
//   RequirePostQuantum    boolean, default false: a P-256 KEK can't be
//                         provisioned or wrap (HKDFGUARD_ERR_KEK_ACCESS_DENIED),
//                         and a suite 0x01 payload can't be unwrapped
//                         (HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED). Its existence,
//                         fingerprint and suite can still be read, so it can
//                         be found and retired. With KekSuite P-256 it makes
//                         the policy invalid
//
// The suite settings take effect with or without MachineServices: a policy
// holding only them leaves every service user-scoped. An unknown setting, a wrong type, or an unusable file makes the policy
// invalid, and then every call fails with HKDFGUARD_ERR_POLICY_INVALID
// until it is fixed.
//
// A Mac that has been in production mode does not return to development
// mode because its policy went away. The first time a root process reads a
// valid policy, the library writes a marker,
// /Library/Application Support/HkdfGuard/production-mode (root's, 0644).
// While it exists, no policy at all is an invalid policy: every call fails
// with HKDFGUARD_ERR_POLICY_INVALID until the policy is restored, or root
// deletes the marker to return to development mode on purpose.
//
// A service listed in MachineServices has a machine KEK: a Secure Enclave
// key created by root in the system context (a LaunchDaemon -- the CLI's
// `provision` does this), kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
// kept in /Library/Application Support/HkdfGuard/keks/<service>.kek (the
// folder excluded from Time Machine; local snapshots still hold it), owned
// root:<RunnerGroup>, mode 0640 (0600 with no RunnerGroup). Its consumers
// call the same functions as always, and:
//
//   - only LaunchDaemons can wrap or unwrap with it: a process in a login
//     session -- Terminal, `sudo` from it, a GUI app, SSH -- gets
//     HKDFGUARD_ERR_KEK_ACCESS_DENIED. (The Secure Enclave binds the key
//     to the system context; the library refuses other contexts first.)
//   - only root and members of RunnerGroup can read the file; anyone else
//     gets HKDFGUARD_ERR_KEK_ACCESS_DENIED. Make RunnerGroup hold only the
//     no-login service accounts its daemons run as.
//   - it works logged out, at the login window, and after an unattended
//     restart (`fdesetup authrestart`).
//   - a file that is not root's, writable by anyone else, readable by
//     others, not in the RunnerGroup the policy names now (or group-
//     accessible with none), carrying an access control list that allows
//     anything (even read), or not one this library wrote is
//     HKDFGUARD_ERR_KEK_INVALID.
//
// hkdfguard_kek_exists and hkdfguard_kek_fingerprint answer from the file
// alone, without the Secure Enclave, so root can use them from Terminal.
// hkdfguard_create_kek creates a machine KEK only as root in the system
// context (HKDFGUARD_ERR_KEK_ACCESS_DENIED otherwise). Root can always
// read the file and run a LaunchDaemon: like every secret store on macOS,
// machine scope trusts root.

// ---------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------

// Opt-in hardening of the *calling process* against memory disclosure, so
// keys and DEKs that pass through this library can't be recovered from a
// crash dump or by a debugger running as the same user. Process-wide and
// irreversible -- debuggers and crash reporters stop working for the
// process -- hence opt-in. Call once, early in startup. Idempotent.
//
//   1. Core dumps off: RLIMIT_CORE = 0, soft and hard.
//   2. ptrace(PT_DENY_ATTACH): later debugger attaches fail. If a debugger
//      is already attached this returns HKDFGUARD_ERR_PROCESS_HARDENING_FAILED
//      instead (the kernel would otherwise terminate the process) -- so a
//      process run under Xcode's debugger gets -20 here.
//   3. The host executable's code signature is checked. On macOS, what
//      stops a same-user process from reading this one's memory through its
//      task port is the signature -- the Hardened Runtime, without the
//      get-task-allow entitlement (which Xcode adds to Debug builds) or
//      ones that allow DYLD_* injection or unsigned libraries -- and only
//      whoever signs the host can change it. A weak signature is logged
//      (os_log, subsystem com.hkdfguard) and the call still succeeds, so
//      python, dotnet, and Xcode Debug hosts can use it during development.
//
// Same as hkdfguard_harden_process_with_flags(0).
//
// Returns HKDFGUARD_OK, or HKDFGUARD_ERR_PROCESS_HARDENING_FAILED.
int hkdfguard_harden_process(void);

// Flags for hkdfguard_harden_process_with_flags. Shared by every platform:
// a flag has the same bit everywhere, and every platform accepts every flag
// defined here.
//
// HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE: make step 3's weak
//     signature a failure (HKDFGUARD_ERR_PROCESS_HARDENING_FAILED) instead
//     of a warning. Pass it in release builds of a signed app, e.g.
//         #if DEBUG
//         hkdfguard_harden_process();
//         #else
//         hkdfguard_harden_process_with_flags(HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE);
//         #endif
//     Steps 1 and 2 are still applied when it fails. On Linux the flag is
//     accepted too (PR_SET_DUMPABLE already guarantees it there; the flag
//     adds a check that no debugger is attached), so a cross-platform caller
//     can pass it everywhere.
#define HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE 0x1u

// hkdfguard_harden_process, with `flags` -- a bitwise OR of HKDFGUARD_HARDEN_*
// flags, or 0 -- choosing how strict it is.
//
// Returns HKDFGUARD_OK; HKDFGUARD_ERR_INVALID_ARGUMENT if `flags` has a bit
// this library doesn't know (checked before anything is changed, so a newer
// flag is never silently ignored); or HKDFGUARD_ERR_PROCESS_HARDENING_FAILED.
int hkdfguard_harden_process_with_flags(unsigned int flags);

// macOS-only. Writes 0 (legacy login keychain) or 1 (data-protection keychain) to
// `*out_mode` -- see "Keychain mode" above.
int hkdfguard_keychain_mode(
    int* HKDFGUARD_NONNULL out_mode);

// macOS-only. Writes the KEK policy in effect to `out` as UTF-8 JSON (not
// NUL-terminated) -- see "Machine scope" above. "mode" is "development",
// "production" (with "source", "securityAdminGroup",
// "deploymentAdminGroup" and "machineServices": service -> "runnerGroup"),
// or "invalid" (with "reason"; every other call then fails with
// HKDFGUARD_ERR_POLICY_INVALID). Unless invalid, "session" holds the
// Session* settings in effect, defaults included, by their plist names,
// and PayloadEncryptMaxAgeSeconds and PayloadMaxAgeSeconds when the policy
// sets them (absent: no limit), and "keyFileRoots": the folders key files
// may be in (see hkdfguard_open_file), the policy's or the defaults, with
// "~/.hkdfguard" spelled out as this user's home in development mode. Also
// "machineKeyFolder", and
// "systemContext": whether this process may use machine KEKs at all. The
// CLI uses it to enforce the admin roles. `*out_len` is the capacity on
// entry; set to the length written, or to the length needed with
// HKDFGUARD_ERR_BUFFER_TOO_SMALL (`out` may be NULL for that size probe).
int hkdfguard_machine_policy(
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len);

// Reports whether a Secure Enclave KEK already exists for `service`,
// without creating one. `*out_exists` is written on every return path --
// 1 if a valid KEK exists, 0 otherwise (including whenever the return
// status isn't 0, in which case existence couldn't be determined).
//
// HKDFGUARD_ERR_KEK_INVALID (-19) here means an item exists under this service but
// could not be reconstructed into a usable key -- distinct from "no key
// yet" (0, *out_exists = 0). Treat it as an error to investigate, not as
// "safe to create a new one". It is reported only after a throwaway key
// made under the same policy loads: when the enclave won't load keys in this
// session (keybag locked, e.g. over SSH after `security unlock-keychain`), a
// healthy KEK fails the same way, and that is HKDFGUARD_ERR_KEK_ACCESS_DENIED
// (-18) instead. -18 means the keychain or enclave would not answer; a key
// may well exist.
//
// Subject to the same latency floor and serialization as
// hkdfguard_create_kek below; "exists" and "doesn't exist" take the same
// time.
int hkdfguard_kek_exists(
    const char* HKDFGUARD_NONNULL service,
    int* HKDFGUARD_NONNULL out_exists);

// Writes the 32-byte fingerprint (P-256: SHA-256 of the KEK's public key, uncompressed 0x04 || x || y;
// ML-KEM-1024: SHA-256 of the ML-KEM public key, the stored ciphertext and the P-256 public key) of
// the KEK for `service` to `out` -- the same value embedded at the front of
// every payload wrapped under it. Public-key material, not a secret. Lets an
// operator record which KEK a service uses after provisioning, and confirm
// it before retiring it. `*out_len` must be at least 32 on entry. Never
// creates a KEK: HKDFGUARD_ERR_KEK_NOT_FOUND (-17) if none exists.
//
// A setup call, like hkdfguard_kek_exists: whether it finds a KEK answers
// the same question, so it is held to the same 1000 ms floor and serialized
// with the other setup calls (see hkdfguard_create_kek). The size probe
// (*out_len < 32) and argument errors return immediately.
int hkdfguard_kek_fingerprint(
    const char* HKDFGUARD_NONNULL service,
    uint8_t* HKDFGUARD_NONNULL out,
    int* HKDFGUARD_NONNULL out_len);

#define HKDFGUARD_KEK_SUITE_P256 1        /* ECDH against a hashed point */
#define HKDFGUARD_KEK_SUITE_MLKEM1024 2   /* ML-KEM-1024, stored ciphertext, with ECDH against a hashed point */

// macOS-only. Writes the suite of the KEK for `service` to `*out_suite` --
// HKDFGUARD_KEK_SUITE_P256 or HKDFGUARD_KEK_SUITE_MLKEM1024, the suite id
// every payload wrapped under it carries -- so an operator or application
// can confirm a KEK is post-quantum. `*out_suite` is 0 on every failure.
// Answers as hkdfguard_kek_fingerprint does (a machine KEK from its file,
// without the Secure Enclave), and is a setup call like it: the same floor
// and serialization. Never creates a KEK.
int hkdfguard_kek_suite(
    const char* HKDFGUARD_NONNULL service,
    int* HKDFGUARD_NONNULL out_suite);

// Creates a Secure Enclave KEK for `service` if one doesn't already exist.
// Idempotent, and safe under concurrent first use by several threads or
// processes: whoever wins the race creates it, everyone else finds it, and
// all return 0 provided the resulting key can be reconstructed. The only
// function in this library that creates a key.
//
// Deliberately slow: this, hkdfguard_kek_exists and hkdfguard_kek_fingerprint are setup calls, meant
// to run once per application startup, and each takes at least 1000 ms of
// wall-clock time whatever its outcome (fixed on macOS; the Linux and
// Windows builds default to the same and let an administrator tune it),
// and they are serialized with each other across threads. Do not call them
// per request; call once at startup and then use hkdfguard_wrap_dek /
// hkdfguard_unwrap_dek. Argument errors (NULL pointer or invalid service
// name) return immediately.
int hkdfguard_create_kek(
    const char* HKDFGUARD_NONNULL service);

// Wraps the 32-byte DEK at `dek` under the KEK for `service` and writes the
// 133-byte payload to `out`, dated now (dek_created_at). Never creates a KEK: expects HKDFGUARD_ERR_KEK_NOT_FOUND (-17)
// if hkdfguard_create_kek has not been called for this service in this
// process's keychain mode.
int hkdfguard_wrap_dek(
    const char* HKDFGUARD_NONNULL service,
    const uint8_t* HKDFGUARD_NONNULL dek,
    int dek_len,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// Unwraps a 133-byte payload produced by hkdfguard_wrap_dek or
// hkdfguard_generate_and_wrap_dek, writing the 32-byte DEK to `out`. Checks
// the suite byte (HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED if unsupported) and then the payload's embedded KEK
// fingerprint against the KEK `service` resolves to, before attempting any
// key agreement or decryption, failing with HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH (-16) on a
// different KEK. Never creates a KEK.
//
// On ANY failure, every byte of the capacity declared in `*out_len` on entry
// is zeroed before returning, so no partial or stale key material is ever
// left in `out` -- as on Linux. (With a NULL `out_len` there is no declared
// capacity, so nothing is written.)
//
// `out` may be the same buffer as `wrapped` (or overlap it): `wrapped` is read
// in full before anything is written to `out`. But every failure zeroes `out`,
// so an in-place unwrap that fails -- for a reason that will pass, too: the
// keychain locked, the Secure Enclave briefly unavailable -- has wiped the
// payload. Unwrap in place only from a copy, or where the payload can be read
// again.
//
// DEK age: when the policy sets PayloadMaxAgeSeconds, a DEK whose payload
// says it was created (dek_created_at) longer ago than that returns
// HKDFGUARD_ERR_PAYLOAD_EXPIRED, after the payload authenticates and before
// anything is written to `out`. While either age limit is set, so does a
// payload dated more than 300 seconds ahead of this Mac's clock.
// PayloadEncryptMaxAgeSeconds can't apply here -- the library doesn't know
// what the DEK will be used for -- so a caller that encrypts with an
// unwrapped DEK must apply it itself.
int hkdfguard_unwrap_dek(
    const char* HKDFGUARD_NONNULL service,
    const uint8_t* HKDFGUARD_NONNULL wrapped,
    int wrapped_len,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// Re-wraps a DEK payload under the service's KEK. The DEK never
// leaves the library: it is unwrapped into protected memory (locked as the
// policy's SessionRequireLockedMemory requires, between guard pages, not
// inherited by a forked child), wrapped again there with a new salt and
// nonce, and wiped before the call returns. The new payload opens to the
// same DEK and keeps the original's dek_created_at: re-wrapping does not
// make a DEK younger, and it is not DEK rotation.
//
// Only the wrapped output changes: the DEK stays the same, and so does the
// KEK. On macOS a service has exactly one KEK -- its keychain item -- and
// the new payload is wrapped under it with a new salt and nonce, keeping
// the KEK fingerprint, the suite and dek_created_at. A re-wrap is not KEK
// rotation, which means a new service name (see the README).
//
// service:      the service the payload was wrapped for.
// payload, payload_len:
//                the payload, 1 .. HKDFGUARD_WRAPPED_MAX_LEN bytes.
// out:           receives the new payload. Must not overlap `payload`.
// out_len:       in: capacity of `out`, at least HKDFGUARD_WRAPPED_MAX_LEN.
//                out: on HKDFGUARD_OK, 133; on
//                HKDFGUARD_ERR_BUFFER_TOO_SMALL, HKDFGUARD_WRAPPED_MAX_LEN.
//
// Checks, in this order:
//   1. payload NULL, payload_len < 1, out_len NULL, a negative capacity,
//      out NULL with a positive capacity, or out overlapping payload:
//      HKDFGUARD_ERR_INVALID_ARGUMENT, with nothing written.
//   2. the service: HKDFGUARD_ERR_INVALID_SERVICE_NAME.
//   3. capacity below HKDFGUARD_WRAPPED_MAX_LEN:
//      HKDFGUARD_ERR_BUFFER_TOO_SMALL. Nothing is parsed and the keychain
//      is not reached.
//   4. a payload_len other than 133: HKDFGUARD_ERR_PAYLOAD_MALFORMED; an
//      unknown suite byte: HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED.
//   5. the policy: HKDFGUARD_ERR_POLICY_INVALID.
//   6. the unwrap, with every check hkdfguard_unwrap_dek makes; its codes
//      unchanged. HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED when the memory
//      can't be locked and the policy requires it.
//   7. PayloadMaxAgeSeconds, and the future-date rule:
//      HKDFGUARD_ERR_PAYLOAD_EXPIRED. PayloadEncryptMaxAgeSeconds does not
//      apply: a DEK too old to encrypt can still be re-wrapped.
//   8. the wrap, with hkdfguard_wrap_dek's checks; its codes unchanged.
//      A KEK replaced since step 6 (its fingerprint differs):
//      HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH -- a re-wrap never moves a
//      DEK to another KEK.
// On any failure after step 3, every byte of `out`'s capacity is zeroed.
// Success is audited as event 1016; failures as the matching unwrap or
// wrap failure, with op=hkdfguard_rewrap_dek.
int hkdfguard_rewrap_dek(
    const char* HKDFGUARD_NONNULL service,
    const uint8_t* HKDFGUARD_NONNULL payload,
    int payload_len,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// Generates a fresh, cryptographically random 32-byte DEK from the OS
// CSPRNG and immediately wraps it under the KEK for `service`, in one call
// -- the caller only ever sees the wrapped form, and the library zeroes its
// own copy before returning. For callers that want a brand-new DEK without
// sourcing their own randomness. Never creates a KEK.
int hkdfguard_generate_and_wrap_dek(
    const char* HKDFGUARD_NONNULL service,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// Wraps a secret -- a password, such as a certificate's or a vault's -- of 1
// to 256 bytes under the KEK for `service`, bound to the secret name
// `secret_name`. The payload opens only through hkdfguard_unwrap_secret with
// the same `service` and the same `secret_name`: never through
// hkdfguard_unwrap_dek, and never as a secret of another name. The name is not
// stored in the payload; supply it again to unwrap. Never creates a KEK.
//
// secret_name:  NUL-terminated, 1 .. HKDFGUARD_SECRET_NAME_MAX_LEN bytes of
//               lowercase ASCII letters, digits, '.', '_' and '-' -- e.g.
//               "vault.password", "ssl.certificate". Not normalized: anything
//               else, uppercase included, is HKDFGUARD_ERR_INVALID_ARGUMENT.
// secret:       pointer to `secret_len` bytes to wrap. Binary-safe; a
//               password needs no NUL terminator.
// secret_len:   1 .. HKDFGUARD_SECRET_MAX_LEN; anything else is
//               HKDFGUARD_ERR_INVALID_ARGUMENT.
// out, out_len: as for hkdfguard_wrap_dek, with
//               HKDFGUARD_SECRET_WRAPPED_MAX_LEN (359) in place of 133.
int hkdfguard_wrap_secret(
    const char* HKDFGUARD_NONNULL service,
    const char* HKDFGUARD_NONNULL secret_name,
    const uint8_t* HKDFGUARD_NONNULL secret,
    int secret_len,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// Unwraps a payload produced by hkdfguard_wrap_secret for the same `service`
// and `secret_name`, writing the secret to `out`, NOT NUL-terminated.
//
// Errors are those of hkdfguard_unwrap_dek, but for its age limits, which are
// a DEK's: a wrapped secret never expires. A `secret_name` (or `service`)
// other than the one used to wrap is HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED,
// indistinguishable from tampering; a payload from hkdfguard_wrap_dek is
// HKDFGUARD_ERR_PAYLOAD_MALFORMED.
//
// wrapped, wrapped_len: the payload.
// out:           receives the secret. May be the same buffer as `wrapped`, but
//                any failure then wipes the payload: see hkdfguard_unwrap_dek.
// out_len:       in: capacity of `out`, at least HKDFGUARD_SECRET_MAX_LEN
//                (256): the secret's length isn't known until it is
//                decrypted. A smaller one is HKDFGUARD_ERR_BUFFER_TOO_SMALL
//                with *out_len set to 256, before the keychain is reached.
//                out: on HKDFGUARD_OK, the secret's length.
//
// On ANY failure, every byte of the capacity declared in `*out_len` on entry
// is zeroed, exactly as for hkdfguard_unwrap_dek. Zero the secret yourself
// once you are done with it.
int hkdfguard_unwrap_secret(
    const char* HKDFGUARD_NONNULL service,
    const char* HKDFGUARD_NONNULL secret_name,
    const uint8_t* HKDFGUARD_NONNULL wrapped,
    int wrapped_len,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// Reads the wrapped payload stored at `path` -- the 133-byte file the CLI's
// `wrap` command writes -- validates it, and copies it to `out`, ready to
// pass to hkdfguard_unwrap_dek. Never touches the keychain or the Secure
// Enclave, and never unwraps: the plaintext DEK does not pass through this
// function.
//
// `path` is a null-terminated filesystem path, at most PATH_MAX (1024) bytes
// including the terminator: a path with no terminator within that is
// HKDFGUARD_ERR_INVALID_ARGUMENT, and nothing past it is read. It must name a regular file
// owned by this process's effective user or by root, writable by no one but
// its owner, in folders that are each -- up to / --
// owned by root or this user and not writable by group or others unless
// sticky (/tmp-style); write bits are ignored only on the sealed system
// volume (HKDFGUARD_ERR_FILE_UNTRUSTED otherwise, as on Linux; the CLI's
// `wrap` writes such a file). Also HKDFGUARD_ERR_FILE_UNTRUSTED: an access
// control list allowing anyone but this user or root to modify the file, or
// to add or remove entries in one of those folders (deny entries, and
// entries granting only reading, are fine); or the file or a folder on a
// volume mounted with ownership ignored (disk images and removable media),
// or mounted by anyone but root or this user, where owner checks prove
// nothing. The folders are walked by descriptor
// through "..", not by re-reading the path. A folder the admin group can write, such as
// /Applications, is refused. A root-owned file deployed by an administrator must
// still be readable by the caller -- 0644, or 0640 with a shared group --
// or it is HKDFGUARD_ERR_FILE_ACCESS_DENIED. A
// symbolic link as its last component is refused (HKDFGUARD_ERR_FILE_UNTRUSTED), not followed.
// A symlink in a directory component is followed only if it is owned by
// root or this user, no ACL lets anyone else change it, and the folder
// holding it passes the folder checks above, as the key file's own folder
// must (a sticky folder is not excused: anyone can hard-link a root-owned
// link into one); otherwise HKDFGUARD_ERR_FILE_UNTRUSTED. /etc, /tmp and /var pass. A FIFO,
// socket, directory, or device is refused (HKDFGUARD_ERR_FILE_IO) without blocking. Every
// check is made on the opened descriptor, so it describes the file that is
// read.
//
// And the folder the file is in -- reached with every symlink in the path
// followed, as above -- must be one of the folders key files may be in, or
// beneath one at any depth; HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS otherwise, as
// on Linux, decided before the file is opened (it is looked up, so a
// missing file is still HKDFGUARD_ERR_FILE_NOT_FOUND, but not opened). The
// folders are the policy's KeyFileRoots; without that setting,
// /Library/Application Support/HkdfGuard/keys, and in development mode (no
// policy) also this user's ~/.hkdfguard (the home folder of the effective
// user, from the user database, not $HOME). They are compared by identity
// (device and inode), each opened as a key file's folder is, so a folder
// that is missing, or reached through a link someone else controls,
// allows nothing. The folder checks come first: a key file in a folder
// someone else could change is HKDFGUARD_ERR_FILE_UNTRUSTED wherever it
// is. HKDFGUARD_ERR_POLICY_INVALID: the policy is invalid, so which
// folders are allowed can't be known.
//
// Pass an absolute path your application controls -- not one taken from an
// untrusted source, and not relative (it would resolve against the current
// directory, which the caller may not control). The status codes describe
// the file (exists, readable, size class), so a privileged process that
// opened attacker-chosen paths would leak that much about them. Store the
// file in a directory only its owner can write.
//
// Symbolic links to folders partway along the path are followed, and are
// not themselves checked: the checks above apply to the folders the file
// really sits in. Whoever can change such a link (anyone who can write the
// folder holding it) chooses which folder the path names, and so -- among
// folders that pass the checks, such as another of this user's -- which of
// this user's genuine key files is read: an older one for the same service
// (replay, below), or another service's (refused at unwrap,
// HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH). Use a path whose only symbolic
// links are the root-owned system ones (/tmp, /var, /etc).
//
// Replay: a genuine payload stays genuine. It records when its DEK was
// first wrapped (dek_created_at), which the policy's age limits can bound,
// but not whether it is the latest, so whoever can write the key file as
// its owner (or root) can put back an OLDER payload wrapped under the same
// KEK, and it opens and unwraps normally, to the older DEK; neither this
// function nor hkdfguard_unwrap_dek can tell. Wrapping a new DEK does not
// revoke the old payload; only retiring the KEK does. If reuse of an older
// DEK would matter, record which payload is current (its SHA-256, say)
// somewhere the file's writer can't change.
//
// `*out_len` is the capacity of `out` on entry (at least 133). It is
// written with 133 -- the number of bytes read -- on success, and with 133
// on HKDFGUARD_ERR_BUFFER_TOO_SMALL (reported before the file is opened).
// Every other failure leaves it as the caller set it, as on Linux and as
// with hkdfguard_wrap_dek and hkdfguard_unwrap_dek. The file's bytes are copied to `out` only on
// success; on any failure every byte of the capacity declared in `*out_len`
// on entry is zeroed instead, as on Linux.
//
// Reading the file proves nothing about it: whether the payload is genuine,
// unaltered, and for this service is decided by hkdfguard_unwrap_dek (-16,
// -11). Pin the KEK by comparing bytes 0-31 with the fingerprint recorded at
// provisioning before unwrapping.
int hkdfguard_open_file(
    const char* HKDFGUARD_NONNULL path,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// hkdfguard_open_file, for a file holding a payload from
// hkdfguard_wrap_secret -- as `hkdfguard protect --key-file-path` writes.
// Reading it never unwraps it: pass the bytes to hkdfguard_unwrap_secret. The
// same checks and the same status codes, with these differences:
//   - sizes: 359 bytes (HKDFGUARD_SECRET_WRAPPED_MAX_LEN) in place of 133;
//   - no HKDFGUARD_ERR_FILE_PLAINTEXT_KEY: a secret has no fixed form to
//     recognise. A secret saved unwrapped is shorter than any wrapped one, so
//     it is HKDFGUARD_ERR_FILE_TOO_SHORT; if that is what the file holds,
//     treat the secret as exposed;
//   - a wrapped DEK file is HKDFGUARD_ERR_FILE_TOO_SHORT, as a wrapped secret
//     file is HKDFGUARD_ERR_FILE_TOO_LONG to hkdfguard_open_file.
int hkdfguard_open_secret_file(
    const char* HKDFGUARD_NONNULL path,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// ===========================================================================
// Encrypt and decrypt (spec: docs/specs/aead-sessions-v1.md; ADR-0003 in
// hkdfguard-native-linux, docs/adr/0001-encrypt-decrypt.md here)
//
// hkdfguard_encrypt and hkdfguard_decrypt encrypt and decrypt caller data
// with the DEK in a key file. The first call for a (service, key file path)
// pair reads the key file with every check hkdfguard_open_file makes,
// reveals its DEK as hkdfguard_unwrap_dek would -- the same KEK lookup,
// fingerprint check and policy rules -- into locked, guard-paged memory that
// a forked child does not inherit (mlock, minherit VM_INHERIT_NONE), and
// keeps it there. Later calls with the same pair reuse it without reading
// the file or reaching the keychain or the Secure Enclave. The DEK never
// crosses this ABI, and the KEK never leaves the Secure Enclave.
//
// The library holds that cached DEK (a "session") on its own: there is no
// handle, and nothing to open or close. Its behaviour is set by the policy
// (the com.hkdfguard profile or policy.plist; defaults without one):
//   - every SessionRefreshSeconds (default 60) a background thread re-reads
//     the key file and re-reveals the DEK, re-checking the KEK and the policy;
//   - after SessionMaxRefreshFailures (default 3) consecutive failures, the
//     keys are wiped and calls return HKDFGUARD_ERR_SESSION_SUSPENDED until a
//     refresh succeeds. Independently of that thread, a call finds a session
//     whose last successful reveal is older than
//     SessionRefreshSeconds * (SessionMaxRefreshFailures + 1) on a clock that
//     counts sleep (mach_continuous_time) suspended, so a starved thread or a
//     sleeping Mac never extends a key's life;
//   - a key file whose contents change, or another file put at its path,
//     ends the session; the next call reveals the new DEK;
//   - a session unused for SessionIdleSeconds (default 900) is wiped; the
//     next call reveals it again;
//   - a process holds at most SessionMaxSessions (default 8) of them.
// A session is identified by the caller's identity (effective uid, effective
// gid and supplementary groups), the normalized service and the path exactly
// as passed: two spellings of one file are two sessions, so use one spelling.
// A call made under other credentials never uses another identity's session:
// it opens its own, with every check made for it. The refresher runs with
// the process's credentials, so after a process changes them, the sessions
// it opened before stop refreshing and are suspended within
// SessionRefreshSeconds * (SessionMaxRefreshFailures + 1). A per-thread
// identity (pthread_setugid_np) is not supported with these calls.
//
// Once a process has encrypted or decrypted, the library's own threads run
// its code. dlclose never unloads this library (dyld does not unload an
// image that holds Swift code), so they are never left without it.
//
// Core dumps are not excluded per page on macOS: call
// hkdfguard_harden_process (RLIMIT_CORE = 0) to keep cached keys out of
// them. macOS has no way to hide pages from the kernel (no memfd_secret or
// VBS-enclave equivalent), so isolated memory is never offered here.
//
// Values are bare base64 (the standard alphabet, padded, as .NET's
// Convert.ToBase64String writes it) of nonce(12) | ciphertext | tag(16), the
// format the .NET, Go, Java, Node and Python ports write inside
// "enc::v<n>::<base64>". The enc::v<n>:: prefix is the caller's: it is never
// written, and never accepted. Nothing in a value records which algorithm
// made it, so both calls name it:
//   HKDFGUARD_AEAD_AES_256_GCM        keyed by the DEK itself: exactly the
//                                     ports' format, both ways;
//   HKDFGUARD_AEAD_CHACHA20_POLY1305  keyed by a subkey derived from the DEK.
// A value decrypted under the wrong algorithm fails authentication.
//
// Buffer conventions, shared by both calls (as unwrap's):
//   - `out_len` is in/out: in, the capacity of `out` (negative is
//     HKDFGUARD_ERR_INVALID_ARGUMENT); on HKDFGUARD_ERR_BUFFER_TOO_SMALL, the
//     exact capacity needed. Sizes depend only on the arguments, so a size
//     probe (`out` NULL, capacity 0) never reads the key file.
//   - `out` may be NULL only with a capacity of 0. Every other pointer may be
//     NULL only when its length is 0; `service` and `key_file_path` never.
//   - `out` must not overlap `aad`, `plaintext` or `value`: an overlap is
//     HKDFGUARD_ERR_INVALID_ARGUMENT, with nothing written.
//   - On any failure other than HKDFGUARD_ERR_BUFFER_TOO_SMALL, every byte of
//     the declared capacity of `out` is zeroed (when `out` and `out_len` are
//     non-NULL and the capacity is not negative). A failed tag check
//     therefore never leaves plaintext in `out`.
//   - Inputs are never modified. Wiping the caller's own plaintext is the
//     caller's job.
//
// Both calls are safe from any thread, concurrently, with the same key file
// or different ones. Threads making the first call for a pair at once wait
// for one reveal and all get its result; that wait has no time limit, so a
// reveal that blocks (legacy mode: an unanswered keychain prompt) holds all
// of them until it returns. In a child created with fork(), the parent's sessions
// are never used: the child's first call reveals its own (which needs a KEK
// the child can reach; the keychain and the Secure Enclave are not usable
// from a forked child that has not called exec).
//
// On the call that opens a session, either function can also return any
// code hkdfguard_open_file returns for the key file, and any code
// hkdfguard_unwrap_dek returns for its payload, with the same meaning;
// HKDFGUARD_ERR_SESSION_LIMIT_REACHED; or
// HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED when the keys can't be locked in
// RAM and the policy's SessionRequireLockedMemory is true (the default).
//
// DEK age. The policy can limit how old a DEK may be, from its payload's
// dek_created_at (when it was first wrapped), on this Mac's wall clock.
// Past PayloadMaxAgeSeconds, every call returns
// HKDFGUARD_ERR_PAYLOAD_EXPIRED: an open session is ended (its keys wiped)
// by the first call past the limit, and opening one is refused, so an
// expired DEK is never cached. Past PayloadEncryptMaxAgeSeconds, encrypt
// returns HKDFGUARD_ERR_KEY_ROTATION_REQUIRED and decrypt still works:
// encrypt with a new DEK. While either limit is set, a payload dated more
// than 300 seconds ahead is refused as expired. A policy change reaches an
// open session at its next refresh. Refusals are audited as event 2014.
// ===========================================================================

/* hkdfguard_encrypt / hkdfguard_decrypt `algorithm`. */
#define HKDFGUARD_AEAD_AES_256_GCM         1  /* keyed by the DEK: the .NET ports' format */
#define HKDFGUARD_AEAD_CHACHA20_POLY1305   2  /* keyed by a subkey derived from the DEK */

/* nonce(12) + tag(16): a decoded value is this much longer than its plaintext. */
#define HKDFGUARD_AEAD_OVERHEAD            28

/* Largest plaintext hkdfguard_encrypt takes: its value, with the NUL, still fits an int. */
#define HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN   1610612705

/* Characters in the value of an n-byte plaintext, not counting the NUL.
 * hkdfguard_encrypt needs HKDFGUARD_AEAD_VALUE_LEN(n) + 1 bytes of `out`. */
#define HKDFGUARD_AEAD_VALUE_LEN(n)        (4 * (((n) + HKDFGUARD_AEAD_OVERHEAD + 2) / 3))

// Encrypts `plaintext` with the DEK in `key_file_path` under a fresh random
// nonce, authenticating `aad` with it, and writes the value as
// NUL-terminated base64.
//
// service:        as for hkdfguard_unwrap_dek: the service the key file's
//                 DEK was wrapped for.
// key_file_path:  NUL-terminated path of the key file, at most PATH_MAX
//                 (1024) bytes with the NUL. Read with hkdfguard_open_file's
//                 checks on the first call only (and by each refresh).
// algorithm:      HKDFGUARD_AEAD_AES_256_GCM or
//                 HKDFGUARD_AEAD_CHACHA20_POLY1305.
// aad, aad_len:   associated data (may be empty); decrypt must be given the
//                 same bytes. The ports bind
//                 "HkdfGuard.EncryptedConfiguration:" + NAME.
// plaintext, plaintext_len:
//                 0 .. HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN bytes.
// out, out_len:   receives HKDFGUARD_AEAD_VALUE_LEN(plaintext_len)
//                 characters and a NUL, so needs that + 1 bytes. On
//                 HKDFGUARD_OK, *out_len is the character count without the
//                 NUL.
//
// Checks, in this order: arguments (HKDFGUARD_ERR_INVALID_ARGUMENT, which
// includes plaintext_len over the maximum); the algorithm
// (HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED); the service
// (HKDFGUARD_ERR_INVALID_SERVICE_NAME) and the path
// (HKDFGUARD_ERR_INVALID_ARGUMENT); capacity
// (HKDFGUARD_ERR_BUFFER_TOO_SMALL); the session (see above); suspension or
// hard expiry (HKDFGUARD_ERR_SESSION_SUSPENDED); the DEK's age
// (HKDFGUARD_ERR_PAYLOAD_EXPIRED, then HKDFGUARD_ERR_KEY_ROTATION_REQUIRED;
// see above); the key's encryption budget
// (HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED). The budget is 2^31 encryptions
// per key and algorithm per process, and outlives the key's sessions:
// releasing or evicting a session does not reset it. Counts of keys used
// little may be kept together, so a key's can read high, never low.
// Rotate the DEK to reset it. It starts again in every new process and forked child,
// so it does not bound a DEK's total use across processes, machines or
// time: PayloadEncryptMaxAgeSeconds (off by default) is that bound. An RNG
// or cipher failure is HKDFGUARD_ERR_CRYPTO_ERROR.
int hkdfguard_encrypt(
    const char* HKDFGUARD_NONNULL service,
    const char* HKDFGUARD_NONNULL key_file_path,
    int algorithm,
    const uint8_t* HKDFGUARD_NULLABLE aad,
    int aad_len,
    const uint8_t* HKDFGUARD_NULLABLE plaintext,
    int plaintext_len,
    char* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// Decrypts a value hkdfguard_encrypt wrote -- or a port wrote, without its
// enc::v<n>:: prefix -- under the DEK in `key_file_path`.
//
// service, key_file_path, algorithm, aad, aad_len:  as for encrypt; the same
//                 algorithm and AAD the value was encrypted with.
// value, value_len:
//                 value_len characters of base64; no NUL needed. Anything but
//                 strict, padded, standard base64 -- whitespace, a line
//                 ending, a NUL, the URL-safe alphabet, a prefix, non-zero
//                 trailing bits -- or fewer than 28 decoded bytes is
//                 HKDFGUARD_ERR_CIPHERTEXT_MALFORMED, reported before the
//                 key file is read.
// out, out_len:   receives the plaintext: decoded length - 28 bytes.
//
// Checks, in this order: arguments; the algorithm; the service and path; the
// value (HKDFGUARD_ERR_CIPHERTEXT_MALFORMED); capacity; the session;
// suspension or hard expiry; the DEK's age (HKDFGUARD_ERR_PAYLOAD_EXPIRED);
// the tag (HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED:
// tampered, wrong AAD, wrong algorithm, or another DEK). Authentication
// failures are audited as event 2011, at most once a minute per key file
// after the first. Never uses encryption budget.
int hkdfguard_decrypt(
    const char* HKDFGUARD_NONNULL service,
    const char* HKDFGUARD_NONNULL key_file_path,
    int algorithm,
    const uint8_t* HKDFGUARD_NULLABLE aad,
    int aad_len,
    const char* HKDFGUARD_NULLABLE value,
    int value_len,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// ===========================================================================
// Encrypt and decrypt with a wrapped key (spec: docs/specs/aead-sessions-v1.md
// section 16; ADR-0005 in hkdfguard-native-linux, docs/adr/0002-wrapped-key-
// sessions.md here). First in 0.9.4.
//
// hkdfguard_encrypt_wrapped and hkdfguard_decrypt_wrapped are
// hkdfguard_encrypt and hkdfguard_decrypt with the key passed as a payload
// -- a wrapped DEK, as hkdfguard_generate_and_wrap_dek or
// hkdfguard_wrap_dek returned it -- in place of a key file path. Use them
// for keys an application keeps in memory rather than on disk: generate a
// payload, encrypt and decrypt with it, and make a new one to rotate.
//
// The payload is the key. It is not secret: it opens only through this
// service's KEK, in this Mac's Secure Enclave, with every check
// hkdfguard_unwrap_dek makes. But anyone on this Mac who can call the
// library with that KEK, and has a copy of the payload, can decrypt what it
// encrypted, for as long as the KEK exists. Data encrypted under a payload
// kept only in memory is gone when every copy of the payload is; a payload
// written anywhere keeps it recoverable.
//
// Everything said above of hkdfguard_encrypt and hkdfguard_decrypt holds
// -- the value format, the algorithms, the buffer conventions, sessions,
// refresh, suspension, idle eviction, fork, the encryption budget, DEK age
// -- with these differences:
//   - A session is identified by the caller's identity, the service and the
//     payload's bytes, all of them. A copy of the payload in another buffer
//     finds the same session. Two payloads of one DEK (re-wrapped) are two
//     sessions, which share the DEK's encryption budget, as does a key file
//     holding either.
//   - A refresh reveals the stored payload again, re-checking the KEK and
//     the policy: a deleted KEK suspends the session within
//     SessionRefreshSeconds * (SessionMaxRefreshFailures + 1). It reads no
//     file, and the key never changes under a session.
//   - A process holds at most SessionMaxWrappedSessions (default 16, at most
//     256) wrapped-key sessions, counted apart from SessionMaxSessions.
//   - The library keeps its own copy of the payload: the caller may free
//     or reuse its buffer as soon as a call returns. The caller's buffer is
//     never written. `out` must not overlap `payload`
//     (HKDFGUARD_ERR_INVALID_ARGUMENT, with nothing written).
//   - A value encrypted here decrypts with hkdfguard_decrypt given a key
//     file holding the same DEK, and the reverse.
//   - The codes hkdfguard_open_file returns for a key file do not apply.
//     In their place, on the call that opens a session, come the payload's
//     codes from hkdfguard_unwrap_dek, with its meanings:
//     HKDFGUARD_ERR_PAYLOAD_MALFORMED, HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED,
//     HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH (a payload made under another
//     KEK: the wrong service, or a KEK since replaced) and
//     HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED (a tampered payload). A failed open
//     caches nothing; the next call tries again.
//
// Ending a session is not destroying a key: release, idle eviction and
// fork wipe the cached DEK, and the next call with the payload reveals it
// again. Rotation is the caller's: make a new payload with
// hkdfguard_generate_and_wrap_dek, encrypt with it, keep the old one for as
// long as its values must decrypt, and release it when they needn't.
// HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED and
// HKDFGUARD_ERR_KEY_ROTATION_REQUIRED mean: make a new payload.
// ===========================================================================

// hkdfguard_encrypt with the DEK in `payload`.
//
// service:        the service the payload was wrapped for.
// payload, payload_len:
//                 the wrapped DEK, 1 .. HKDFGUARD_WRAPPED_MAX_LEN bytes;
//                 never NULL. A longer one is HKDFGUARD_ERR_PAYLOAD_MALFORMED,
//                 unread.
// algorithm, aad, aad_len, plaintext, plaintext_len, out, out_len:
//                 as for hkdfguard_encrypt.
//
// Checks, in this order: arguments (HKDFGUARD_ERR_INVALID_ARGUMENT); the
// algorithm; the service; the payload's length
// (HKDFGUARD_ERR_PAYLOAD_MALFORMED); capacity (a size probe opens no
// session); the session; suspension or hard expiry; the DEK's age; the
// encryption budget.
int hkdfguard_encrypt_wrapped(
    const char* HKDFGUARD_NONNULL service,
    const uint8_t* HKDFGUARD_NONNULL payload,
    int payload_len,
    int algorithm,
    const uint8_t* HKDFGUARD_NULLABLE aad,
    int aad_len,
    const uint8_t* HKDFGUARD_NULLABLE plaintext,
    int plaintext_len,
    char* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// hkdfguard_decrypt with the DEK in `payload`.
//
// service, payload, payload_len:  as for hkdfguard_encrypt_wrapped.
// algorithm, aad, aad_len, value, value_len, out, out_len:
//                 as for hkdfguard_decrypt.
//
// Checks, in this order: arguments; the algorithm; the service; the
// payload's length; the value (a malformed value opens no session);
// capacity; the session; suspension or hard expiry; the DEK's age
// (HKDFGUARD_ERR_PAYLOAD_EXPIRED); the tag
// (HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED, audited as event 2011). Never
// uses encryption budget.
int hkdfguard_decrypt_wrapped(
    const char* HKDFGUARD_NONNULL service,
    const uint8_t* HKDFGUARD_NONNULL payload,
    int payload_len,
    int algorithm,
    const uint8_t* HKDFGUARD_NULLABLE aad,
    int aad_len,
    const char* HKDFGUARD_NULLABLE value,
    int value_len,
    uint8_t* HKDFGUARD_NULLABLE out,
    int* HKDFGUARD_NONNULL out_len
);

// Ends the calling identity's session for (service, payload), if there is
// one: its keys are wiped now, after the encrypt and decrypt calls already
// using it return, instead of at its idle timeout. Never waits for a
// refresh, reads the policy or reaches the keychain. The key is not
// destroyed: a later call with the payload opens a new session.
//
// Returns HKDFGUARD_OK, also when there was no session (releasing twice,
// or a payload never used); HKDFGUARD_ERR_INVALID_ARGUMENT for a NULL
// payload or payload_len < 1; HKDFGUARD_ERR_INVALID_SERVICE_NAME;
// HKDFGUARD_ERR_PAYLOAD_MALFORMED for payload_len over
// HKDFGUARD_WRAPPED_MAX_LEN. Another identity's session for the same
// payload is never ended.
int hkdfguard_wrapped_key_release(
    const char* HKDFGUARD_NONNULL service,
    const uint8_t* HKDFGUARD_NONNULL payload,
    int payload_len
);

#ifdef __cplusplus
}
#endif

#endif
