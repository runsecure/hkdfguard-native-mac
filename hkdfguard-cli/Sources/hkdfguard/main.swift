// CLI tool with nine commands (`delivery-key` and `delivery-signer`, and
// `wrap`'s envelope sources, are in Delivery.swift):
//
//   provision  creates the persistent Secure Enclave KEK for a service if it
//              does not exist yet. The ONLY command that creates keys.
//              Prints the KEK's fingerprint, to be recorded by the operator.
//   wrap       wraps a Data Encryption Key (DEK) supplied by the calling
//              pipeline -- the 32-byte key that pipeline has already
//              encrypted its data with -- under an already-provisioned KEK,
//              and writes the wrapped payload to a file. Never creates a
//              KEK: if none exists for the service, it fails and points at
//              `provision`. It never generates a DEK either: the key is
//              always the pipeline's, read from stdin or a file.
//   protect    `wrap` for a secret (a password, 1 to 256 bytes) bound to a
//              secret name, through hkdfguard_wrap_secret: to a key file, or
//              with --stdout as base64. From a plaintext secret, or one a
//              pipeline sealed (docs/specs/secret-delivery-v1.md).
//   retire     deletes a service's KEK keychain item, after the operator
//              proves which KEK they mean by supplying its fingerprint. The
//              ONLY command that deletes keys, and deliberately implemented
//              here rather than in the library: the dylib's C ABI offers no
//              delete, so no consumer that loads it gets a one-call wipe.
//              Everything wrapped under a retired KEK stops unwrapping --
//              retire only after migrating to a new service. Not a
//              crypto-shred: a backup or APFS snapshot taken before the
//              retire still holds the KEK, and restoring it on this Mac
//              revives every payload under it.
//   status     reports the keychain mode, whether a service's KEK exists, and
//              its fingerprint. Read-only: never creates or deletes a key.
//   rewrap     re-wraps a key file in place: the same DEK, with the same
//              creation time, in a new payload with a new salt and nonce,
//              through hkdfguard_rewrap_dek's checks (spec section 17.6).
//              The DEK never leaves the library.
//   decrypt    decrypts one value written by hkdfguard_encrypt or by a .NET,
//              Go, Java, Node or Python port, with a key file's DEK, through
//              hkdfguard_decrypt (docs/specs/aead-sessions-v1.md section 15).
//              It never handles the DEK itself.
//   delivery-key     creates, rotates, retires and shows the key a pipeline
//              seals DEK envelopes to (docs/specs/dek-delivery-v1.md).
//   delivery-signer  prints an envelope signer's fingerprint.
//
// Calls into the HkdfGuard library through its stable C ABI (`provision`:
// `hkdfguard_kek_exists`, then `hkdfguard_create_kek`; `wrap`:
// `hkdfguard_wrap_dek`), the same interface
// any other-language caller uses -- this tool takes no shortcut through
// the library's internal Swift types (it doesn't even `import` the
// library's own Swift module; see Package.swift). Modeled on this project's
// Linux equivalent (hkdfguard-native-linux/src/bin/hkdfguard.rs): the same
// `provision`/`wrap` commands and flags, DEK from stdin or a file only,
// 0600 output (see writeWrappedKeyFile), and process hardening at startup.
// `retire`, `status`, and `wrap --fingerprint` are macOS additions.
//
// The KEK's `service` identity is exactly the caller-supplied
// `--service-name`; there is no further structure to it.
//
// Usage:
//   hkdfguard provision --service-name|-sn <name>
//
//   hkdfguard retire --service-name|-sn <name> \
//       ( --fingerprint|-fp <64 hex chars> | --corrupt )
//
//   hkdfguard status --service-name|-sn <name>
//
//   hkdfguard rewrap --key-file-path|-kf <path> --service-name|-sn <name> \
//       [--fingerprint|-fp <64 hex chars>]
//
//   hkdfguard decrypt --key-file-path|-kf <path> --service-name|-sn <name> \
//       --algorithm|-alg <aesgcm256|chachapoly> \
//       ( --value|-v <base64> | --value-stdin | --value-file <path> ) \
//       ( --secret-name|-sid <name> [--purpose configuration|cache] |
//         --purpose none | --aad-hex <hex> ) [--raw | --base64]
//
//   hkdfguard wrap \
//       --key-file-path|-kf <key-file-path> \
//       --service-name|-sn <name> \
//       ( --dek-stdin | --dek-file <path> ) \
//       [--group|-g <name>] [--fingerprint|-fp <64 hex chars>] [--force|-f]
//
//   hkdfguard protect --service-name|-sn <name> --secret-name|-sid <name> \
//       ( --secret-stdin | --secret-file <path> | --secret-envelope-stdin |
//         --secret-envelope-file <path> ) \
//       ( --key-file-path|-kf <path> [--group|-g <name>] [--force|-f] | --stdout ) \
//       [--fingerprint|-fp <64 hex chars>] [--base64]
//
// `provision` is idempotent: a second run against the same service verifies
// the existing KEK (hkdfguard_create_kek loads and rebuilds it), reports
// "already provisioned ...; verified", and exits 0.
//
// `wrap` always prints the fingerprint of the KEK the payload was actually
// wrapped under (bytes 0-31 of the payload the library returned), and with
// --fingerprint it refuses to write the file unless that value equals the
// one the operator recorded at provision time. `wrap` is the one operation
// that commits a secret to a KEK: a keychain item swapped for a different
// enclave key before the wrap would otherwise be noticed only later, at
// unwrap (fingerprintMismatch, -16), after the DEK had already been sealed
// to the wrong key. The check is made on the returned payload itself, not
// through a separate hkdfguard_kek_fingerprint call, so there is no window
// between "which KEK?" and "wrap under it".
//
// --fingerprint is the normal way to wrap: in legacy keychain mode any
// process running as the same user can create the service's KEK item
// before `provision` does, and `provision` would then report that planted
// key as "already provisioned". Without --fingerprint, `wrap --force` over
// an existing wrapped key is pinned to that file's KEK instead (refusing a
// different one), and a wrap with neither pin prints a warning.
//
// For `wrap`, exactly one DEK source is required:
//   --dek-stdin        base64 DEK read from standard input (e.g. piped from
//                      the pipeline or a secret store), never from an
//                      interactive terminal. At most 64 bytes; one
//                      trailing newline (or CRLF) and a leading UTF-8 BOM
//                      are ignored, nothing else, and UTF-16 is refused --
//                      the Linux tool's rules, for both sources.
//   --dek-file <path>  base64 DEK read from a file. It must be a regular
//                      file (not a symlink, FIFO, or device), owned by root
//                      or by this process's user, granting no access to
//                      group or others (e.g. mode 0400 or 0600), and not reached
//                      through a symlinked folder -- the Linux tool's rule
//                      (see openDekFile, openRealFolder).
//
// There is deliberately no way to pass the DEK itself as a command-line
// argument: an argv value is visible to every other process on the host
// (`ps`) for the life of the process and is recorded in the invoking
// shell's history file. Both stdin and a file avoid that entirely.
//
// The wrapped payload is written to <key-file-path> with POSIX permissions
// 0600 (owner read/write, no access for anyone else) -- set
// atomically at file-creation time -- or, with --group <name>, 0640 with
// that group: the owner plus one group, read-only, as the Linux tool's
// --group does (see resolveKeyFileGroup for the groups refused). With --force against a pre-existing
// file, the new key is written beside it and renamed over it in one atomic
// step, and only then are that file's old contents securely overwritten (8
// alternating all-zero/random passes) -- see writeWrappedKeyFile and
// secureOverwrite below for the exact sequence. --force replaces a wrapped
// key and nothing else (openReplaceableKeyFile), and
// only ever overwrites and removes a *regular file*: a symbolic link at
// <key-file-path> is refused rather than followed (so a planted link can't
// redirect the destructive overwrite onto some other file), as is a regular
// file with more than one hard link (the same redirection, through a link
// O_NOFOLLOW cannot see), a FIFO, a device, or a directory.
//
// Production mode (MachineScope.swift): a service the com.hkdfguard policy
// lists in MachineServices has a machine-scoped KEK -- a root-owned file
// in /Library/Application Support/HkdfGuard/keks, usable only by
// LaunchDaemons in its RunnerGroup. For those services `provision` and
// `retire` need root and the policy's SecurityAdminGroup, `wrap` root and
// its DeploymentAdminGroup, and provision's and wrap's Secure Enclave work
// runs in a one-off LaunchDaemon job (`__system-job`, internal).
//
// `wrap` creates nothing but the output file, and only after every argument
// has been validated. `provision` creates nothing until its service name
// has been validated. A malformed invocation of either never leaves a
// freshly provisioned KEK behind.

import Darwin
import Foundation
import Security // SecRandomCopyBytes, used by the secure-overwrite passes below
import CryptoKit // retire only: the enclave liveness probe, and re-checking the exact item it deletes

// MARK: - Binding directly to the library's C ABI (no bridging header, no
// module import -- see Package.swift's comment on how this executable
// links). `@_silgen_name` binds this declaration straight to the exported
// symbol of that exact name in whatever this executable links against, the
// same way a C `extern` declaration would -- Swift's version of "trust me,
// this symbol exists with this signature," used here so this tool is
// provably calling the real C ABI and nothing library-internal.
@_silgen_name("hkdfguard_wrap_dek")
func hkdfguard_wrap_dek(
    _ service: UnsafePointer<CChar>?,
    _ dek: UnsafePointer<UInt8>?,
    _ dekLen: Int32,
    _ out: UnsafeMutablePointer<UInt8>?,
    _ outLen: UnsafeMutablePointer<Int32>?
) -> Int32

// `decrypt`'s only library call: the plaintext of one encrypted value,
// through the key file's session (docs/specs/aead-sessions-v1.md section 4).
@_silgen_name("hkdfguard_wrap_secret")
func hkdfguard_wrap_secret(
    _ service: UnsafePointer<CChar>?,
    _ secretName: UnsafePointer<CChar>?,
    _ secret: UnsafePointer<UInt8>?,
    _ secretLen: Int32,
    _ out: UnsafeMutablePointer<UInt8>?,
    _ outLen: UnsafeMutablePointer<Int32>?
) -> Int32

@_silgen_name("hkdfguard_decrypt")
func hkdfguard_decrypt(
    _ service: UnsafePointer<CChar>?,
    _ keyFilePath: UnsafePointer<CChar>?,
    _ algorithm: Int32,
    _ aad: UnsafePointer<UInt8>?,
    _ aadLen: Int32,
    _ value: UnsafePointer<CChar>?,
    _ valueLen: Int32,
    _ out: UnsafeMutablePointer<UInt8>?,
    _ outLen: UnsafeMutablePointer<Int32>?
) -> Int32

// `rewrap`: the key file, read with every check the library makes of one.
@_silgen_name("hkdfguard_open_file")
func hkdfguard_open_file(
    _ path: UnsafePointer<CChar>?,
    _ out: UnsafeMutablePointer<UInt8>?,
    _ outLen: UnsafeMutablePointer<Int32>?
) -> Int32

// `rewrap`'s re-wrap: hkdfguard_rewrap_dek's checks, without event 1016,
// which this tool asks for once the key file holds the new payload. Swift-
// only entry points, exported under names no header declares, as the
// delivery ones are (Delivery.swift). `out` has room for
// wrappedPayloadLength bytes.
@_silgen_name("hkdfguard.rewrap.key_file")
func hkdfguardRewrapKeyFile(
    _ service: UnsafePointer<CChar>?,
    _ payload: UnsafePointer<UInt8>?,
    _ payloadLen: Int32,
    _ out: UnsafeMutablePointer<UInt8>?
) -> Int32

@_silgen_name("hkdfguard.rewrap.replaced")
func hkdfguardRewrapReplaced(
    _ service: UnsafePointer<CChar>?,
    _ old: UnsafePointer<UInt8>?,
    _ new: UnsafePointer<UInt8>?,
    _ keyFile: UnsafePointer<CChar>?
) -> Int32

// Event 2005 naming the key file, for a re-wrap whose file was not replaced.
@_silgen_name("hkdfguard.rewrap.not_replaced")
func hkdfguardRewrapNotReplaced(
    _ service: UnsafePointer<CChar>?,
    _ code: Int32,
    _ keyFile: UnsafePointer<CChar>?
) -> Int32

// The library's wrap calls never create a KEK. `provision` is the only
// command that calls hkdfguard_create_kek (see `provisionKEK` below);
// hkdfguard_kek_exists also answers `retire` and `status`.
@_silgen_name("hkdfguard_kek_exists")
func hkdfguard_kek_exists(_ service: UnsafePointer<CChar>?, _ outExists: UnsafeMutablePointer<Int32>?) -> Int32

@_silgen_name("hkdfguard_create_kek")
func hkdfguard_create_kek(_ service: UnsafePointer<CChar>?) -> Int32

// Read-only: the KEK's public-key fingerprint. Printed by `provision`,
// checked by `retire`.
@_silgen_name("hkdfguard_kek_fingerprint")
func hkdfguard_kek_fingerprint(
    _ service: UnsafePointer<CChar>?,
    _ out: UnsafeMutablePointer<UInt8>?,
    _ outLen: UnsafeMutablePointer<Int32>?
) -> Int32

// Read-only, macOS-only: the KEK's suite (1 P-256, 2 ML-KEM-1024). Printed
// by `provision` and `status`.
@_silgen_name("hkdfguard_kek_suite")
func hkdfguard_kek_suite(_ service: UnsafePointer<CChar>?, _ outSuite: UnsafeMutablePointer<Int32>?) -> Int32

// The suite's name as the policy's KekSuite spells it, or nil if the
// library couldn't say.
func kekSuiteName(service: String) -> String? {
    var suite: Int32 = 0
    guard service.withCString({ hkdfguard_kek_suite($0, &suite) }) == HKDFGuardStatus.success.rawValue else {
        return nil
    }
    switch suite {
    case 1: return "P-256"
    case 2: return "ML-KEM-1024"
    default: return nil
    }
}

// Opt-in process hardening: core dumps off, debugger attachment denied. The
// tool calls it before reading anything, as the Linux tool does.
//
// How strict it is about the executable's own code signature depends on
// the build. A distribution build -- build-dist.sh compiles with
// HKDFGUARD_STRICT_HARDENING, for the bare CLI always and for the app's
// CLI when exported for developer-id -- is signed with the Hardened Runtime
// and no get-task-allow, so it passes
// HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE: a shipped CLI whose
// signature somehow lost that protection refuses to handle a DEK. Every
// other build (`swift build`, the tests, a local Xcode build) is advisory:
// its development signature is only logged.
@_silgen_name("hkdfguard_harden_process")
func hkdfguard_harden_process() -> Int32

@_silgen_name("hkdfguard_harden_process_with_flags")
func hkdfguard_harden_process_with_flags(_ flags: UInt32) -> Int32

let hardenRequireProtectedSignature: UInt32 = 0x1 // HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE

// Which keychain this process's KEK items live in (0 legacy, 1
// data-protection) -- decided by the library from this executable's own
// code-signing entitlements. Printed by every command that reports a
// user-scoped KEK, because a service's provisioner and its consumers must
// agree on it.
@_silgen_name("hkdfguard_keychain_mode")
func hkdfguard_keychain_mode(_ outMode: UnsafeMutablePointer<Int32>?) -> Int32

func keychainModeName() -> String {
    var mode: Int32 = -1
    _ = hkdfguard_keychain_mode(&mode)
    switch mode {
    case 0: return "legacy"
    case 1: return "data-protection"
    default: return "unknown(\(mode))"
    }
}

// The library's status codes, as this tool sees them through the C ABI --
// not the library's own Swift enum, which this executable deliberately
// doesn't import (see the `@_silgen_name` declarations above). The numbers
// are the contract: the shared HkdfGuard status table, whose source of
// record is hkdfguard-native-linux's include/hkdfguard.h.
//
// HKDFGuardStatus names only the codes this tool acts on.
// `statusDescriptions` explains every code, for messages; each entry's
// trailing comment is its HKDFGUARD_* name, and the tests check every
// entry against hkdfguard.h, and that none is missing.
// Declared before the table: in main.swift a global is initialized where it
// is written, and the table's -9 entry names the program.
let programName = "hkdfguard"

enum HKDFGuardStatus: Int32 {
    case success = 0                // OK
    case fingerprintMismatch = -16  // ERR_KEK_FINGERPRINT_MISMATCH
    case fileIO = -34               // ERR_FILE_IO
    case outputBufferTooSmall = -2  // ERR_BUFFER_TOO_SMALL
    case internalError = -6         // ERR_INTERNAL_ERROR
    case kekNotFound = -17          // ERR_KEK_NOT_FOUND
    case kekCorrupted = -19         // ERR_KEK_INVALID
    case ciphertextMalformed = -116 // ERR_CIPHERTEXT_MALFORMED
}

let statusDescriptions: [Int32: String] = [
    0:    "success", // OK
    -1:   "invalid argument (bad service name or DEK length)", // ERR_INVALID_ARGUMENT
    -2:   "output buffer too small", // ERR_BUFFER_TOO_SMALL
    -3:   "the Secure Enclave is not available on this machine, or can't create the KEK suite the policy asks for (ML-KEM-1024 needs macOS 26 or later; KekSuite P-256 in the policy opts in to a classical KEK)", // ERR_PROVIDER_UNAVAILABLE
    -5:   "a cryptographic operation failed", // ERR_CRYPTO_ERROR
    -6:   "internal error: the library produced an unexpected output length, or this Mac's clock is not set (it reads earlier than 2026), so a new DEK can't be dated", // ERR_INTERNAL_ERROR
    -8:   "the service name is missing, empty, longer than 128 characters, or contains a character other than an ASCII letter, digit, or '.', starts with '.', or contains \"..\"", // ERR_INVALID_SERVICE_NAME
    -9:   "the hkdfguard policy (a managed com.hkdfguard profile, or /Library/Application Support/HkdfGuard/policy.plist) can't be used -- run `\(programName) status` to see why", // ERR_POLICY_INVALID
    -10:  "the wrapped payload is malformed", // ERR_PAYLOAD_MALFORMED
    -11:  "decryption failed", // ERR_PAYLOAD_AUTH_FAILED
    -12:  "the wrapped payload uses a ciphersuite this build does not support, or one the policy refuses (RequirePostQuantum, and a P-256 payload)", // ERR_PAYLOAD_UNSUPPORTED
    -16:  "the wrapped payload's embedded KEK fingerprint does not match the current key", // ERR_KEK_FINGERPRINT_MISMATCH
    -17:  "no key exists yet for this service -- call hkdfguard_create_kek first", // ERR_KEK_NOT_FOUND
    -18:  "the keychain denied access (locked, no UI session, access prompt declined, or missing entitlement) -- a key for this service may already exist; or the policy's RequirePostQuantum refuses this service's P-256 KEK (see `hkdfguard status`)", // ERR_KEK_ACCESS_DENIED
    -19:  "a keychain item exists for this service but could not be reconstructed into a usable key", // ERR_KEK_INVALID
    -20:  "the process could not be hardened (core dumps or debugger attachment could not be disabled, a debugger is already attached, or a distribution build's code signature lets other processes debug it)", // ERR_PROCESS_HARDENING_FAILED
    -32:  "the key file does not exist", // ERR_FILE_NOT_FOUND
    -33:  "this process may not read the key file", // ERR_FILE_ACCESS_DENIED
    -34:  "the key file is not a regular file, or reading it failed", // ERR_FILE_IO
    -35:  "the key file is shorter than a wrapped DEK", // ERR_FILE_TOO_SHORT
    -36:  "the key file is longer than a wrapped DEK", // ERR_FILE_TOO_LONG
    -37:  "the key file appears to hold an UNWRAPPED DEK -- treat it as exposed", // ERR_FILE_PLAINTEXT_KEY
    -38:  "the key file is not a well-formed wrapped DEK", // ERR_FILE_MALFORMED
    -39:  "the key file is a symbolic link, owned by another user, or writable by group or others", // ERR_FILE_UNTRUSTED
    -40:  "the key file is not under a folder key files may be in (the policy's KeyFileRoots; by default /Library/Application Support/HkdfGuard/keys, and ~/.hkdfguard in development mode)", // ERR_FILE_OUTSIDE_ROOTS
    -96:  "failed to set up access control for a new key", // ERR_MAC_ACCESS_CONTROL_CREATION_FAILED
    -97:  "the Secure Enclave refused to generate a new key", // ERR_MAC_KEY_GENERATION_FAILED
    -98:  "failed to persist the newly generated key to the keychain", // ERR_MAC_KEYCHAIN_WRITE_FAILED
    -99:  "the newly created key could not be verified after being stored", // ERR_MAC_KEK_VERIFICATION_FAILED
    -100: "reading the keychain failed", // ERR_MAC_KEYCHAIN_READ_FAILED
    -112: "the key file's session is suspended: its DEK could not be revealed again from the key file and KEK (see the audit log); retry later", // ERR_SESSION_SUSPENDED
    -113: "this process already holds the policy's maximum number of key files (SessionMaxSessions)", // ERR_SESSION_LIMIT_REACHED
    -114: "this key has reached its encryption limit in this process; rotate the DEK", // ERR_ENCRYPTION_LIMIT_REACHED
    -115: "the algorithm is not one this library supports", // ERR_ALGORITHM_UNSUPPORTED
    -116: "value is not a valid encrypted value", // ERR_CIPHERTEXT_MALFORMED
    -117: "the value failed authentication: wrong key file, service, secret name, purpose or algorithm, or the value was altered", // ERR_CIPHERTEXT_AUTH_FAILED
    -118: "the session's key memory could not be locked into RAM as the policy requires (see SessionRequireLockedMemory)", // ERR_MEMORY_PROTECTION_FAILED
    -119: "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new DEK; decryption still works", // ERR_KEY_ROTATION_REQUIRED
    -120: "the key is older than the policy's PayloadMaxAgeSeconds, or dated in the future while an age limit is set, and can't be used (see the audit log, event 2014)", // ERR_PAYLOAD_EXPIRED
    -128: "envelope delivery is not available here: it needs macOS 26 or later and a user-scoped service", // ERR_DELIVERY_UNSUPPORTED
    -129: "no delivery key exists for this service -- run `\(programName) delivery-key create` first", // ERR_DELIVERY_KEY_NOT_FOUND
    -130: "the input is not a well-formed DEK envelope or sealed secret", // ERR_ENVELOPE_MALFORMED
    -131: "the envelope was sealed for a different service", // ERR_ENVELOPE_WRONG_SERVICE
    -132: "the envelope was sealed to a delivery key that is not this service's current or previous one", // ERR_ENVELOPE_WRONG_DELIVERY_KEY
    -133: "the envelope's signer is not one the policy pins for this service (DeliveryPinnedSigners)", // ERR_ENVELOPE_SIGNER_UNTRUSTED
    -134: "the envelope's signature does not verify", // ERR_ENVELOPE_SIGNATURE_INVALID
    -135: "the envelope has expired, is dated in the future, or is older than the policy allows", // ERR_ENVELOPE_EXPIRED
    -136: "the envelope has been delivered before, or is older than one already delivered", // ERR_ENVELOPE_REPLAYED
    -137: "the envelope's contents failed authentication", // ERR_ENVELOPE_AUTH_FAILED
    -138: "the policy requires what this service is given to arrive sealed and signed (DeliveryRequireSigned for a DEK: use --dek-envelope-stdin or --dek-envelope-file; DeliveryRequireSignedSecrets for a secret: use --secret-envelope-stdin or --secret-envelope-file)", // ERR_SIGNED_DELIVERY_REQUIRED
    -139: "the sealed secret was sealed under a different secret name", // ERR_ENVELOPE_WRONG_SECRET
]

// Each code's HKDFGUARD_ERR_* name without the HKDFGUARD_ prefix, for
// `decrypt`'s messages (section 15.6 of the spec: a library failure names
// its code). The tests check every entry against hkdfguard.h, and that it
// names every code statusDescriptions explains.
let statusNames: [Int32: String] = [
    0:    "OK",
    -1:   "ERR_INVALID_ARGUMENT",
    -2:   "ERR_BUFFER_TOO_SMALL",
    -3:   "ERR_PROVIDER_UNAVAILABLE",
    -5:   "ERR_CRYPTO_ERROR",
    -6:   "ERR_INTERNAL_ERROR",
    -8:   "ERR_INVALID_SERVICE_NAME",
    -9:   "ERR_POLICY_INVALID",
    -10:  "ERR_PAYLOAD_MALFORMED",
    -11:  "ERR_PAYLOAD_AUTH_FAILED",
    -12:  "ERR_PAYLOAD_UNSUPPORTED",
    -16:  "ERR_KEK_FINGERPRINT_MISMATCH",
    -17:  "ERR_KEK_NOT_FOUND",
    -18:  "ERR_KEK_ACCESS_DENIED",
    -19:  "ERR_KEK_INVALID",
    -20:  "ERR_PROCESS_HARDENING_FAILED",
    -32:  "ERR_FILE_NOT_FOUND",
    -33:  "ERR_FILE_ACCESS_DENIED",
    -34:  "ERR_FILE_IO",
    -35:  "ERR_FILE_TOO_SHORT",
    -36:  "ERR_FILE_TOO_LONG",
    -37:  "ERR_FILE_PLAINTEXT_KEY",
    -38:  "ERR_FILE_MALFORMED",
    -39:  "ERR_FILE_UNTRUSTED",
    -40:  "ERR_FILE_OUTSIDE_ROOTS",
    -96:  "ERR_MAC_ACCESS_CONTROL_CREATION_FAILED",
    -97:  "ERR_MAC_KEY_GENERATION_FAILED",
    -98:  "ERR_MAC_KEYCHAIN_WRITE_FAILED",
    -99:  "ERR_MAC_KEK_VERIFICATION_FAILED",
    -100: "ERR_MAC_KEYCHAIN_READ_FAILED",
    -112: "ERR_SESSION_SUSPENDED",
    -113: "ERR_SESSION_LIMIT_REACHED",
    -114: "ERR_ENCRYPTION_LIMIT_REACHED",
    -115: "ERR_ALGORITHM_UNSUPPORTED",
    -116: "ERR_CIPHERTEXT_MALFORMED",
    -117: "ERR_CIPHERTEXT_AUTH_FAILED",
    -118: "ERR_MEMORY_PROTECTION_FAILED",
    -119: "ERR_KEY_ROTATION_REQUIRED",
    -120: "ERR_PAYLOAD_EXPIRED",
    -128: "ERR_DELIVERY_UNSUPPORTED",
    -129: "ERR_DELIVERY_KEY_NOT_FOUND",
    -130: "ERR_ENVELOPE_MALFORMED",
    -131: "ERR_ENVELOPE_WRONG_SERVICE",
    -132: "ERR_ENVELOPE_WRONG_DELIVERY_KEY",
    -133: "ERR_ENVELOPE_SIGNER_UNTRUSTED",
    -134: "ERR_ENVELOPE_SIGNATURE_INVALID",
    -135: "ERR_ENVELOPE_EXPIRED",
    -136: "ERR_ENVELOPE_REPLAYED",
    -137: "ERR_ENVELOPE_AUTH_FAILED",
    -138: "ERR_SIGNED_DELIVERY_REQUIRED",
    -139: "ERR_ENVELOPE_WRONG_SECRET",
]

func describeStatus(_ code: Int32) -> String {
    statusDescriptions[code] ?? "unknown status code \(code)"
}

// MARK: - Argument parsing

let dekLen = 32
// Generous starting capacity for the wrapped payload -- retried once at
// the library-reported size on outputBufferTooSmall, so this only needs to
// be a reasonable common case, not an absolute upper bound. Matches the
// Linux tool's own INITIAL_WRAPPED_CAPACITY.
let initialWrappedCapacity = 512

/// What is being wrapped: `wrap`'s DEK, or `protect`'s secret.
enum WrapItem {
    case dek
    /// Bound to `name`; `base64`: a plaintext source holds its base64.
    case secret(name: String, base64: Bool)

    var command: String { isSecret ? "protect" : "wrap" }
    /// What messages call it, before it is wrapped and after.
    var noun: String { isSecret ? "secret" : "DEK" }
    var wrappedNoun: String { isSecret ? "protected secret" : "wrapped key" }
    /// The start of its source flags' names.
    var flagPrefix: String { isSecret ? "--secret" : "--dek" }
    /// The library function that wraps it.
    var function: String { isSecret ? "hkdfguard_wrap_secret" : "hkdfguard_wrap_dek" }
    /// The one length its payloads have.
    var payloadLength: Int { isSecret ? wrappedSecretLength : wrappedPayloadLength }
    var plaintextFlags: String { "\(flagPrefix)-stdin | \(flagPrefix)-file <path>" }

    var isSecret: Bool {
        if case .secret = self { return true }
        return false
    }
    var secretName: String? {
        if case .secret(let name, _) = self { return name }
        return nil
    }
}

// Where the DEK or secret comes from. Exactly one must be given (see parseArgs).
/// Where `wrap` takes a plaintext DEK from, or `protect` a plaintext secret.
enum PlaintextDekSource {
    case stdin               // --dek-stdin, --secret-stdin
    case file(String)        // --dek-file <path>, --secret-file <path>

    func flag(_ item: WrapItem) -> String {
        switch self {
        case .stdin: return "\(item.flagPrefix)-stdin"
        case .file: return "\(item.flagPrefix)-file"
        }
    }
}

/// Where `wrap` takes a signed, encrypted envelope from, or `protect` a
/// sealed secret (see Delivery.swift).
enum EnvelopeSource {
    case stdin               // --dek-envelope-stdin, --secret-envelope-stdin
    case file(String)        // --dek-envelope-file <path>, --secret-envelope-file <path>

    func flag(_ item: WrapItem) -> String {
        switch self {
        case .stdin: return "\(item.flagPrefix)-envelope-stdin"
        case .file: return "\(item.flagPrefix)-envelope-file"
        }
    }
}

enum DekSource {
    case plaintext(PlaintextDekSource)
    case envelope(EnvelopeSource)

    /// A signed, encrypted envelope, not a plaintext DEK.
    var isEnvelope: Bool {
        if case .envelope = self { return true }
        return false
    }
}

struct ProvisionArgs {
    var serviceName: String
}

/// `wrap`'s arguments, and `protect`'s.
struct WrapArgs {
    var item = WrapItem.dek
    /// nil: `protect --stdout`, which prints the payload and writes no file.
    var keyFilePath: String?
    var serviceName: String
    var dekSource: DekSource
    var force: Bool
    /// `--fingerprint`: the KEK the operator expects to wrap under. When set,
    /// the payload's embedded fingerprint must equal it or nothing is written.
    var expectedFingerprint: [UInt8]?
    /// `--group`: who besides the owner may read the key file. nil: no one.
    var groupName: String?
}

// How the operator confirms which KEK item `retire` may delete.
enum RetireConfirmation {
    case fingerprint([UInt8]) // --fingerprint: a valid KEK, by its public-key fingerprint
    case corrupt              // --corrupt: an item the library reports as kekCorrupted
}

struct RewrapArgs {
    var keyFilePath: String
    var serviceName: String
    /// The KEK the key file must be under (spec §17.6 step 4); nil: any.
    var expectedFingerprint: [UInt8]? = nil
}

struct RetireArgs {
    var serviceName: String
    var confirmation: RetireConfirmation
}

enum Command {
    case provision(ProvisionArgs)
    case wrap(WrapArgs)
    case retire(RetireArgs)
    case status(serviceName: String)
    case rewrap(RewrapArgs)
    case decrypt(DecryptArgs)
    case deliveryKey(DeliveryKeyArgs)       // see Delivery.swift
    case deliverySigner(DeliverySignerArgs) // see Delivery.swift
    case systemJob(folder: String) // internal: see MachineScope.swift
    case help
}

let dekSourceFlags = "--dek-stdin | --dek-file <path>"
let envelopeSourceFlags = "--dek-envelope-stdin | --dek-envelope-file <path>"

// Writes `text` to standard error with write(2). FileHandle.standardError
// raises an Objective-C exception, which Swift can't catch, when descriptor
// 2 is closed; here a message that can't be delivered is dropped instead.
func writeStderr(_ text: String) {
    Array(text.utf8).withUnsafeBufferPointer { buffer in
        var offset = 0
        while offset < buffer.count {
            let n = write(STDERR_FILENO, buffer.baseAddress! + offset, buffer.count - offset)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return }
            offset += n
        }
    }
}

func printUsage() {
    writeStderr(
        """
        Usage:
          \(programName) provision --service-name|-sn <name>
          \(programName) wrap --key-file-path|-kf <path> --service-name|-sn <name> \\
                                    ( \(dekSourceFlags) |
                                      \(envelopeSourceFlags) ) [--group|-g <name>]
                                    [--fingerprint|-fp <hex>] [--force|-f]
          \(programName) protect --service-name|-sn <name> --secret-name|-sid <name> \\
                                    ( --secret-stdin | --secret-file <path> |
                                      --secret-envelope-stdin | --secret-envelope-file <path> ) \\
                                    ( --key-file-path|-kf <path> [--group|-g <name>] [--force|-f]
                                      | --stdout ) [--fingerprint|-fp <hex>] [--base64]
          \(programName) retire --service-name|-sn <name> ( --fingerprint|-fp <hex> | --corrupt )
          \(programName) status --service-name|-sn <name>
          \(programName) rewrap --key-file-path|-kf <path> --service-name|-sn <name> [--fingerprint|-fp <hex>]
          \(programName) delivery-key create --service-name|-sn <name> --public-key-out <path>
          \(programName) delivery-key rotate --service-name|-sn <name> --public-key-out <path>
          \(programName) delivery-key retire --service-name|-sn <name> --fingerprint|-fp <hex>
          \(programName) delivery-key show --service-name|-sn <name> \\
                                    ( --public-key-out <path> | --stdout ) [--previous]
          \(programName) delivery-signer fingerprint --public-key <path> [--service-name|-sn <name>]
          \(programName) decrypt --key-file-path|-kf <path> --service-name|-sn <name> \\
                                    --algorithm|-alg <aesgcm256|chachapoly> \\
                                    ( --value|-v <base64> | --value-stdin | --value-file <path> ) \\
                                    ( --secret-name|-sid <name> [--purpose configuration|cache]
                                      | --purpose none | --aad-hex <hex> ) [--raw | --base64]

        Commands:
          provision   create the Secure Enclave KEK for <name> if it does not exist yet.
                      The only command that creates keys; safe to run repeatedly.
                      Prints the KEK's fingerprint -- record it.
          wrap        wrap the pipeline's 32-byte DEK under the already-provisioned KEK
                      for <name> and write the wrapped payload to <path>. Never creates
                      a KEK -- fails if none exists for <name> (run provision first).
                      Prints the fingerprint of the KEK the payload was wrapped under.
          protect     wrap a secret (a password, 1 to 256 bytes) under the already-provisioned
                      KEK for <name>, bound to a secret name, and write the payload to
                      <path> or, with --stdout, print it as base64. It opens only with
                      hkdfguard_unwrap_secret, for the same service and secret name.
          retire      delete the KEK for <name>, only if its fingerprint matches <hex>
                      (64 hex characters, as printed by provision). The only command
                      that deletes keys. Everything wrapped under that KEK stops
                      unwrapping: migrate to a new service name first. A backup or
                      APFS snapshot taken before the retire still holds the KEK;
                      restoring it on this Mac revives every payload under it.
                      With --corrupt instead, deletes the item only if the library
                      reports it as corrupt (-19) and the Secure Enclave is proven
                      usable in this session, so a healthy KEK that merely could not
                      be loaded right now is never mistaken for a corrupt one. A
                      machine KEK file is deleted only if its own content is bad;
                      one the library refuses for its ownership or permissions is not.
          status     report the KEK's scope (and keychain mode), whether it exists,
                      and its fingerprint. Read-only: never creates or deletes anything.
          rewrap     re-wrap the key file at <path> in place under <name>'s KEK: the same
                      DEK, with the same creation time, in a new payload. Not DEK
                      rotation, and on macOS not KEK rotation either: a service has one
                      KEK, and the file must already be under it (with --fingerprint,
                      that KEK must be the one named). The file keeps its owner and
                      group, its mode limited to 0640, and is replaced atomically; the
                      caller must be root, or own it and be in its group. User-scoped
                      services only.
          delivery-key  manage the key a pipeline seals DEK envelopes to: an ML-KEM-1024
                      key in the Secure Enclave, for a user-scoped service on macOS 26
                      or later. create makes it if there is none and writes its public
                      half (1568 raw bytes) to <path>; rotate makes a new one and keeps
                      the old as the previous key, still accepted; retire deletes the
                      previous key, by its fingerprint; show writes the public half
                      again. Each prints the key's fingerprint -- pin it in the
                      pipeline. This Mac opens envelopes and does not make them: seal
                      with the Linux tools.
          delivery-signer fingerprint  print the fingerprint of an ML-DSA-87 signer's
                      public key (2592 raw bytes, or its DER SubjectPublicKeyInfo); with
                      --service-name, the entry for the policy's DeliveryPinnedSigners.
          decrypt    decrypt one value written by hkdfguard_encrypt or by a .NET, Go, Java,
                      Node or Python port, with the DEK wrapped in <path>, and print the
                      plaintext. Never handles the DEK itself: the library reveals it.

        Production mode: when a com.hkdfguard policy (an MDM profile, or
        /Library/Application Support/HkdfGuard/policy.plist) lists <name> in
        MachineServices, its KEK is machine-scoped. provision and retire then need
        sudo and SecurityAdminGroup, wrap needs sudo and DeploymentAdminGroup, and
        only LaunchDaemons running as members of the service's RunnerGroup can
        unwrap; protect needs what wrap needs. Unlisted services, and every service with no policy, are as above.

        wrap options (exactly one DEK source is required):
          --key-file-path|-kf <path>  where to write the wrapped payload
          --dek-stdin         read the base64 DEK from standard input
          --dek-file <path>   read the base64 DEK from a file (a regular file, not a
                      symlink, owned by you or root, no group or other access)
          --dek-envelope-stdin  read a signed, ML-KEM-encrypted DEK envelope (raw bytes)
                      from standard input, in place of a plaintext DEK: it must be
                      sealed to this service's delivery key, signed by a signer the
                      policy pins, unexpired and not delivered before
          --dek-envelope-file <path>  the same, from a file (a regular file, not a
                      symlink; it holds no secret, so its permissions are not checked)
          --group|-g <name>   also let this group read the file (mode 0640): a dedicated
                      group for the service that unwraps it, which you belong to;
                      broad groups (staff, everyone, admin, wheel, ...) are refused
          --fingerprint|-fp <hex>  refuse to write unless the KEK actually used has this
                      fingerprint (64 hex characters, as printed by provision).
                      Recommended on every wrap, and the only check on a first wrap
          --force|-f          replace an existing wrapped key at <path>, securely overwriting
                      the old one (any other file there is refused); without --fingerprint,
                      only if the KEK used is the one <path> was wrapped under

        protect options (exactly one secret source and one output are required;
        --group, --fingerprint and --force are as for wrap):
          --secret-name|-sid <name>  the name the secret is bound to: 1 to 64 lowercase
                      letters, digits, '.', '_' and '-', needed again to unwrap it
          --secret-stdin      read the secret from standard input; one trailing newline
                      is ignored
          --secret-file <path>  the same, from a file (as --dek-file)
          --base64            the secret given is base64: for a binary one, or one that
                      really ends in a newline
          --secret-envelope-stdin  read a sealed secret (raw bytes) from standard input,
                      in place of a plaintext one: it must be sealed to this service's
                      delivery key under this secret name, signed by a signer the policy
                      pins, unexpired and not delivered before
          --secret-envelope-file <path>  the same, from a file (as --dek-envelope-file)
          --key-file-path|-kf <path>  where to write the wrapped payload
          --stdout            print the wrapped payload as one line of base64 instead

        A DEK or secret is never accepted as a command-line argument (it would be
        visible to other processes via ps and recorded in shell history).

        decrypt options:
          --key-file-path|-kf <path>  the wrapped DEK (key file)
          --service-name|-sn <name>   the service the DEK was wrapped for
          --algorithm|-alg <name>     aesgcm256 or chachapoly
          --value|-v <base64>         the encrypted value, bare base64 (strip an enc::v<n>::
                      prefix first); or --value-stdin, or --value-file <path>, where one
                      trailing newline is ignored
          --secret-name|-sid <name>   the secret's name, bound as associated data the way
                      the ports bind it (ASCII a-z upper-cased)
          --purpose configuration|cache|none  which ports' binding (default configuration);
                      none binds no associated data and takes no --secret-name
          --aad-hex <hex>     the associated data itself, instead of --secret-name and --purpose
          --raw               write the exact plaintext bytes, nothing added
          --base64            write the plaintext as base64, then a newline
                      (default: the plaintext as text, then a newline; refused if it is not
                      UTF-8, or if stdout is a terminal and it holds control characters)

        decrypt examples:
          \(programName) decrypt -kf key.bin -sn svc -alg aesgcm256 -sid ConnectionStrings:Db -v "${VALUE#enc::v*::}"
          printf '%s' "$VALUE" | \(programName) decrypt -kf key.bin -sn svc -alg chachapoly --purpose none --value-stdin --raw | consumer

        Prefer piping --raw into the program that needs the secret: a shell variable,
        and above all an exported one, hands it to every child process.

        """
    )
}

// The value after a flag that takes one: present, non-empty, and not
// starting with "-". Without that last rule a forgotten value swallows the
// next flag: `wrap -kf --force ...` would write a key file named "--force"
// and silently drop --force. Flags themselves (-sn, -kf, -g, ...) are
// unaffected; only what is consumed as a value is checked. No legitimate
// value starts with "-": service names, groups and fingerprints can't, and
// a path can be written ./-name. `longName` is the flag's long form, for
// the messages.
func flagValue(_ arg: String, _ longName: String, _ iterator: inout IndexingIterator<[String]>) throws -> String {
    guard let value = iterator.next() else {
        throw CLIError("\(arg) requires a value")
    }
    guard !value.isEmpty else {
        throw CLIError("\(longName) must not be empty")
    }
    guard !value.hasPrefix("-") else {
        throw CLIError("\(arg) requires a value, but the next argument is \"\(value)\"; a value can't start with \"-\" (write a path like that as ./\(value))")
    }
    return value
}

// `--service-name|-sn <name>`, shared by every command's parser.
func parseServiceName(_ arg: String, _ iterator: inout IndexingIterator<[String]>) throws -> String {
    try flagValue(arg, "--service-name", &iterator)
}

// Stores a flag's value, refusing a second one rather than letting the last
// win: `-kf a.key ... -kf b.key` is ambiguous about which file the operator
// meant, and silently picking one is how the wrong key file gets written or
// the wrong service's KEK gets used. `flag` is the flag's long name. The
// Linux tool's set_once.
func setOnce<T>(_ slot: inout T?, _ flag: String, _ value: T) throws {
    guard slot == nil else {
        throw CLIError("give \(flag) at most once")
    }
    slot = value
}

// The same for a flag that takes no value.
func setOnce(_ flag: inout Bool, _ name: String) throws {
    guard !flag else {
        throw CLIError("give \(name) at most once")
    }
    flag = true
}

let subcommandList = "`provision`, `wrap`, `protect`, `rewrap`, `retire`, `status`, `delivery-key`, `delivery-signer` or `decrypt`"

func parseArgs(_ arguments: [String]) throws -> Command {
    var rest = Array(arguments.dropFirst()) // skip argv[0]
    guard !rest.isEmpty else {
        throw CLIError("missing subcommand: expected \(subcommandList)")
    }
    let command = rest.removeFirst()
    switch command {
    case "__system-job":
        // Internal: the LaunchDaemon side of a machine-scoped provision or
        // wrap. Never in the usage; refuses to run except as root.
        guard rest.count == 1 else {
            throw CLIError("__system-job is internal to \(programName)")
        }
        return .systemJob(folder: rest[0])
    case "--help", "-h", "help":
        return .help
    case "provision":
        return try parseProvision(rest)
    case "wrap":
        return try parseWrap(rest)
    case "protect":
        return try parseProtect(rest)
    case "retire":
        return try parseRetire(rest)
    case "status":
        return try parseStatus(rest)
    case "rewrap":
        return try parseRewrap(rest)
    case "delivery-key":
        return try parseDeliveryKey(rest)
    case "delivery-signer":
        return try parseDeliverySigner(rest)
    case "seal-dek", "seal-secret", "signer-key", "attach-signature":
        // The Linux tool's commands for making an envelope or sealed secret.
        throw CLIError("`\(command)` is not available on macOS: a Mac opens DEK envelopes and sealed secrets and does not make them; seal and sign them on Linux, with hkdfguard or hkdfguard-pipeline")
    case "decrypt":
        // argv[0] and the subcommand precede `rest`.
        return try parseDecrypt(rest, rawArgumentOffset: 2)
    default:
        throw CLIError("unknown subcommand \"\(command)\": expected \(subcommandList)")
    }
}

func parseStatus(_ arguments: [String]) throws -> Command {
    var serviceName: String?
    var iterator = arguments.makeIterator()
    while let arg = iterator.next() {
        switch arg {
        case "--help", "-h":
            return .help
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", parseServiceName(arg, &iterator))
        default:
            throw CLIError("unrecognized argument for `status`: \(arg)")
        }
    }
    guard let serviceName else { throw CLIError("status: missing required --service-name|-sn") }
    return .status(serviceName: serviceName)
}

func parseRewrap(_ arguments: [String]) throws -> Command {
    var keyFilePath: String?
    var serviceName: String?
    var fingerprint: [UInt8]?
    var iterator = arguments.makeIterator()
    while let arg = iterator.next() {
        switch arg {
        case "--help", "-h":
            return .help
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", parseServiceName(arg, &iterator))
        case "--key-file-path", "-kf":
            let value = try flagValue(arg, "--key-file-path", &iterator)
            try setOnce(&keyFilePath, "--key-file-path", value)
        case "--fingerprint", "-fp":
            let value = try flagValue(arg, "--fingerprint", &iterator)
            try setOnce(&fingerprint, "--fingerprint", parseFingerprintHex(value))
        case "--dek-stdin", "--dek-file", "--dek-envelope-stdin", "--dek-envelope-file", "--force", "-f", "--group", "-g":
            throw CLIError("\(arg) is not valid for `rewrap`: it re-wraps the key file's own DEK, in place, keeping its owner, group and mode")
        default:
            throw CLIError("unrecognized argument for `rewrap`: \(arg)")
        }
    }
    guard let keyFilePath else { throw CLIError("rewrap: missing required --key-file-path|-kf") }
    guard let serviceName else { throw CLIError("rewrap: missing required --service-name|-sn") }
    return .rewrap(RewrapArgs(keyFilePath: keyFilePath, serviceName: serviceName, expectedFingerprint: fingerprint))
}

func parseRetire(_ arguments: [String]) throws -> Command {
    var serviceName: String?
    var fingerprint: [UInt8]?
    var corrupt = false

    var iterator = arguments.makeIterator()
    while let arg = iterator.next() {
        switch arg {
        case "--help", "-h":
            return .help
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", parseServiceName(arg, &iterator))
        case "--fingerprint", "-fp":
            let value = try flagValue(arg, "--fingerprint", &iterator)
            try setOnce(&fingerprint, "--fingerprint", parseFingerprintHex(value))
        case "--corrupt":
            try setOnce(&corrupt, "--corrupt")
        default:
            throw CLIError("unrecognized argument for `retire`: \(arg)")
        }
    }

    guard let serviceName else { throw CLIError("retire: missing required --service-name|-sn") }
    switch (fingerprint, corrupt) {
    case (let fingerprint?, false):
        return .retire(RetireArgs(serviceName: serviceName, confirmation: .fingerprint(fingerprint)))
    case (nil, true):
        return .retire(RetireArgs(serviceName: serviceName, confirmation: .corrupt))
    case (_?, true):
        throw CLIError("retire: --fingerprint and --corrupt are mutually exclusive: a KEK with a readable fingerprint is not corrupt")
    case (nil, false):
        throw CLIError("retire: missing required --fingerprint|-fp (the 64-hex-character value printed by provision), or --corrupt for an item the library reports as corrupt")
    }
}

let fingerprintLength = 32

// Exactly 64 hex digits, either case. No separators or prefixes: the value
// is meant to be pasted from provision's output, and a strict format keeps
// a truncated paste from ever looking valid.
func parseFingerprintHex(_ text: String) throws -> [UInt8] {
    let digits = Array(text.utf8)
    guard digits.count == fingerprintLength * 2 else {
        throw CLIError("--fingerprint must be exactly \(fingerprintLength * 2) hex characters, got \(digits.count)")
    }
    func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: return c - 0x30
        case 0x41...0x46: return c - 0x41 + 10
        case 0x61...0x66: return c - 0x61 + 10
        default: return nil
        }
    }
    var bytes = [UInt8]()
    bytes.reserveCapacity(fingerprintLength)
    for i in stride(from: 0, to: digits.count, by: 2) {
        guard let hi = nibble(digits[i]), let lo = nibble(digits[i + 1]) else {
            throw CLIError("--fingerprint must contain only hex characters (0-9, a-f)")
        }
        bytes.append(hi << 4 | lo)
    }
    return bytes
}

func hexString(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

func parseProvision(_ arguments: [String]) throws -> Command {
    var serviceName: String?

    var iterator = arguments.makeIterator()
    while let arg = iterator.next() {
        switch arg {
        case "--help", "-h":
            return .help
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", parseServiceName(arg, &iterator))
        case "--key-file-path", "-kf", "--dek-stdin", "--dek-file", "--force", "-f", "--group", "-g":
            throw CLIError("\(arg) is not valid for `provision`; it belongs to `wrap`")
        default:
            throw CLIError("unrecognized argument for `provision`: \(arg)")
        }
    }

    guard let serviceName else { throw CLIError("provision: missing required --service-name|-sn") }
    return .provision(ProvisionArgs(serviceName: serviceName))
}

func parseWrap(_ arguments: [String]) throws -> Command {
    var keyFilePath: String?
    var serviceName: String?
    var dekSource: DekSource?
    var force = false
    var expectedFingerprint: [UInt8]?
    var groupName: String?

    // Rejects a second DEK source rather than letting the last one win:
    // silently ignoring one of two explicitly requested inputs is exactly
    // the kind of ambiguity that leads to wrapping the wrong key. The Linux
    // tool's message.
    func setSource(_ source: DekSource) throws {
        if let first = dekSource {
            // Two plaintext sources keep the Linux tool's message.
            throw CLIError(first.isEnvelope || source.isEnvelope
                ? "give exactly one of --dek-stdin, --dek-file, --dek-envelope-stdin or --dek-envelope-file"
                : "give exactly one of --dek-stdin or --dek-file")
        }
        dekSource = source
    }

    var iterator = arguments.makeIterator()
    while let arg = iterator.next() {
        switch arg {
        case "--help", "-h":
            return .help
        case "--force", "-f":
            try setOnce(&force, "--force")
        case "--fingerprint", "-fp":
            let value = try flagValue(arg, "--fingerprint", &iterator)
            try setOnce(&expectedFingerprint, "--fingerprint", parseFingerprintHex(value))
        case "--key-file-path", "-kf":
            let value = try flagValue(arg, "--key-file-path", &iterator)
            try setOnce(&keyFilePath, "--key-file-path", value)
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", parseServiceName(arg, &iterator))
        case "--group", "-g":
            let value = try flagValue(arg, "--group", &iterator)
            try setOnce(&groupName, "--group", value)
        case "--dek-stdin":
            try setSource(.plaintext(.stdin))
        case "--dek-file":
            let value = try flagValue(arg, "--dek-file", &iterator)
            try setSource(.plaintext(.file(value)))
        case "--dek-envelope-stdin":
            try setSource(.envelope(.stdin))
        case "--dek-envelope-file":
            let value = try flagValue(arg, "--dek-envelope-file", &iterator)
            try setSource(.envelope(.file(value)))
        case "--dek", "-d":
            // Rejected explicitly, with the reason, rather than falling
            // through to a generic "unrecognized argument" -- anyone
            // reaching for the Linux tool's flag should learn why it isn't
            // here and what to use instead.
            throw CLIError("\(arg) is not supported: a DEK on the command line is visible via ps and recorded in shell history; use \(dekSourceFlags)")
        default:
            if !arg.hasPrefix("-") {
                // A bare argument is most likely a key file path given
                // positionally; say how to pass it rather than leaving the
                // caller to guess what went wrong.
                throw CLIError("wrap: unexpected argument \"\(arg)\" -- the key file path is given with --key-file-path|-kf <path>")
            }
            throw CLIError("unrecognized argument for `wrap`: \(arg)")
        }
    }

    guard let keyFilePath else { throw CLIError("wrap: missing required --key-file-path|-kf") }
    guard let serviceName else { throw CLIError("wrap: missing required --service-name|-sn") }
    guard let dekSource else {
        throw CLIError("wrap: missing required --dek-stdin or --dek-file <path> (or, for a signed envelope, --dek-envelope-stdin or --dek-envelope-file <path>)")
    }

    return .wrap(
        WrapArgs(
            keyFilePath: keyFilePath,
            serviceName: serviceName,
            dekSource: dekSource,
            force: force,
            expectedFingerprint: expectedFingerprint,
            groupName: groupName
        )
    )
}

func parseProtect(_ arguments: [String]) throws -> Command {
    var keyFilePath: String?
    var toStdout = false
    var serviceName: String?
    var secretName: String?
    var source: DekSource?
    var base64 = false
    var force = false
    var expectedFingerprint: [UInt8]?
    var groupName: String?

    func setSource(_ new: DekSource) throws {
        if let first = source {
            throw CLIError(first.isEnvelope || new.isEnvelope
                ? "give exactly one of --secret-stdin, --secret-file, --secret-envelope-stdin or --secret-envelope-file"
                : "give exactly one of --secret-stdin or --secret-file")
        }
        source = new
    }

    var iterator = arguments.makeIterator()
    while let arg = iterator.next() {
        switch arg {
        case "--help", "-h":
            return .help
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", parseServiceName(arg, &iterator))
        case "--secret-name", "-sid":
            try setOnce(&secretName, "--secret-name", flagValue(arg, "--secret-name", &iterator))
        case "--key-file-path", "-kf":
            try setOnce(&keyFilePath, "--key-file-path", flagValue(arg, "--key-file-path", &iterator))
        case "--stdout":
            try setOnce(&toStdout, "--stdout")
        case "--secret-stdin":
            try setSource(.plaintext(.stdin))
        case "--secret-file":
            try setSource(.plaintext(.file(flagValue(arg, "--secret-file", &iterator))))
        case "--secret-envelope-stdin":
            try setSource(.envelope(.stdin))
        case "--secret-envelope-file":
            try setSource(.envelope(.file(flagValue(arg, "--secret-envelope-file", &iterator))))
        case "--base64":
            try setOnce(&base64, "--base64")
        case "--force", "-f":
            try setOnce(&force, "--force")
        case "--group", "-g":
            try setOnce(&groupName, "--group", flagValue(arg, "--group", &iterator))
        case "--fingerprint", "-fp":
            let value = try flagValue(arg, "--fingerprint", &iterator)
            try setOnce(&expectedFingerprint, "--fingerprint", parseFingerprintHex(value))
        case "--dek-stdin", "--dek-file":
            throw CLIError("\(arg) is not valid for `protect`; give the secret with --secret-stdin or --secret-file")
        default:
            throw CLIError("unrecognized argument for `protect`: \(arg)")
        }
    }

    guard let serviceName else { throw CLIError("protect: missing required --service-name|-sn") }
    guard let secretName else { throw CLIError("protect: missing required --secret-name|-sid") }
    guard let source else {
        throw CLIError("protect: missing required --secret-stdin or --secret-file <path> (or, for a secret delivered sealed, --secret-envelope-stdin or --secret-envelope-file <path>)")
    }
    guard !(base64 && source.isEnvelope) else {
        throw CLIError("protect: --base64 applies only to --secret-stdin and --secret-file: a sealed secret is raw bytes")
    }
    switch (keyFilePath, toStdout) {
    case (_?, true):
        throw CLIError("protect: give exactly one of --key-file-path or --stdout")
    case (nil, false):
        throw CLIError("protect: missing required --key-file-path|-kf <path> or --stdout")
    case (nil, true) where force || groupName != nil:
        throw CLIError("protect: --force and --group apply only to --key-file-path")
    default:
        break
    }
    return .wrap(
        WrapArgs(
            item: .secret(name: secretName, base64: base64),
            keyFilePath: keyFilePath,
            serviceName: serviceName,
            dekSource: source,
            force: force,
            expectedFingerprint: expectedFingerprint,
            groupName: groupName
        )
    )
}

// MARK: - decrypt's arguments (docs/specs/aead-sessions-v1.md section 15.1)

// Where the encrypted value comes from. Unlike a DEK, it may be an
// argument: it is ciphertext.
enum ValueSource {
    case argument(String) // --value
    case stdin            // --value-stdin
    case file(String)     // --value-file <path>
}

// The associated data: the ports' binding of a secret name (section 15.3),
// none, or given outright.
enum DecryptAad {
    case purpose(prefix: String, secretName: String)
    case empty
    case hex([UInt8])
}

enum DecryptOutput {
    case text
    case raw
    case base64
}

struct DecryptArgs {
    var keyFilePath: String
    var serviceName: String
    var algorithm: Int32
    var value: ValueSource
    var aad: DecryptAad
    var output: DecryptOutput
}

// Even-length hex, either case (or empty), or nil.
func parseHex(_ text: String) -> [UInt8]? {
    let digits = Array(text.utf8)
    guard digits.count % 2 == 0 else { return nil }
    func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: return c - 0x30
        case 0x41...0x46: return c - 0x41 + 10
        case 0x61...0x66: return c - 0x61 + 10
        default: return nil
        }
    }
    var bytes = [UInt8]()
    bytes.reserveCapacity(digits.count / 2)
    for i in stride(from: 0, to: digits.count, by: 2) {
        guard let hi = nibble(digits[i]), let lo = nibble(digits[i + 1]) else { return nil }
        bytes.append(hi << 4 | lo)
    }
    return bytes
}

// Whether argv[index] is valid UTF-8 as it arrived. CommandLine.arguments
// repairs invalid bytes to U+FFFD, which would bind an AAD the operator
// never typed, so a secret name is checked against the raw argument.
func rawArgumentIsValidUTF8(_ index: Int) -> Bool {
    guard index >= 0, index < Int(CommandLine.argc), let pointer = CommandLine.unsafeArgv[index] else {
        return true // not from this process's argv: nothing to check against
    }
    return isValidUTF8(UnsafeRawBufferPointer(start: pointer, count: strlen(pointer)))
}

// `arguments` are argv[rawArgumentOffset...].
func parseDecrypt(_ arguments: [String], rawArgumentOffset: Int) throws -> Command {
    var keyFilePath: String?
    var serviceName: String?
    var secretName: String?
    var algorithm: Int32?
    var value: ValueSource?
    var purpose: String?
    var aadHex: [UInt8]?
    var output: DecryptOutput?

    func setValue(_ source: ValueSource) throws {
        guard value == nil else {
            throw CLIError("give exactly one of --value, --value-stdin or --value-file")
        }
        value = source
    }
    func setOutput(_ mode: DecryptOutput) throws {
        guard output == nil else {
            throw CLIError("give at most one of --raw or --base64")
        }
        output = mode
    }

    var iterator = arguments.makeIterator()
    var consumed = 0 // how many of `arguments` the iterator has handed out
    func nextIndex() -> Int { rawArgumentOffset + consumed - 1 }
    while let arg = iterator.next() {
        consumed += 1
        // flagValue takes one more argument for every flag that has a value.
        func takeValue(_ longName: String) throws -> String {
            let v = try flagValue(arg, longName, &iterator)
            consumed += 1
            return v
        }
        switch arg {
        case "--help", "-h":
            return .help
        case "--key-file-path", "-kf":
            try setOnce(&keyFilePath, "--key-file-path", takeValue("--key-file-path"))
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", takeValue("--service-name"))
        case "--secret-name", "-sid":
            let name = try takeValue("--secret-name")
            guard rawArgumentIsValidUTF8(nextIndex()) else {
                throw CLIError("--secret-name must be valid UTF-8")
            }
            try setOnce(&secretName, "--secret-name", name)
        case "--algorithm", "-alg":
            let name = try takeValue("--algorithm")
            let code: Int32
            switch name {
            case "aesgcm256": code = 1  // HKDFGUARD_AEAD_AES_256_GCM
            case "chachapoly": code = 2 // HKDFGUARD_AEAD_CHACHA20_POLY1305
            default: throw CLIError("--algorithm must be aesgcm256 or chachapoly, not \"\(name)\"")
            }
            try setOnce(&algorithm, "--algorithm", code)
        case "--value", "-v":
            try setValue(.argument(takeValue("--value")))
        case "--value-stdin":
            try setValue(.stdin)
        case "--value-file":
            try setValue(.file(takeValue("--value-file")))
        case "--purpose":
            let name = try takeValue("--purpose")
            guard ["configuration", "cache", "none"].contains(name) else {
                throw CLIError("--purpose must be configuration, cache or none, not \"\(name)\"")
            }
            try setOnce(&purpose, "--purpose", name)
        case "--aad-hex":
            // May be empty (--aad-hex ""), unlike every other value.
            guard let hex = iterator.next() else {
                throw CLIError("--aad-hex requires a value (\"\" for none)")
            }
            consumed += 1
            guard !hex.hasPrefix("-") else {
                throw CLIError("--aad-hex requires a value, but the next argument is \"\(hex)\"")
            }
            guard let bytes = parseHex(hex) else {
                throw CLIError("--aad-hex must be an even number of hex digits")
            }
            try setOnce(&aadHex, "--aad-hex", bytes)
        case "--raw":
            try setOutput(.raw)
        case "--base64":
            try setOutput(.base64)
        case "--dek-stdin", "--dek-file", "--dek", "-d", "--force", "-f", "--group", "-g",
             "--fingerprint", "-fp", "--corrupt":
            throw CLIError("\(arg) is not valid for `decrypt`")
        default:
            throw CLIError("unrecognized argument for `decrypt`: \(arg)")
        }
    }

    guard let keyFilePath else { throw CLIError("decrypt: missing required --key-file-path|-kf") }
    guard let serviceName else { throw CLIError("decrypt: missing required --service-name|-sn") }
    guard let algorithm else { throw CLIError("decrypt: missing required --algorithm|-alg <aesgcm256|chachapoly>") }
    guard let value else { throw CLIError("decrypt: missing required --value, --value-stdin or --value-file <path>") }
    let aad: DecryptAad
    switch (aadHex, purpose, secretName) {
    case (_?, _?, _), (_?, _, _?):
        throw CLIError("decrypt: --aad-hex can't be combined with --secret-name or --purpose")
    case (let hex?, nil, nil):
        aad = .hex(hex)
    case (nil, "none", _?):
        throw CLIError("decrypt: --purpose none takes no --secret-name")
    case (nil, "none", nil):
        aad = .empty
    case (nil, _, nil):
        throw CLIError("decrypt: missing required --secret-name|-sid (or --purpose none, or --aad-hex)")
    case (nil, let purpose, let secretName?):
        aad = .purpose(
            prefix: purpose == "cache" ? "HkdfGuard.Cache:" : "HkdfGuard.EncryptedConfiguration:",
            secretName: secretName
        )
    }
    return .decrypt(DecryptArgs(
        keyFilePath: keyFilePath,
        serviceName: serviceName,
        algorithm: algorithm,
        value: value,
        aad: aad,
        output: output ?? .text
    ))
}

struct CLIError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

/// What writeWrappedKeyFile may replace.
enum KeyFileReplacement {
    /// Nothing: the name must be free.
    case nothing
    /// `wrap --force`: what was at the path when the command looked, before
    /// the secret was read -- the payload of the wrapped key there, or nil
    /// for nothing. Its KEK pinned the wrap, and decided whether root needed
    /// the deployment role; a file put there since has been through neither.
    case force(checked: [UInt8]?)
    /// `rewrap`: the payload that was re-wrapped. The new file also keeps
    /// that file's owner, group and mode.
    case rewrap([UInt8])
}

/// A failure of writeWrappedKeyFile *after* the new key file took the name:
/// the file holds the new payload, and something after that (durability,
/// the old contents' overwrite) failed. Callers treat the key as written --
/// commit the envelope, write event 1016 -- and still report the failure
/// (security review C2).
struct PublishedWithWarning: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

// Maximum length, in bytes, the library accepts for a service name (see
// `validServiceName` in HkdfGuardKeychain.swift). Checked here
// too so an over-length name fails fast with a clear message instead of
// making a wasted round trip through hkdfguard_create_kek/hkdfguard_wrap_dek
// just to get the same rejection back as an opaque status code.
let maxServiceNameLength = 128

// Enforces the exact same rule the library itself applies to `service` (see
// `validServiceName` in HkdfGuardKeychain.swift): 1-128 ASCII
// alphanumeric characters or '.', not starting with '.', and with no two
// consecutive dots -- the Linux tool's rule and messages.
func validateServiceCharset(_ service: String) throws {
    guard service.utf8.count <= maxServiceNameLength else {
        throw CLIError("service name \"\(service)\" must be at most \(maxServiceNameLength) characters, got \(service.utf8.count)")
    }
    // A `switch`, not a chain of `||`: older Swift 6.2 type checkers
    // (Xcode 26.3) give up on a long chain of literal comparisons.
    let isValid = service.utf8.allSatisfy { (byte: UInt8) -> Bool in
        switch byte {
        case 0x30...0x39, // '0'-'9'
             0x41...0x5A, // 'A'-'Z'
             0x61...0x7A, // 'a'-'z'
             0x2E:        // '.'
            return true
        default:
            return false
        }
    }
    guard isValid else {
        throw CLIError("service name \"\(service)\" must contain only alphanumeric characters or '.'")
    }
    if service.hasPrefix(".") {
        throw CLIError("service name \"\(service)\" must not start with '.'")
    }
    if service.contains("..") {
        throw CLIError("service name \"\(service)\" must not contain consecutive dots")
    }
}

// `--secret-name`: the library's rule, checked here too for a specific
// message. Not normalized: the name is bound into the key exactly as given,
// so `Vault.Password` is refused rather than quietly lowered.
func validateSecretName(_ name: String) throws {
    guard (1...64).contains(name.utf8.count) else {
        throw CLIError("--secret-name must be 1 to 64 bytes, got \(name.utf8.count)")
    }
    let allowed = name.utf8.allSatisfy {
        (0x61...0x7A).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2E || $0 == 0x5F || $0 == 0x2D
    }
    guard allowed else {
        throw CLIError("--secret-name \(String(reflecting: name)) may contain only lowercase ASCII letters, digits, '.', '_' and '-'")
    }
}

// MARK: - KEK provisioning (the `provision` command only)

// `provision`: the only place the setup calls are made. Always calls
// hkdfguard_create_kek, whether or not the KEK exists, as the Linux and
// Windows tools do: for an existing KEK that call loads the keychain item
// and rebuilds the Secure Enclave key from it, so an item that exists but
// can't be used (kekCorrupted, -19; an access denial, -18) fails here at
// deployment rather than at the first wrap. kek_exists is asked first,
// only to report the outcome precisely -- "provisioned" versus
// "already provisioned". Neither call changes an existing KEK. Returns
// whether the KEK was newly created.
func provisionKEK(service: String) throws -> Bool {
    var exists: Int32 = 0
    let existsStatus = service.withCString { hkdfguard_kek_exists($0, &exists) }
    guard existsStatus == HKDFGuardStatus.success.rawValue else {
        throw CLIError("hkdfguard_kek_exists failed: \(describeStatus(existsStatus))")
    }

    let createStatus = service.withCString { hkdfguard_create_kek($0) }
    guard createStatus == HKDFGuardStatus.success.rawValue else {
        throw CLIError("hkdfguard_create_kek failed for service \"\(service)\": \(describeStatus(createStatus))")
    }
    return exists == 0
}

// The fingerprint of the KEK `service` resolves to, or the library's status
// code when it can't be read (kekNotFound, keychainAccessDenied, ...).
func readKekFingerprint(service: String) -> (status: Int32, fingerprint: [UInt8]) {
    var out = [UInt8](repeating: 0, count: fingerprintLength)
    var outLen = Int32(fingerprintLength)
    let status = service.withCString { servicePtr in
        out.withUnsafeMutableBufferPointer { buf in
            hkdfguard_kek_fingerprint(servicePtr, buf.baseAddress, &outLen)
        }
    }
    return (status, Array(out.prefix(Int(max(outLen, 0)))))
}

// MARK: - KEK retirement (the `retire` command only)

// Must equal `hkdfguardKeychainAccount` in HkdfGuardNativeMacOS.swift.
// Duplicated rather than exported: the library's C ABI deliberately has no
// way to address its keychain items directly.
let kekKeychainAccount = "kek-v1"

// What a KEK item's own data reconstructs into, read in the library's item
// format (`decodeKeychainKEK` in HkdfGuardKeychain.swift): a bare P-256
// Secure Enclave blob, or, for suite 0x02 (ML-KEM-1024 with a P-256 key),
// "HKGQ" || format 0x03 || suite 0x02 || fingerprint (32) || blob length
// (big-endian u16) || ML-KEM blob || 1568-byte ciphertext || blob length ||
// P-256 blob. A suite 0x02 item whose keys are not the ones its
// fingerprint records is unreconstructable, as it is to the library.
enum StoredKEKCheck {
    case key(fingerprint: [UInt8])
    case unreconstructable
    // An ML-KEM KEK on a macOS without ML-KEM in its Secure Enclave: very
    // likely fine, so neither confirmable nor ever to be deleted as corrupt.
    case unsupportedHere
}

// What a Secure Enclave key blob reconstructs into, in this session -- a
// keychain item's blob, or a machine KEK file's. `hybrid` is a suite 0x02
// KEK's stored ciphertext and P-256 blob (nil: a P-256 KEK); its
// fingerprint covers the ciphertext and both public keys.
func enclaveBlobCheck(blob: Data, hybrid: (encapsulated: Data, classicalBlob: Data)?) -> StoredKEKCheck {
    guard let hybrid else {
        guard let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob) else {
            return .unreconstructable
        }
        return .key(fingerprint: Array(SHA256.hash(data: key.publicKey.x963Representation))) // the library's kekFingerprint: SHA-256 of 0x04 || x || y
    }
    guard #available(macOS 26.0, *) else {
        return .unsupportedHere
    }
    guard let key = try? SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: blob),
          let classical = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: hybrid.classicalBlob) else {
        return .unreconstructable
    }
    // The library's KEMKEK.fingerprint: SHA-256 of the ML-KEM public key ||
    // ciphertext || the P-256 public key (0x04 || x || y).
    var hash = SHA256()
    hash.update(data: key.publicKey.rawRepresentation)
    hash.update(data: hybrid.encapsulated)
    hash.update(data: classical.publicKey.x963Representation)
    return .key(fingerprint: Array(hash.finalize()))
}

func storedKEKCheck(_ data: Data) -> StoredKEKCheck {
    let magic = Data("HKGQ".utf8)
    guard data.starts(with: magic) else {
        return enclaveBlobCheck(blob: data, hybrid: nil)
    }
    let start = data.startIndex
    let header = 4 + 1 + 1 + fingerprintLength + 2
    guard data.count > header, data[start + 4] == 0x03, data[start + 5] == 0x02 else {
        return .unreconstructable
    }
    let recorded = Array(data[(start + 6)..<(start + 6 + fingerprintLength)])
    let length = Int(data[start + header - 2]) << 8 | Int(data[start + header - 1])
    let classicalStart = header + length + 1568 + 2
    guard length > 0, data.count > classicalStart else {
        return .unreconstructable
    }
    let classicalLength = Int(data[start + classicalStart - 2]) << 8 | Int(data[start + classicalStart - 1])
    guard classicalLength > 0, data.count == classicalStart + classicalLength else {
        return .unreconstructable
    }
    var blob = data.subdata(in: (start + header)..<(start + header + length))
    var classicalBlob = data.subdata(in: (start + classicalStart)..<data.endIndex)
    func zero(_ bytes: inout Data) {
        bytes.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress, raw.count > 0 else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
    }
    defer {
        zero(&blob)
        zero(&classicalBlob)
    }
    let check = enclaveBlobCheck(blob: blob, hybrid: (
        data.subdata(in: (start + header + length)..<(start + classicalStart - 2)), classicalBlob))
    if case .key(let fingerprint) = check, fingerprint != recorded {
        return .unreconstructable
    }
    return check
}

// The first non-empty `keychain-access-groups` entry this executable is
// signed with -- the same rule the library's detectKeychainMode applies.
func entitledAccessGroup() -> String? {
    guard let task = SecTaskCreateFromSelf(nil),
          let value = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil),
          let groups = value as? [String] else {
        return nil
    }
    return groups.first(where: { !$0.isEmpty })
}

// The query identifying `service`'s KEK item -- mirroring the library's
// keychainItemAttributes, including an explicit kSecUseDataProtectionKeychain
// in both modes (an omitted key can resolve to the data-protection keychain
// on current SDKs). The library's own mode decision and this executable's
// entitlements must agree; if they don't, something is wrong with the build
// and nothing is deleted.
func kekItemQuery(service: String) throws -> [String: Any] {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: kekKeychainAccount,
        kSecAttrSynchronizable as String: false,
    ]
    var libraryMode: Int32 = -1
    _ = hkdfguard_keychain_mode(&libraryMode)
    switch (libraryMode, entitledAccessGroup()) {
    case (0, nil):
        query[kSecUseDataProtectionKeychain as String] = false
    case (1, let group?):
        query[kSecUseDataProtectionKeychain as String] = true
        query[kSecAttrAccessGroup as String] = group
    default:
        throw CLIError("the library reports keychain mode \(libraryMode), which does not match this executable's keychain entitlements; refusing to delete anything")
    }
    return query
}

func describeOSStatus(_ status: OSStatus) -> String {
    if let message = SecCopyErrorMessageString(status, nil) as String? {
        return "\(message) (OSStatus \(status))"
    }
    return "OSStatus \(status)"
}

// Deletes `service`'s KEK item only if the KEK it currently holds has the
// fingerprint the operator supplied. A KEK that can't be read -- access
// denied, corrupt, read failure -- is never deleted: the fingerprint check
// is the confirmation, and without it there is nothing to confirm against.
func retireKEK(service: String, expectedFingerprint: [UInt8]) throws {
    let (status, current) = readKekFingerprint(service: service)
    switch status {
    case HKDFGuardStatus.success.rawValue:
        break
    case HKDFGuardStatus.kekNotFound.rawValue:
        throw CLIError("no KEK exists for service \"\(service)\" (keychain: \(keychainModeName())); nothing to retire")
    case HKDFGuardStatus.kekCorrupted.rawValue:
        throw CLIError("the KEK item for service \"\(service)\" cannot be reconstructed into a key, so it has no fingerprint to confirm; if it is genuinely corrupt, retire it with --corrupt")
    default:
        throw CLIError("cannot read the KEK fingerprint for service \"\(service)\": \(describeStatus(status)); refusing to retire a KEK that cannot be confirmed")
    }
    guard current == expectedFingerprint else {
        throw CLIError("fingerprint mismatch for service \"\(service)\": the current KEK is \(hexString(current)), not \(hexString(expectedFingerprint)); nothing was deleted")
    }

    // The library answered for "the KEK this service resolves to". Now pin
    // the exact keychain item that will be deleted, and confirm the
    // fingerprint again from *that item's own blob*, so the delete below can
    // only ever remove the key the operator just confirmed.
    var item = try locateSingleKEKItem(service: service)
    defer { item.scrub() }
    guard case .key(let itemFingerprint) = storedKEKCheck(item.blob) else {
        throw CLIError("the KEK item for service \"\(service)\" could not be reconstructed when re-read for deletion; nothing was deleted -- inspect it again before retiring")
    }
    guard itemFingerprint == expectedFingerprint else {
        throw CLIError("the KEK item for service \"\(service)\" changed between checks (now \(hexString(itemFingerprint))); nothing was deleted")
    }

    try deleteKEKItemAndConfirm(service: service, item: item)
}

// The library's kek_exists status for `service` (exists flag discarded when
// the status isn't success).
func kekExistsStatus(service: String) -> (status: Int32, exists: Bool) {
    var exists: Int32 = 0
    let status = service.withCString { hkdfguard_kek_exists($0, &exists) }
    return (status, exists != 0)
}

// Proves the Secure Enclave and this user's keybag are usable in this
// session, by creating a throwaway key under the library's own access
// policy, reconstructing it from its data representation exactly as the
// library reconstructs a stored KEK, and using it once. Nothing is stored.
// Without this, a healthy KEK that merely failed to load right now (locked
// session, SSH with no GUI login, enclave unavailable) would be
// indistinguishable from a corrupt item and could be deleted. `accessible`
// is the KEK's own policy: the user-scoped KEKs' by default, the machine
// KEKs' (after first unlock) when the system job asks.
func secureEnclaveIsUsableNow(accessible: CFString = kSecAttrAccessibleWhenUnlockedThisDeviceOnly) -> Bool {
    guard SecureEnclave.isAvailable,
          let access = SecAccessControlCreateWithFlags(
              nil, accessible, [.privateKeyUsage], nil
          ),
          let probe = try? SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access),
          let reloaded = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: probe.dataRepresentation)
    else {
        return false
    }
    let peer = P256.KeyAgreement.PrivateKey().publicKey
    return (try? reloaded.sharedSecretFromKeyAgreement(with: peer)) != nil
}

// Deletes `service`'s KEK item only if the library reports it as corrupt
// (kekCorrupted, -19) -- present but not reconstructable -- and only after
// proving the enclave works in this session, so the -19 reflects the item
// itself. A valid KEK, a missing one, or one the keychain won't let this
// process read is never deleted here.
func retireCorruptKEK(service: String) throws {
    let (status, exists) = kekExistsStatus(service: service)
    switch status {
    case HKDFGuardStatus.kekCorrupted.rawValue:
        break
    case HKDFGuardStatus.success.rawValue where exists:
        throw CLIError("the KEK for service \"\(service)\" is valid, not corrupt; nothing was deleted -- retire a valid KEK with --fingerprint")
    case HKDFGuardStatus.success.rawValue:
        throw CLIError("no KEK exists for service \"\(service)\" (keychain: \(keychainModeName())); nothing to retire")
    default:
        throw CLIError("cannot inspect the KEK item for service \"\(service)\": \(describeStatus(status)); refusing to retire an item that cannot be confirmed corrupt")
    }

    guard secureEnclaveIsUsableNow() else {
        throw CLIError("the Secure Enclave is not usable in this session (locked, no GUI login, or unavailable), so a healthy KEK can look corrupt here; nothing was deleted -- rerun from an unlocked, logged-in session")
    }
    // Re-checked after the probe: the item must still be reported corrupt.
    guard kekExistsStatus(service: service).status == HKDFGuardStatus.kekCorrupted.rawValue else {
        throw CLIError("the KEK item for service \"\(service)\" is no longer reported as corrupt; nothing was deleted -- inspect it again before retiring")
    }

    // Pin the exact item, and confirm that *its* blob is the unreconstructable
    // one, so a valid item that appeared alongside or in place of the corrupt
    // one is never what gets deleted.
    var item = try locateSingleKEKItem(service: service)
    defer { item.scrub() }
    guard case .unreconstructable = storedKEKCheck(item.blob) else {
        throw CLIError("the KEK item for service \"\(service)\" reconstructs into a valid key when re-read for deletion; nothing was deleted -- retire a valid KEK with --fingerprint")
    }

    try deleteKEKItemAndConfirm(service: service, item: item)
}

// The one keychain item `retire` will act on: a persistent reference, which
// names that specific item row and no other, plus its stored blob as read
// through that reference.
struct KEKItem {
    let persistentRef: Data
    var blob: Data

    // The blob is the SEP-wrapped key credential; don't leave this process's
    // copy of it lying around once retire is done with it.
    mutating func scrub() {
        blob.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress, raw.count > 0 else { return }
            _ = memset_s(base, raw.count, 0, raw.count) // never elided as a dead store, unlike a plain fill
        }
    }
}

// Moves a keychain result's bytes out of the object the keychain returned
// and into memory of our own. Casting to `Data` instead only wraps that
// object: scrub() would then wipe a private copy (copy-on-write) and the
// keychain's object would keep the blob. The object is zeroed in place here,
// and the copy is zeroed when its last reference goes. The library does the
// same (`takeKeychainSecret` there).
func takeKeychainSecret(_ value: Any?) -> Data? {
    guard let keychainData = value as? NSData else { return nil }
    let count = keychainData.length
    guard count > 0 else { return Data() }
    let copy = UnsafeMutableRawPointer.allocate(byteCount: count, alignment: MemoryLayout<UInt>.alignment)
    copy.copyMemory(from: keychainData.bytes, byteCount: count)
    _ = memset_s(UnsafeMutableRawPointer(mutating: keychainData.bytes), count, 0, count)
    return Data(bytesNoCopy: copy, count: count, deallocator: .custom { pointer, length in
        _ = memset_s(pointer, length, 0, length)
        pointer.deallocate()
    })
}

// Finds `service`'s KEK item in this process's keychain mode and refuses
// unless there is exactly one. A query-based SecItemDelete removes *every*
// match: in legacy mode the search list spans more than one keychain (login
// and System, plus any the user added), so a same-named item elsewhere would
// be deleted alongside the one whose fingerprint was confirmed. Pinning a
// single persistent reference closes that, and also closes the window
// between the fingerprint check and the delete: an item swapped in after
// this point has a different reference, so the delete cannot reach it.
func locateSingleKEKItem(service: String) throws -> KEKItem {
    let base = try kekItemQuery(service: service)

    var listQuery = base
    listQuery[kSecMatchLimit as String] = kSecMatchLimitAll
    listQuery[kSecReturnPersistentRef as String] = true
    var listResult: CFTypeRef?
    let listStatus = SecItemCopyMatching(listQuery as CFDictionary, &listResult)
    switch listStatus {
    case errSecSuccess:
        break
    case errSecItemNotFound:
        throw CLIError("no KEK item exists for service \"\(service)\" (keychain: \(keychainModeName())); nothing was deleted")
    default:
        throw CLIError("listing the KEK items for service \"\(service)\" failed: \(describeOSStatus(listStatus)); nothing was deleted")
    }
    let refs: [Data]
    if let many = listResult as? [Data] {
        refs = many
    } else if let one = listResult as? Data {
        refs = [one]
    } else {
        throw CLIError("the keychain returned an unexpected result listing the KEK items for service \"\(service)\"; nothing was deleted")
    }
    guard refs.count == 1 else {
        throw CLIError("found \(refs.count) keychain items for service \"\(service)\" (keychain: \(keychainModeName())); refusing to choose which one to delete -- nothing was deleted. Inspect them with `security find-generic-password -s \(service) -a \(kekKeychainAccount)` (legacy mode) and remove the stray ones by hand")
    }
    let ref = refs[0]

    // Fetched by the reference alone: the data-protection keychain rejects a
    // persistent-reference lookup that also carries matching attributes
    // (errSecParam). The attributes it returns are checked instead, so the
    // reference is proven to name `service`'s KEK item and nothing else.
    var fetchQuery = persistentRefQuery(ref, base: base)
    fetchQuery[kSecReturnData as String] = true
    fetchQuery[kSecReturnAttributes as String] = true
    var fetchResult: CFTypeRef?
    let fetchStatus = SecItemCopyMatching(fetchQuery as CFDictionary, &fetchResult)
    guard fetchStatus == errSecSuccess,
          let attributes = fetchResult as? [String: Any],
          let blob = takeKeychainSecret(attributes[kSecValueData as String]) else {
        throw CLIError("re-reading the KEK item for service \"\(service)\" failed: \(describeOSStatus(fetchStatus)); nothing was deleted")
    }
    for key in [kSecAttrService, kSecAttrAccount, kSecAttrAccessGroup] as [CFString] {
        guard let expected = base[key as String] as? String else { continue }
        guard (attributes[key as String] as? String) == expected else {
            throw CLIError("the keychain item found for service \"\(service)\" does not carry the expected \(key) (\"\(expected)\"); nothing was deleted")
        }
    }
    return KEKItem(persistentRef: ref, blob: blob)
}

// A query naming exactly one item by its persistent reference, in the same
// keychain `base` selects -- and nothing else, since the data-protection
// keychain refuses to combine a persistent reference with other matching
// attributes. Callers establish what the reference names before relying on it.
func persistentRefQuery(_ ref: Data, base: [String: Any]) -> [String: Any] {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecValuePersistentRef as String: ref,
    ]
    query[kSecUseDataProtectionKeychain as String] = base[kSecUseDataProtectionKeychain as String]
    return query
}

// Deletes exactly `item`, by the persistent reference locateSingleKEKItem
// proved names `service`'s KEK item, then confirms through the library --
// the same lookup every consumer uses -- that no KEK remains for `service`.
func deleteKEKItemAndConfirm(service: String, item: KEKItem) throws {
    let query = persistentRefQuery(item.persistentRef, base: try kekItemQuery(service: service))
    let deleteStatus = SecItemDelete(query as CFDictionary)
    guard deleteStatus == errSecSuccess else {
        if deleteStatus == errSecItemNotFound {
            throw CLIError("the KEK item for service \"\(service)\" was replaced or removed after it was confirmed; nothing was deleted -- inspect it again before retiring")
        }
        throw CLIError("deleting the KEK for service \"\(service)\" failed: \(describeOSStatus(deleteStatus))")
    }

    let (existsStatus, exists) = kekExistsStatus(service: service)
    guard existsStatus == HKDFGuardStatus.success.rawValue, !exists else {
        throw CLIError("the KEK for service \"\(service)\" was deleted but the library still reports one (status: \(describeStatus(existsStatus))); investigate before relying on it being gone")
    }
}

// MARK: - Wrap

// Calls `attempt` with an output buffer of initialWrappedCapacity and, if
// the library answers outputBufferTooSmall (having written the size it
// actually needs into the length out-parameter), retries exactly once at
// that size -- same pattern as the Linux tool's `wrap_dek`.
func callWithWrappedBuffer(
    _ functionName: String,
    service: String,
    _ attempt: (UnsafeMutablePointer<UInt8>?, UnsafeMutablePointer<Int32>?) -> Int32
) throws -> [UInt8] {
    var wrapped = [UInt8](repeating: 0, count: initialWrappedCapacity)
    var wrappedLen = Int32(wrapped.count)

    var rc = wrapped.withUnsafeMutableBufferPointer { buf in
        attempt(buf.baseAddress, &wrappedLen)
    }
    if rc == HKDFGuardStatus.outputBufferTooSmall.rawValue {
        wrapped = [UInt8](repeating: 0, count: Int(wrappedLen))
        rc = wrapped.withUnsafeMutableBufferPointer { buf in
            attempt(buf.baseAddress, &wrappedLen)
        }
    }

    guard rc == HKDFGuardStatus.success.rawValue else {
        if rc == HKDFGuardStatus.kekNotFound.rawValue {
            // `wrap` never provisions; point at the command that does.
            throw CLIError("no KEK exists for service \"\(service)\"; run `\(programName) provision --service-name \(service)` first")
        }
        throw CLIError("\(functionName) failed: \(describeStatus(rc))")
    }

    return Array(wrapped.prefix(Int(wrappedLen)))
}

// Wraps a caller-supplied DEK. Takes `dek` as a raw buffer pointer rather
// than `[UInt8]` so the caller's tightly scoped, zero-on-exit buffer (see
// withSuppliedDek) is the only copy of the plaintext DEK that ever exists --
// converting to `[UInt8]` first would leave a second, unzeroed copy sitting
// in memory for the rest of the process's life.
func wrapDek(service: String, dek: UnsafeRawBufferPointer) throws -> [UInt8] {
    try callWithWrappedBuffer("hkdfguard_wrap_dek", service: service) { outPtr, outLen in
        service.withCString { servicePtr in
            hkdfguard_wrap_dek(
                servicePtr,
                dek.bindMemory(to: UInt8.self).baseAddress,
                Int32(dek.count),
                outPtr,
                outLen
            )
        }
    }
}

// Wraps the secret in `block` (see withSuppliedSecret), bound to `name`.
func wrapSecret(service: String, name: String, block: UnsafeRawBufferPointer) throws -> [UInt8] {
    try callWithWrappedBuffer("hkdfguard_wrap_secret", service: service) { outPtr, outLen in
        callWrapSecret(service: service, name: name, block: block, outPtr, outLen)
    }
}

// hkdfguard_wrap_secret for the secret in `block`. The library checks the
// length, so a block that isn't one is INVALID_ARGUMENT.
func callWrapSecret(service: String, name: String, block: UnsafeRawBufferPointer,
                    _ outPtr: UnsafeMutablePointer<UInt8>?, _ outLen: UnsafeMutablePointer<Int32>?) -> Int32 {
    let length = Int(block[0]) | Int(block[1]) << 8
    let secret = UnsafeRawBufferPointer(rebasing: block[2..<block.count])
    return service.withCString { servicePtr in
        name.withCString { namePtr in
            hkdfguard_wrap_secret(
                servicePtr, namePtr, secret.bindMemory(to: UInt8.self).baseAddress,
                Int32(min(length, secret.count + 1)), outPtr, outLen)
        }
    }
}

// MARK: - Reading the pipeline's DEK

// Upper bound on the DEK input, in bytes -- the Linux tool's
// MAX_DEK_INPUT_LEN. Base64 of a 32-byte DEK is 44 characters; this leaves
// room for a trailing newline (or CRLF) and little more, so a wrong file or
// an unbounded pipe fails fast instead of being buffered.
let maxDekInputLength = 64

// Mode bits that must be clear on a --dek-file: no access at all for group
// or others.
let forbidGroupOtherAccess: mode_t = 0o077

// The folder `path` is named in must be a real folder at the place spelled:
// no symbolic link anywhere in it, as the Linux tool requires (and as the
// Windows tool refuses junctions). O_NOFOLLOW and O_EXCL only guard the
// last component, so without this a symlinked folder above the path is
// followed silently -- and whoever can plant one where the operator writes
// could redirect an (often root) `wrap --force` into overwriting and
// deleting a file in another folder, or make `--dek-file` read a DEK they
// put somewhere else.
//
// One difference from Linux, for macOS's own layout: /tmp, /var and /etc
// are symbolic links into /private. A link is accepted when only root can
// have made it or can change it -- owned by root, in a root-owned folder no
// one else can write -- and is followed to its real folder. Any other link
// is refused.
//
// Returns the checked folder *open* (CheckedFolder), and callers do every
// filesystem call that follows through its descriptor -- openat, fstatat,
// unlinkat, fsync -- never by path, so nothing swapped after the check
// (a folder replaced by a link, say) can redirect them. `.` and `..` in the
// spelled path are removed as text first. `what` names the path in messages.
struct CheckedFolder {
    /// The folder the file is named in, reached by a chain of no-follow
    /// openat() calls from "/": every later operation on the file goes
    /// through this descriptor (openat, fstatat, unlinkat, fsync), so a
    /// folder swapped for a symbolic link after the check cannot redirect
    /// any of them -- the descriptor still names the folder that was checked.
    let fd: Int32
    /// That folder's path as walked, for messages.
    let path: String
    /// The file's name within it.
    let leaf: String

    var filePath: String { path == "/" ? "/" + leaf : path + "/" + leaf }
    func close() { _ = Darwin.close(fd) }
}

/// The components of `path`, split at every "/" *byte*, empty ones dropped.
/// Not at "/" Characters: Swift fuses a "/" and a combining mark after it
/// (U+0301, say) into one Character, so a Character split keeps
/// "writable/\u{301}trusted" as one component -- which `openat` then walks
/// as two folders, the first never checked. A "/" byte never occurs inside
/// a multi-byte UTF-8 sequence, so every component is still valid UTF-8.
/// The library's own folder walk works on bytes for the same reason
/// (`readWrappedFile`).
func pathComponents(_ path: String) -> [String] {
    path.utf8.split(separator: UInt8(ascii: "/")).map { String(decoding: $0, as: UTF8.self) }
}

func openRealFolder(_ path: String, what: String) throws -> CheckedFolder {
    var components: [String] = []
    // A relative path is resolved against the current folder, taken from
    // getcwd() directly: FileManager's currentDirectoryPath returns "" when
    // the folder no longer exists, which would make "out.key" into "/out.key".
    let absolute: String
    if path.hasPrefix("/") {
        absolute = path
    } else {
        guard let cwd = getcwd(nil, 0) else {
            throw CLIError("\(what) \(path) is relative, but the current folder can't be determined: \(String(cString: strerror(errno))) -- give an absolute path")
        }
        defer { free(cwd) }
        absolute = String(cString: cwd) + "/" + path
    }
    for part in pathComponents(absolute) {
        switch part {
        case ".": continue
        case "..": if !components.isEmpty { components.removeLast() }
        default: components.append(part)
        }
    }
    guard let leaf = components.popLast() else {
        throw CLIError("\(what) \(path) has no file name")
    }

    // Walked one folder at a time, each opened *from the previous one's
    // descriptor* with O_NOFOLLOW: what is checked is exactly what is held,
    // with no path re-resolved later. An accepted link's target is pushed
    // back onto the queue and walked the same way (never handed to
    // realpath(), which would follow a further link inside it, a user's
    // included), so every link on the way must itself be root-only. A `..`
    // inside a link target is opened as ".." from the folder reached so
    // far, which contains no links.
    var dirFd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard dirFd >= 0 else {
        throw CLIError("failed to open / to resolve \(what) \(path): \(String(cString: strerror(errno)))")
    }
    var current = "/"
    func join(_ folder: String, _ name: String) -> String { folder == "/" ? "/" + name : folder + "/" + name }
    func parentOf(_ folder: String) -> String {
        let parts = pathComponents(folder)
        return parts.count <= 1 ? "/" : "/" + parts.dropLast().joined(separator: "/")
    }
    func move(to newFd: Int32, _ newPath: String) {
        _ = Darwin.close(dirFd)
        dirFd = newFd
        current = newPath
    }

    var remaining = components[...]
    var linksFollowed = 0
    do {
        while let name = remaining.popFirst() {
            switch name {
            case ".":
                continue
            case "..":
                let up = openat(dirFd, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                guard up >= 0 else {
                    throw CLIError("failed to resolve the folder of \(what) \(path): \(String(cString: strerror(errno)))")
                }
                move(to: up, parentOf(current))
                continue
            default:
                break
            }
            let candidate = join(current, name)
            var st = stat()
            guard fstatat(dirFd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else {
                throw CLIError("failed to resolve the folder of \(what) \(path): \(candidate): \(String(cString: strerror(errno)))")
            }
            switch st.st_mode & S_IFMT {
            case S_IFDIR:
                let next = openat(dirFd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard next >= 0 else {
                    let err = errno
                    if err == ELOOP {
                        throw CLIError("\(what) \(path): the folder \(candidate) became a symbolic link while it was being checked; refusing to use it")
                    }
                    throw CLIError("failed to open the folder \(candidate) of \(what) \(path): \(String(cString: strerror(err)))")
                }
                move(to: next, candidate)
            case S_IFLNK:
                var parent = stat()
                let rootOnly = st.st_uid == 0 && fstat(dirFd, &parent) == 0 && parent.st_uid == 0
                    && parent.st_mode & (S_IWGRP | S_IWOTH) == 0
                    && !onUntrustedVolume(dirFd) // there, "root's" proves nothing
                    // Nor an ACL on the link's folder letting anyone else
                    // add or remove entries, the link included: judged as
                    // rootControls judges folders, any allow entry refused.
                    && !aclAllowsAnything(dirFd)
                guard rootOnly else {
                    throw CLIError("\(what) \(path): the folder \(candidate) is a symbolic link; the path must be a real path with no links in it (macOS's own root-owned links, such as /tmp and /var, are accepted)")
                }
                linksFollowed += 1
                guard linksFollowed <= 32 else { // the kernel's own ELOOP limit
                    throw CLIError("\(what) \(path): too many symbolic links in its folders")
                }
                var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) + 1)
                let length = readlinkat(dirFd, name, &buffer, Int(MAXPATHLEN))
                guard length > 0 else {
                    throw CLIError("\(what) \(path): could not read the link \(candidate): \(String(cString: strerror(errno)))")
                }
                let target = String(decoding: buffer[0..<length].map { UInt8(bitPattern: $0) }, as: UTF8.self)
                if target.hasPrefix("/") {
                    let root = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                    guard root >= 0 else {
                        throw CLIError("failed to open / to resolve \(what) \(path): \(String(cString: strerror(errno)))")
                    }
                    move(to: root, "/")
                }
                remaining = (pathComponents(target) + remaining)[...]
            default:
                throw CLIError("\(what) \(path): \(candidate) is not a folder")
            }
        }
    } catch {
        _ = Darwin.close(dirFd)
        throw error
    }
    return CheckedFolder(fd: dirFd, path: current, leaf: leaf)
}



// Opens a --dek-file or --secret-file (`flag`) with the same hardening as the Linux tool's
// read_dek_file: O_NOFOLLOW so a symlink fails the open outright, O_NONBLOCK
// so a FIFO fails the regular-file check below instead of blocking the open,
// and ownership/permission checks made against the *opened descriptor*
// rather than the path, so nothing can be swapped between the check and the
// read. The file must be a regular file owned by root or this process's
// effective user, granting no access to group or others (e.g. 0400/0600).
func openDekFile(_ spelledPath: String, flag: String) throws -> Int32 {
    // No symbolic link in the folders above it either (see openRealFolder);
    // O_NOFOLLOW below covers the file itself, opened within the checked
    // folder so nothing can be swapped in between.
    let folder = try openRealFolder(spelledPath, what: flag)
    defer { folder.close() }
    let path = spelledPath
    let fd = openat(folder.fd, folder.leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY)
    guard fd >= 0 else {
        let err = errno
        if err == ELOOP {
            throw CLIError("\(flag) \(path) is a symlink; refusing to follow it")
        }
        throw CLIError("\(flag): failed to read \(path): \(String(cString: strerror(err)))")
    }
    var ok = false
    defer { if !ok { close(fd) } }

    var st = stat()
    guard fstat(fd, &st) == 0 else {
        throw CLIError("\(flag): failed to stat \(path): \(String(cString: strerror(errno)))")
    }
    guard st.st_mode & S_IFMT == S_IFREG else {
        // A FIFO would block the read indefinitely; a directory or device
        // makes no sense as a key source.
        throw CLIError("\(flag) \(path) is not a regular file")
    }
    // On a volume mounted with ownership ignored (disk images, removable
    // media), or by another user, the owner and mode checks below would
    // prove nothing (security review C3).
    guard !onUntrustedVolume(fd) else {
        throw CLIError("\(flag) \(path) is on a volume that ignores ownership, or that another user mounted (a disk image or removable media, say), where its owner and mode prove nothing; copy it to a local folder first")
    }
    let euid = geteuid()
    guard st.st_uid == 0 || st.st_uid == euid else {
        throw CLIError("\(flag) \(path) is owned by uid \(st.st_uid), which is neither root nor this process's user")
    }
    let offending = st.st_mode & forbidGroupOtherAccess
    guard offending == 0 else {
        throw CLIError("\(flag) \(path) permissions are too broad (mode \(String(st.st_mode & 0o7777, radix: 8)); bits \(String(offending, radix: 8)) must be clear)")
    }
    // Mode bits aren't the whole story on macOS: an access control list can
    // grant read to anyone regardless of a 0600 mode. Refuse any ACL at all.
    switch aclPresence(fd) {
    case .none:
        break
    case .present:
        throw CLIError("\(flag) \(path) has an access control list, which can grant access beyond its mode bits; remove it (chmod -N \(path)) or use a file without one")
    case .unreadable(let err):
        throw CLIError("\(flag) \(path): could not tell whether it has an access control list, which can grant access beyond its mode bits (\(String(cString: strerror(err)))); refusing to use it")
    }
    ok = true
    return fd
}

// Deliberately fixed: it names no character, offset or bit pattern, so a
// mistyped DEK never puts part of itself into a log.
let invalidBase64DekMessage = "the DEK input is not valid base64 (standard alphabet, padded, at most one trailing newline)"
// A DEK typed or pasted at a terminal is echoed and stays in the scrollback.
let terminalDekMessage = "refusing to read the DEK from an interactive terminal, where it would be echoed and kept in the scrollback; pipe it in instead, e.g. printf '%s' \"$DEK_B64\" | hkdfguard wrap ... --dek-stdin"
// The fix is on the sending side, so say what it is.
/// Whether two bytes are a UTF-16 byte-order mark, either byte order.
func isUTF16ByteOrderMark(_ first: UInt8, _ second: UInt8) -> Bool {
    switch (first, second) {
    case (0xFF, 0xFE), (0xFE, 0xFF):
        return true
    default:
        return false
    }
}

let utf16DekMessage = "the DEK input is UTF-16 encoded; send it as ASCII or UTF-8 base64 text (in PowerShell, set [Console]::OutputEncoding or $OutputEncoding to UTF-8)"

// Branch-free helpers for decodeBase64ConstantTime. Every one returns 0 or 1
// (or a masked value) using wrapping arithmetic on UInt32, with no
// data-dependent branch or table lookup.
@inline(__always) func ctEq(_ a: UInt32, _ b: UInt32) -> UInt32 { ((a ^ b) &- 1) >> 31 }
@inline(__always) func ctInRange(_ c: UInt32, _ lo: UInt32, _ hi: UInt32) -> UInt32 {
    (((lo &- 1) &- c) & (c &- (hi &+ 1))) >> 31 & 1
}
@inline(__always) func ctMask(_ bit: UInt32) -> UInt32 { 0 &- bit }

// Decodes strict, padded, standard base64 (RFC 4648 section 4: the `+/`
// alphabet, a length that is a multiple of 4, `=` only as the last one or
// two characters, and zero in the bits the padding leaves unused) into
// `out`, and returns how many bytes it decodes to -- or nil if `text` is
// not that.
//
// Constant time with respect to the text. The only
// branches are on its length, which is public; every character is
// classified and accumulated with mask arithmetic, so how long this takes
// says nothing about which character, if any, was wrong. Bytes are written
// to `out` at fixed positions only, up to its size; the caller checks the
// returned length.
func decodeBase64ConstantTime(_ text: UnsafeRawBufferPointer, into out: UnsafeMutableRawBufferPointer) -> Int? {
    let n = text.count
    guard n > 0, n % 4 == 0 else { return nil }

    let pad1 = ctEq(UInt32(text[n - 1]), 0x3D)        // '=' last
    let pad2 = ctEq(UInt32(text[n - 2]), 0x3D) & pad1 // and '=' before it
    var valid: UInt32 = 1
    var lastValue2: UInt32 = 0 // the value at n-2: the last data character when one '='
    var lastValue3: UInt32 = 0 // the value at n-3: the last data character when two
    var o = 0
    var quad: UInt32 = 0
    for i in 0..<n {
        let c = UInt32(text[i])
        let isPad = (ctEq(UInt32(i), UInt32(n - 1)) & pad1) | (ctEq(UInt32(i), UInt32(n - 2)) & pad2)
        let upper = ctInRange(c, 0x41, 0x5A)
        let lower = ctInRange(c, 0x61, 0x7A)
        let digit = ctInRange(c, 0x30, 0x39)
        let plus = ctEq(c, 0x2B)
        let slash = ctEq(c, 0x2F)
        let value = ((c &- 0x41) & ctMask(upper)) | ((c &- (0x61 - 26)) & ctMask(lower))
            | ((c &+ (52 - 0x30)) & ctMask(digit)) | (62 & ctMask(plus)) | (63 & ctMask(slash))
        valid &= upper | lower | digit | plus | slash | isPad
        let v = value & ~ctMask(isPad) & 0x3F // a pad contributes zero bits
        lastValue2 = (lastValue2 & ~ctMask(ctEq(UInt32(i), UInt32(n - 2)))) | (v & ctMask(ctEq(UInt32(i), UInt32(n - 2))))
        lastValue3 = (lastValue3 & ~ctMask(ctEq(UInt32(i), UInt32(n - 3)))) | (v & ctMask(ctEq(UInt32(i), UInt32(n - 3))))
        quad = (quad << 6) | v
        if i % 4 == 3 { // public: the position, not the data
            for k in 0..<3 where o < out.count {
                out[o] = UInt8(truncatingIfNeeded: quad >> (16 - 8 * UInt32(k)))
                o += 1
            }
            quad = 0
        }
    }
    // '=' anywhere but the end is not a pad, so it already failed above.
    // The unused bits: 2 under one '=' (n-2's low 2), 4 under two (n-3's low 4).
    let oneBad = (pad1 & (pad2 ^ 1)) & (ctEq(lastValue2 & 0x3, 0) ^ 1)
    let twoBad = pad2 & (ctEq(lastValue3 & 0xF, 0) ^ 1)
    valid &= (oneBad | twoBad) ^ 1
    let length = n / 4 * 3 - Int(pad1 + pad2)
    return valid == 1 ? length : nil
}

// Reads the base64 DEK for `source`, decodes it, and hands the decoded bytes
// to `body` -- the only window in which the plaintext DEK exists here.
//
// Every copy of the DEK this function makes -- the base64 text it reads and
// the bytes that decodes to -- lives in ONE allocation, as in the Linux
// tool's DekScratch:
//
// - Allocated up front at a fixed size and never grown. A growable buffer
//   (Data from readDataToEndOfFile, Data(contentsOf:)) reallocates as it
//   fills and leaves abandoned, unzeroed copies of the input in freed memory.
// - Locked into RAM with mlock(2), so it is never written to swap. If the
//   lock is refused, a warning is printed and the DEK is still handled
//   (macOS encrypts swap regardless), as on Linux.
// - Never turned into a String or Data: Swift Strings and Foundation's
//   base64 decoder make copies this function couldn't zero. Trimming is an
//   index range over the raw bytes, and decoding writes straight into the
//   locked allocation.
// - Zeroed (memset_s) on every path before it is unlocked and freed.
func withSuppliedDek<T>(_ source: PlaintextDekSource, _ body: (UnsafeRawBufferPointer) throws -> T) throws -> T {
    let inputCapacity = maxDekInputLength + 1
    let pageSize = Int(getpagesize())
    let byteCount = (inputCapacity + dekLen + pageSize - 1) / pageSize * pageSize
    let scratch = UnsafeMutableRawBufferPointer.allocate(byteCount: byteCount, alignment: pageSize)
    scratch.initializeMemory(as: UInt8.self, repeating: 0)
    let locked = mlock(scratch.baseAddress!, byteCount) == 0
    if !locked {
        writeStderr("warning: could not lock the DEK's buffer into memory (mlock: \(String(cString: strerror(errno)))); it could be written to swap\n")
    }
    defer {
        _ = memset_s(scratch.baseAddress!, byteCount, 0, byteCount)
        if locked { munlock(scratch.baseAddress!, byteCount) }
        scratch.deallocate()
    }
    let input = UnsafeMutableRawBufferPointer(rebasing: scratch[0..<inputCapacity])
    let decoded = UnsafeMutableRawBufferPointer(rebasing: scratch[inputCapacity..<(inputCapacity + dekLen)])

    let flag = source.flag(.dek)
    let fd: Int32
    let what: String
    switch source {
    case .stdin:
        // A DEK typed or pasted at a terminal is echoed and stays in the
        // scrollback: refuse a terminal outright rather than read it, as the
        // Linux and Windows tools do.
        guard isatty(STDIN_FILENO) != 1 else {
            throw CLIError(terminalDekMessage)
        }
        fd = STDIN_FILENO
        what = "standard input"
    case .file(let path):
        fd = try openDekFile(path, flag: flag)
        what = path
    }
    defer {
        if case .file = source { close(fd) }
    }

    // Reads until EOF, or until one byte past the limit -- enough to know
    // the input is too large without reading the rest of it.
    var total = 0
    while total < input.count {
        let n = read(fd, input.baseAddress! + total, input.count - total)
        if n < 0 {
            if errno == EINTR { continue }
            throw CLIError("\(flag): failed to read \(what): \(String(cString: strerror(errno)))")
        }
        if n == 0 { break }
        total += n
    }
    guard total <= maxDekInputLength else {
        // UTF-16 doubles the text, so it is over the limit long before the
        // decoder could say why: name it here instead.
        if total >= 2 && isUTF16ByteOrderMark(input[0], input[1]) {
            throw CLIError(utf16DekMessage)
        }
        throw CLIError("\(flag): \(what) is longer than \(maxDekInputLength) bytes; expected base64 of a \(dekLen)-byte DEK")
    }

    // Exactly one trailing newline (optionally CRLF) is tolerated, so a file
    // written by `printf '%s\n'` or an editor still works -- nothing else,
    // : leading or other trailing whitespace is part of
    // the input and fails to decode.
    // A leading UTF-8 byte-order mark, which some Windows tools (PowerShell,
    // .NET) prepend, is skipped; a UTF-16 one is refused as such, since the
    // fix is on the sending side.
    let bytes = UnsafeRawBufferPointer(rebasing: input[0..<total])
    var start = 0
    if total >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        start = 3
    }
    if total - start >= 2 && isUTF16ByteOrderMark(bytes[start], bytes[start + 1]) {
        throw CLIError(utf16DekMessage)
    }
    var end = total
    if end > start && bytes[end - 1] == 0x0A {
        end -= 1
        if end > start && bytes[end - 1] == 0x0D { end -= 1 }
    }
    guard start < end else {
        if case .stdin = source {
            throw CLIError("\(flag): no data on standard input")
        }
        throw CLIError("\(flag): \(what) is empty")
    }

    let text = UnsafeRawBufferPointer(rebasing: bytes[start..<end])
    guard let decodedLength = decodeBase64ConstantTime(text, into: decoded) else {
        throw CLIError("\(flag): \(invalidBase64DekMessage)")
    }
    guard decodedLength == dekLen else {
        throw CLIError("\(flag): the DEK must decode to exactly \(dekLen) bytes, got \(decodedLength)")
    }
    // The base64 text has served its only purpose: zero it now, before the
    // wrap, rather than when this function returns.
    // Only the decoded DEK stays, for `body`.
    if let inputBase = input.baseAddress {
        _ = memset_s(inputBase, input.count, 0, input.count)
    }
    return try body(UnsafeRawBufferPointer(decoded))
}

// MARK: - Reading a secret

let secretMaxLength = 256
// A secret as it is handed on, to the library or the system job: its length
// (u16, little-endian), the secret, and zeros to the longest one's size.
let secretBlockLength = 2 + secretMaxLength
// A UTF-8 byte-order mark, base64 of the longest secret (344 characters; the
// raw secret is shorter), and a CRLF.
let maxSecretInputLength = 3 + (secretMaxLength + 2) / 3 * 4 + 2

let terminalSecretMessage = "refusing to read the secret from an interactive terminal, where it would be echoed and kept in the scrollback; pipe it in instead, e.g. printf '%s' \"$SECRET\" | hkdfguard protect ... --secret-stdin"

// `protect`'s input as the secret it stands for, for `body` alone, in the
// block described above. Held as withSuppliedDek holds a DEK: in one locked
// buffer, never a String or Data, zeroed on every path.
//
// The same framing rules: a leading UTF-8 byte-order mark is skipped, a
// UTF-16 one refused, and exactly one trailing newline (optionally CRLF)
// ignored. Then, raw (the default), the remaining bytes are the secret,
// exactly: one that really ends in a newline, starts with a byte-order mark,
// or is binary must be given with `base64`, as strict, padded, standard
// base64, decoded in constant time with one fixed message for any malformed
// input. No error message ever includes any of the input.
func withSuppliedSecret<T>(_ source: PlaintextDekSource, _ item: WrapItem, base64: Bool, _ body: (UnsafeRawBufferPointer) throws -> T) throws -> T {
    let inputCapacity = maxSecretInputLength + 1
    let scratch = LockedScratch(byteCount: inputCapacity + secretBlockLength, what: "the secret's buffer")
    let input = UnsafeMutableRawBufferPointer(rebasing: scratch.bytes[0..<inputCapacity])
    let block = UnsafeMutableRawBufferPointer(rebasing: scratch.bytes[inputCapacity..<(inputCapacity + secretBlockLength)])
    let room = UnsafeMutableRawBufferPointer(rebasing: block[2...])

    let flag = source.flag(item)
    let fd: Int32
    let what: String
    switch source {
    case .stdin:
        guard isatty(STDIN_FILENO) != 1 else {
            throw CLIError(terminalSecretMessage)
        }
        fd = STDIN_FILENO
        what = "standard input"
    case .file(let path):
        fd = try openDekFile(path, flag: flag)
        what = path
    }
    defer {
        if case .file = source { close(fd) }
    }

    // Until EOF, or one byte past the limit: enough to know it is too large.
    var total = 0
    while total < input.count {
        let n = read(fd, input.baseAddress! + total, input.count - total)
        if n < 0 {
            if errno == EINTR { continue }
            throw CLIError("\(flag): failed to read \(what): \(String(cString: strerror(errno)))")
        }
        if n == 0 { break }
        total += n
    }
    guard total <= maxSecretInputLength else {
        throw CLIError("\(flag): \(what) is longer than \(maxSecretInputLength) bytes; expected a secret of at most \(secretMaxLength) bytes (or its base64, with --base64)")
    }

    var start = 0
    var end = total
    if total >= 3 && input[0] == 0xEF && input[1] == 0xBB && input[2] == 0xBF {
        start = 3
    }
    if total - start >= 2 && isUTF16ByteOrderMark(input[start], input[start + 1]) {
        throw CLIError("\(flag): the secret input is UTF-16 encoded; send it as UTF-8 (or as base64, with --base64)")
    }
    if end > start && input[end - 1] == 0x0A {
        end -= 1
        if end > start && input[end - 1] == 0x0D { end -= 1 }
    }
    guard start < end else {
        throw CLIError("\(flag): the secret input is empty")
    }

    let text = UnsafeRawBufferPointer(rebasing: input[start..<end])
    let length: Int
    if base64 {
        guard let decoded = decodeBase64ConstantTime(text, into: room) else {
            throw CLIError("\(flag): the secret input is not valid base64 (standard alphabet, padded, at most one trailing newline)")
        }
        length = decoded
    } else {
        length = text.count
        if length <= room.count {
            room.copyMemory(from: text)
        }
    }
    guard (1...secretMaxLength).contains(length) else {
        throw CLIError("\(flag): the secret must be 1 to \(secretMaxLength) bytes, got \(length)")
    }
    // The text has served its only purpose: only the block stays, for `body`.
    if let inputBase = input.baseAddress {
        _ = memset_s(inputBase, input.count, 0, input.count)
    }
    block[0] = UInt8(truncatingIfNeeded: length)
    block[1] = UInt8(truncatingIfNeeded: length >> 8)
    return try body(UnsafeRawBufferPointer(block))
}

// MARK: - Writing the wrapped key file

// The permissions every wrapped-key file is written with: owner
// read/write, no access for anyone else (POSIX 0600). The user who wraps
// must be the user whose keychain holds the KEK, so the same user unwraps.
let keyFilePermissions: mode_t = 0o600
// With --group: rw-r-----, the owner plus that one group, read-only -- the
// Linux tool's 0640 and the Windows tool's owner-plus-group DACL.
let keyFileGroupPermissions: mode_t = 0o640

// Groups --group refuses: each covers essentially every account on a Mac
// (staff, everyone, localaccounts), its administrators (admin, wheel), or
// nobody in particular (nobody, nogroup). Granting one read access is no
// narrower than world-readable for this purpose. Matched by resolved gid,
// so a numeric gid can't dodge the list; gid 0 is refused whatever its
// name. The Linux and Windows tools refuse their own equivalents.
let overBroadGroups = ["wheel", "admin", "staff", "everyone", "localaccounts", "netaccounts", "nobody", "nogroup"]

// Looks a group up by name, or by gid when `spec` is all digits. nil when
// no such group exists; throws when the lookup itself failed.
func lookupGroup(_ spec: String) throws -> (gid: gid_t, name: String)? {
    let byGid = !spec.isEmpty && spec.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    var gid: gid_t = 0
    if byGid {
        guard let parsed = gid_t(spec) else {
            throw CLIError("--group \(spec) is not a valid gid")
        }
        gid = parsed
    }
    var size = 16 * 1024
    while size <= 1024 * 1024 {
        var entry = group()
        var result: UnsafeMutablePointer<group>?
        var buffer = [CChar](repeating: 0, count: size)
        let rc = byGid
            ? getgrgid_r(gid, &entry, &buffer, size, &result)
            : getgrnam_r(spec, &entry, &buffer, size, &result)
        if rc == ERANGE {
            size *= 2 // a large directory group's member list didn't fit
            continue
        }
        guard rc == 0 else {
            throw CLIError("could not look up group \(spec): \(String(cString: strerror(rc)))")
        }
        guard let found = result, let namePtr = found.pointee.gr_name else {
            return nil
        }
        return (found.pointee.gr_gid, String(cString: namePtr))
    }
    throw CLIError("could not look up group \(spec): its entry is too large")
}

// Resolves --group to the gid the key file is given, refusing a group that
// doesn't exist or is over-broad. Done before the DEK is read or the Secure
// Enclave is used, so a bad --group costs nothing.
func resolveKeyFileGroup(_ spec: String) throws -> (gid: gid_t, name: String) {
    guard let found = try lookupGroup(spec) else {
        throw CLIError("--group \"\(spec)\" does not name a group on this host")
    }
    let (gid, name) = (found.gid, found.name)
    // Fails closed: if a listed group can't be looked up, whether it is this
    // gid can't be ruled out, so --group is refused rather than allowed.
    var listed = overBroadGroups.contains(name)
    for broad in overBroadGroups where !listed {
        do {
            if let broadGroup = try lookupGroup(broad), broadGroup.gid == gid {
                listed = true
            }
        } catch {
            throw CLIError("--group \"\(spec)\": can't confirm it isn't the over-broad group \"\(broad)\" (\(error)); refusing")
        }
    }
    if gid == 0 || listed {
        throw CLIError("--group \"\(spec)\" (\(name), gid \(gid)) is an over-broad group (it covers essentially every account, or the host's administrators); name a dedicated group for the service that unwraps this key")
    }
    return (gid, name)
}

// Number of secure-overwrite passes secureOverwrite below performs on the
// file --force replaced, alternating an
// all-zero pass and a random-bytes pass, four times each (zero, random,
// zero, random, zero, random, zero, random).
let secureOverwritePassCount = 8

// Size of the one buffer the secure-overwrite passes write from. Large
// enough that the per-write overhead is negligible, small enough that
// overwriting a file of any size costs a fixed amount of memory.
let secureOverwriteChunkSize = 1 << 20 // 1 MiB

// Writes all of `bytes` to `fd` at its current file offset, looping in
// case a single `write(2)` call returns short (POSIX permits this even for
// a regular file, though it's rare in practice for the small writes this
// tool ever does). Shared by both the secure-overwrite passes below and
// the final real write, so there's exactly one "loop until everything is
// written, or throw" implementation.
func writeAll(fd: Int32, bytes: UnsafeBufferPointer<UInt8>, context: String) throws {
    var offset = 0
    while offset < bytes.count {
        let n = write(fd, bytes.baseAddress! + offset, bytes.count - offset)
        if n < 0 {
            if errno == EINTR {
                continue
            }
            throw CLIError("failed to write \(context): \(String(cString: strerror(errno)))")
        }
        offset += n
    }
}

// Refuses anything --force must not overwrite or remove: a symbolic link,
// a non-regular file, a file with other hard links, or one far larger than
// a wrapped key.
func requireRegularFile(_ st: stat, path: String) throws {
    switch st.st_mode & S_IFMT {
    case S_IFREG:
        guard st.st_nlink <= 1 else {
            throw CLIError("\(path) has \(st.st_nlink) hard links; refusing to overwrite it, since that would also destroy the other linked file -- remove \(path) yourself if it should be replaced")
        }
        // A wrapped key is 133 bytes; something far bigger at the key path
        // isn't one. The Linux tool's MAX_REPLACEABLE_KEY_FILE_LEN.
        guard st.st_size <= off_t(maxReplaceableKeyFileSize) else {
            throw CLIError("\(path) is \(st.st_size) bytes, far larger than any wrapped key; refusing to overwrite it")
        }
    case S_IFLNK:
        throw CLIError("\(path) is a symbolic link; refusing to overwrite through it -- remove the link, or point <key-file-path> at a regular file")
    default:
        throw CLIError("\(path) is not a regular file; refusing to overwrite or remove it")
    }
}

// Largest existing file the Linux tool's --force will overwrite: 64 KiB.
// Here --force replaces only a wrapped key (openReplaceableKeyFile), so
// this only decides which refusal a far larger file gets: Linux's wording.
let maxReplaceableKeyFileSize = 64 * 1024


// Whether anything at all -- a dangling symlink included -- occupies the
// key file's name in its checked folder.
func keyFileNameIsTaken(_ folder: CheckedFolder) -> Bool {
    var st = stat()
    return fstatat(folder.fd, folder.leaf, &st, AT_SYMLINK_NOFOLLOW) == 0
}

// A wrapped payload's length, and the suite id bytes the library
// implements: 0x01 (P-256) and 0x02 (ML-KEM-1024) (see hkdfguard.h).
let wrappedPayloadLength = 133
// HKDFGUARD_SECRET_WRAPPED_MAX_LEN: a wrapped secret, the same but for its size.
let wrappedSecretLength = 359
let wrappedPayloadSuites: Set<UInt8> = [0x01, 0x02]

// The file `--force` is about to replace: open, and confirmed -- on that
// descriptor -- to be a wrapped key.
struct ReplaceableKeyFile {
    let fd: Int32
    /// Whether `fd` is open for writing, so the old contents can be
    /// overwritten once the new key is in place. False for a file this
    /// account may read and replace (it can write the folder) but not write.
    let writable: Bool
    /// The KEK fingerprint the file's payload carries: the KEK the service's
    /// existing payload was sealed to, and so the pin for a re-wrap without
    /// --fingerprint (see runWrap).
    let fingerprint: [UInt8]
    /// The whole payload, as read through `fd`: `rewrap` replaces the file
    /// only if it still holds the payload that was re-wrapped.
    let payload: [UInt8]
}

// Opens the file `--force` would replace, or returns nil when nothing has
// the key file's name. `--force` replaces a wrapped key and nothing else:
// the file must be a regular file with one link (requireRegularFile) whose
// contents read as a wrapped payload -- 133 bytes, a suite this library
// implements, a fingerprint that isn't all zeros. Anything else is refused
// and left untouched, for the operator to remove if it really should go.
//
// Why so strict: `wrap` is often run as root, and by deployment admins
// whose sudo is limited to this tool. If --force replaced any small file,
// that rule would also let them destroy a machine KEK file, the policy, or
// /etc/sudoers -- and the pin to the replaced file's KEK would be skipped
// exactly when the file isn't a key. It also keeps a mistyped path from
// costing the operator some other file.
//
// The name is examined first without opening it (so a device node or FIFO
// is never opened, and a symbolic link is judged as itself), then opened
// with O_NOFOLLOW and judged again on the descriptor: what is checked is
// the file that will be replaced, whatever the name refers to by then. A
// file that can't be read can't be confirmed to be a key, and is refused.
//
// Called twice by `wrap --force`: early, before any Secure Enclave or
// keychain work, to fail fast and to read the fingerprint; and again by
// writeWrappedKeyFile, which holds the descriptor through the replacement.
//
// `length` is the wrapped payload's it must be: a wrapped DEK's, or for
// `protect` a wrapped secret's. Neither command replaces the other's file.
func openReplaceableKeyFile(_ folder: CheckedFolder, display path: String, length: Int = wrappedPayloadLength) throws -> ReplaceableKeyFile? {
    var named = stat()
    guard fstatat(folder.fd, folder.leaf, &named, AT_SYMLINK_NOFOLLOW) == 0 else {
        if errno == ENOENT {
            return nil
        }
        throw CLIError("failed to stat \(path): \(String(cString: strerror(errno)))")
    }
    try requireRegularFile(named, path: path)

    let notAKey = "--force replaces only a wrapped key file, so it was left untouched -- remove \(path) yourself if it should be replaced"
    var writable = true
    var fd = openat(folder.fd, folder.leaf, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    if fd < 0 && (errno == EACCES || errno == EPERM) {
        writable = false
        fd = openat(folder.fd, folder.leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    }
    guard fd >= 0 else {
        let err = errno
        switch err {
        case ENOENT:
            return nil // removed since the stat above
        case ELOOP:
            throw CLIError("\(path) is a symbolic link; refusing to overwrite through it -- remove the link, or point <key-file-path> at a regular file")
        case EACCES, EPERM:
            throw CLIError("\(path) can't be read (\(String(cString: strerror(err)))), so it can't be confirmed to be a wrapped key; \(notAKey)")
        default:
            throw CLIError("failed to open \(path) to replace it: \(String(cString: strerror(err)))")
        }
    }
    var keep = false
    defer {
        if !keep {
            close(fd)
        }
    }

    var st = stat()
    guard fstat(fd, &st) == 0 else {
        throw CLIError("failed to stat \(path): \(String(cString: strerror(errno)))")
    }
    try requireRegularFile(st, path: path)
    guard st.st_size == off_t(length) else {
        throw CLIError("\(path) is not \(length == wrappedSecretLength ? "a wrapped secret" : "a wrapped key") (it is \(st.st_size) bytes; a wrapped \(length == wrappedSecretLength ? "secret" : "key") is \(length)); \(notAKey)")
    }
    var payload = [UInt8](repeating: 0, count: length)
    let count = payload.withUnsafeMutableBytes { pread(fd, $0.baseAddress, length, 0) }
    let fingerprint = Array(payload.prefix(fingerprintLength))
    guard count == length,
          wrappedPayloadSuites.contains(payload[fingerprintLength]),
          fingerprint.contains(where: { $0 != 0 }) else {
        throw CLIError("\(path) is not a wrapped key (it has a wrapped key's length, but not its format); \(notAKey)")
    }
    keep = true
    return ReplaceableKeyFile(fd: fd, writable: writable, fingerprint: fingerprint, payload: payload)
}

// Removes `name` (by default the key file's own, `folder.leaf`) from the
// checked folder -- but only while that name still refers to the file open
// as `fd` (same device and inode): a file someone put at the name in the
// meantime is left alone.
func unlinkIfStillSame(_ folder: CheckedFolder, name: String? = nil, fd: Int32) -> Bool {
    let name = name ?? folder.leaf
    var opened = stat()
    var named = stat()
    guard fstat(fd, &opened) == 0, fstatat(folder.fd, name, &named, AT_SYMLINK_NOFOLLOW) == 0,
          opened.st_dev == named.st_dev, opened.st_ino == named.st_ino else {
        return false
    }
    return unlinkat(folder.fd, name, 0) == 0
}

// Overwrites the contents of the wrapped-key file `--force` has just
// replaced: secureOverwritePassCount (8) alternating all-zero/random
// passes, each flushed to the storage device (F_FULLFSYNC) before the next
// pass starts so they're genuinely sequential rather than coalesced by the
// page cache. `fd` is the descriptor openReplaceableKeyFile checked, and by
// now the file has no name: the new key was renamed over it first (see
// writeWrappedKeyFile), so a failure here can no longer cost the operator
// the only wrapped copy of a key.
//
// Caveat this can't fully solve, worth knowing rather than assuming away:
// on copy-on-write/log-structured filesystems (e.g. APFS) and on SSDs
// generally (wear leveling), writing new bytes to a file's logical offsets
// does not guarantee those bytes land on the same physical storage cells
// the old bytes occupied -- the old bytes can persist in already-copied-
// away or already-remapped blocks until the medium itself reclaims them.
// This is a best-effort measure against casual recovery (e.g. `strings` on
// the raw device, a filesystem-level undelete), not a cryptographic
// guarantee against a determined attacker with access to the raw flash.
func secureOverwrite(fd: Int32, display path: String) throws {
    var st = stat()
    guard fstat(fd, &st) == 0 else {
        throw CLIError("failed to stat the replaced \(path): \(String(cString: strerror(errno)))")
    }
    let fileSize = Int(st.st_size)
    guard fileSize > 0 else {
        return
    }

    // One fixed-size chunk, reused for every write of every pass: memory
    // use is bounded by secureOverwriteChunkSize whatever the file's size.
    let chunkCapacity = min(fileSize, secureOverwriteChunkSize)
    var chunk = [UInt8](repeating: 0, count: chunkCapacity)
    // Scrub the chunk (random bytes from the last random pass, or zeros)
    // on every exit path once the passes are done with it.
    defer {
        _ = chunk.withUnsafeMutableBytes { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
        }
    }

    for pass in 0..<secureOverwritePassCount {
        let randomPass = pass % 2 == 1 // zero, random, zero, random, ...
        let context = "\(path) (secure-overwrite pass \(pass + 1))"

        guard lseek(fd, 0, SEEK_SET) == 0 else {
            throw CLIError("failed to seek \(path) during secure-overwrite pass \(pass + 1): \(String(cString: strerror(errno)))")
        }

        if !randomPass {
            _ = chunk.withUnsafeMutableBytes { raw in
                raw.initializeMemory(as: UInt8.self, repeating: 0)
            }
        }

        // Covers exactly the fileSize bytes measured by fstat above, in
        // order, from offset 0.
        var remaining = fileSize
        while remaining > 0 {
            let count = min(remaining, chunkCapacity)
            if randomPass {
                // Fresh CSPRNG bytes for every chunk, so no two regions
                // of the file receive the same random pattern -- same
                // source as every other random value this project
                // generates (salts, nonces).
                let status = chunk.withUnsafeMutableBytes { raw in
                    SecRandomCopyBytes(kSecRandomDefault, count, raw.baseAddress!)
                }
                guard status == errSecSuccess else {
                    throw CLIError("failed to generate random bytes for secure-overwrite pass \(pass + 1) of \(path)")
                }
            }
            try chunk.withUnsafeBufferPointer { buf in
                try writeAll(fd: fd, bytes: UnsafeBufferPointer(rebasing: buf[0..<count]), context: context)
            }
            remaining -= count
        }
        try flushToStorage(fd: fd, context: "\(path) during secure-overwrite pass \(pass + 1)")
    }
}

// Flushes `fd`'s data to the storage device itself. On macOS, fsync(2) only
// hands the data to the drive, which may still hold it in a volatile write
// cache; F_FULLFSYNC asks the drive to commit it. Falls back to fsync where
// the filesystem does not support F_FULLFSYNC (some network filesystems).
func flushToStorage(fd: Int32, context: String) throws {
    if fcntl(fd, F_FULLFSYNC) == 0 { return }
    guard fsync(fd) == 0 else {
        throw CLIError("failed to flush \(context) to storage: \(String(cString: strerror(errno)))")
    }
}

// Makes the *directory entry* for a newly created file durable. Without it,
// a crash after the file's data is flushed can still lose the name that
// points at it. A filesystem that cannot sync a directory at all (EINVAL /
// ENOTSUP) is accepted: there is nothing further this tool can do there.
func flushFolder(_ folder: CheckedFolder) throws {
    if fcntl(folder.fd, F_FULLFSYNC) == 0 { return }
    if fsync(folder.fd) == 0 { return }
    let err = errno
    if err == EINVAL || err == ENOTSUP { return }
    throw CLIError("failed to flush directory \(folder.path) to storage: \(String(cString: strerror(err)))")
}


// Whether `fd` is on a volume where its owner can't be trusted: one mounted
// with ownership ignored (MNT_IGNORE_OWNERSHIP, the default for disk images
// and removable media a user mounts), where the kernel reports every file
// as owned by whoever asks -- by root, to root -- so "owned by root" proves
// nothing about who controls it; or one mounted by someone other than root
// or this user, who can have built it elsewhere with files owned by anyone.
// Fails closed: a volume fstatfs can't describe counts as one. The library's
// own checks refuse these volumes the same way (`onUntrustedVolume`).
func onUntrustedVolume(_ fd: Int32) -> Bool {
    var fs = statfs()
    guard fstatfs(fd, &fs) == 0 else {
        return true
    }
    return fs.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) != 0 || (fs.f_owner != 0 && fs.f_owner != geteuid())
}

// Whether the file open as `fd` has an access control list. Reading one
// fails with ENOENT when there is none; any other failure leaves the
// question open, and is reported as such so that callers refuse instead of
// taking "couldn't read it" for "there isn't one" -- as the library's own
// check does (aclGrantsOthersAChange).
enum ACLPresence {
    case none
    case present
    case unreadable(Int32)
}

func aclPresence(_ fd: Int32) -> ACLPresence {
    errno = 0
    guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
        let err = errno
        return err == ENOENT ? .none : .unreadable(err)
    }
    acl_free(UnsafeMutableRawPointer(acl))
    return .present
}

// Removes the file's access control list, if it has one, and confirms it is
// gone. acl_set_fd with an empty ACL clears the extended ACL on APFS/HFS+;
// the re-read is the guarantee, whatever the call did. An ACL that can't be
// read, before or after, is an error: the file's permissions are unknown.
func stripACL(fd: Int32, path: String) throws {
    func unreadable(_ err: Int32) -> CLIError {
        CLIError("could not tell whether \(path) has an access control list (\(String(cString: strerror(err)))), which can grant access beyond the permissions asked for; refusing to write the key file there")
    }
    switch aclPresence(fd) {
    case .none:
        return
    case .unreadable(let err):
        throw unreadable(err)
    case .present:
        break
    }
    if let empty = acl_init(0) {
        defer { acl_free(UnsafeMutableRawPointer(empty)) }
        _ = acl_set_fd(fd, empty)
    }
    switch aclPresence(fd) {
    case .none:
        return
    case .unreadable(let err):
        throw unreadable(err)
    case .present:
        throw CLIError("\(path) inherited an access control list from its folder that could not be removed; the file's permissions would not be what was asked for -- use a folder without an inheritable ACL (ls -lde shows it; chmod -N removes it)")
    }
}

// Gives the temporary file `tempName` the key file's name, only if nothing
// has that name: one atomic step (renameatx_np RENAME_EXCL), so a file that
// appeared since any earlier check is never clobbered and a symbolic link
// at the name is never followed. Where the filesystem has no exclusive
// rename, a hard link does the same job -- link(2) fails if the name
// exists -- and the caller removes the temporary name. Returns false when
// the name is taken.
func renameIfNameIsFree(_ folder: CheckedFolder, from tempName: String, display path: String) throws -> Bool {
    if renameatx_np(folder.fd, tempName, folder.fd, folder.leaf, UInt32(RENAME_EXCL)) == 0 {
        return true
    }
    var err = errno
    if err == ENOTSUP || err == EINVAL {
        if linkat(folder.fd, tempName, folder.fd, folder.leaf, 0) == 0 {
            return true
        }
        err = errno
    }
    if err == EEXIST {
        return false
    }
    throw CLIError("failed to put the new key file in place at \(path): \(String(cString: strerror(err)))")
}

// Writes `bytes` to the key file at `path`, durably. The key file's name
// either ends up holding the complete new payload, or is left exactly as
// it was -- absent, or (when replacing) still the wrapped key it held.
//
// 1. With `.force` or `.rewrap`, the existing file is opened and confirmed to
//    be a wrapped key (openReplaceableKeyFile), and the one the command
//    checked when it started, before anything is created.
// 2. The payload is written to a new file under a random temporary name in
//    the same checked folder (O_CREAT|O_EXCL, 0600), given its group and
//    mode, stripped of any inherited ACL, and flushed to the storage device.
//    Everything that can fail -- a group this account can't give, an ACL
//    that can't be removed, a full disk -- fails here, with the old key
//    file untouched and the temporary file removed (only if its name still
//    refers to the inode this call created).
// 3. The temporary file then takes the key file's name in one atomic step.
//    Without an existing file: only if the name is free
//    (renameIfNameIsFree), so a file that appeared since the pre-check in
//    `runWrap` is never clobbered and a symlink there is never followed.
//    With one: rename(2) over it, after confirming the name still refers
//    to the file checked in step 1 -- a reader sees the old key or the new
//    one, never neither. The folder is then flushed: a pipeline may discard
//    its only plaintext copy of the DEK once `wrap` exits 0, and a power
//    loss after that must not be able to take the wrapped copy with it.
// 4. Only then are the replaced file's old contents overwritten
//    (secureOverwrite), through the descriptor from step 1. The file has no
//    name by then. If this account can replace the file but not write to
//    it, the passes are skipped. If they fail, the new key stays in place
//    and the command reports the failure.
//
// With `group`, the file is given that group on the open descriptor
// (fchown) before its mode widens to 0640 and before a byte is written, so
// the payload never sits in it under any other group.
// A caller who isn't root can only give a group they belong to: the
// kernel's rule, reported plainly.
//
// A file that is not the one the command checked (see KeyFileReplacement) --
// a concurrent `wrap --force`'s, say, or one deployed while this command
// waited for its secret -- is left as it is, and nothing is written. For
// `rewrap` the new file is given the old one's owner, group and mode in place
// of `group`'s. Only root can give a file to another account.
//
// Ctrl-C and the like are held back until it is done, so that no temporary
// file is left in the folder.
func writeWrappedKeyFile(_ folder: CheckedFolder, display path: String, bytes: [UInt8], replacing: KeyFileReplacement,
                         group: (gid: gid_t, name: String)?) throws {
    let signals = HeldSignals()
    defer { signals.release() }
    let replaced: ReplaceableKeyFile?
    if case .nothing = replacing {
        replaced = nil
    } else {
        replaced = try openReplaceableKeyFile(folder, display: path, length: bytes.count)
    }
    defer {
        if let replaced {
            close(replaced.fd)
        }
    }
    var keep: (uid: uid_t, gid: gid_t, mode: mode_t)?
    var forced = false
    switch replacing {
    case .nothing:
        break
    case .force(let checked):
        forced = true
        guard replaced?.payload == checked else {
            throw CLIError("\(path) \(checked == nil ? "appeared" : "changed") after this command checked it; nothing was written -- run the command again")
        }
    case .rewrap(let expected):
        var st = stat()
        guard let replaced, replaced.payload == expected, fstat(replaced.fd, &st) == 0 else {
            throw CLIError("\(path) changed while it was being re-wrapped; nothing was written -- run the command again")
        }
        keep = (st.st_uid, st.st_gid, rewrapPermissions(st.st_mode))
    }

    // Not derived from the key file's name, which may already be as long as
    // a name can be.
    let tempName = ".hkdfguard-\(String(UInt64.random(in: .min ... .max), radix: 16)).tmp"
    let fd = openat(folder.fd, tempName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, keyFilePermissions)
    guard fd >= 0 else {
        throw CLIError("failed to create a file in \(folder.path) for \(path): \(String(cString: strerror(errno)))")
    }
    defer {
        // A no-op once the rename below has taken the temporary name away.
        _ = unlinkIfStillSame(folder, name: tempName, fd: fd)
        close(fd)
    }

    if let keep {
        // Only what differs is changed, so an owner re-wrapping their own
        // file in its own folder's group needs no privilege. A new file
        // that can't be examined is given both.
        var made = stat()
        let examined = fstat(fd, &made) == 0
        let uid = examined && made.st_uid == keep.uid ? uid_t.max : keep.uid
        let gid = examined && made.st_gid == keep.gid ? gid_t.max : keep.gid
        if uid != uid_t.max || gid != gid_t.max {
            guard fchown(fd, uid, gid) == 0 else {
                throw CLIError("could not give \(path) its owner (uid \(keep.uid)) and group (gid \(keep.gid)) back: \(String(cString: strerror(errno))) (only root can give a file to another account, or to a group it is not a member of)")
            }
        }
    } else if let group {
        guard fchown(fd, uid_t.max, group.gid) == 0 else { // uid -1: the owner stays as it is
            throw CLIError("could not give \(path) to group \"\(group.name)\": \(String(cString: strerror(errno))) (only root, or a member of the group, can)")
        }
    }
    guard fchmod(fd, keep?.mode ?? (group == nil ? keyFilePermissions : keyFileGroupPermissions)) == 0 else {
        throw CLIError("failed to set permissions on \(path): \(String(cString: strerror(errno)))")
    }
    // A folder with an inheritable access control entry passes it to the new
    // file, and neither the 0600 at creation nor fchmod touches it -- so the
    // file could be readable (or deletable) by principals the mode doesn't
    // show. Strip any ACL before a byte is written, and confirm it's gone;
    // if it can't be, nothing is written and the empty file is removed.
    try stripACL(fd: fd, path: path)

    try bytes.withUnsafeBufferPointer { buf in
        try writeAll(fd: fd, bytes: buf, context: path)
    }
    try flushToStorage(fd: fd, context: path)

    guard let replaced else {
        guard try renameIfNameIsFree(folder, from: tempName, display: path) else {
            throw CLIError(forced
                ? "\(path) appeared while the new key was being written; nothing was replaced -- run the command again"
                : "\(path) already exists; pass --force|-f to overwrite")
        }
        do {
            try flushFolder(folder)
        } catch {
            // Not durable: leave no file behind, as if nothing was written.
            // If it can't be taken back, the key is written after all, and
            // the caller must treat it so (security review C2).
            var made = stat()
            guard unlinkIfStillSame(folder, fd: fd) || (fstat(fd, &made) == 0 && made.st_nlink == 0) else {
                throw PublishedWithWarning("\(path) now holds the new wrapped key, but that could not be confirmed durable (\(error)), and the file could not be removed again")
            }
            throw error
        }
        return
    }

    // rename(2) replaces whatever has the name at that instant, so the name
    // must still be the file that was checked.
    var checked = stat()
    var named = stat()
    guard fstat(replaced.fd, &checked) == 0,
          fstatat(folder.fd, folder.leaf, &named, AT_SYMLINK_NOFOLLOW) == 0,
          checked.st_dev == named.st_dev, checked.st_ino == named.st_ino else {
        throw CLIError("\(path) was moved or replaced while the new key was being written; nothing was changed -- run the command again")
    }
    guard renameat(folder.fd, tempName, folder.fd, folder.leaf) == 0 else {
        throw CLIError("failed to replace \(path): \(String(cString: strerror(errno))); the existing key file was left as it was")
    }
    do {
        try flushFolder(folder)
    } catch {
        throw PublishedWithWarning("\(path) now holds the new wrapped key, but that could not be confirmed durable (\(error)); the replaced file's contents were not overwritten")
    }

    guard replaced.writable else {
        return // this account could replace the file but not write to it
    }
    // The checked file must be the one the rename replaced: no name left.
    // One that still has a name was linked or swapped in that instant, and
    // overwriting it would destroy a file that is still someone's.
    guard fstat(replaced.fd, &checked) == 0, checked.st_nlink == 0 else {
        throw PublishedWithWarning("\(path) now holds the new wrapped key, but the file it replaced was linked or moved elsewhere while being replaced, so its old contents were not overwritten")
    }
    do {
        try secureOverwrite(fd: replaced.fd, display: path)
    } catch {
        throw PublishedWithWarning("\(path) now holds the new wrapped key, but the old contents of the file it replaced could not be securely overwritten: \(error)")
    }
}


// MARK: - Run

func runProvision(_ args: ProvisionArgs) throws {
    try validateServiceCharset(args.serviceName)
    let policy = try loadPolicy()
    if policy.isMachineScoped(args.serviceName) {
        try runProvisionMachine(service: args.serviceName.lowercased(), policy: policy)
        return
    }
    let created = try provisionKEK(service: args.serviceName)
    let (status, fingerprint) = readKekFingerprint(service: args.serviceName)
    guard status == HKDFGuardStatus.success.rawValue else {
        throw CLIError("the KEK for service \"\(args.serviceName)\" exists but its fingerprint could not be read: \(describeStatus(status))")
    }
    // The Linux and Windows tools' wording, plus the keychain mode and the
    // fingerprint, which only this platform reports.
    if created {
        print("KEK provisioned for service \"\(args.serviceName)\" (keychain: \(keychainModeName()), suite: \(kekSuiteName(service: args.serviceName) ?? "unknown"))")
        print("fingerprint: \(hexString(fingerprint)) -- record this; retire requires it")
    } else {
        // A KEK this operator didn't create could have been planted by another
        // process; the fingerprint is how to tell.
        print("KEK already provisioned for service \"\(args.serviceName)\"; verified, nothing to do (keychain: \(keychainModeName()), suite: \(kekSuiteName(service: args.serviceName) ?? "unknown"))")
        print("fingerprint: \(hexString(fingerprint)) -- confirm it matches the one recorded when this service was provisioned")
    }
}

func runRetire(_ args: RetireArgs) throws {
    try validateServiceCharset(args.serviceName)
    // Validated as ASCII above, so this is the exact form the library stores.
    let service = args.serviceName.lowercased()
    let policy = try loadPolicy()
    if policy.isMachineScoped(service) {
        try runRetireMachine(service: service, confirmation: args.confirmation, policy: policy)
        return
    }
    switch args.confirmation {
    case .fingerprint(let fingerprint):
        try retireKEK(service: service, expectedFingerprint: fingerprint)
        auditKekRetired(service: service, fingerprint: fingerprint, scope: keychainModeName())
        print("retired KEK for service \"\(service)\" (fingerprint \(hexString(fingerprint)), keychain: \(keychainModeName()))")
        print("no payload wrapped under it unwraps now -- unless the keychain is restored from a backup or APFS snapshot taken before this retire")
        try removeDeliveryKeysAfterRetire(service: service)
    case .corrupt:
        try retireCorruptKEK(service: service)
        auditKekRetired(service: service, fingerprint: [], scope: keychainModeName())
        print("retired corrupt KEK item for service \"\(service)\" (keychain: \(keychainModeName())); service \"\(service)\" can now be provisioned again")
        try removeDeliveryKeysAfterRetire(service: service)
    }
}

// Read-only. Exits 0 whenever the keychain gave a definite answer (present,
// absent, or corrupt) and 1 when it could not answer (access denied, read
// failure, no enclave), so scripts can tell "no key" from "can't tell".
func runStatus(serviceName: String) throws {
    try validateServiceCharset(serviceName)
    let service = serviceName.lowercased()
    let policy = try loadPolicy()
    print("service: \(service)")
    if policy.isMachineScoped(service) {
        print("scope: machine (policy \(policy.source ?? "?"))")
        print("kek file: \(policy.keyFilePath(service))")
        print("runner group: \(policy.runnerGroup(service) ?? "(none: root only)")")
    } else {
        print("scope: user\(policy.production ? " (production policy \(policy.source ?? "?") does not list this service)" : "")")
        print("keychain: \(keychainModeName())")
    }
    print("provisions: \(policy.kekSuite)\(policy.requirePostQuantum ? " (RequirePostQuantum)" : "")")

    let (status, exists) = kekExistsStatus(service: service)
    switch status {
    case HKDFGuardStatus.success.rawValue where exists:
        let (fingerprintStatus, fingerprint) = readKekFingerprint(service: service)
        guard fingerprintStatus == HKDFGuardStatus.success.rawValue else {
            throw CLIError("a KEK exists for service \"\(service)\" but its fingerprint could not be read: \(describeStatus(fingerprintStatus))")
        }
        print("kek: present")
        print("fingerprint: \(hexString(fingerprint))")
        let suite = kekSuiteName(service: service) ?? "unknown"
        let refused = policy.requirePostQuantum && suite == "P-256"
        print("suite: \(suite)\(refused ? " (refused by the policy's RequirePostQuantum: retire it and provision again)" : "")")
    case HKDFGuardStatus.success.rawValue:
        print("kek: absent")
    case HKDFGuardStatus.kekCorrupted.rawValue:
        print("kek: corrupt (present but not reconstructable: see retire --corrupt; or a machine KEK file root doesn't control: restore its ownership and permissions)")
    default:
        throw CLIError("could not determine the KEK state for service \"\(service)\": \(describeStatus(status))")
    }
}

// As root, a `--key-file-path` with a `..` in it is refused. A sudoers rule
// that pins a deployment admin's `wrap` to a folder does it with a wildcard
// (`-kf /Library/Application\ Support/Orders/*`), and sudo's `*` matches
// `/` too: `Orders/../HkdfGuard/keks/x.kek` would satisfy the rule and
// name a file outside the folder. Without `..` the path stays under the
// prefix the rule spells -- openRealFolder then refuses any symbolic link
// in it that root didn't make.
func refuseParentReferencesAsRoot(_ path: String) throws {
    guard geteuid() == 0, pathComponents(path).contains("..") else {
        return
    }
    throw CLIError("--key-file-path \(path) contains \"..\"; as root, give the path without it")
}

// The key file `wrap` or `rewrap` is about to write must be in one of the
// folders key files may be in, at any depth -- the policy's KeyFileRoots,
// by default /Library/Application Support/HkdfGuard/keys, and in
// development mode ~/.hkdfguard as well (`keyFileRoots` in
// hkdfguard_machine_policy's answer) -- since the library refuses to read
// one anywhere else (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS), as on Linux. Asked
// before the DEK is read or the Secure Enclave reached. As root it also
// keeps a deployment admin whose sudoers rule allows `hkdfguard wrap` from
// putting a 133-byte file into /etc/sudoers.d, /Library/LaunchDaemons or
// the like (security review C1).
//
// Compared by identity (device and inode), walking up from the checked
// folder's descriptor to "/", as refuseHkdfGuardOwnLocations does; each
// root is opened as the key file's folder is (openRealFolder: no link in it
// but root's own), so a root that is missing, or reached through a link
// someone else controls, matches nothing.
func requireKeyFileRoot(_ folder: CheckedFolder, display path: String, policy: CLIPolicy) throws {
    let roots = policy.keyFileRoots
    var identities: [(dev: dev_t, ino: ino_t)] = []
    for root in roots {
        // openRealFolder opens the folder a file path names: the root
        // itself, with a placeholder file name that is never looked up.
        guard let opened = try? openRealFolder(root + "/key", what: "KeyFileRoots") else { continue }
        var st = stat()
        if fstat(opened.fd, &st) == 0 {
            identities.append((st.st_dev, st.st_ino))
        }
        opened.close()
    }
    let mkdirHint = policy.production
        ? "or add its folder to the policy's KeyFileRoots"
        : "creating the folder first if need be (mkdir -m 700 ~/.hkdfguard)"
    let refusal = "\(path) is not under a folder key files may be in (\(roots.joined(separator: ", "))), so the library would refuse to read it (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS). Write it under one of those folders, \(mkdirHint). Nothing was written"
    var current = dup(folder.fd)
    guard current >= 0 else {
        throw CLIError("failed to examine the folder of \(path): \(String(cString: strerror(errno)))")
    }
    defer { close(current) }
    for _ in 0..<Int(MAXPATHLEN) {
        var st = stat()
        guard fstat(current, &st) == 0 else {
            throw CLIError("failed to examine the folders above \(path): \(String(cString: strerror(errno)))")
        }
        if identities.contains(where: { $0.dev == st.st_dev && $0.ino == st.st_ino }) {
            return
        }
        let parent = openat(current, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard parent >= 0 else {
            throw CLIError("failed to examine the folders above \(path): \(String(cString: strerror(errno)))")
        }
        var parentInfo = stat()
        guard fstat(parent, &parentInfo) == 0 else {
            close(parent)
            throw CLIError("failed to examine the folders above \(path): \(String(cString: strerror(errno)))")
        }
        if parentInfo.st_dev == st.st_dev && parentInfo.st_ino == st.st_ino {
            close(parent)
            throw CLIError(refusal) // reached "/" without meeting a root
        }
        close(current)
        current = parent
    }
    throw CLIError(refusal)
}

// Where a wrapped key file is never written, whoever asks: the places that
// hold hkdfguard's own files. `wrap` runs as root for deployment admins,
// whose role covers writing key files -- not planting a file among the
// machine KEKs (a stray `<service>.kek` there reads as a corrupt KEK and
// blocks provisioning), in the installed tool's folder, or where the
// policy is read from.
let hkdfguardSupportFolder = "/Library/Application Support/HkdfGuard"
let hkdfguardInstallFolder = hkdfguardSupportFolder + "/v1"
let managedPreferencesFolder = "/Library/Managed Preferences"

// Refuses a key file path inside one of those folders, or directly in the
// support folder itself (the policy, the marker, and the names `keks` and
// `v1`). Folders are compared by identity (device and inode), walking
// up from the checked folder's own descriptor to `/`, so another spelling
// of the same folder -- different case on a case-insensitive volume, a
// root-made link -- is the same folder. Fails closed: if the walk can't be
// completed, the path is refused.
func refuseHkdfGuardOwnLocations(_ folder: CheckedFolder, display path: String, machineKeyFolder: String) throws {
    func identity(_ path: String) -> (dev: dev_t, ino: ino_t)? {
        var st = stat()
        return stat(path, &st) == 0 ? (st.st_dev, st.st_ino) : nil
    }
    func same(_ st: stat, _ other: (dev: dev_t, ino: ino_t)?) -> Bool {
        other.map { st.st_dev == $0.dev && st.st_ino == $0.ino } ?? false
    }
    let reserved = "\(path) is where hkdfguard keeps its own files (machine KEKs, the policy, the installed tool); a wrapped key file can't be written there"

    // Nothing directly in the support folder, whatever its name: the names
    // there are hkdfguard's own -- the policy, the production-mode marker,
    // and `keks` and `v1`, which a file of that name would stand in for
    // before the folder exists (a file called `keks` blocks every machine
    // provision). A folder root made beneath it for key files is fine.
    var own = stat()
    guard fstat(folder.fd, &own) == 0 else {
        throw CLIError("failed to examine the folder of \(path): \(String(cString: strerror(errno)))")
    }
    if same(own, identity(hkdfguardSupportFolder)) {
        throw CLIError(reserved)
    }

    let protected = [machineKeyFolder, hkdfguardInstallFolder, managedPreferencesFolder].compactMap(identity)
    var current = dup(folder.fd)
    guard current >= 0 else {
        throw CLIError("failed to examine the folder of \(path): \(String(cString: strerror(errno)))")
    }
    defer { close(current) }
    for _ in 0..<Int(MAXPATHLEN) { // a path has at most this many folders
        var st = stat()
        guard fstat(current, &st) == 0 else {
            throw CLIError("failed to examine the folders above \(path): \(String(cString: strerror(errno)))")
        }
        if protected.contains(where: { same(st, $0) }) {
            throw CLIError(reserved)
        }
        let parent = openat(current, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard parent >= 0 else {
            throw CLIError("failed to examine the folders above \(path): \(String(cString: strerror(errno)))")
        }
        var parentInfo = stat()
        guard fstat(parent, &parentInfo) == 0 else {
            close(parent)
            throw CLIError("failed to examine the folders above \(path): \(String(cString: strerror(errno)))")
        }
        if parentInfo.st_dev == st.st_dev && parentInfo.st_ino == st.st_ino {
            close(parent)
            return // "/" is its own parent: nothing above is reserved
        }
        close(current)
        current = parent
    }
    throw CLIError("failed to examine the folders above \(path): too many of them")
}

// `wrap`, and `protect`: the same command for a secret bound to a secret name,
// which can also print its payload instead of writing a key file. No check is
// skipped for either.
func runWrap(_ args: WrapArgs) throws {
    let item = args.item

    // `args.serviceName` is not secret -- it's a logical identifier, not key
    // material -- so no special scoping is needed for it, nor for the secret's
    // name. Validated before any DEK or secret is read.
    try validateServiceCharset(args.serviceName)
    if let name = item.secretName {
        try validateSecretName(name)
    }
    let service = args.serviceName.lowercased()

    // A machine-scoped service: the deployment admin's role, checked before
    // the DEK is read -- and before the key file path is looked at at all.
    // `wrap` runs as root here, and what it reports about a path (whether
    // it exists, what kind of file it is, its size, whether it is a wrapped
    // key) is for deployment admins only: someone refused the role learns
    // nothing about the filesystem first, and the refusal is audited.
    let policy = try loadPolicy()
    let machine = policy.isMachineScoped(args.serviceName)
    if machine {
        try requireAdminRole(.deployment, policy: policy, service: service, command: item.command)
    }

    // Envelope delivery (docs/specs/dek-delivery-v1.md and
    // docs/specs/secret-delivery-v1.md). A machine-scoped service takes a
    // plaintext DEK or secret only. For a user-scoped one, a plaintext DEK is
    // refused here when the policy's DeliveryRequireSigned covers the service,
    // and a plaintext secret when its DeliveryRequireSignedSecrets does:
    // before it is read and before the key file's path is looked at.
    if machine, case .envelope(let source) = args.dekSource {
        throw CLIError("\(source.flag(item)): envelope delivery is for user-scoped services, and the policy lists \"\(service)\" in MachineServices; a machine-scoped service takes \(item.plaintextFlags) (ERR_DELIVERY_UNSUPPORTED, -128)")
    }
    if !machine && !args.dekSource.isEnvelope {
        try refusePlaintextIfSignedDeliveryIsRequired(service: service, item: item)
    }

    let target = try args.keyFilePath.map {
        try prepareWrapTarget(path: $0, args: args, service: service, machine: machine, policy: policy)
    }
    defer { target?.folder.close() }

    // `wrap` never checks for or creates a KEK. With no KEK for this service hkdfguard_wrap_dek fails with kekNotFound before
    // touching anything, which callWithWrappedBuffer reports as "run
    // provision first".
    // The DEK or secret exists in plaintext only inside its closure:
    // withSuppliedDek and withSuppliedSecret zero every copy they made (raw
    // input, decoded bytes) as soon as the wrap returns the wrapped form --
    // before the file write and the --force secure overwrite below.
    //
    // One delivered sealed is never in this tool's hands at all: the library
    // checks the envelope, opens it and returns the wrapped form, and holds
    // the delivery lock under `pending` until the payload is out
    // (commit: the envelope is recorded as delivered) or is not (abandon:
    // it can be delivered again).
    var pending: Int64?
    defer {
        if let pending { _ = hkdfguardDeliveryAbandon(pending) }
    }
    let wrapped: [UInt8]
    switch (args.dekSource, item) {
    case (.envelope(let source), _):
        let bytes = try readEnvelope(source, item)
        let opened = try wrapEnvelope(service: service, item: item, envelope: bytes)
        pending = opened.handle
        wrapped = opened.payload
    case (.plaintext(let source), .dek):
        wrapped = try withSuppliedDek(source) { dek in
            machine
                ? try wrapDekInSystemContext(service: service, dek: dek)
                : try wrapDek(service: args.serviceName, dek: dek)
        }
    case (.plaintext(let source), .secret(let name, let base64)):
        wrapped = try withSuppliedSecret(source, item, base64: base64) { block in
            machine
                ? try wrapDekInSystemContext(service: service, dek: block, secretName: name)
                : try wrapSecret(service: args.serviceName, name: name, block: block)
        }
    }

    // The KEK this payload was actually sealed to, as the library embedded
    // it in bytes 0-31 of the payload it just returned. Taken from the
    // payload rather than from a separate hkdfguard_kek_fingerprint call,
    // so what is checked and printed is exactly what the file will say.
    guard wrapped.count >= fingerprintLength else {
        throw CLIError("\(item.function) returned \(wrapped.count) bytes, too short to carry a KEK fingerprint; nothing was written")
    }
    let usedFingerprint = Array(wrapped.prefix(fingerprintLength))

    // With --fingerprint, this is the operator's assertion of which KEK the
    // secret may be committed to. Checked before the file is written: a
    // mismatch means the keychain item for this service is not the KEK
    // that was provisioned (swapped, re-provisioned, or a different mode),
    // and a payload sealed to it must not leave this process.
    if let expected = args.expectedFingerprint, usedFingerprint != expected {
        throw CLIError("fingerprint mismatch for service \"\(args.serviceName)\": the KEK in the keychain is \(hexString(usedFingerprint)), not \(hexString(expected)); nothing was written -- the \(item.noun) was NOT committed to that key")
    }
    // Without --fingerprint, a re-wrap is pinned to the KEK of the key file
    // it replaces. A different KEK under the same service name means the
    // keychain item is not the one the existing payload was sealed to: in
    // legacy mode, any process running as this user can create or replace
    // that item. Checked before anything is written, so the old file is
    // left intact. A deliberate change of KEK (re-provisioned after
    // `retire`) is confirmed by naming the new one with --fingerprint.
    let replacedFingerprint = target?.replacedFingerprint
    if args.expectedFingerprint == nil, let target, let replaced = replacedFingerprint, usedFingerprint != replaced {
        throw CLIError("fingerprint mismatch for service \"\(args.serviceName)\": the KEK in the keychain is \(hexString(usedFingerprint)), but \(target.path) was wrapped under \(hexString(replaced)); nothing was written -- the \(item.noun) was NOT committed to that key. If the service's KEK was deliberately replaced, pass --fingerprint with the new KEK's value as printed by provision")
    }

    // A failure after the new file took the name still leaves the key
    // written: the envelope is committed all the same, and the failure
    // reported after (security review C2).
    //
    // Ctrl-C and the like are held back from here on, so that a key file
    // that was written is also recorded. Not for a payload that is printed:
    // whoever reads it may never do so.
    let signals = target == nil ? nil : HeldSignals()
    defer { signals?.release() }
    var publishedWarning: PublishedWithWarning?
    if let target {
        do {
            try writeWrappedKeyFile(target.folder, display: target.path, bytes: wrapped,
                                    replacing: args.force ? .force(checked: target.replacedPayload) : .nothing, group: target.group)
        } catch let warning as PublishedWithWarning {
            publishedWarning = warning
        }
    } else {
        // The payload is the command's whole product: if it can't be
        // printed, nothing was produced, and nothing is recorded.
        let line = Array((Data(wrapped).base64EncodedString() + "\n").utf8)
        try line.withUnsafeBufferPointer { try writeAll(fd: STDOUT_FILENO, bytes: $0, context: "standard output") }
    }

    // The payload is out: record the envelope as delivered, so it is
    // refused if it arrives again.
    let destination = target?.path ?? "standard output"
    let delivered = item.isSecret ? "sealed secret" : "envelope"
    var committed = false
    if let handle = pending {
        pending = nil
        let rc = hkdfguardDeliveryCommit(handle)
        guard rc == HKDFGuardStatus.success.rawValue else {
            throw CLIError("the \(item.wrappedNoun) was written to \(destination)\(publishedWarning.map { " (\($0))" } ?? ""), but the \(delivered) could not be recorded as delivered, so it would be accepted again until it expires: \(deliveryError(rc))")
        }
        committed = true
    }
    if let publishedWarning {
        throw CLIError(committed ? "\(publishedWarning); the \(delivered) was recorded as delivered" : publishedWarning.description)
    }

    // With --stdout, standard output carries the payload alone, so it can be
    // captured as it is; everything else goes to standard error.
    func report(_ line: String) {
        if target == nil { writeStderr(line + "\n") } else { print(line) }
    }
    // The Linux tool's wording for who can read it.
    let access = target?.group.map { "owner read/write + \($0.name) read-only" } ?? "owner read/write"
    let scope = machine ? "scope: machine" : "keychain: \(keychainModeName())"
    let whose = "service \"\(args.serviceName)\"\(item.secretName.map { ", secret \"\($0)\"" } ?? "")"
    if let target {
        report("\(item.wrappedNoun) written to \(target.path) (\(wrapped.count) bytes, \(access), \(whose), \(scope))")
    } else {
        report("protected secret printed as base64 (\(wrapped.count) bytes wrapped, \(whose), \(scope)). Store it where only those who deploy it can write: anyone who can replace it, and can wrap under this service's KEK, can substitute a secret they know")
    }
    switch (args.expectedFingerprint, replacedFingerprint) {
    case (_?, let replaced?) where replaced != usedFingerprint:
        report("fingerprint: \(hexString(usedFingerprint)) (confirmed; replaced a key file wrapped under \(hexString(replaced)))")
    case (_?, _):
        report("fingerprint: \(hexString(usedFingerprint)) (confirmed)")
    case (nil, _?):
        report("fingerprint: \(hexString(usedFingerprint)) (confirmed: same KEK as the key file it replaced)")
    case (nil, nil):
        report("fingerprint: \(hexString(usedFingerprint)) -- confirm it matches the one recorded when this service was provisioned")
        // A machine KEK file is root's alone; a user-scoped keychain item
        // is not, so a first wrap there should name the KEK it expects.
        if !machine {
            let mode = keychainModeName()
            let planters = mode == "legacy" ? "any process running as this user" : "any app in the same keychain access group"
            writeStderr("warning: this wrap was not pinned to a KEK -- no --fingerprint, and no existing key file to compare with. In \(mode) keychain mode \(planters) could have created the service's KEK item before provision did; pass --fingerprint <value printed by provision> on the first wrap\n")
        }
    }
}

// Where a payload is to be written, checked before any secret is read.
struct WrapTarget {
    let folder: CheckedFolder
    let path: String
    /// The wrapped key `--force` is to replace, if there is one, as it was
    /// when it was checked.
    let replacedPayload: [UInt8]?
    /// The KEK it was wrapped under.
    var replacedFingerprint: [UInt8]? { replacedPayload.map { Array($0.prefix(fingerprintLength)) } }
    let group: (gid: gid_t, name: String)?
}

func prepareWrapTarget(path: String, args: WrapArgs, service: String, machine: Bool, policy: CLIPolicy) throws -> WrapTarget {
    // The key file's folder must be a real folder with no symbolic link in
    // it (openRealFolder), checked before any Secure Enclave or
    // keychain work. It is held open, and every filesystem call below goes
    // through it; messages name the path as the operator spelled it.
    try refuseParentReferencesAsRoot(path)
    let keyFolder = try openRealFolder(path, what: "--key-file-path")
    var handedOver = false
    defer { if !handedOver { keyFolder.close() } }
    // hkdfguard's own folders first, so they are named as such even where
    // a policy's KeyFileRoots would take them in; then the key file roots.
    try refuseHkdfGuardOwnLocations(keyFolder, display: path, machineKeyFolder: policy.machineKeyFolder)
    try requireKeyFileRoot(keyFolder, display: path, policy: policy)

    // Fast, friendly pre-check: fail before ever touching the Secure
    // Enclave/Keychain if the output path obviously already exists,
    // rather than making the caller pay for a full wrap operation just to
    // find out at the very end. writeWrappedKeyFile's O_EXCL is the actual
    // correctness guarantee against the exists-then-create race; this is
    // purely a fail-fast convenience on top of it.
    if !args.force && keyFileNameIsTaken(keyFolder) { // a dangling symlink counts
        throw CLIError("\(path) already exists; pass --force|-f to overwrite")
    }
    // Same fail-fast idea for --force: anything at the path that isn't a
    // wrapped key -- a symlink, a non-regular file, some other file -- will
    // be refused at the replacement anyway (writeWrappedKeyFile checks
    // again, on the descriptor it then holds); refusing it here first means
    // no Secure Enclave/keychain work is spent on a command that cannot
    // complete. What is there is always a wrapped key, so its KEK is always
    // the pin when --fingerprint isn't given (see the check in runWrap).
    var replacedPayload: [UInt8]?
    if args.force, let existing = try openReplaceableKeyFile(keyFolder, display: path, length: args.item.payloadLength) {
        replacedPayload = existing.payload
        close(existing.fd)
    }
    // Root replacing a key file sealed to a KEK other than the one this wrap
    // uses (or one that can't be read) is replacing some other service's
    // key: a machine service's, say, with a user-scoped name on the command
    // line. That takes the deployment role, as a machine-scoped wrap does,
    // with --fingerprint or without, and before the DEK is read (security
    // review 2026-12-18, M1). A machine-scoped wrap was checked in runWrap.
    if geteuid() == 0, !machine, let replaced = replacedPayload.map({ Array($0.prefix(fingerprintLength)) }) {
        let current = readKekFingerprint(service: service)
        if current.status != HKDFGuardStatus.success.rawValue || current.fingerprint != replaced {
            let ours = current.status == HKDFGuardStatus.success.rawValue
                ? "service \"\(service)\"'s KEK \(hexString(current.fingerprint))"
                : "a KEK of service \"\(service)\" (its KEK can't be read)"
            do {
                try requireAdminRole(.deployment, policy: policy, service: service, command: args.item.command)
            } catch let refused as CLIError {
                throw CLIError("\(path) was wrapped under KEK \(hexString(replaced)), not \(ours): replacing it as root takes the deployment role -- \(refused.description); nothing was changed")
            }
        }
    }

    // Resolved before the DEK is read or the Secure Enclave is used, so a
    // bad --group fails fast and costs nothing. Without --group: owner-only
    // (for a machine-scoped service, its RunnerGroup if it has one, whose
    // daemons unwrap it).
    let group = try (args.groupName ?? (machine ? policy.runnerGroup(args.serviceName) : nil)).map(resolveKeyFileGroup)
    handedOver = true
    return WrapTarget(folder: keyFolder, path: path, replacedPayload: replacedPayload, group: group)
}

// `rewrap` (docs/specs/aead-sessions-v1.md section 17.6): the key file's
// DEK, re-wrapped by the library without leaving it, written back over the
// file atomically with the file's owner, group and mode. The folder rules
// are `wrap --force`'s. On macOS a service has one KEK, so the new payload
// is under the same KEK as the old: a new salt and nonce, nothing more.
// Machine-scoped services are refused: their KEK is usable only by their
// LaunchDaemons, and moving a service to a new KEK means a new service name.
func runRewrap(_ args: RewrapArgs) throws {
    try validateServiceCharset(args.serviceName)
    let service = args.serviceName.lowercased()
    let policy = try loadPolicy()
    guard !policy.isMachineScoped(service) else {
        throw CLIError("rewrap is for user-scoped services, and the policy lists \"\(service)\" in MachineServices: a machine KEK is usable only by the service's LaunchDaemons, and a service's KEK is never replaced in place -- move to a new service name and wrap the DEK under it")
    }

    // 1. The folder, as `wrap --force` checks it, and the file, which must
    // be a wrapped key (openReplaceableKeyFile).
    try refuseParentReferencesAsRoot(args.keyFilePath)
    let keyFolder = try openRealFolder(args.keyFilePath, what: "--key-file-path")
    defer { keyFolder.close() }
    try refuseHkdfGuardOwnLocations(keyFolder, display: args.keyFilePath, machineKeyFolder: policy.machineKeyFolder)
    try requireKeyFileRoot(keyFolder, display: args.keyFilePath, policy: policy)
    guard let existing = try openReplaceableKeyFile(keyFolder, display: args.keyFilePath) else {
        throw CLIError("\(args.keyFilePath): ERR_FILE_NOT_FOUND: \(describeStatus(-32))")
    }
    var info = stat()
    let statted = fstat(existing.fd, &info) == 0
    close(existing.fd)
    guard statted else {
        throw CLIError("failed to stat \(args.keyFilePath): \(String(cString: strerror(errno)))")
    }

    // 2. The new file must be able to keep the old one's owner and group,
    // checked before the KEK is used (spec §17.6 step 2).
    if let refusal = rewrapOwnershipRefusal(owner: info.st_uid, group: info.st_gid) {
        throw CLIError("\(args.keyFilePath): \(refusal); nothing was changed")
    }

    // 3. The key file, with every check hkdfguard_open_file makes.
    var old = [UInt8](repeating: 0, count: wrappedPayloadLength)
    var oldLen = Int32(old.count)
    let rc = hkdfguard_open_file(args.keyFilePath, &old, &oldLen)
    guard rc == HKDFGuardStatus.success.rawValue else {
        throw CLIError("\(args.keyFilePath): \(statusNames[rc] ?? "status \(rc)"): \(describeStatus(rc))")
    }

    // 4. Fingerprints, before the KEK is used (spec §17.6 step 4). On the
    // Mac a service has one KEK and a re-wrap keeps it, so the file must
    // already be under it: --fingerprint only says which KEK that must be.
    // A file under another KEK could not be unwrapped at all.
    let current = readKekFingerprint(service: service)
    guard current.status == HKDFGuardStatus.success.rawValue else {
        throw CLIError("service \"\(service)\": \(statusNames[current.status] ?? "status \(current.status)"): \(describeStatus(current.status)); nothing was changed")
    }
    let inFile = Array(old.prefix(fingerprintLength))
    if let expected = args.expectedFingerprint, expected != current.fingerprint {
        throw CLIError("service \"\(service)\"'s KEK is \(hexString(current.fingerprint)), not the --fingerprint given (\(hexString(expected))); nothing was changed")
    }
    guard inFile == current.fingerprint else {
        throw CLIError("\(args.keyFilePath): ERR_KEK_FINGERPRINT_MISMATCH: it is under KEK \(hexString(inFile)), not service \"\(service)\"'s KEK \(hexString(current.fingerprint)); a re-wrap keeps the KEK, so this file can't be re-wrapped under this service -- nothing was changed")
    }

    // 5. The re-wrap, in the library, without event 1016 yet; then the new
    // payload must be under the KEK read in step 4.
    var new = [UInt8](repeating: 0, count: wrappedPayloadLength)
    let wrapped = hkdfguardRewrapKeyFile(service, old, oldLen, &new)
    guard wrapped == HKDFGuardStatus.success.rawValue else {
        throw CLIError("\(args.keyFilePath): \(statusNames[wrapped] ?? "status \(wrapped)"): \(describeStatus(wrapped))")
    }
    guard Array(new.prefix(fingerprintLength)) == current.fingerprint else {
        _ = hkdfguardRewrapNotReplaced(service, HKDFGuardStatus.fingerprintMismatch.rawValue, args.keyFilePath)
        throw CLIError("\(args.keyFilePath): ERR_KEK_FINGERPRINT_MISMATCH: service \"\(service)\"'s KEK changed while the file was being re-wrapped; nothing was written -- check the service, then run the command again")
    }

    // 6. Replaced atomically, only if it still holds what was read, with
    // its owner and group, and its mode restricted to 0640 (owner read
    // always set); its old contents are then overwritten. 7. Event 1016
    // only once the file is replaced, 2005 naming it otherwise. Ctrl-C and
    // the like are held back, so that a replaced file is also recorded.
    let signals = HeldSignals()
    defer { signals.release() }
    do {
        try writeWrappedKeyFile(keyFolder, display: args.keyFilePath, bytes: new, replacing: .rewrap(old), group: nil)
    } catch let warning as PublishedWithWarning {
        // Replaced, then something after failed: still a replacement (C2).
        _ = hkdfguardRewrapReplaced(service, old, new, args.keyFilePath)
        throw CLIError(warning.description)
    } catch {
        _ = hkdfguardRewrapNotReplaced(service, HKDFGuardStatus.fileIO.rawValue, args.keyFilePath)
        throw error
    }
    _ = hkdfguardRewrapReplaced(service, old, new, args.keyFilePath)

    // 8. One line.
    print("re-wrapped \(args.keyFilePath) (service \"\(service)\"): old KEK \(hexString(inFile)), new KEK \(hexString(Array(new.prefix(fingerprintLength)))), dek_created_at \(rfc3339UTC(payloadCreatedAt(new)))")
}

/// A re-wrapped key file keeps its permission bits restricted to owner read
/// and write and group read, with owner read always set (spec §17.6 step 6):
/// 0400 stays 0400 and 0440 stays 0440; others' bits and group write are
/// dropped, never added.
func rewrapPermissions(_ mode: mode_t) -> mode_t {
    (mode & 0o640) | 0o400
}

/// Why the caller can't give a re-wrapped file the old one's owner and group
/// (spec §17.6 step 2), or nil: root can; anyone else must own the file and
/// be in its group (the effective group or a supplementary one).
func rewrapOwnershipRefusal(owner: uid_t, group: gid_t, euid: uid_t = geteuid(), egid: gid_t = getegid(),
                            groups: [gid_t] = supplementaryGroups()) -> String? {
    if euid == 0 {
        return nil
    }
    guard owner == euid else {
        return "it is owned by uid \(owner), and only that account or root can re-wrap it and keep its owner"
    }
    guard group == egid || groups.contains(group) else {
        return "its group is gid \(group), which this account is not in; a member of that group who owns the file, or root, must re-wrap it"
    }
    return nil
}

func supplementaryGroups() -> [gid_t] {
    let count = getgroups(0, nil)
    guard count > 0 else { return [] }
    var groups = [gid_t](repeating: 0, count: Int(count))
    let got = getgroups(count, &groups)
    return got > 0 ? Array(groups.prefix(Int(got))) : []
}

// Where dek_created_at sits in a payload (hkdfguard.h, "Buffer contract"):
// after the fingerprint, the suite id, the salt and the nonce.
let payloadCreatedAtOffset = fingerprintLength + 1 + 32 + 12

func payloadCreatedAt(_ payload: [UInt8]) -> UInt64 {
    payload[payloadCreatedAtOffset ..< payloadCreatedAtOffset + 8].reversed().reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
}

// Seconds since 1970 as RFC 3339 UTC, e.g. 2026-12-16T09:30:00Z.
func rfc3339UTC(_ seconds: UInt64) -> String {
    let formatter = ISO8601DateFormatter()
    formatter.timeZone = TimeZone(identifier: "UTC")
    return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(seconds)))
}

// MARK: - Machine-scoped services (production mode; see MachineScope.swift)

// `provision` for a machine-scoped service: the security admin, as root;
// the KEK itself is created by a one-off LaunchDaemon job, since one made
// from this (login) session would be unusable by the service's daemons.
func runProvisionMachine(service: String, policy: CLIPolicy) throws {
    try requireAdminRole(.security, policy: policy, service: service, command: "provision")
    let (existsStatus, existed) = kekExistsStatus(service: service)
    guard existsStatus == HKDFGuardStatus.success.rawValue else {
        throw CLIError("can't check for an existing machine KEK for service \"\(service)\": \(describeStatus(existsStatus))")
    }
    let result = try runSystemJob(.provision, service: service)
    guard result.status == HKDFGuardStatus.success.rawValue else {
        throw CLIError("creating the machine KEK for service \"\(service)\" failed: \(describeStatus(result.status)) (details: `log show --last 5m --predicate 'subsystem == \"com.hkdfguard\"'`)")
    }
    let (status, fingerprint) = readKekFingerprint(service: service)
    guard status == HKDFGuardStatus.success.rawValue else {
        throw CLIError("the machine KEK for service \"\(service)\" exists but its fingerprint could not be read: \(describeStatus(status))")
    }
    let group = policy.runnerGroup(service) ?? "(none: root only)"
    let suite = kekSuiteName(service: service) ?? "unknown"
    if existed {
        print("machine KEK already provisioned for service \"\(service)\"; verified, nothing to do (runner group: \(group), suite: \(suite))")
        print("fingerprint: \(hexString(fingerprint)) -- confirm it matches the one recorded when this service was provisioned")
    } else {
        print("machine KEK provisioned for service \"\(service)\" at \(policy.keyFilePath(service)) (runner group: \(group), suite: \(suite))")
        print("fingerprint: \(hexString(fingerprint)) -- record this; retire requires it")
    }
}

// `retire` for a machine-scoped service: the security admin, as root.
// Deletes the KEK file; nothing else holds the key.
func runRetireMachine(service: String, confirmation: RetireConfirmation, policy: CLIPolicy) throws {
    try requireAdminRole(.security, policy: policy, service: service, command: "retire")
    switch confirmation {
    case .fingerprint(let expected):
        let (status, current) = readKekFingerprint(service: service)
        switch status {
        case HKDFGuardStatus.success.rawValue:
            break
        case HKDFGuardStatus.kekNotFound.rawValue:
            throw CLIError("no machine KEK exists for service \"\(service)\"; nothing to retire")
        case HKDFGuardStatus.kekCorrupted.rawValue:
            throw CLIError("the machine KEK file for service \"\(service)\" is not one this library wrote, root doesn't control it, or its group is not the RunnerGroup the policy names now (the log says which: `log show --last 5m --predicate 'subsystem == \"com.hkdfguard\"'`); if its ownership, group or permissions are the cause, restore them and retire again; if its content is corrupt, retire it with --corrupt")
        default:
            throw CLIError("cannot read the machine KEK's fingerprint for service \"\(service)\": \(describeStatus(status)); refusing to retire a KEK that cannot be confirmed")
        }
        guard current == expected else {
            throw CLIError("fingerprint mismatch for service \"\(service)\": the current machine KEK is \(hexString(current)), not \(hexString(expected)); nothing was deleted")
        }
        // The file that is deleted is the one opened here, so it is the one
        // whose fingerprint is confirmed: a file put in its place since the
        // library read it is refused, not deleted on the old one's word.
        try deleteMachineKeyFile(policy: policy, service: service) { content in
            guard let parts = decodeMachineKeyFileParts(content), parts.fingerprint == expected else {
                throw CLIError("the machine KEK file for service \"\(service)\" changed after its fingerprint was confirmed; nothing was deleted -- check `\(programName) status` and retire again")
            }
        }
        auditKekRetired(service: service, fingerprint: expected, scope: "machine")
        print("retired machine KEK for service \"\(service)\" (fingerprint \(hexString(expected)))")
        print("no payload wrapped under it unwraps now -- unless the KEK file is restored from an APFS snapshot or a backup taken before this retire")
    case .corrupt:
        let (status, _) = kekExistsStatus(service: service)
        guard status == HKDFGuardStatus.kekCorrupted.rawValue else {
            throw CLIError(status == HKDFGuardStatus.success.rawValue
                ? "the machine KEK for service \"\(service)\" is not corrupt (or absent); nothing was deleted -- retire a valid KEK with --fingerprint"
                : "cannot inspect the machine KEK for service \"\(service)\": \(describeStatus(status)); nothing was deleted")
        }
        try retireCorruptMachineKeyFile(policy: policy, service: service)
        auditKekRetired(service: service, fingerprint: [], scope: "machine")
        print("retired corrupt machine KEK file for service \"\(service)\"; it can now be provisioned again")
    }
}

// `wrap` or `protect` under a machine KEK: the wrap itself runs in a one-off
// LaunchDaemon job (only the system context can use the key), the DEK -- or,
// with `secretName`, the secret's block -- handed over through a FIFO. The
// caller checked the deployment admin's role.
func wrapDekInSystemContext(service: String, dek: UnsafeRawBufferPointer, secretName: String? = nil) throws -> [UInt8] {
    let result = try runSystemJob(secretName == nil ? .wrap : .protect, service: service, dek: dek, secretName: secretName)
    guard result.status == HKDFGuardStatus.success.rawValue else {
        if result.status == HKDFGuardStatus.kekNotFound.rawValue {
            throw CLIError("no machine KEK exists for service \"\(service)\"; a security admin must run `sudo \(programName) provision --service-name \(service)` first")
        }
        throw CLIError("\(secretName == nil ? "hkdfguard_wrap_dek" : "hkdfguard_wrap_secret") failed in the system job: \(describeStatus(result.status))")
    }
    return result.payload
}

// MARK: - decrypt (docs/specs/aead-sessions-v1.md section 15)

// The CLI's own failure categories (section 15.6): stable stems the tests
// match on every platform.
let valueMalformedMessage = "value is not a valid encrypted value"
let plaintextNotTextMessage = "plaintext is not printable text; use --raw or --base64"
// The most text a value may be, from any source.
let maxValueInputLength = 1 << 20
// What hkdfguard_encrypt adds to a plaintext: a 12-byte nonce and a
// 16-byte tag (HKDFGUARD_AEAD_OVERHEAD).
let aeadOverhead = 28

// A page-aligned buffer, locked into RAM where the system allows it, and
// zeroed before it is unlocked and freed. Everything `decrypt` holds -- the
// value, the associated data, the plaintext and its rendering -- lives in
// one of these and is never turned into a String or Data, whose copies
// nothing could zero. Never grown: its size is fixed when it is made.
final class LockedScratch {
    let bytes: UnsafeMutableRawBufferPointer
    private let locked: Bool

    init(byteCount: Int, what: String) {
        let pageSize = Int(getpagesize())
        let size = max(pageSize, (byteCount + pageSize - 1) / pageSize * pageSize)
        bytes = UnsafeMutableRawBufferPointer.allocate(byteCount: size, alignment: pageSize)
        bytes.initializeMemory(as: UInt8.self, repeating: 0)
        locked = mlock(bytes.baseAddress!, size) == 0
        if !locked {
            writeStderr("warning: could not lock \(what) into memory (mlock: \(String(cString: strerror(errno)))); it could be written to swap\n")
        }
    }

    deinit {
        _ = memset_s(bytes.baseAddress!, bytes.count, 0, bytes.count)
        if locked { munlock(bytes.baseAddress!, bytes.count) }
        bytes.deallocate()
    }
}

// Strict UTF-8 (RFC 3629): no overlong forms, no surrogates, nothing past
// U+10FFFF. Reads the bytes in place.
func isValidUTF8(_ bytes: UnsafeRawBufferPointer) -> Bool {
    var i = 0
    let n = bytes.count
    while i < n {
        let b0 = bytes[i]
        if b0 < 0x80 { i += 1; continue }
        let length: Int
        var lo: UInt8 = 0x80, hi: UInt8 = 0xBF // the second byte's range
        switch b0 {
        case 0xC2...0xDF: length = 2
        case 0xE0: length = 3; lo = 0xA0
        case 0xE1...0xEC, 0xEE...0xEF: length = 3
        case 0xED: length = 3; hi = 0x9F
        case 0xF0: length = 4; lo = 0x90
        case 0xF1...0xF3: length = 4
        case 0xF4: length = 4; hi = 0x8F
        default: return false
        }
        guard i + length <= n, bytes[i + 1] >= lo, bytes[i + 1] <= hi else { return false }
        for k in 2..<max(2, length) where bytes[i + k] < 0x80 || bytes[i + k] > 0xBF {
            return false
        }
        i += length
    }
    return true
}

// Whether valid UTF-8 `text` holds a character that could rewrite a
// terminal: a C0 control other than TAB or LF, DEL, or a C1 control
// (U+0080-U+009F, encoded C2 80 - C2 9F).
func hasTerminalControls(_ text: UnsafeRawBufferPointer) -> Bool {
    for i in 0..<text.count {
        let b = text[i]
        if (b < 0x20 && b != 0x09 && b != 0x0A) || b == 0x7F {
            return true
        }
        if b == 0xC2, i + 1 < text.count, text[i + 1] >= 0x80, text[i + 1] <= 0x9F {
            return true
        }
    }
    return false
}

// Standard, padded base64 of `input`, written into `out` (at least
// 4 * ceil(count / 3) bytes); returns how many bytes it wrote. Straight
// into the caller's locked buffer: base64 of the plaintext is the
// plaintext, and gets no copy of its own.
func encodeBase64(_ input: UnsafeRawBufferPointer, into out: UnsafeMutableRawBufferPointer) -> Int {
    let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
    var o = 0
    var i = 0
    while i < input.count {
        let remaining = input.count - i
        let b0 = UInt32(input[i])
        let b1 = remaining > 1 ? UInt32(input[i + 1]) : 0
        let b2 = remaining > 2 ? UInt32(input[i + 2]) : 0
        let triple = b0 << 16 | b1 << 8 | b2
        out[o] = alphabet[Int(triple >> 18 & 0x3F)]
        out[o + 1] = alphabet[Int(triple >> 12 & 0x3F)]
        out[o + 2] = remaining > 1 ? alphabet[Int(triple >> 6 & 0x3F)] : 0x3D
        out[o + 3] = remaining > 2 ? alphabet[Int(triple & 0x3F)] : 0x3D
        o += 4
        i += 3
    }
    return o
}

// Reads the value into `buffer` (maxValueInputLength + 1 bytes) and returns
// its length. From stdin or a file, one trailing LF or CRLF is dropped
// (section 15.2); an argument is taken exactly as given. Empty or oversized
// input is VALUE_MALFORMED.
func readValue(_ source: ValueSource, into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
    let fd: Int32
    switch source {
    case .argument(let text):
        let count = text.utf8.count
        guard count > 0, count <= maxValueInputLength else { throw CLIError(valueMalformedMessage) }
        var mutableText = text
        mutableText.withUTF8 { utf8 in
            buffer.copyMemory(from: UnsafeRawBufferPointer(utf8))
        }
        return count
    case .stdin:
        fd = STDIN_FILENO
    case .file(let path):
        // Ciphertext: no owner or mode rule, unlike --dek-file. But never
        // through a symlink at the final component, only a regular file
        // (O_NONBLOCK so a FIFO can't block the open), and a bounded read.
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            throw CLIError("--value-file \(path): \(String(cString: strerror(errno)))")
        }
        var st = stat()
        guard fstat(fd, &st) == 0 else {
            let message = String(cString: strerror(errno))
            close(fd)
            throw CLIError("--value-file \(path): \(message)")
        }
        guard st.st_mode & S_IFMT == S_IFREG else {
            close(fd)
            throw CLIError("--value-file \(path): not a regular file")
        }
    }
    defer {
        if case .file = source { close(fd) }
    }
    // Until EOF, or one byte past the limit: enough to know it is too long.
    var total = 0
    while total < buffer.count {
        let n = read(fd, buffer.baseAddress! + total, buffer.count - total)
        if n < 0 {
            if errno == EINTR { continue }
            throw CLIError(valueMalformedMessage)
        }
        if n == 0 { break }
        total += n
    }
    guard total <= maxValueInputLength else { throw CLIError(valueMalformedMessage) }
    if total >= 2 && buffer[total - 2] == 0x0D && buffer[total - 1] == 0x0A {
        total -= 2
    } else if total >= 1 && buffer[total - 1] == 0x0A {
        total -= 1
    }
    guard total > 0 else { throw CLIError(valueMalformedMessage) }
    return total
}

// The plaintext capacity a value needs: its decoded length less the nonce
// and tag, or 0 for text too malformed to size (the library then refuses it
// as CIPHERTEXT_MALFORMED before anything else).
func plaintextCapacity(_ value: UnsafeRawBufferPointer) -> Int {
    guard value.count > 0, value.count % 4 == 0 else { return 0 }
    var padding = 0
    if value[value.count - 1] == 0x3D {
        padding = value[value.count - 2] == 0x3D ? 2 : 1
    }
    return max(0, value.count / 4 * 3 - padding - aeadOverhead)
}

// "HKDFGUARD_ERR_<NAME>: <description>" for a library failure (section 15.6).
func describeLibraryFailure(_ code: Int32) -> String {
    "HKDFGUARD_\(statusNames[code] ?? "ERR_\(code)"): \(describeStatus(code))"
}

func runDecrypt(_ args: DecryptArgs) throws {
    try validateServiceCharset(args.serviceName)
    guard !args.keyFilePath.utf8.contains(0) else {
        throw CLIError("--key-file-path must not contain a NUL byte")
    }
    let policy = try loadPolicy()
    if policy.isMachineScoped(args.serviceName) {
        try requireOwnSession(policy: policy, service: args.serviceName.lowercased())
    }

    let valueScratch = LockedScratch(byteCount: maxValueInputLength + 1, what: "the encrypted value")
    let valueLength = try readValue(args.value, into: valueScratch.bytes)
    let value = UnsafeRawBufferPointer(rebasing: valueScratch.bytes[0..<valueLength])

    // The ports' associated data: the prefix and the secret name, with ASCII
    // a-z upper-cased and every other character unchanged, as UTF-8.
    let aadLength: Int
    switch args.aad {
    case .empty: aadLength = 0
    case .hex(let bytes): aadLength = bytes.count
    case .purpose(let prefix, let secretName): aadLength = prefix.utf8.count + secretName.utf8.count
    }
    let aadScratch = LockedScratch(byteCount: aadLength, what: "the associated data")
    switch args.aad {
    case .empty:
        break
    case .hex(let bytes):
        aadScratch.bytes.copyBytes(from: bytes)
    case .purpose(let prefix, let secretName):
        var o = 0
        for byte in prefix.utf8 {
            aadScratch.bytes[o] = byte
            o += 1
        }
        for byte in secretName.utf8 {
            aadScratch.bytes[o] = (0x61...0x7A).contains(byte) ? byte - 0x20 : byte
            o += 1
        }
    }

    let capacity = plaintextCapacity(value)
    let plaintextScratch = LockedScratch(byteCount: capacity, what: "the plaintext")
    var outLength = Int32(capacity) // at most 3/4 of 1 MiB
    let status = args.serviceName.withCString { service in
        args.keyFilePath.withCString { path in
            hkdfguard_decrypt(
                service, path, args.algorithm,
                aadLength == 0 ? nil : aadScratch.bytes.baseAddress!.assumingMemoryBound(to: UInt8.self),
                Int32(aadLength),
                value.baseAddress!.assumingMemoryBound(to: CChar.self), Int32(valueLength),
                capacity == 0 ? nil : plaintextScratch.bytes.baseAddress!.assumingMemoryBound(to: UInt8.self),
                &outLength
            )
        }
    }
    switch status {
    case HKDFGuardStatus.success.rawValue:
        break
    case HKDFGuardStatus.ciphertextMalformed.rawValue, HKDFGuardStatus.outputBufferTooSmall.rawValue: // or a value the sizing misread
        throw CLIError(valueMalformedMessage)
    default:
        throw CLIError(describeLibraryFailure(status))
    }
    guard outLength >= 0, Int(outLength) <= capacity else {
        throw CLIError(describeLibraryFailure(HKDFGuardStatus.internalError.rawValue))
    }
    let plaintext = UnsafeRawBufferPointer(rebasing: plaintextScratch.bytes[0..<Int(outLength)])

    // Rendered into its own locked buffer, sized once.
    let rendered = LockedScratch(byteCount: (plaintext.count + 2) / 3 * 4 + 1, what: "the plaintext")
    var renderedLength = 0
    switch args.output {
    case .raw:
        rendered.bytes.copyMemory(from: plaintext)
        renderedLength = plaintext.count
    case .base64:
        renderedLength = encodeBase64(plaintext, into: rendered.bytes)
        rendered.bytes[renderedLength] = 0x0A
        renderedLength += 1
    case .text:
        guard isValidUTF8(plaintext) else { throw CLIError(plaintextNotTextMessage) }
        if isatty(STDOUT_FILENO) == 1 && hasTerminalControls(plaintext) {
            throw CLIError(plaintextNotTextMessage)
        }
        rendered.bytes.copyMemory(from: plaintext)
        rendered.bytes[plaintext.count] = 0x0A
        renderedLength = plaintext.count + 1
    }
    try writeAll(
        fd: STDOUT_FILENO,
        bytes: UnsafeBufferPointer(rebasing: rendered.bytes.bindMemory(to: UInt8.self)[0..<renderedLength]),
        context: "the plaintext to stdout"
    )
}

// MARK: - Entry point

// Runs a command body; a runtime failure prints the error and exits 1 --
// distinct from an argument-parsing failure (exit 2) below.
func runOrExit(_ body: () throws -> Void) -> Never {
    do {
        try body()
        exit(0)
    } catch {
        writeStderr("error: \(error)\n")
        exit(1)
    }
}

// A write past RLIMIT_FSIZE fails with EFBIG instead of killing the process,
// so writeWrappedKeyFile still removes the temporary file it created.
signal(SIGXFSZ, SIG_IGN)
// A closed pipe -- stdout to a `head` that has exited, a system job's DEK
// channel whose reader died -- is a failed write (EPIPE, exit 1) that the
// caller reports and cleans up after, never a silent SIGPIPE death
// (security review C7).
signal(SIGPIPE, SIG_IGN)

// As root, before any library function is called: this executable, the
// libhkdfguard it loaded and every other non-system image must be root's and
// writable by root alone, whatever the command. Otherwise whoever can write
// one -- a build tree the executable's rpath still points into, say -- has
// their code used as root the next time an administrator runs `sudo
// hkdfguard`. This runs after dyld loaded those images, so their
// initializers have already run: it refuses to go on with them, it does
// not keep them from loading (see rootOwnedSelf). (The system job checks
// the same again before it hands the executable to launchd.)
if geteuid() == 0 {
    do {
        _ = try rootOwnedSelf()
    } catch {
        writeStderr("error: \(error)\n")
        exit(1)
    }
}

// Before anything is read: this process holds a plaintext DEK, so it must
// not be dumpable or debuggable by other processes of the same user. Refuse
// to run rather than handle a DEK unprotected.
#if HKDFGUARD_STRICT_HARDENING
let hardenStatus = hkdfguard_harden_process_with_flags(hardenRequireProtectedSignature)
let hardenHint = " -- this distribution build must be signed with the Hardened Runtime and without get-task-allow"
#else
let hardenStatus = hkdfguard_harden_process()
let hardenHint = ""
#endif
guard hardenStatus == HKDFGuardStatus.success.rawValue else {
    writeStderr("error: \(describeStatus(hardenStatus))\(hardenHint); refusing to handle key material\n")
    exit(1)
}

do {
    switch try parseArgs(CommandLine.arguments) {
    case .help:
        printUsage()
        exit(0)
    case .provision(let args):
        runOrExit { try runProvision(args) }
    case .wrap(let args):
        runOrExit { try runWrap(args) }
    case .retire(let args):
        runOrExit { try runRetire(args) }
    case .status(let serviceName):
        runOrExit { try runStatus(serviceName: serviceName) }
    case .rewrap(let args):
        runOrExit { try runRewrap(args) }
    case .decrypt(let args):
        runOrExit { try runDecrypt(args) }
    case .deliveryKey(let args):
        runOrExit { try runDeliveryKey(args) }
    case .deliverySigner(let args):
        runOrExit { try runDeliverySigner(args) }
    case .systemJob(let folder):
        runOrExit { try runSystemJobSide(folder: folder) }
    }
} catch {
    // An argument-parsing failure: print the error and usage, then exit 2.
    writeStderr("error: \(error)\n")
    printUsage()
    exit(2)
}
