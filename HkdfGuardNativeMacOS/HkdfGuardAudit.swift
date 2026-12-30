//
//  HkdfGuardAudit.swift
//  HkdfGuardNativeMacOS
//
//  The audit trail: one unified-log record per security-relevant event.
//

import Foundation
import CryptoKit
import os

// MARK: - Audit trail

// One system-log record per security-relevant event, written whatever the
// host does about logging :
// the same event IDs, meanings, fields and sentences, so one set of alerts
// reads all three.
//
// - Where. The unified log, subsystem `com.hkdfguard`, category `audit`:
//   `log show --predicate 'subsystem == "com.hkdfguard" AND category ==
//   "audit"'`, or Console. Every field is logged public (service names,
//   paths, fingerprints and payload hashes are not secrets), so nothing is
//   redacted as `<private>`.
// - Severity. The unified log has no "warning" level: info events are
//   `default` (notice), the level the log keeps on disk by default; warnings
//   are `error`; errors are `fault`.
// - What. `key=value` fields, then a sentence: the event, the C function,
//   the normalized service name, the result, and who called -- `uid`,
//   `euid`, `pid` and `exe`. Wrap and unwrap records also carry the KEK's
//   fingerprint and a SHA-256 of the wrapped payload, both public; the same
//   payload has the same hash in its wrap record and in every unwrap record.
// - Never. DEKs, KEKs, shared secrets, derived keys or plaintext. Caller
//   mistakes (INVALID_ARGUMENT, BUFFER_TOO_SMALL, INVALID_SERVICE_NAME) and
//   KEK_NOT_FOUND aren't audited either, as on Linux and Windows.
// - Differences from Linux. 1001 (KEK created off the policy's first choice)
//   never occurs: there is one provider, the Secure Enclave. The
//   unwrap-success record (1003) is always written: the macOS policy has no
//   counterpart of Linux's `[audit] unwrap_success` switch. The macOS-only refinements of
//   PROVIDER_ERROR (-96..-100) are audited as 2005, like PROVIDER_ERROR.
//
// Any process can write to the unified log, so these records are an audit
// aid, not tamper-proof evidence -- as with syslog and the Event Log.

/// The C function an audit event belongs to.
enum AuditOp: String {
    case createKek = "hkdfguard_create_kek"
    case kekExists = "hkdfguard_kek_exists"
    case kekFingerprint = "hkdfguard_kek_fingerprint"
    case kekSuite = "hkdfguard_kek_suite"
    case wrap = "hkdfguard_wrap_dek"
    case generateAndWrap = "hkdfguard_generate_and_wrap_dek"
    case unwrap = "hkdfguard_unwrap_dek"
    case rewrap = "hkdfguard_rewrap_dek"
    case openFile = "hkdfguard_open_file"
    case wrapSecret = "hkdfguard_wrap_secret"
    case unwrapSecret = "hkdfguard_unwrap_secret"
    case openSecretFile = "hkdfguard_open_secret_file"
    case encrypt = "hkdfguard_encrypt"
    case decrypt = "hkdfguard_decrypt"
    case encryptWrapped = "hkdfguard_encrypt_wrapped"
    case decryptWrapped = "hkdfguard_decrypt_wrapped"
    /// A session's background refresh: no C function, as Linux names it.
    case sessionRefresh = "session_refresh"
    // Envelope delivery (docs/specs/dek-delivery-v1.md §11): the command-line
    // tool's operations, which have no C function either.
    case wrapEnvelope = "wrap_envelope"
    case deliveryKeyCreate = "delivery_key_create"
    case deliveryKeyRotate = "delivery_key_rotate"
    case deliveryKeyRetire = "delivery_key_retire"
    case wrapPlaintextRefused = "wrap_plaintext_refused"
    // Sealed secrets (docs/specs/secret-delivery-v1.md §11).
    case protectEnvelope = "protect_envelope"
    case protectPlaintextRefused = "protect_plaintext_refused"
}

/// Event IDs: the Windows build's, number for number, as on Linux.
enum AuditEvent: Int {
    case kekCreated = 1000
    case kekCreatedFallback = 1001 // never on macOS: one provider
    case dekWrapped = 1002
    case dekUnwrapped = 1003
    case accessDenied = 2000
    case kekInvalid = 2002
    case integrityFailure = 2003
    case policyInvalid = 2004
    case operationFailed = 2005
    case plaintextKeyFile = 2006
    case setupCallsExceeded = 2007
    // Encrypt and decrypt sessions (spec §10): the same IDs on every platform.
    case sessionOpened = 1008
    case sessionResumed = 1009
    case sessionFailOpen = 1010
    case encryptionWarning = 1011
    case sessionMemoryUnlocked = 1012
    case sessionSuspended = 2009
    case encryptionLimit = 2010
    case decryptAuthFailures = 2011
    // Envelope delivery (docs/specs/dek-delivery-v1.md §11).
    case deliveryKeyCreated = 1013
    case deliveryKeyChanged = 1014
    case dekWrappedFromEnvelope = 1015
    case envelopeRefused = 2012
    case plaintextDeliveryRefused = 2013
    // DEK age and re-wrapping (docs/specs/aead-sessions-v1.md §17.7).
    case dekRewrapped = 1016
    // A sealed secret (docs/specs/secret-delivery-v1.md §11).
    case secretWrappedFromEnvelope = 1017
    case dekAgeLimit = 2014
}

enum AuditSeverity {
    case info, warning, error

    var logType: OSLogType {
        switch self {
        case .info: return .default
        case .warning: return .error
        case .error: return .fault
        }
    }
}

private let auditLog = Logger(subsystem: "com.hkdfguard", category: "audit")

/// When non-nil, every record is also appended here, prefixed with its
/// severity (`[info] `, `[warning] `, `[error] `) -- for the tests, which
/// filter by their own service names or paths (they run in parallel).
/// Compiled out of Release builds.
#if DEBUG || HKDFGUARD_FUZZING
let auditCapture = OSAllocatedUnfairLock<[String]?>(initialState: nil)
#endif

let auditProvider = "SECURE_ENCLAVE"

private let auditExecutable: String = {
    var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let length = proc_pidpath(getpid(), &buffer, UInt32(buffer.count))
    guard length > 0 else { return auditQuote(Array("(unknown)".utf8)) }
    return auditQuote(buffer[0..<min(Int(length), buffer.count)].map { UInt8(bitPattern: $0) })
}()

/// A double-quoted field value: printable ASCII
/// other than `"` and `\` is kept; everything else -- quotes, backslashes,
/// control characters (so no value can forge a second record) and any
/// non-ASCII byte -- is written as \xNN.
func auditQuote(_ bytes: [UInt8]) -> String {
    var out = "\""
    for byte in bytes {
        if (0x20..<0x7F).contains(byte) && byte != 0x22 && byte != 0x5C {
            out.unicodeScalars.append(Unicode.Scalar(byte))
        } else {
            out += String(format: "\\x%02x", byte)
        }
    }
    return out + "\""
}

func auditHex<Bytes: Sequence>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
    bytes.map { String(format: "%02x", $0) }.joined()
}

func auditKeychainName(_ mode: KeychainMode) -> String {
    switch mode {
    case .legacy: return "legacy"
    case .dataProtection: return "data-protection"
    }
}

/// The identity of the encrypt/decrypt session the current thread is
/// writing records for, if any: see `withAuditSessionIdentity`. A task
/// local, which a plain thread (the refresher's) has too.
private enum AuditSessionContext {
    @TaskLocal static var identity: (euid: uid_t, egid: gid_t)?
}

/// Runs `body`, adding `session_euid` and `session_egid` to every record it
/// writes (docs/specs/aead-sessions-v1.md §10). For records written on a
/// session's behalf: a refresh runs with the process's credentials, which
/// `uid` and `euid` show, and those need not be the identity the session
/// belongs to.
func withAuditSessionIdentity<T>(euid: uid_t, egid: gid_t, _ body: () -> T) -> T {
    AuditSessionContext.$identity.withValue((euid, egid)) { body() }
}

/// One record: the event's own fields, who called, the file it is about
/// (`labelled`, e.g. `key_file=`), then the sentence. A file comes after
/// who called, not among the event's own fields, as on Linux: a path can be
/// long, and must not push `uid`, `pid` and `exe` out of a truncated record.
func auditEmit(_ severity: AuditSeverity, _ event: AuditEvent, fields: String, message: String,
               labelled file: (label: String, path: [UInt8])? = nil) {
    let fileField = file.map { " \($0.label)=\(auditQuote($0.path))\(auditWorkingDirectory(for: $0.path))" } ?? ""
    let session = AuditSessionContext.identity.map { " session_euid=\($0.euid) session_egid=\($0.egid)" } ?? ""
    let line = "event=\(event.rawValue) \(fields) uid=\(getuid()) euid=\(geteuid())\(session) pid=\(getpid()) exe=\(auditExecutable)\(fileField) msg=\(auditQuote(Array(message.utf8)))"
    auditLog.log(level: severity.logType, "\(line, privacy: .public)")
    #if DEBUG || HKDFGUARD_FUZZING
    auditCapture.withLock { $0?.append("[\(severity)] " + line) }
    #endif
}

/// ` cwd=` and the working directory a relative path was resolved against,
/// after the path: without it the record names no file. Nothing for an
/// absolute path.
func auditWorkingDirectory(for path: [UInt8]) -> String {
    guard path.first != UInt8(ascii: "/") else { return "" }
    var buffer = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
    #if DEBUG || HKDFGUARD_FUZZING
    if WorkingDirectoryTestSeam.unreadable { return " cwd=\"(unknown)\"" }
    #endif
    guard getcwd(&buffer, buffer.count) != nil else { return " cwd=\"(unknown)\"" }
    return " cwd=\(auditQuote(buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }))"
}

/// A KEK was created (not merely found).
func auditKekCreated(service: String, mode: KeychainMode) {
    auditEmit(
        .info, .kekCreated,
        fields: "op=\(AuditOp.createKek.rawValue) service=\(auditQuote(Array(service.utf8))) provider=\(auditProvider) keychain=\(auditKeychainName(mode))",
        message: "KEK created on \(auditProvider)"
    )
}

/// A machine-scoped KEK was created (not merely found).
func auditMachineKekCreated(service: String, runnerGroup: String?) {
    auditEmit(
        .info, .kekCreated,
        fields: "op=\(AuditOp.createKek.rawValue) service=\(auditQuote(Array(service.utf8))) provider=\(auditProvider) keychain=machine runner_group=\(auditQuote(Array((runnerGroup ?? "(root only)").utf8)))",
        message: "machine KEK created on \(auditProvider)"
    )
}

/// A DEK was wrapped (`op` is wrap or generateAndWrap) or unwrapped
/// (`unwrap`). `payload` is the 133-byte payload produced or consumed:
/// public bytes, the first 32 of which are the KEK fingerprint.
func auditDekOperation(_ op: AuditOp, service: String, payload: UnsafeBufferPointer<UInt8>) {
    let unwrap = op == .unwrap
    let fingerprint = payload.count >= hkdfguardFingerprintLength
        ? auditHex(payload[0..<hkdfguardFingerprintLength]) : "(unavailable)"
    // A DEK the caller supplied was delivered in the clear (spec
    // dek-delivery-v1 §11). A wrap from an envelope writes event 1015
    // instead, and a DEK generated here was never delivered at all.
    let delivery = op == .wrap ? " delivery=plaintext" : ""
    // A wrap records when the DEK it made was created (spec §17.7): the
    // payload is this library's own output, so the value is the one it wrote.
    let created = unwrap ? "" : auditCreatedAt(payload)
    auditEmit(
        .info, unwrap ? .dekUnwrapped : .dekWrapped,
        fields: "op=\(op.rawValue) result=OK service=\(auditQuote(Array(service.utf8))) provider=\(auditProvider) kek_fingerprint=\(fingerprint) payload_sha256=\(auditHex(SHA256.hash(data: Data(payload))))\(created)\(delivery)",
        message: unwrap ? "DEK unwrapped" : "DEK wrapped"
    )
}

/// A secret was wrapped (`wrapSecret`) or unwrapped (`unwrapSecret`): the DEK
/// events' IDs and fields, plus the secret's name, which is public. Never the
/// secret.
func auditSecretOperation(_ op: AuditOp, service: String, name: String, payload: Data) {
    let unwrap = op == .unwrapSecret
    let created = unwrap ? "" : auditCreatedAt(payload)
    auditEmit(
        .info, unwrap ? .dekUnwrapped : .dekWrapped,
        fields: "op=\(op.rawValue) result=OK service=\(auditQuote(Array(service.utf8))) secret=\(auditQuote(Array(name.utf8))) provider=\(auditProvider) kek_fingerprint=\(auditHex(payload.prefix(hkdfguardFingerprintLength))) payload_sha256=\(auditHex(SHA256.hash(data: payload)))\(created)",
        message: unwrap ? "secret unwrapped" : "secret wrapped"
    )
}

/// ` dek_created_at=<seconds>` for a payload, or nothing if it isn't one.
func auditCreatedAt<Bytes: Collection>(_ payload: Bytes) -> String where Bytes.Element == UInt8 {
    payloadDekCreatedAt(payload).map { " dek_created_at=\($0)" } ?? ""
}

/// `op` failed with `code`, for `service`. Only the failures worth an
/// administrator's attention are written
func auditOperationFailed(_ op: AuditOp, service: String, code: Int32) {
    guard let status = HKDFGuardStatus(rawValue: code) else { return }
    let event: AuditEvent
    let severity: AuditSeverity
    let meaning: String
    switch status {
    case .keychainAccessDenied:
        (event, severity, meaning) = (.accessDenied, .warning, "the caller is not authorized to use this KEK")
    case .policyInvalid:
        (event, severity, meaning) = (.policyInvalid, .error, "the policy can't be trusted or used; every call fails closed until it is fixed")
    case .kekCorrupted:
        (event, severity, meaning) = (.kekInvalid, .error, "a KEK exists under this service name but is corrupt or not one this library would create; it was left untouched")
    case .decryptionFailed, .fingerprintMismatch, .payloadMalformed, .unsupportedCiphersuite:
        // Payload verdicts: an unwrap's, or a session's reveal (which runs
        // the same checks on a key file's payload).
        guard [.unwrap, .unwrapSecret, .rewrap, .encrypt, .decrypt, .encryptWrapped, .decryptWrapped, .sessionRefresh].contains(op) else { return }
        switch status {
        case .decryptionFailed: meaning = "the payload failed authentication: tampered with, or presented for the wrong service"
        case .fingerprintMismatch: meaning = "the payload was not wrapped under this service's current KEK"
        case .unsupportedCiphersuite: meaning = "the payload's format version is not one this build understands (corrupted, tampered with, or from a newer version)"
        default: meaning = "the payload is not a valid wrapped \(op == .unwrapSecret ? "secret" : "DEK") (truncated, corrupted, or tampered with)"
        }
        (event, severity) = (.integrityFailure, .warning)
    case .enclaveUnavailable, .encryptionFailed, .unexpectedOutputLength,
         .accessControlCreationFailed, .keyGenerationFailed, .keychainWriteFailed, .kekVerificationFailed, .keychainReadFailed:
        (event, severity, meaning) = (.operationFailed, .error, "the key provider or a cryptographic operation failed")
    case .memoryProtectionFailed:
        (event, severity, meaning) = (.operationFailed, .error, op == .wrapEnvelope || op == .protectEnvelope
            ? "the memory that holds the \(op == .wrapEnvelope ? "DEK" : "secret") could not be mapped or locked into RAM"
            : "the session's key memory could not be mapped or locked into RAM, and the policy requires it")
    case .fileMalformed, .fileInsecure, .fileIO:
        // Only the delivery operations report these here: the service's
        // delivery key or replay state (dek-delivery-v1 §11).
        guard [.wrapEnvelope, .protectEnvelope, .deliveryKeyCreate, .deliveryKeyRotate, .deliveryKeyRetire].contains(op) else { return }
        if status == .fileIO {
            (event, severity, meaning) = (.operationFailed, .error, "the delivery lock or replay state could not be read or written")
        } else {
            (event, severity, meaning) = (.integrityFailure, .warning, "the service's delivery key or replay state is malformed, or could have been replaced by someone else; it was not used")
        }
    default:
        return // caller mistakes, "not provisioned yet", and everything else
    }
    auditEmit(
        severity, event,
        fields: "op=\(op.rawValue) result=\(status.auditName)(\(code)) service=\(auditQuote(Array(service.utf8)))",
        message: "\(op.rawValue) failed: \(meaning)"
    )
}

/// Event 2005 for a key file the command-line tool's `rewrap` re-wrapped
/// but did not replace (spec §17.6 step 7): the file still holds its old
/// payload, and no event 1016 names the new one, which exists nowhere.
func auditRewrapNotReplaced(service: String, code: Int32, keyFile: [UInt8]) {
    let result = HKDFGuardStatus(rawValue: code).map { "\($0.auditName)(\(code))" } ?? "\(code)"
    auditEmit(
        .error, .operationFailed,
        fields: "op=\(AuditOp.rewrap.rawValue) result=\(result) service=\(auditQuote(Array(service.utf8)))",
        message: "\(AuditOp.rewrap.rawValue) failed: the DEK was re-wrapped but the key file was not replaced; it still holds its old payload",
        labelled: ("key_file", keyFile))
}

/// hkdfguard_open_file refused `path` as FILE_PLAINTEXT_KEY: it looks like
/// an unwrapped DEK. Names the file; none of its contents are logged.
func auditPlaintextKeyFile(path: [UInt8]) {
    auditEmit(
        .error, .plaintextKeyFile,
        fields: "op=\(AuditOp.openFile.rawValue) result=\(HKDFGuardStatus.fileUnprotectedKey.auditName)(\(HKDFGuardStatus.fileUnprotectedKey.rawValue))",
        message: "the file looks like an unwrapped DEK (32 raw bytes, or its base64 or hex), so it may be a plaintext key written to disk by mistake; none of its contents were returned. Treat that key as exposed: find out how the file was written, remove it, and re-mint the DEK",
        labelled: ("path", path))
}

/// `op` -- hkdfguard_open_file or hkdfguard_open_secret_file -- refused `path`
/// as FILE_OUTSIDE_ROOTS: it is not in a folder key files may be in. Event
/// 2003, as on Linux: a caller steered at a file it shouldn't read. (Its other
/// refusals of an untrusted or malformed file are not recorded by
/// hkdfguard_open_file itself.)
func auditKeyFileOutsideRoots(_ op: AuditOp, path: [UInt8]) {
    auditEmit(
        .warning, .integrityFailure,
        fields: "op=\(op.rawValue) result=\(HKDFGuardStatus.fileOutsideRoots.auditName)(\(HKDFGuardStatus.fileOutsideRoots.rawValue))",
        message: "\(op.rawValue) refused a key file: it is not under a folder key files may be in (KeyFileRoots, or the defaults); it was not opened",
        labelled: ("path", path))
}

// MARK: - Encrypt and decrypt sessions
//
// docs/specs/aead-sessions-v1.md §10. Every record names the service and
// the key file -- or, for a wrapped-key session (§16.10), `key_source=payload`
// and the payload's `payload_sha256`; none carries a key, a plaintext,
// caller AAD or a value.

/// Where a session's DEK comes from, as its records name it.
enum AuditKeySource: Equatable {
    /// A key file: `key_file=`, after who called.
    case keyFile([UInt8])
    /// A payload the caller passes: `key_source=payload` and
    /// `payload_sha256=` at the end of the event's fields, and no `key_file`.
    case payload(sha256: Data)

    /// What a record's sentence calls the key.
    var noun: String {
        switch self {
        case .keyFile: return "key file"
        case .payload: return "wrapped key"
        }
    }

    var encryptOp: AuditOp {
        switch self {
        case .keyFile: return .encrypt
        case .payload: return .encryptWrapped
        }
    }

    var decryptOp: AuditOp {
        switch self {
        case .keyFile: return .decrypt
        case .payload: return .decryptWrapped
        }
    }
}

/// A session record: `key_file=` after who called, or the payload's fields
/// at the end of the event's own.
private func auditEmit(_ severity: AuditSeverity, _ event: AuditEvent, fields: String, message: String, source: AuditKeySource) {
    switch source {
    case .keyFile(let path):
        auditEmit(severity, event, fields: fields, message: message, labelled: ("key_file", path))
    case .payload(let sha256):
        auditEmit(severity, event, fields: "\(fields) key_source=payload payload_sha256=\(auditHex(sha256))", message: message)
    }
}

/// `op` refused the key file at `path`: event 2006 for what looks like a
/// plaintext key, 2003 for one that could have been replaced, or that isn't
/// a well-formed payload (spec §10); other refusals (missing, unreadable)
/// are not audited, as `hkdfguard_open_file`'s aren't.
func auditSessionKeyFileRefused(_ op: AuditOp, path: [UInt8], code: Int32) {
    guard let status = HKDFGuardStatus(rawValue: code) else { return }
    let meaning: String
    switch status {
    case .fileUnprotectedKey:
        auditEmit(
            .error, .plaintextKeyFile,
            fields: "op=\(op.rawValue) result=\(status.auditName)(\(code))",
            message: "the file looks like an unwrapped DEK (32 raw bytes, or its base64 or hex), so it may be a plaintext key written to disk by mistake; none of its contents were used. Treat that key as exposed: find out how the file was written, remove it, and re-mint the DEK",
            labelled: ("path", path))
        return
    case .fileInsecure:
        meaning = "the key file, or a folder deciding what its path names, could have been replaced by someone other than its owner or root; it was not read"
    case .fileOutsideRoots:
        meaning = "the key file is not under a folder key files may be in (KeyFileRoots, or the defaults); it was not opened"
    case .fileMalformed, .fileTooShort, .fileTooLong:
        meaning = "the key file is not a well-formed wrapped payload (truncated, corrupted, or tampered with)"
    default:
        return
    }
    auditEmit(
        .warning, .integrityFailure,
        fields: "op=\(op.rawValue) result=\(status.auditName)(\(code))",
        message: "\(op.rawValue) refused a key file: \(meaning)",
        labelled: ("path", path))
}

/// What a session runs under, for its opening record.
struct AuditSessionOpened {
    var op: AuditOp
    var service: String
    var source: AuditKeySource
    /// The session's payload: public bytes, whose first 32 are the KEK
    /// fingerprint, and whose hash ties the session to the wrap that made it.
    var payload: Data
    var refreshSeconds: UInt32
    var maxRefreshFailures: UInt32
    var idleSeconds: UInt32
    /// `SessionMemoryProtection` bits.
    var memoryProtection: UInt32
}

/// A session was opened: event 1008, and with fail-open (F = 0) event 1010
/// as well.
func auditSessionOpened(_ s: AuditSessionOpened) {
    let fingerprint = s.payload.count >= hkdfguardFingerprintLength
        ? auditHex(s.payload.prefix(hkdfguardFingerprintLength)) : "(unavailable)"
    var fields = "op=\(s.op.rawValue) result=OK service=\(auditQuote(Array(s.service.utf8))) provider=\(auditProvider) kek_fingerprint=\(fingerprint) payload_sha256=\(auditHex(SHA256.hash(data: s.payload)))\(auditCreatedAt(s.payload)) refresh_seconds=\(s.refreshSeconds) max_refresh_failures=\(s.maxRefreshFailures) idle_seconds=\(s.idleSeconds) memory_protection=\(String(format: "0x%02x", s.memoryProtection))"
    // 1008 and 1010 carry payload_sha256 for every session; a wrapped-key
    // session's adds key_source, and names no key file.
    var keyFile: (label: String, path: [UInt8])?
    switch s.source {
    case .keyFile(let path): keyFile = ("key_file", path)
    case .payload: fields += " key_source=payload"
    }
    auditEmit(.info, .sessionOpened, fields: fields,
              message: "session opened: the \(s.source.noun)'s DEK is cached in protected memory",
              labelled: keyFile)
    if s.maxRefreshFailures == 0 {
        auditEmit(.warning, .sessionFailOpen, fields: fields,
                  message: "session opened fail-open (SessionMaxRefreshFailures 0): its keys are kept however many refreshes fail, so revoking the KEK does not stop this process encrypting and decrypting with them",
                  labelled: keyFile)
    }
}

/// A suspended session's refresh succeeded: event 1009. `failures` is how
/// many had failed in a row before it.
func auditSessionResumed(service: String, source: AuditKeySource, failures: UInt32) {
    auditEmit(.info, .sessionResumed,
              fields: "op=\(AuditOp.sessionRefresh.rawValue) result=OK service=\(auditQuote(Array(service.utf8))) failures=\(failures)",
              message: "session resumed: a refresh revealed the same DEK again",
              source: source)
}

/// Why a session was suspended (event 2009).
enum AuditSuspendReason: String {
    /// F refreshes in a row failed.
    case refreshFailures = "refresh_failures"
    /// A call found the last good reveal older than R × (F + 1).
    case expired
}

/// A session's keys were wiped and its calls now fail with
/// SESSION_SUSPENDED: event 2009. `lastResult` is the last failure's code
/// name, or `TIMEOUT`.
func auditSessionSuspended(_ op: AuditOp, service: String, source: AuditKeySource, reason: AuditSuspendReason,
                           failures: UInt32, lastResult: String) {
    let code = HKDFGuardStatus.sessionSuspended.rawValue
    auditEmit(.error, .sessionSuspended,
              fields: "op=\(op.rawValue) result=SESSION_SUSPENDED(\(code)) service=\(auditQuote(Array(service.utf8))) reason=\(reason.rawValue) failures=\(failures) last_result=\(lastResult)",
              message: "session suspended: its DEK could not be revealed again from the \(source.noun) and KEK, so its keys were wiped; encrypt and decrypt with this \(source.noun) fail until a refresh succeeds",
              source: source)
}

/// A key reached its encryption warning threshold: event 1011.
func auditEncryptionWarning(service: String, source: AuditKeySource, algorithm: String, count: UInt64, limit: UInt64) {
    auditEmit(.warning, .encryptionWarning,
              fields: "op=\(source.encryptOp.rawValue) result=OK service=\(auditQuote(Array(service.utf8))) algorithm=\(algorithm) count=\(count) limit=\(limit)",
              message: "this key is nearing its encryption limit in this process (random nonces); rotate the DEK",
              source: source)
}

/// A key reached its encryption limit: event 2010, once per key per process.
func auditEncryptionLimit(service: String, source: AuditKeySource, algorithm: String, limit: UInt64) {
    let code = HKDFGuardStatus.encryptionLimitReached.rawValue
    auditEmit(.error, .encryptionLimit,
              fields: "op=\(source.encryptOp.rawValue) result=ENCRYPTION_LIMIT_REACHED(\(code)) service=\(auditQuote(Array(service.utf8))) algorithm=\(algorithm) limit=\(limit)",
              message: "this key has reached its encryption limit in this process and encrypts no more; decryption still works. Rotate the DEK",
              source: source)
}

/// Decrypt authentication failures on one session: event 2011, written at
/// a limited rate by the caller. `failures` counts them since the last.
func auditDecryptAuthFailures(service: String, source: AuditKeySource, algorithm: String, failures: UInt64) {
    let code = HKDFGuardStatus.ciphertextAuthFailed.rawValue
    auditEmit(.warning, .decryptAuthFailures,
              fields: "op=\(source.decryptOp.rawValue) result=CIPHERTEXT_AUTH_FAILED(\(code)) service=\(auditQuote(Array(service.utf8))) algorithm=\(algorithm) failures=\(failures)",
              message: "values failed authentication: tampered with, truncated, or decrypted with the wrong AAD, algorithm or \(source.noun)",
              source: source)
}

private let sessionMemoryUnlockedWritten = OSAllocatedUnfairLock(initialState: false)

/// Session key memory could not be locked into RAM and the policy allowed
/// that: event 1012, once per process. `reason` is the errno's name.
func auditSessionMemoryUnlocked(_ op: AuditOp, service: String, source: AuditKeySource, reason: String) {
    let first = sessionMemoryUnlockedWritten.withLock { written -> Bool in
        defer { written = true }
        return !written
    }
    guard first else { return }
    auditEmit(.warning, .sessionMemoryUnlocked,
              fields: "op=\(op.rawValue) result=OK service=\(auditQuote(Array(service.utf8))) reason=\(reason)",
              message: "session keys could not be locked into RAM (SessionRequireLockedMemory false allowed it), so they could be written to swap (logged once per process)",
              source: source)
}

/// A refresh revealed a different DEK from an unchanged key file: event
/// 2003. The KEK, or the Secure Enclave answering for it, is not the one
/// that wrapped it.
func auditSessionDekMismatch(service: String, source: AuditKeySource) {
    auditEmit(.warning, .integrityFailure,
              fields: "op=\(AuditOp.sessionRefresh.rawValue) result=DEK_MISMATCH service=\(auditQuote(Array(service.utf8)))",
              message: "a refresh of an unchanged \(source.noun) revealed a different DEK: the KEK is not the one that wrapped it; the new keys were discarded",
              source: source)
}

/// How many (payload, limit) pairs event 2014 remembers having written
/// before it starts again: a bound on the memory a process churning through
/// payloads can make it hold.
private let dekAgeWrittenLimit = 1_024
private let dekAgeWritten = OSAllocatedUnfairLock<Set<String>>(initialState: [])

/// A DEK refused, or an open session ended, by a Payload age limit: event
/// 2014, once per payload and limit per process. `meaning` is the refusal's
/// own description.
func auditDekAgeRefused(_ refused: DekAgeRefused, _ refusal: DekAgeRefusal, meaning: String) {
    let sha256 = Data(SHA256.hash(data: refused.payload))
    let first = dekAgeWritten.withLock { written -> Bool in
        // Keyed by the limit's name: a payload refused as future-dated and
        // later as too old has met one limit, `max`, and is written once.
        let key = "\(auditHex(sha256)):\(refusal.limit)"
        guard !written.contains(key) else { return false }
        if written.count >= dekAgeWrittenLimit { written.removeAll() }
        written.insert(key)
        return true
    }
    guard first else { return }
    let status = refusal.status
    let future = refusal == .future ? " future=true" : ""
    let fields = "op=\(refused.op.rawValue) result=\(status.auditName)(\(status.rawValue)) service=\(auditQuote(Array(refused.service.utf8))) dek_created_at=\(refused.dekCreatedAt) limit=\(refusal.limit)\(future)"
    let message = refused.sessionEnded
        ? "DEK age limit: \(meaning); its session was ended and its keys wiped (logged once per payload and limit)"
        : "DEK age limit: \(meaning) (logged once per payload and limit)"
    if let source = refused.source {
        auditEmit(.warning, .dekAgeLimit, fields: fields, message: message, source: source)
    } else {
        auditEmit(.warning, .dekAgeLimit, fields: "\(fields) payload_sha256=\(auditHex(sha256))", message: message)
    }
}

/// A DEK was re-wrapped under `service`'s KEK, the same one (spec §17.5): event
/// 1016. `old` and `new` are the payloads before and after (public bytes);
/// `keyFile` is the file the command-line tool's `rewrap` replaced.
func auditDekRewrapped(service: String, old: Data, new: Data, keyFile: [UInt8]?) {
    auditEmit(
        .info, .dekRewrapped,
        fields: "op=\(AuditOp.rewrap.rawValue) result=OK service=\(auditQuote(Array(service.utf8))) old_payload_sha256=\(auditHex(SHA256.hash(data: old))) payload_sha256=\(auditHex(SHA256.hash(data: new))) old_kek_fingerprint=\(auditHex(old.prefix(hkdfguardFingerprintLength))) kek_fingerprint=\(auditHex(new.prefix(hkdfguardFingerprintLength))) old_provider=\(auditProvider) provider=\(auditProvider)\(auditCreatedAt(new))",
        message: "DEK re-wrapped under the service's KEK: the same DEK under the same KEK, with the same creation time, in a new payload",
        labelled: keyFile.map { ("key_file", $0) })
}

/// More than this many setup calls in one process is the signature of a
/// caller looping on them.
let auditSetupCallsWarnAt = 10

/// Counts setup calls (hkdfguard_create_kek / hkdfguard_kek_exists /
/// hkdfguard_kek_fingerprint) and
/// reports, once per counter, when they pass `auditSetupCallsWarnAt`.
struct SetupCallCounter {
    private(set) var calls = 0
    private(set) var warned = false

    /// Records one call; true exactly once, on the call that passes the
    /// threshold.
    mutating func record() -> Bool {
        calls += 1
        guard !warned, calls > auditSetupCallsWarnAt else { return false }
        warned = true
        return true
    }
}

private let setupCalls = OSAllocatedUnfairLock(initialState: SetupCallCounter())

/// Called on every setup call that names a valid service, inside the
/// setup gate (see `gatedSetup`).
func auditNoteSetupCall(floor: Duration) {
    if setupCalls.withLock({ $0.record() }) {
        auditSetupCallsExceeded(floorMs: floor.wholeMilliseconds)
    }
}

func auditSetupCallsExceeded(floorMs: Int64) {
    let calls = auditSetupCallsWarnAt
    auditEmit(
        .warning, .setupCallsExceeded,
        fields: "calls=\(calls) setup_min_delay_ms=\(floorMs)",
        message: "more than \(calls) hkdfguard_create_kek / hkdfguard_kek_exists / hkdfguard_kek_fingerprint calls in this process; these are meant to run once per application startup, and each costs a Secure Enclave round trip plus at least \(floorMs) ms -- call them once at startup, then use hkdfguard_wrap_dek / hkdfguard_unwrap_dek"
    )
}

// MARK: - Envelope delivery
//
// docs/specs/dek-delivery-v1.md §11: Linux's records, field for field. None
// carries a DEK, a shared secret, a derived key or a Secure Enclave blob.

/// A delivery key was created (not merely found) for `service`: its ID (the
/// SHA-256 of its encapsulation key, public), and the service's KEK.
func auditDeliveryKeyCreated(service: String, deliveryKeyID: [UInt8], kekFingerprint: Data, mode: KeychainMode) {
    auditEmit(
        .info, .deliveryKeyCreated,
        fields: "op=\(AuditOp.deliveryKeyCreate.rawValue) result=OK service=\(auditQuote(Array(service.utf8))) delivery_key_id=\(auditHex(deliveryKeyID)) provider=\(auditProvider) kek_fingerprint=\(auditHex(kekFingerprint)) keychain=\(auditKeychainName(mode))",
        message: "delivery key created"
    )
}

/// A delivery key was rotated (`previous` is the key that is now the
/// previous one, `deliveryKeyID` the new current key) or a previous one
/// retired (`deliveryKeyID` is the key removed, `previous` nil).
func auditDeliveryKeyChanged(_ op: AuditOp, service: String, deliveryKeyID: [UInt8], previous: [UInt8]?, mode: KeychainMode) {
    let rotated = op == .deliveryKeyRotate
    let previousField = previous.map { " previous_delivery_key_id=\(auditHex($0))" } ?? ""
    auditEmit(
        .warning, .deliveryKeyChanged,
        fields: "op=\(op.rawValue) result=OK service=\(auditQuote(Array(service.utf8))) action=\(rotated ? "rotated" : "retired") delivery_key_id=\(auditHex(deliveryKeyID))\(previousField) keychain=\(auditKeychainName(mode))",
        message: rotated
            ? "delivery key rotated: envelopes sealed to the previous key are accepted until it is retired"
            : "previous delivery key retired: envelopes sealed to it are no longer accepted"
    )
}

/// An envelope's public fields, as its audit records show them. Until the
/// envelope's signature has verified they are whatever its sender wrote:
/// written as hex or as numbers.
private func auditEnvelopeFields(_ envelope: DeliveryEnvelope) -> String {
    "envelope_id=\(auditHex(envelope.envelopeID)) signer=\(auditHex(envelope.signerFingerprint)) delivery_key_id=\(auditHex(envelope.deliveryKeyID)) created_at=\(envelope.createdAt) expires_at=\(envelope.expiresAt)"
}

/// A DEK was wrapped from an envelope (event 1015), or a secret from a sealed
/// one (event 1017), and that recorded: its public fields, and the payload's
/// as event 1002 has them.
func auditEnvelopeWrapped(service: String, envelope: DeliveryEnvelope, payload: Data) {
    let fingerprint = payload.count >= hkdfguardFingerprintLength
        ? auditHex(payload.prefix(hkdfguardFingerprintLength)) : "(unavailable)"
    let kind = envelope.kind
    let secret = envelope.secretName.map { " secret=\(auditQuote(Array($0.utf8)))" } ?? ""
    auditEmit(
        .info, kind == .dek ? .dekWrappedFromEnvelope : .secretWrappedFromEnvelope,
        fields: "op=\(kind.op.rawValue) result=OK service=\(auditQuote(Array(service.utf8)))\(secret) delivery=envelope \(auditEnvelopeFields(envelope)) provider=\(auditProvider) kek_fingerprint=\(fingerprint) payload_sha256=\(auditHex(SHA256.hash(data: payload)))\(auditCreatedAt(payload))",
        message: kind == .dek ? "DEK wrapped from an envelope" : "secret wrapped from a sealed secret"
    )
}

/// Event 2005 for a delivery whose payload is out but which could not be
/// recorded as delivered: the DEK or secret is in use, and its envelope would
/// be accepted again until it expires. In place of event 1015 or 1017, so it
/// carries what they would have said about the envelope and the payload.
func auditDeliveryNotRecorded(service: String, envelope: DeliveryEnvelope, payload: Data, code: Int32) {
    let kind = envelope.kind
    let result = HKDFGuardStatus(rawValue: code).map { "\($0.auditName)(\(code))" } ?? "\(code)"
    let secret = envelope.secretName.map { " secret=\(auditQuote(Array($0.utf8)))" } ?? ""
    auditEmit(
        .error, .operationFailed,
        fields: "op=\(kind.op.rawValue) result=\(result) service=\(auditQuote(Array(service.utf8)))\(secret) delivery=envelope \(auditEnvelopeFields(envelope)) kek_fingerprint=\(auditHex(payload.prefix(hkdfguardFingerprintLength))) payload_sha256=\(auditHex(SHA256.hash(data: payload)))",
        message: "\(kind.op.rawValue) failed: the \(kind.content) was wrapped and its payload delivered, but the \(kind.noun) could not be recorded as delivered, so it would be accepted again until it expires"
    )
}

/// An envelope for `service` -- or, with `secretName`, a sealed secret for it
/// under that name -- was refused for `reason`, one of the envelope reason
/// codes. `envelope` is what parsed, if it did -- its signer's fingerprint is
/// recorded even when that signer is not pinned, so an attempt by an unknown
/// signer is visible.
func auditEnvelopeRefused(service: String, secretName: String? = nil, reason: HKDFGuardStatus, envelope: DeliveryEnvelope?) {
    let kind: DeliveryKind = secretName == nil ? .dek : .secret
    let severity: AuditSeverity
    let meaning: String
    switch reason {
    case .envelopeSignerUntrusted: (severity, meaning) = (.error, "its signer is not pinned for this service in the policy")
    case .envelopeSignatureInvalid: (severity, meaning) = (.error, "its signature does not verify")
    case .envelopeReplayed: (severity, meaning) = (.error, "it was accepted before, or is older than one that was")
    case .envelopeAuthFailed: (severity, meaning) = (.error, "its \(kind.content) failed authentication after decapsulation")
    case .envelopeMalformed: (severity, meaning) = (.warning, "it is not one this version understands")
    case .envelopeWrongService: (severity, meaning) = (.warning, "it was sealed for another service")
    case .envelopeWrongSecret: (severity, meaning) = (.warning, "it was sealed under another secret name")
    case .envelopeWrongDeliveryKey: (severity, meaning) = (.warning, "it was sealed to a key that is not this service's current or previous delivery key")
    case .envelopeExpired: (severity, meaning) = (.warning, "it has expired, is not yet valid, or is older than the policy allows")
    case .deliveryKeyNotFound: (severity, meaning) = (.warning, "the service has no delivery key on this Mac")
    case .deliveryUnsupported: (severity, meaning) = (.warning, "this Mac, or this service's scope, cannot receive envelopes")
    default: (severity, meaning) = (.warning, "it could not be accepted")
    }
    let asked = secretName.map { " secret=\(auditQuote(Array($0.utf8)))" } ?? ""
    let fields = envelope.map { parsed -> String in
        let sealedUnder = parsed.secretName.map { " envelope_secret=\(auditQuote(Array($0.utf8)))" } ?? ""
        return " envelope_service=\(auditQuote(Array(parsed.service.utf8)))\(sealedUnder) \(auditEnvelopeFields(parsed))"
    } ?? ""
    auditEmit(
        severity, .envelopeRefused,
        fields: "op=\(kind.op.rawValue) result=\(reason.auditName)(\(reason.rawValue)) service=\(auditQuote(Array(service.utf8)))\(asked) reason=\(reason.auditName)\(fields)",
        message: "\(kind.noun) refused: \(meaning); nothing was unwrapped or written"
    )
}

/// The command-line tool was given a plaintext DEK for a service the policy's
/// `DeliveryRequireSigned` covers -- or, with `secretName`, a plaintext secret
/// for one its `DeliveryRequireSignedSecrets` covers -- and refused it before
/// reading it.
func auditPlaintextDeliveryRefused(service: String, secretName: String? = nil) {
    let status = HKDFGuardStatus.signedDeliveryRequired
    let op: AuditOp = secretName == nil ? .wrapPlaintextRefused : .protectPlaintextRefused
    let secret = secretName.map { " secret=\(auditQuote(Array($0.utf8)))" } ?? ""
    auditEmit(
        .warning, .plaintextDeliveryRefused,
        fields: "op=\(op.rawValue) result=\(status.auditName)(\(status.rawValue)) service=\(auditQuote(Array(service.utf8)))\(secret)",
        message: secretName == nil
            ? "plaintext DEK delivery refused: the policy's DeliveryRequireSigned covers this service; the DEK was not read"
            : "plaintext secret refused: the policy's DeliveryRequireSignedSecrets covers this service; the secret was not read"
    )
}
