//
//  HkdfGuardDekAge.swift
//  HkdfGuardNativeMacOS
//
//  A DEK's creation time, its age limits, and re-wrapping
//  (docs/specs/aead-sessions-v1.md §17; ADR-0005 decisions 11-12 in
//  hkdfguard-native-linux, src/wall_clock.rs, src/dek_age.rs and
//  src/rewrap.rs, which are the reference).
//
//  - Every payload carries `dek_created_at`, authenticated with the rest of
//    its header, set by the library on the DEK's first wrap from the wall
//    clock and copied unchanged by a re-wrap. No argument, flag, setting or
//    envelope field supplies it.
//  - The policy's `PayloadEncryptMaxAgeSeconds` stops a DEK encrypting
//    (KEY_ROTATION_REQUIRED), and `PayloadMaxAgeSeconds` stops it being used
//    at all (PAYLOAD_EXPIRED). While either is set, a payload dated more than
//    300 seconds ahead is refused as expired too.
//  - `hkdfguard_rewrap_dek` changes only a payload's wrapped output: the
//    same DEK under the same KEK, with a new salt and nonce. The DEK never
//    leaves protected memory, and it keeps its age.
//

import Foundation
import CryptoKit
import os

private let dekAgeLog = Logger(subsystem: "com.hkdfguard", category: "audit")

// MARK: - The wall clock

/// 2026-01-01T00:00:00Z. A first wrap whose clock reads earlier than this is
/// refused: the Mac's clock is not set, and a key stamped near 1970 would
/// look decades old to every age limit (spec §17.2).
let wallClockFloor: UInt64 = 1_767_225_600

/// The wall clock, `clock_gettime(CLOCK_REALTIME)`, in whole seconds since
/// the Unix epoch; a clock before 1970 reads as 0. Unlike the session
/// clock (`sessionClockNow`) this is the time a person would read: it is
/// written into payloads and compared with times written into them, so a
/// clock that is changed moves every age with it. Test builds can freeze it.
func wallClockNow() -> UInt64 {
    #if DEBUG || HKDFGUARD_FUZZING
    if let frozen = WallClockTestSeam.frozen {
        return frozen
    }
    #endif
    // CLOCK_REALTIME can't fail; a clock before 1970 reads as 0.
    var now = timespec()
    _ = clock_gettime(CLOCK_REALTIME, &now)
    return UInt64(max(now.tv_sec, 0))
}

/// The `dek_created_at` for a DEK being wrapped for the first time: now, or
/// nil -- INTERNAL_ERROR, logged -- when the clock reads before
/// `wallClockFloor`. The only source of the field.
func firstWrapTime() -> UInt64? {
    let now = wallClockNow()
    guard now >= wallClockFloor else {
        dekAgeLog.error("hkdfguard: refusing to wrap a DEK: the host's clock is not set (it reads \(now, privacy: .public) seconds since the epoch, before 2026-01-01), so the DEK's creation time would be wrong")
        return nil
    }
    return now
}

// MARK: - Age limits (spec §17.4)

/// How far ahead of the wall clock a `dek_created_at` may be, while an age
/// limit is set, before the payload is refused: two Macs' clocks, or one
/// Mac's before and after a time-server step, may disagree by this much.
let dekFutureSkewSeconds: UInt64 = 300

/// Why an age limit refused a DEK.
enum DekAgeRefusal: Equatable {
    /// Older than `PayloadMaxAgeSeconds`.
    case maxAge
    /// Dated more than `dekFutureSkewSeconds` ahead while a limit is set.
    case future
    /// Older than `PayloadEncryptMaxAgeSeconds` (encrypt only).
    case encryptAge

    var status: HKDFGuardStatus {
        self == .encryptAge ? .keyRotationRequired : .payloadExpired
    }

    /// The limit event 2014 names: `max` (with `future=true` for a
    /// future-dated payload) or `encrypt`.
    var limit: String {
        self == .encryptAge ? "encrypt" : "max"
    }

    /// What it means, for the log and the audit record: which limit, or that
    /// the payload is future-dated, and the DEK's `dek_created_at`.
    func describe(_ limits: DekAgeLimits, createdAt: UInt64) -> String {
        switch self {
        case .maxAge:
            return "the DEK was created at \(createdAt) (dek_created_at, seconds since the epoch), more than the policy's PayloadMaxAgeSeconds = \(limits.maxAge ?? 0) ago, and can't be used; wrap a new DEK"
        case .future:
            return "the DEK's dek_created_at (\(createdAt)) is more than \(dekFutureSkewSeconds) seconds ahead of this Mac's clock while a Payload age limit is set, so its age can't be trusted and it can't be used; check the clock"
        case .encryptAge:
            return "the DEK was created at \(createdAt) (dek_created_at, seconds since the epoch), more than the policy's PayloadEncryptMaxAgeSeconds = \(limits.encryptMaxAge ?? 0) ago, and encrypts no more; encrypt with a new DEK (decryption still works)"
        }
    }
}

/// The checks of spec §17.4 for a DEK created at `createdAt`, used now:
/// the future-date rule and `PayloadMaxAgeSeconds`, and with `encrypt`
/// `PayloadEncryptMaxAgeSeconds` too. A DEK exactly at a limit passes; one
/// second past it doesn't. With no limit set nothing is checked.
func dekAgeRefusal(_ limits: DekAgeLimits, createdAt: UInt64, encrypt: Bool, now: UInt64 = wallClockNow()) -> DekAgeRefusal? {
    guard limits.any else {
        return nil
    }
    let (horizon, overflow) = now.addingReportingOverflow(dekFutureSkewSeconds)
    if !overflow && createdAt > horizon {
        return .future
    }
    let age = now > createdAt ? now - createdAt : 0
    if let max = limits.maxAge, age > max {
        return .maxAge
    }
    if encrypt, let max = limits.encryptMaxAge, age > max {
        return .encryptAge
    }
    return nil
}

/// What a refusal is about, for its log line and event 2014.
struct DekAgeRefused {
    var op: AuditOp
    var service: String
    /// The session's key file or payload; nil for unwrap and re-wrap.
    var source: AuditKeySource?
    /// The payload the DEK came from (public bytes).
    var payload: Data
    var dekCreatedAt: UInt64
    /// Whether an open session was ended by it.
    var sessionEnded: Bool
}

/// Logs a refusal and writes event 2014 (once per payload and limit per
/// process). Returns its status code.
func refuseDekByAge(_ refused: DekAgeRefused, _ limits: DekAgeLimits, _ refusal: DekAgeRefusal) -> Int32 {
    let meaning = refusal.describe(limits, createdAt: refused.dekCreatedAt)
    dekAgeLog.error("hkdfguard: \(refused.op.rawValue, privacy: .public) for service \"\(refused.service, privacy: .public)\": \(meaning, privacy: .public)")
    auditDekAgeRefused(refused, refusal, meaning: meaning)
    return refusal.status.rawValue
}

// MARK: - Re-wrapping (spec §17.5)

/// Re-wraps a DEK payload under `service`'s KEK, the one that wraps it, without the DEK
/// leaving the library and with its `dek_created_at` unchanged. See
/// hkdfguard.h for the contract. On any failure after the capacity check,
/// `out` is zeroed across its whole capacity.
@_cdecl("hkdfguard_rewrap_dek")
public func hkdfguard_rewrap_dek(
    servicePtr: UnsafePointer<CChar>?,
    payloadPtr: UnsafePointer<UInt8>?,
    payloadLen: Int32,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    // 1. Arguments. Nothing is written: `out` may be the caller's payload.
    guard let payloadPtr, payloadLen >= 1, let outLen, outLen.pointee >= 0,
          outPtr != nil || outLen.pointee == 0 else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    let capacity = outLen.pointee
    if overlaps(outPtr, Int(capacity), payloadPtr, Int(payloadLen)) {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    // 2. Service.
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return HKDFGuardStatus.invalidServiceIdentifier.rawValue
    }
    // 3. Capacity: enough for any payload, known before anything is parsed
    // or any key reached.
    guard Int(capacity) >= hkdfguardWrappedLength, let outPtr else {
        outLen.pointee = Int32(hkdfguardWrappedLength)
        return HKDFGuardStatus.outputBufferTooSmall.rawValue
    }
    // From here on every failure zeroes `out`.
    let (status, payload) = rewrapPayload(service: service, old: copiedPayload(payloadPtr, payloadLen), auditSuccess: true)
    guard let payload, copyOut(payload, to: outPtr, count: hkdfguardWrappedLength) else {
        _ = memset_s(outPtr, Int(capacity), 0, Int(capacity))
        return status == HKDFGuardStatus.success.rawValue ? HKDFGuardStatus.unexpectedOutputLength.rawValue : status
    }
    outLen.pointee = Int32(hkdfguardWrappedLength)
    return HKDFGuardStatus.success.rawValue
}

/// The caller's payload, copied once. One of any length but a payload's is
/// not read at all -- the length is the caller's claim, up to 2 GiB of it --
/// and comes back empty, which `rewrapPayload` refuses as PAYLOAD_MALFORMED.
private func copiedPayload(_ payload: UnsafePointer<UInt8>, _ length: Int32) -> Data {
    length == Int32(hkdfguardWrappedLength) ? Data(bytes: payload, count: hkdfguardWrappedLength) : Data()
}

/// Spec §17.5 steps 4-9 for a payload already copied, under a service
/// already validated and normalized: the new payload, or the status. Every
/// failure is audited as the matching unwrap or wrap failure, with
/// `op=hkdfguard_rewrap_dek`. With `auditSuccess` false, event 1016 is the
/// caller's to write once the new payload is in place: the command-line
/// tool's `rewrap`, which reaches this through `hkdfguard.rewrap.key_file`
/// and writes 1016 through `hkdfguard.rewrap.replaced` only after the key
/// file has been replaced.
func rewrapPayload(service: String, old: Data, auditSuccess: Bool) -> (status: Int32, payload: Data?) {
    func fail(_ code: Int32) -> (status: Int32, payload: Data?) {
        auditOperationFailed(.rewrap, service: service, code: code)
        return (code, nil)
    }
    // 4. Every structural check unwrap makes, before any key is reached: the
    // one length every payload has, and a suite this build implements.
    guard old.count == hkdfguardWrappedLength else {
        return fail(HKDFGuardStatus.payloadMalformed.rawValue)
    }
    guard KEKSuite(rawValue: old[old.startIndex + hkdfguardSuiteIdOffset]) != nil else {
        return fail(HKDFGuardStatus.unsupportedCiphersuite.rawValue)
    }
    return withPolicySnapshot {
        // 5. The policy, one reading for the whole call.
        guard let settings = currentPayloadPolicy() else {
            dekAgeLog.error("hkdfguard: hkdfguard_rewrap_dek for service \"\(service, privacy: .public)\" can't use the policy: it is invalid")
            return fail(HKDFGuardStatus.policyInvalid.rawValue)
        }
        // 6. Unwrap on the protected reveal path, into a locked page
        // between guard pages that a forked child never sees, wiped and
        // unmapped before this returns.
        guard let page = DeliveryDekPage.make(requireLocked: settings.requireLockedMemory) else {
            dekAgeLog.error("hkdfguard: refusing to re-wrap for service \"\(service, privacy: .public)\": the DEK's memory could not be mapped or locked into RAM; raise the memory lock limit, or set SessionRequireLockedMemory false")
            return fail(HKDFGuardStatus.memoryProtectionFailed.rawValue)
        }
        defer { page.wipe() }
        #if DEBUG || HKDFGUARD_FUZZING
        SessionTestSeams.noteRewrapPage(UInt(bitPattern: page.base), count: page.length)
        let observe: ((UnsafeRawPointer, Int) -> Void)? = SessionTestSeams.probing ? { address, count in
            SessionTestSeams.record(RevealProbeRecord(kind: .cryptoKitPlaintext, address: UInt(bitPattern: address), count: count))
        } : nil
        #else
        let observe: ((UnsafeRawPointer, Int) -> Void)? = nil
        #endif
        var createdAt: UInt64 = 0
        let dek = page.base.assumingMemoryBound(to: UInt8.self)
        let revealed = revealDek(service: service, payload: old, into: dek, observe: observe, admit: { time in
            // 7. PayloadMaxAgeSeconds and the future-date rule; never the
            // encrypt limit: re-wrapping an aging DEK keeps its age.
            createdAt = time
            return dekAgeRefusal(settings.ages, createdAt: time, encrypt: false).map {
                refuseDekByAge(DekAgeRefused(op: .rewrap, service: service, source: nil, payload: old,
                                             dekCreatedAt: time, sessionEnded: false), settings.ages, $0)
            } ?? HKDFGuardStatus.success.rawValue
        })
        guard revealed == HKDFGuardStatus.success.rawValue else {
            if revealed != HKDFGuardStatus.payloadExpired.rawValue { // already audited, as event 2014
                auditOperationFailed(.rewrap, service: service, code: revealed)
            }
            return (revealed, nil)
        }
        // 8. Wrap under the service's KEK, with hkdfguard_wrap_dek's checks, a
        // new salt and nonce, and the original's creation time.
        #if DEBUG || HKDFGUARD_FUZZING
        RewrapTestSeam.beforeSeal?()
        #endif
        let (sealStatus, sealed) = sealUnderCurrentKEK(service: service, dek: UnsafeRawBufferPointer(page.dek), createdAt: createdAt)
        page.wipe()
        guard let sealed else {
            return fail(sealStatus)
        }
        // A re-wrap changes only the wrapped output: the KEK stays the
        // service's, the one that unwrapped it. A KEK replaced meanwhile
        // (deleted and created again under the service name) is refused,
        // not moved to.
        guard sealed.prefix(hkdfguardFingerprintLength) == old.prefix(hkdfguardFingerprintLength) else {
            dekAgeLog.error("hkdfguard: refusing to re-wrap for service \"\(service, privacy: .public)\": its KEK was replaced while the payload was being re-wrapped")
            return fail(HKDFGuardStatus.fingerprintMismatch.rawValue)
        }
        // 9. Event 1016.
        if auditSuccess {
            auditDekRewrapped(service: service, old: old, new: sealed, keyFile: nil)
        }
        return (HKDFGuardStatus.success.rawValue, sealed)
    }
}

/// The command-line tool's `rewrap` (spec §17.6): `hkdfguard_rewrap_dek`'s
/// steps after the arguments, without event 1016, which the tool asks for
/// through `hkdfguard.rewrap.replaced` once the key file holds the new
/// payload. `out` has room for `hkdfguardWrappedLength` bytes.
/// Swift-only, as the delivery entry points are (HkdfGuardDelivery.swift):
/// exported under a name that is not a C identifier, which no header
/// declares.
@_silgen_name("hkdfguard.rewrap.key_file")
public func hkdfguardRewrapKeyFile(
    _ servicePtr: UnsafePointer<CChar>?,
    _ payloadPtr: UnsafePointer<UInt8>?,
    _ payloadLen: Int32,
    _ outPtr: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    guard let payloadPtr, payloadLen >= 1, let outPtr else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return HKDFGuardStatus.invalidServiceIdentifier.rawValue
    }
    let (status, payload) = rewrapPayload(service: service, old: copiedPayload(payloadPtr, payloadLen), auditSuccess: false)
    guard let payload, copyOut(payload, to: outPtr, count: hkdfguardWrappedLength) else {
        return status == HKDFGuardStatus.success.rawValue ? HKDFGuardStatus.unexpectedOutputLength.rawValue : status
    }
    return HKDFGuardStatus.success.rawValue
}

/// Event 1016 for a key file the command-line tool's `rewrap` has replaced:
/// `old` and `new` are the payloads before and after, each
/// `hkdfguardWrappedLength` bytes, and `keyFile` the path as given.
@_silgen_name("hkdfguard.rewrap.replaced")
public func hkdfguardRewrapReplaced(
    _ servicePtr: UnsafePointer<CChar>?,
    _ oldPtr: UnsafePointer<UInt8>?,
    _ newPtr: UnsafePointer<UInt8>?,
    _ keyFilePtr: UnsafePointer<CChar>?
) -> Int32 {
    guard let oldPtr, let newPtr, let keyFilePtr else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return HKDFGuardStatus.invalidServiceIdentifier.rawValue
    }
    auditDekRewrapped(service: service, old: Data(bytes: oldPtr, count: hkdfguardWrappedLength),
                      new: Data(bytes: newPtr, count: hkdfguardWrappedLength),
                      keyFile: Array(UnsafeRawBufferPointer(start: keyFilePtr, count: strnlen(keyFilePtr, Int(PATH_MAX)))))
    return HKDFGuardStatus.success.rawValue
}

/// Event 2005 for a key file the command-line tool's `rewrap` re-wrapped but
/// did not replace (spec §17.6 step 7): `code` is the status naming why
/// (FILE_IO for a failed write, FINGERPRINT_MISMATCH for a KEK that changed),
/// and `keyFile` the path as given. Swift-only, as `hkdfguard.rewrap.replaced`.
@_silgen_name("hkdfguard.rewrap.not_replaced")
public func hkdfguardRewrapNotReplaced(
    _ servicePtr: UnsafePointer<CChar>?,
    _ code: Int32,
    _ keyFilePtr: UnsafePointer<CChar>?
) -> Int32 {
    guard let keyFilePtr else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return HKDFGuardStatus.invalidServiceIdentifier.rawValue
    }
    auditRewrapNotReplaced(service: service, code: code,
                           keyFile: Array(UnsafeRawBufferPointer(start: keyFilePtr, count: strnlen(keyFilePtr, Int(PATH_MAX)))))
    return HKDFGuardStatus.success.rawValue
}
