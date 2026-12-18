//
//  HkdfGuardAead.swift
//  HkdfGuardNativeMacOS
//
//  hkdfguard_encrypt and hkdfguard_decrypt (docs/specs/aead-sessions-v1.md;
//  ADR-0003 in hkdfguard-native-linux): encrypt and decrypt caller data with
//  a key file's DEK, kept in protected memory as that key file's implicit
//  session. hkdfguard_encrypt_wrapped, hkdfguard_decrypt_wrapped and
//  hkdfguard_wrapped_key_release (§16, ADR-0005) do the same with a payload
//  the caller holds in place of the key file. This file holds the calls in
//  the spec's normative order of checks (§4.4, §16.2); the pieces live in:
//
//  - HkdfGuardAeadFormat.swift: the value format, budgets and clock;
//  - HkdfGuardSessionCache.swift: sessions, find-or-open, fork;
//  - HkdfGuardSecurePages.swift: the protected slab;
//  - HkdfGuardSessionRefresh.swift: the refresher.
//

import Foundation

/// Whether `a ..< a + aLength` and `b ..< b + bLength` share a byte.
func overlaps(_ a: UnsafeRawPointer?, _ aLength: Int, _ b: UnsafeRawPointer?, _ bLength: Int) -> Bool {
    guard let a, let b, aLength > 0, bLength > 0 else { return false }
    let (x, y) = (UInt(bitPattern: a), UInt(bitPattern: b))
    let (xEnd, xOverflow) = x.addingReportingOverflow(UInt(aLength))
    let (yEnd, yOverflow) = y.addingReportingOverflow(UInt(bLength))
    return x < (yOverflow ? .max : yEnd) && y < (xOverflow ? .max : xEnd)
}

/// A caller's pointer and length as a buffer: empty for a zero length, nil
/// for a negative length or a NULL pointer with a positive one.
private func input(_ pointer: UnsafeRawPointer?, _ length: Int32) -> UnsafeRawBufferPointer? {
    guard length >= 0 else { return nil }
    guard length > 0 else { return UnsafeRawBufferPointer(start: nil, count: 0) }
    guard let pointer else { return nil }
    return UnsafeRawBufferPointer(start: pointer, count: Int(length))
}

/// `key_file_path`'s bytes: non-NULL, non-empty, and NUL-terminated within
/// PATH_MAX bytes, as `hkdfguard_open_file` requires. Nothing past the
/// terminator, or past PATH_MAX, is read.
private func keyFilePathBytes(_ pathPtr: UnsafePointer<CChar>?) -> [UInt8]? {
    guard let pathPtr, pathPtr.pointee != 0 else { return nil }
    let length = strnlen(pathPtr, Int(PATH_MAX))
    guard length < Int(PATH_MAX) else { return nil }
    return Array(UnsafeRawBufferPointer(start: pathPtr, count: length))
}

/// Where the caller's key is: a key file's path, or a payload (§16).
private enum KeyArgument {
    case file(UnsafePointer<CChar>?)
    case payload(UnsafePointer<UInt8>?, Int32)

    var ops: (encrypt: AuditOp, decrypt: AuditOp) {
        switch self {
        case .file: return (.encrypt, .decrypt)
        case .payload: return (.encryptWrapped, .decryptWrapped)
        }
    }

    /// The payload's bytes, for the overlap check.
    var payloadSpan: (UnsafeRawPointer?, Int) {
        switch self {
        case .file: return (nil, 0)
        case .payload(let pointer, let length): return (UnsafeRawPointer(pointer), max(Int(length), 0))
        }
    }

    /// Step 1 for the key: a payload is never NULL nor empty (§16.2.1).
    var argumentOK: Bool {
        switch self {
        case .file: return true
        case .payload(let pointer, let length): return pointer != nil && length >= 1
        }
    }

    /// Step 3's path check, or §16.2.2 step 4's payload length: the session's
    /// source, or the status to fail with. The payload is copied here once,
    /// and everything after reads this copy, never the caller's buffer.
    func checked() -> (source: SessionSource?, status: HKDFGuardStatus) {
        switch self {
        case .file(let pathPtr):
            guard let path = keyFilePathBytes(pathPtr) else { return (nil, .invalidInputLength) }
            return (.keyFile(path), .success)
        case .payload(let pointer, let length):
            // (NULL was refused by step 1.)
            guard let pointer, Int(length) <= hkdfguardWrappedLength else {
                return (nil, .payloadMalformed) // as hkdfguard_unwrap_dek refuses it, unread
            }
            return (.payload(Array(UnsafeBufferPointer(start: pointer, count: Int(length)))), .success)
        }
    }
}

private func zeroCallerBuffer(_ out: UnsafeMutableRawPointer?, _ capacity: Int32) {
    guard let out, capacity > 0 else { return }
    _ = memset_s(out, Int(capacity), 0, Int(capacity))
}

/// Finds or opens the session, then runs `body` with the key `algorithm`
/// uses, under the session's read lock (spec §4.4 encrypt steps 5-6, decrypt
/// 6-7). `key` names the caller's identity as well as the pair (spec §5.1),
/// so the session found is never another identity's. A session that ended
/// (idle, or its file replaced) between the lookup and the lock is looked
/// up again.
private func withSessionKey<T>(
    _ op: AuditOp, _ key: SessionCacheKey, _ algorithm: AeadAlgorithm,
    _ body: (Session, UnsafeRawBufferPointer) -> (status: HKDFGuardStatus, value: T)
) -> (status: Int32, value: T?) {
    let cache = sessionCache()
    for _ in 0..<64 { // ends racing a call this often mean something is wrong
        let (status, maybeSession) = cache.findOrOpen(op, key)
        guard let session = maybeSession else {
            return (status, nil)
        }
        session.keys.readLock()
        switch session.status {
        case .ended:
            session.keys.unlock()
            continue
        case .suspended:
            session.keys.unlock()
            return (HKDFGuardStatus.sessionSuspended.rawValue, nil)
        case .active:
            break
        }
        if session.expiredLocked(sessionClockNow()) {
            session.keys.unlock()
            session.expire(op)
            return (HKDFGuardStatus.sessionSuspended.rawValue, nil)
        }
        // The age limits (§17.4), on the wall clock, after the suspended
        // check and before the budget.
        let ages = session.ages
        if let refusal = dekAgeRefusal(ages, createdAt: session.dekCreatedAt, encrypt: op == .encrypt || op == .encryptWrapped) {
            session.keys.unlock()
            return (cache.refuseByAge(op, session, ages, refusal), nil)
        }
        let result = body(session, session.activeKey(algorithm))
        session.keys.unlock()
        return (result.status.rawValue, result.value)
    }
    return (HKDFGuardStatus.unexpectedOutputLength.rawValue, nil)
}

/// Encrypts `plaintext` with the DEK in `key_file_path`, writing the value as
/// NUL-terminated base64. See hkdfguard.h. Never lets a Swift error escape:
/// every failure is a status, with `out` zeroed (spec §4.3).
@_cdecl("hkdfguard_encrypt")
public func hkdfguard_encrypt(
    servicePtr: UnsafePointer<CChar>?,
    keyFilePathPtr: UnsafePointer<CChar>?,
    algorithm: Int32,
    aadPtr: UnsafePointer<UInt8>?,
    aadLen: Int32,
    plaintextPtr: UnsafePointer<UInt8>?,
    plaintextLen: Int32,
    outPtr: UnsafeMutablePointer<CChar>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    encryptCore(servicePtr, .file(keyFilePathPtr), algorithm, aadPtr, aadLen, plaintextPtr, plaintextLen, outPtr, outLen)
}

/// Encrypts `plaintext` as `hkdfguard_encrypt` does, with the DEK in
/// `payload` -- a wrapped DEK the caller holds -- in place of a key file
/// (§16.2.2). See hkdfguard.h.
@_cdecl("hkdfguard_encrypt_wrapped")
public func hkdfguard_encrypt_wrapped(
    servicePtr: UnsafePointer<CChar>?,
    payloadPtr: UnsafePointer<UInt8>?,
    payloadLen: Int32,
    algorithm: Int32,
    aadPtr: UnsafePointer<UInt8>?,
    aadLen: Int32,
    plaintextPtr: UnsafePointer<UInt8>?,
    plaintextLen: Int32,
    outPtr: UnsafeMutablePointer<CChar>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    encryptCore(servicePtr, .payload(payloadPtr, payloadLen), algorithm, aadPtr, aadLen, plaintextPtr, plaintextLen, outPtr, outLen)
}

// swiftlint:disable:next function_parameter_count
private func encryptCore(
    _ servicePtr: UnsafePointer<CChar>?,
    _ keyArgument: KeyArgument,
    _ algorithm: Int32,
    _ aadPtr: UnsafePointer<UInt8>?,
    _ aadLen: Int32,
    _ plaintextPtr: UnsafePointer<UInt8>?,
    _ plaintextLen: Int32,
    _ outPtr: UnsafeMutablePointer<CChar>?,
    _ outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    guard let outLen else {
        return HKDFGuardStatus.invalidInputLength.rawValue // no declared capacity, so nothing can be safely zeroed
    }
    let capacity = outLen.pointee
    let cap = max(Int(capacity), 0)
    // Overlap is refused without writing anything: zeroing `out` would
    // destroy the caller's input.
    let (payloadPtr, payloadLen) = keyArgument.payloadSpan
    if overlaps(outPtr, cap, aadPtr, max(Int(aadLen), 0)) || overlaps(outPtr, cap, plaintextPtr, max(Int(plaintextLen), 0))
        || overlaps(outPtr, cap, payloadPtr, payloadLen) {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    func fail(_ status: HKDFGuardStatus) -> Int32 {
        zeroCallerBuffer(outPtr, capacity)
        return status.rawValue
    }
    func fail(_ code: Int32) -> Int32 {
        zeroCallerBuffer(outPtr, capacity)
        return code
    }

    // 1. Arguments.
    guard let aad = input(aadPtr, aadLen), let plaintext = input(plaintextPtr, plaintextLen),
          capacity >= 0, outPtr != nil || capacity == 0, plaintext.count <= aeadMaxPlaintextLength,
          keyArgument.argumentOK else {
        return fail(.invalidInputLength)
    }
    // 2. Algorithm.
    guard let algorithm = AeadAlgorithm(rawValue: algorithm) else {
        return fail(.algorithmUnsupported)
    }
    // 3. Service and path (a payload's length, §16.2.2 step 4).
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return fail(.invalidServiceIdentifier)
    }
    let checked = keyArgument.checked()
    guard let source = checked.source else {
        return fail(checked.status)
    }
    // 4. Capacity: known from the arguments alone, so a size probe reaches no
    // file and no provider. Writes nothing to `out`.
    let needed = aeadValueLength(plaintext.count) + 1
    guard cap >= needed, let outPtr else {
        outLen.pointee = Int32(needed) // fits: plaintext is at most the maximum
        return HKDFGuardStatus.outputBufferTooSmall.rawValue
    }

    // 5-8. Session, suspension and expiry, age, budget, encryption. The
    // session is the caller identity's own (spec §5.1).
    guard let identity = SessionIdentity.current() else {
        return fail(.unexpectedOutputLength)
    }
    let key = SessionCacheKey(identity: identity, service: service, source: source)
    let (status, length) = withSessionKey(keyArgument.ops.encrypt, key, algorithm) { session, k -> (status: HKDFGuardStatus, value: Int) in
        switch session.budget(algorithm).consume() {
        case .ok:
            break
        case .warning(let count, let limit):
            auditEncryptionWarning(service: session.service, source: session.auditSource, algorithm: algorithm.name, count: count, limit: limit)
        case .refused(let first, let limit):
            if first {
                auditEncryptionLimit(service: session.service, source: session.auditSource, algorithm: algorithm.name, limit: limit)
            }
            return (.encryptionLimitReached, 0)
        }
        let sealed = aeadSeal(algorithm, key: k, aad: aad, plaintext: plaintext, into: outPtr, capacity: cap)
        return (sealed.status, sealed.length)
    }
    guard status == HKDFGuardStatus.success.rawValue, let length else {
        return fail(status)
    }
    outLen.pointee = Int32(length)
    return HKDFGuardStatus.success.rawValue
}

/// Decrypts a value `hkdfguard_encrypt` (or a port, without its prefix)
/// wrote, under the DEK in `key_file_path`. See hkdfguard.h.
@_cdecl("hkdfguard_decrypt")
public func hkdfguard_decrypt(
    servicePtr: UnsafePointer<CChar>?,
    keyFilePathPtr: UnsafePointer<CChar>?,
    algorithm: Int32,
    aadPtr: UnsafePointer<UInt8>?,
    aadLen: Int32,
    valuePtr: UnsafePointer<CChar>?,
    valueLen: Int32,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    decryptCore(servicePtr, .file(keyFilePathPtr), algorithm, aadPtr, aadLen, valuePtr, valueLen, outPtr, outLen)
}

/// Decrypts a value as `hkdfguard_decrypt` does, with the DEK in `payload`
/// in place of a key file (§16.2.3). See hkdfguard.h.
@_cdecl("hkdfguard_decrypt_wrapped")
public func hkdfguard_decrypt_wrapped(
    servicePtr: UnsafePointer<CChar>?,
    payloadPtr: UnsafePointer<UInt8>?,
    payloadLen: Int32,
    algorithm: Int32,
    aadPtr: UnsafePointer<UInt8>?,
    aadLen: Int32,
    valuePtr: UnsafePointer<CChar>?,
    valueLen: Int32,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    decryptCore(servicePtr, .payload(payloadPtr, payloadLen), algorithm, aadPtr, aadLen, valuePtr, valueLen, outPtr, outLen)
}

// swiftlint:disable:next function_parameter_count
private func decryptCore(
    _ servicePtr: UnsafePointer<CChar>?,
    _ keyArgument: KeyArgument,
    _ algorithm: Int32,
    _ aadPtr: UnsafePointer<UInt8>?,
    _ aadLen: Int32,
    _ valuePtr: UnsafePointer<CChar>?,
    _ valueLen: Int32,
    _ outPtr: UnsafeMutablePointer<UInt8>?,
    _ outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    guard let outLen else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    let capacity = outLen.pointee
    let cap = max(Int(capacity), 0)
    let (payloadPtr, payloadLen) = keyArgument.payloadSpan
    if overlaps(outPtr, cap, aadPtr, max(Int(aadLen), 0)) || overlaps(outPtr, cap, valuePtr, max(Int(valueLen), 0))
        || overlaps(outPtr, cap, payloadPtr, payloadLen) {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    func fail(_ status: HKDFGuardStatus) -> Int32 {
        zeroCallerBuffer(outPtr, capacity)
        return status.rawValue
    }
    func fail(_ code: Int32) -> Int32 {
        zeroCallerBuffer(outPtr, capacity)
        return code
    }

    // 1. Arguments.
    guard let aad = input(aadPtr, aadLen), let value = input(valuePtr, valueLen),
          capacity >= 0, outPtr != nil || capacity == 0, keyArgument.argumentOK else {
        return fail(.invalidInputLength)
    }
    // 2. Algorithm.
    guard let algorithm = AeadAlgorithm(rawValue: algorithm) else {
        return fail(.algorithmUnsupported)
    }
    // 3. Service and path (a payload's length, §16.2.3 step 4).
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return fail(.invalidServiceIdentifier)
    }
    let checked = keyArgument.checked()
    guard let source = checked.source else {
        return fail(checked.status)
    }
    // 4. The value, before any key file is read: a malformed value never
    // opens a session.
    guard let decoded = strictBase64Decode(value), decoded.count >= aeadOverhead else {
        return fail(.ciphertextMalformed)
    }
    // 5. Capacity.
    let needed = decoded.count - aeadOverhead
    guard cap >= needed else {
        outLen.pointee = Int32(needed) // fits: fewer than value_len
        return HKDFGuardStatus.outputBufferTooSmall.rawValue
    }

    // 6-8. Session, suspension and expiry, age, decryption.
    guard let identity = SessionIdentity.current() else {
        return fail(.unexpectedOutputLength)
    }
    let key = SessionCacheKey(identity: identity, service: service, source: source)
    let (status, length) = withSessionKey(keyArgument.ops.decrypt, key, algorithm) { session, k -> (status: HKDFGuardStatus, value: Int) in
        let opened = aeadOpen(algorithm, key: k, aad: aad, decoded: decoded, into: outPtr, capacity: cap)
        if opened.status == .ciphertextAuthFailed {
            session.noteAuthFailure(algorithm)
        }
        return (opened.status, opened.length)
    }
    guard status == HKDFGuardStatus.success.rawValue, let length else {
        return fail(status)
    }
    outLen.pointee = Int32(length)
    return HKDFGuardStatus.success.rawValue
}

/// Ends the calling identity's session for `payload`, if it has one: its
/// keys are wiped now rather than at its idle timeout (§16.2.4). Idempotent,
/// and never destroys the key, which opens again from the payload. Never
/// reads the policy or reaches the keychain. See hkdfguard.h.
@_cdecl("hkdfguard_wrapped_key_release")
public func hkdfguard_wrapped_key_release(
    servicePtr: UnsafePointer<CChar>?,
    payloadPtr: UnsafePointer<UInt8>?,
    payloadLen: Int32
) -> Int32 {
    // 1. Arguments.
    let argument = KeyArgument.payload(payloadPtr, payloadLen)
    guard argument.argumentOK else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    // 2. Service.
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return HKDFGuardStatus.invalidServiceIdentifier.rawValue
    }
    // 3. Payload length.
    let checked = argument.checked()
    guard let source = checked.source else {
        return checked.status.rawValue
    }
    guard let identity = SessionIdentity.current() else { return HKDFGuardStatus.unexpectedOutputLength.rawValue }
    // 4-6. A forked child's `sessionCache()` is a fresh one, so it finds
    // nothing inherited to end.
    sessionCache().release(SessionCacheKey(identity: identity, service: service, source: source))
    return HKDFGuardStatus.success.rawValue
}
