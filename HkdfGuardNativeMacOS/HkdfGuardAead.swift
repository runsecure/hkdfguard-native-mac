//
//  HkdfGuardAead.swift
//  HkdfGuardNativeMacOS
//
//  hkdfguard_encrypt and hkdfguard_decrypt (docs/specs/aead-sessions-v1.md;
//  ADR-0003 in hkdfguard-native-linux): encrypt and decrypt caller data with
//  a key file's DEK, kept in protected memory as that key file's implicit
//  session. This file holds the two calls in the spec's normative order of
//  checks (§4.4); the pieces live in:
//
//  - HkdfGuardAeadFormat.swift: the value format, budgets and clock;
//  - HkdfGuardSessionCache.swift: sessions, find-or-open, fork;
//  - HkdfGuardSecurePages.swift: the protected slab;
//  - HkdfGuardSessionRefresh.swift: the refresher.
//

import Foundation

/// Whether `a ..< a + aLength` and `b ..< b + bLength` share a byte.
private func overlaps(_ a: UnsafeRawPointer?, _ aLength: Int, _ b: UnsafeRawPointer?, _ bLength: Int) -> Bool {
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
    guard let outLen else {
        return HKDFGuardStatus.invalidInputLength.rawValue // no declared capacity, so nothing can be safely zeroed
    }
    let capacity = outLen.pointee
    let cap = max(Int(capacity), 0)
    // Overlap is refused without writing anything: zeroing `out` would
    // destroy the caller's input.
    if overlaps(outPtr, cap, aadPtr, max(Int(aadLen), 0)) || overlaps(outPtr, cap, plaintextPtr, max(Int(plaintextLen), 0)) {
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
          capacity >= 0, outPtr != nil || capacity == 0, plaintext.count <= aeadMaxPlaintextLength else {
        return fail(.invalidInputLength)
    }
    // 2. Algorithm.
    guard let algorithm = AeadAlgorithm(rawValue: algorithm) else {
        return fail(.algorithmUnsupported)
    }
    // 3. Service and path.
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return fail(.invalidServiceIdentifier)
    }
    guard let path = keyFilePathBytes(keyFilePathPtr) else {
        return fail(.invalidInputLength)
    }
    // 4. Capacity: known from the arguments alone, so a size probe reaches no
    // file and no provider. Writes nothing to `out`.
    let needed = aeadValueLength(plaintext.count) + 1
    guard cap >= needed, let outPtr else {
        outLen.pointee = Int32(needed) // fits: plaintext is at most the maximum
        return HKDFGuardStatus.outputBufferTooSmall.rawValue
    }

    // 5-8. Session, suspension and expiry, budget, encryption. The session
    // is the caller identity's own (spec §5.1).
    guard let identity = SessionIdentity.current() else {
        return fail(.unexpectedOutputLength)
    }
    let key = SessionCacheKey(identity: identity, service: service, path: path)
    let (status, length) = withSessionKey(.encrypt, key, algorithm) { session, k -> (status: HKDFGuardStatus, value: Int) in
        switch session.budget(algorithm).consume() {
        case .ok:
            break
        case .warning(let count, let limit):
            auditEncryptionWarning(service: session.service, keyFile: session.path, algorithm: algorithm.name, count: count, limit: limit)
        case .refused(let first, let limit):
            if first {
                auditEncryptionLimit(service: session.service, keyFile: session.path, algorithm: algorithm.name, limit: limit)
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
    guard let outLen else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    let capacity = outLen.pointee
    let cap = max(Int(capacity), 0)
    if overlaps(outPtr, cap, aadPtr, max(Int(aadLen), 0)) || overlaps(outPtr, cap, valuePtr, max(Int(valueLen), 0)) {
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
          capacity >= 0, outPtr != nil || capacity == 0 else {
        return fail(.invalidInputLength)
    }
    // 2. Algorithm.
    guard let algorithm = AeadAlgorithm(rawValue: algorithm) else {
        return fail(.algorithmUnsupported)
    }
    // 3. Service and path.
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return fail(.invalidServiceIdentifier)
    }
    guard let path = keyFilePathBytes(keyFilePathPtr) else {
        return fail(.invalidInputLength)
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

    // 6-8. Session, suspension and expiry, decryption.
    guard let identity = SessionIdentity.current() else {
        return fail(.unexpectedOutputLength)
    }
    let key = SessionCacheKey(identity: identity, service: service, path: path)
    let (status, length) = withSessionKey(.decrypt, key, algorithm) { session, k -> (status: HKDFGuardStatus, value: Int) in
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
