//
//  HkdfGuardSecret.swift
//  HkdfGuardNativeMacOS
//
//  Wrapped secrets: a password of 1 to 256 bytes wrapped under a service's
//  KEK and bound to a secret name (hkdfguard_wrap_secret,
//  hkdfguard_unwrap_secret; hkdfguard_open_secret_file is in
//  HkdfGuardKeyFile.swift). Linux's functions, value for value.
//
//  A secret is wrapped by the code that wraps a DEK (`sealDek`,
//  `openPayload`), with two differences, both in `PayloadKind`: the wrapping
//  key's label names the secret, so its payload opens only as that secret of
//  that service; and what is encrypted is the secret padded to 258 bytes, so
//  a payload's size says nothing about the secret's.
//

import Foundation

// MARK: - Sizes

/// HKDFGUARD_SECRET_MAX_LEN.
let secretMaxLength = 256
/// HKDFGUARD_SECRET_NAME_MAX_LEN.
let secretNameMaxLength = 64
/// A secret as it is encrypted: its length (u16, little-endian), the secret,
/// and zeros to the longest secret's size.
let secretBlockLength = 2 + secretMaxLength // 258
/// HKDFGUARD_SECRET_WRAPPED_MAX_LEN: every wrapped secret is exactly this
/// long, 226 bytes more than a wrapped DEK.
let secretWrappedLength = hkdfguardWrappedLength - hkdfguardDekLength + secretBlockLength // 359

// MARK: - Names and blocks

/// 1 to 64 bytes of lowercase ASCII letters, digits, '.', '_' and '-'. Never
/// normalized: a name is used exactly as given.
func isValidSecretName<Bytes: Collection>(_ bytes: Bytes) -> Bool where Bytes.Element == UInt8 {
    (1...secretNameMaxLength).contains(bytes.count) && bytes.allSatisfy {
        (0x61...0x7A).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2E || $0 == 0x5F || $0 == 0x2D
    }
}

/// The secret name a C caller passed, or nil when it isn't a valid one. At
/// most 65 bytes are read looking for the terminator, and they are copied
/// before they are checked.
func secretName(from pointer: UnsafePointer<CChar>?) -> String? {
    guard let pointer else { return nil }
    let length = strnlen(pointer, secretNameMaxLength + 1)
    let bytes = [UInt8](UnsafeRawBufferPointer(start: pointer, count: length))
    guard isValidSecretName(bytes) else { return nil }
    return String(decoding: bytes, as: UTF8.self)
}

/// The secret in a decrypted block; nil unless the block is one a wrap or a
/// sealer makes: a length from 1 to 256, and only zeros after the secret.
/// Every padding byte is looked at whatever the ones before it were.
func secretInBlock(_ block: UnsafeRawBufferPointer) -> UnsafeRawBufferPointer? {
    guard block.count == secretBlockLength else { return nil }
    let length = Int(block[0]) | Int(block[1]) << 8
    guard (1...secretMaxLength).contains(length) else { return nil }
    let padding = block[(2 + length)...].reduce(UInt8(0)) { $0 | $1 }
    guard padding == 0 else { return nil }
    return UnsafeRawBufferPointer(rebasing: block[2..<(2 + length)])
}

// MARK: - Wrap

/// See hkdfguard.h. The checks are `hkdfguard_wrap_dek`'s, in its order, and
/// all of them come before any keychain lookup or Secure Enclave operation.
@_cdecl("hkdfguard_wrap_secret")
public func hkdfguard_wrap_secret(
    servicePtr: UnsafePointer<CChar>?,
    secretNamePtr: UnsafePointer<CChar>?,
    secretPtr: UnsafePointer<UInt8>?,
    secretLen: Int32,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    guard let secretPtr, let outLen, (1...Int32(secretMaxLength)).contains(secretLen) else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    let capacity = outLen.pointee
    guard capacity >= 0 else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    guard let servicePtr, let service = normalizedService(from: servicePtr) else {
        return HKDFGuardStatus.invalidServiceIdentifier.rawValue
    }
    guard let name = secretName(from: secretNamePtr), outPtr != nil || capacity == 0 else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    guard Int(capacity) >= secretWrappedLength, let outPtr else {
        outLen.pointee = Int32(secretWrappedLength)
        return HKDFGuardStatus.outputBufferTooSmall.rawValue
    }

    // The library's one copy of the secret, wiped on every path.
    var block = [UInt8](repeating: 0, count: secretBlockLength)
    defer { secureZero(&block) }
    let filled = block.withUnsafeMutableBytes { raw -> Bool in
        guard let base = raw.baseAddress, raw.count == secretBlockLength else { return false }
        raw[0] = UInt8(truncatingIfNeeded: secretLen)
        raw[1] = UInt8(truncatingIfNeeded: secretLen >> 8)
        memcpy(base + 2, secretPtr, Int(secretLen))
        return true
    }
    let (status, payload) = filled
        ? block.withUnsafeBytes { wrapSecretBlock($0, service: service, name: name) }
        : (HKDFGuardStatus.unexpectedOutputLength.rawValue, nil)
    guard let payload, copyOut(payload, to: outPtr, count: secretWrappedLength) else {
        let code = status == HKDFGuardStatus.success.rawValue ? HKDFGuardStatus.unexpectedOutputLength.rawValue : status
        auditOperationFailed(.wrapSecret, service: service, code: code)
        return code
    }
    outLen.pointee = Int32(secretWrappedLength)
    auditSecretOperation(.wrapSecret, service: service, name: name, payload: payload)
    return HKDFGuardStatus.success.rawValue
}

/// Wraps a padded block under the KEK `service` resolves to now: a first
/// wrap, so its creation time is now.
private func wrapSecretBlock(_ block: UnsafeRawBufferPointer, service: String, name: String) -> (status: Int32, payload: Data?) {
    withPolicySnapshot {
        guard let createdAt = firstWrapTime() else {
            return (HKDFGuardStatus.unexpectedOutputLength.rawValue, nil)
        }
        return sealUnderCurrentKEK(service: service, dek: block, kind: .secret(name: name), createdAt: createdAt)
    }
}

// MARK: - Unwrap

/// See hkdfguard.h. On any failure, every byte of the caller's declared `out`
/// capacity is zeroed (see `zeroingOutOnFailure`).
@_cdecl("hkdfguard_unwrap_secret")
public func hkdfguard_unwrap_secret(
    servicePtr: UnsafePointer<CChar>?,
    secretNamePtr: UnsafePointer<CChar>?,
    wrappedPtr: UnsafePointer<UInt8>?,
    wrappedLen: Int32,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    zeroingOutOnFailure(outPtr, outLen) {
        guard let outLen, let wrappedPtr, wrappedLen >= 0, outLen.pointee >= 0 else {
            return HKDFGuardStatus.invalidInputLength.rawValue
        }
        guard let servicePtr, let service = normalizedService(from: servicePtr) else {
            return HKDFGuardStatus.invalidServiceIdentifier.rawValue
        }
        guard let name = secretName(from: secretNamePtr) else {
            return HKDFGuardStatus.invalidInputLength.rawValue
        }
        // The secret's length isn't known until it is decrypted, so `out`
        // must have room for the longest, and says so before the payload is
        // looked at.
        guard Int(outLen.pointee) >= secretMaxLength else {
            outLen.pointee = Int32(secretMaxLength)
            return HKDFGuardStatus.outputBufferTooSmall.rawValue
        }
        guard let outPtr else {
            return HKDFGuardStatus.invalidInputLength.rawValue // a declared capacity with nowhere to write
        }
        // Copied once: `out` may be the same buffer, and only this copy is
        // looked at, opened and recorded.
        let payload = wrappedLen == Int32(secretWrappedLength) ? Data(bytes: wrappedPtr, count: secretWrappedLength) : Data()
        var length = 0
        // A payload of any other length -- a wrapped DEK's, above all -- is
        // PAYLOAD_MALFORMED, before the keychain is consulted. No age limit:
        // those are a DEK's.
        let status = withPolicySnapshot {
            revealPayload(service: service, payload: payload, kind: .secret(name: name)) { block in
                // Authenticated, so only a wrap under this KEK can have made
                // the block; checked anyway, so the caller can rely on it.
                guard let secret = secretInBlock(block) else {
                    return HKDFGuardStatus.payloadMalformed.rawValue
                }
                length = secret.count
                return copyOut(secret, to: outPtr, count: secret.count)
                    ? HKDFGuardStatus.success.rawValue : HKDFGuardStatus.unexpectedOutputLength.rawValue
            }
        }
        guard status == HKDFGuardStatus.success.rawValue else {
            auditOperationFailed(.unwrapSecret, service: service, code: status)
            return status
        }
        outLen.pointee = Int32(length)
        auditSecretOperation(.unwrapSecret, service: service, name: name, payload: payload)
        return status
    }
}
