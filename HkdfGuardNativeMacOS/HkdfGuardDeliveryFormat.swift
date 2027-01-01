//
//  HkdfGuardDeliveryFormat.swift
//  HkdfGuardNativeMacOS
//
//  Signed, ML-KEM-encrypted delivery of DEKs (docs/specs/dek-delivery-v1.md)
//  and secrets (docs/specs/secret-delivery-v1.md): the envelope, the sealed
//  secret, the stored delivery key and the replay state, as bytes.
//  Everything here is pure -- no file, keychain, policy, clock or key -- and
//  none of it traps on any input: these are the fuzz targets of spec §12.5.
//

import Foundation
import CryptoKit

// MARK: - Sizes (spec §4.1)

let deliveryKeyIDLength = 32
let deliverySignerPublicKeyLength = 2592 // ML-DSA-87
let deliverySignatureLength = 4627      // ML-DSA-87
let deliveryEnvelopeIDLength = 16
let deliveryNonceLength = 12
let deliveryEncryptedDekLength = 48     // the DEK's ciphertext (32), then the tag (16)
let deliveryMaxServiceLength = 128

/// An envelope with a service name of n bytes is exactly this plus n.
let deliveryEnvelopeFixedLength = 4 + 1 + 1 + 2 + deliveryKeyIDLength + deliverySignerPublicKeyLength
    + deliveryEnvelopeIDLength + 8 + 8 + mlkem1024CiphertextLength + deliveryNonceLength
    + deliveryEncryptedDekLength + deliverySignatureLength // 8919
let deliveryEnvelopeMinLength = deliveryEnvelopeFixedLength + 1
let deliveryEnvelopeMaxLength = deliveryEnvelopeFixedLength + deliveryMaxServiceLength

/// The AES-256-GCM ciphertext of a sealed secret's padded block, then the tag.
let deliveryEncryptedSecretLength = secretBlockLength + 16 // 274
/// A sealed secret apart from its two names (docs/specs/secret-delivery-v1.md
/// §4.1): an envelope's fields with another content, and the name's length.
let sealedSecretFixedLength = deliveryEnvelopeFixedLength - deliveryEncryptedDekLength + deliveryEncryptedSecretLength + 1 // 9146
let sealedSecretMinLength = sealedSecretFixedLength + 2
let sealedSecretMaxLength = sealedSecretFixedLength + deliveryMaxServiceLength + secretNameMaxLength // 9338

/// The two things that are delivered sealed. They share every rule but their
/// format, their labels and whose replay state records them.
enum DeliveryKind {
    /// A DEK, in an envelope: `wrap --dek-envelope-*`.
    case dek
    /// A secret, sealed under its name: `protect --secret-envelope-*`.
    case secret

    /// What a message calls the delivery, and what it carries.
    var noun: String { self == .dek ? "envelope" : "sealed secret" }
    var content: String { self == .dek ? "DEK" : "secret" }

    /// The audit records' operation.
    var op: AuditOp { self == .dek ? .wrapEnvelope : .protectEnvelope }

    fileprivate var encryptedContentLength: Int { self == .dek ? deliveryEncryptedDekLength : deliveryEncryptedSecretLength }
    fileprivate var signatureLabel: [UInt8] { self == .dek ? envelopeSignatureLabel : sealedSecretSignatureLabel }
    fileprivate var kdfLabel: [UInt8] { self == .dek ? envelopeKDFLabel : sealedSecretKDFLabel }
}

private let envelopeMagic: [UInt8] = Array("HKDE".utf8)
/// The label that opens the signed message `M`, with its terminating zero.
private let envelopeSignatureLabel: [UInt8] = Array("hkdfguard-dek-delivery-v1".utf8) + [0]
/// The label inside the KDF input, with its terminating zero.
private let envelopeKDFLabel: [UInt8] = Array("hkdfguard-delivery-v1".utf8) + [0]
/// The same three for a sealed secret (docs/specs/secret-delivery-v1.md §4).
private let sealedSecretMagic: [UInt8] = Array("HKSE".utf8)
private let sealedSecretSignatureLabel: [UInt8] = Array("hkdfguard-secret-delivery-v1".utf8) + [0]
private let sealedSecretKDFLabel: [UInt8] = Array("hkdfguard-sealed-secret-v1".utf8) + [0]

/// A little-endian integer of `count` bytes at `offset`. The caller has
/// bounded both.
private func littleEndian(_ bytes: [UInt8], at offset: Int, count: Int) -> UInt64 {
    var value: UInt64 = 0
    for index in 0..<count where offset + index < bytes.count {
        value |= UInt64(bytes[offset + index]) << UInt64(8 * index)
    }
    return value
}

private func appendLittleEndian(_ value: UInt64, count: Int, to out: inout [UInt8]) {
    for index in 0..<count {
        out.append(UInt8(truncatingIfNeeded: value >> UInt64(8 * index)))
    }
}

// MARK: - The envelope

/// A parsed envelope (spec §4), or a parsed sealed secret: every field after
/// the names is laid out alike. Every field is public: it holds ciphertext
/// and a signature, never a key. Nothing about it is trusted until `wrap`'s,
/// or `protect`'s, steps have passed.
struct DeliveryEnvelope: Equatable {
    /// The envelope as received.
    let bytes: [UInt8]
    /// Normalized: the parser refuses any other form.
    let service: String
    /// The name a secret is sealed under; nil for a DEK's envelope.
    var secretName: String? = nil
    let deliveryKeyID: [UInt8]
    let signerPublicKey: [UInt8]
    let envelopeID: [UInt8]
    let createdAt: UInt64
    let expiresAt: UInt64
    let kemCiphertext: [UInt8]
    let nonce: [UInt8]
    /// `encrypted_dek`, or a sealed secret's `encrypted_secret`: the
    /// ciphertext, then the 16-byte tag.
    let encryptedContent: [UInt8]
    let signature: [UInt8]

    var kind: DeliveryKind { secretName == nil ? .dek : .secret }

    /// Every byte from `magic` through `kem_ciphertext`.
    var header: [UInt8] {
        Array(bytes.prefix(bytes.count - deliverySignatureLength - encryptedContent.count - deliveryNonceLength))
    }

    /// Every byte from `magic` through `nonce`: the AEAD's associated data.
    var associatedData: [UInt8] {
        Array(bytes.prefix(bytes.count - deliverySignatureLength - encryptedContent.count))
    }

    /// `M`, what the signature is over: the label, a zero byte, then every
    /// byte from `magic` through the encrypted content (spec §4.3; §4.4 for a
    /// sealed secret).
    var signedMessage: [UInt8] {
        kind.signatureLabel + bytes.prefix(bytes.count - deliverySignatureLength)
    }

    /// SHA-256 of the signer's public key: what the policy pins.
    var signerFingerprint: [UInt8] {
        Array(SHA256.hash(data: signerPublicKey))
    }

    /// The input HMAC-SHA-256 turns into `K` under the shared secret:
    /// `[1]_32 || "hkdfguard-delivery-v1" || 0x00 || SHA-256(header) ||
    /// [256]_32`, the counter and the length big-endian (spec §4.2); a sealed
    /// secret's label is "hkdfguard-sealed-secret-v1".
    var kdfInput: [UInt8] {
        var input: [UInt8] = [0, 0, 0, 1]
        input += kind.kdfLabel
        input += SHA256.hash(data: header)
        input += [0, 0, 1, 0]
        return input
    }
}

enum EnvelopeParse: Equatable {
    case envelope(DeliveryEnvelope)
    /// ENVELOPE_MALFORMED, and why.
    case malformed(String)
}

/// Parses an envelope, checking the rules of spec §4.4 in order and reading
/// no field it has not bounded.
func parseDeliveryEnvelope(_ bytes: [UInt8]) -> EnvelopeParse {
    // 1. The length is one an envelope can have.
    guard bytes.count >= deliveryEnvelopeMinLength, bytes.count <= deliveryEnvelopeMaxLength else {
        let hint = bytes.starts(with: sealedSecretMagic) ? "; it starts as a sealed secret does: deliver it with protect --secret-envelope-file" : ""
        return .malformed("it is \(bytes.count) bytes, and an envelope is \(deliveryEnvelopeMinLength) to \(deliveryEnvelopeMaxLength)\(hint)")
    }
    // 2. Magic, version, suite.
    guard Array(bytes[0..<4]) == envelopeMagic else {
        return .malformed("it does not start with the envelope's magic (\"HKDE\")")
    }
    guard bytes[4] == 0x01 else {
        return .malformed("it is envelope version \(bytes[4]), and this build understands version 1")
    }
    guard bytes[5] == 0x01 else {
        return .malformed("it uses envelope suite \(bytes[5]), and this build understands suite 1")
    }
    // 3. The service name's length, and with it the whole envelope's.
    let serviceLength = Int(littleEndian(bytes, at: 6, count: 2))
    guard serviceLength >= 1, serviceLength <= deliveryMaxServiceLength else {
        return .malformed("its service name is \(serviceLength) bytes, and a service name is 1 to \(deliveryMaxServiceLength)")
    }
    guard bytes.count == deliveryEnvelopeFixedLength + serviceLength else {
        return .malformed("it is \(bytes.count) bytes, and an envelope for a \(serviceLength)-byte service name is \(deliveryEnvelopeFixedLength + serviceLength)")
    }
    // 4. A valid service name, already normalized.
    let serviceBytes = Array(bytes[8..<(8 + serviceLength)])
    if let why = serviceNameProblem(serviceBytes) {
        return .malformed(why)
    }
    // 5. The times.
    if let why = timesProblem(bytes, at: 8 + serviceLength + fieldsBeforeTheTimes) {
        return .malformed(why)
    }
    return .envelope(deliveryFields(bytes, service: serviceBytes, secretName: nil, at: 8 + serviceLength, kind: .dek))
}

/// Parses a sealed secret, checking the rules of
/// docs/specs/secret-delivery-v1.md §4.5 in order and reading no field it has
/// not bounded.
func parseSealedSecret(_ bytes: [UInt8]) -> EnvelopeParse {
    // 1. The length is one a sealed secret can have.
    guard bytes.count >= sealedSecretMinLength, bytes.count <= sealedSecretMaxLength else {
        let hint = bytes.starts(with: envelopeMagic) ? "; it starts as a DEK's envelope does: deliver it with wrap --dek-envelope-file" : ""
        return .malformed("it is \(bytes.count) bytes, and a sealed secret is \(sealedSecretMinLength) to \(sealedSecretMaxLength)\(hint)")
    }
    // 2. Magic, version, suite.
    guard Array(bytes[0..<4]) == sealedSecretMagic else {
        return .malformed("it does not start with a sealed secret's magic (\"HKSE\")")
    }
    guard bytes[4] == 0x01 else {
        return .malformed("it is sealed secret version \(bytes[4]), and this build understands version 1")
    }
    guard bytes[5] == 0x01 else {
        return .malformed("it uses sealed secret suite \(bytes[5]), and this build understands suite 1")
    }
    // 3. A valid service name, already normalized. Rule 1 leaves thousands of
    // bytes after the longest names.
    let serviceLength = Int(littleEndian(bytes, at: 6, count: 2))
    guard serviceLength >= 1, serviceLength <= deliveryMaxServiceLength else {
        return .malformed("its service name is \(serviceLength) bytes, and a service name is 1 to \(deliveryMaxServiceLength)")
    }
    let nameAt = 8 + serviceLength + 1
    let serviceBytes = Array(bytes[8..<(nameAt - 1)])
    if let why = serviceNameProblem(serviceBytes) {
        return .malformed(why)
    }
    // 4. A valid secret name.
    let nameLength = Int(bytes[nameAt - 1])
    guard nameLength >= 1, nameLength <= secretNameMaxLength else {
        return .malformed("its secret name is \(nameLength) bytes, and a secret name is 1 to \(secretNameMaxLength)")
    }
    let name = bytes[nameAt..<(nameAt + nameLength)]
    guard isValidSecretName(name) else {
        return .malformed("its secret name is not a valid secret name")
    }
    // 5. The times, which rule 1's shortest length already holds.
    let fieldsAt = nameAt + nameLength
    if let why = timesProblem(bytes, at: fieldsAt + fieldsBeforeTheTimes) {
        return .malformed(why)
    }
    // 6. The exact length the two names imply.
    let expected = sealedSecretFixedLength + serviceLength + nameLength
    guard bytes.count == expected else {
        return .malformed("it is \(bytes.count) bytes, and a sealed secret with a \(serviceLength)-byte service name and a \(nameLength)-byte secret name is \(expected)")
    }
    return .envelope(deliveryFields(bytes, service: serviceBytes, secretName: String(decoding: name, as: UTF8.self), at: fieldsAt, kind: .secret))
}

/// Parses a delivery of the kind asked for.
func parseDelivery(_ bytes: [UInt8], as kind: DeliveryKind) -> EnvelopeParse {
    kind == .dek ? parseDeliveryEnvelope(bytes) : parseSealedSecret(bytes)
}

/// `delivery_key_id`, `signer_pubkey` and `envelope_id`: what lies between
/// the names and the times.
private let fieldsBeforeTheTimes = deliveryKeyIDLength + deliverySignerPublicKeyLength + deliveryEnvelopeIDLength

private func serviceNameProblem(_ serviceBytes: [UInt8]) -> String? {
    let service = String(decoding: serviceBytes, as: UTF8.self)
    guard validServiceName(service: service), Array(service.utf8) == serviceBytes else {
        return "its service name is not a valid service name"
    }
    guard !serviceBytes.contains(where: { (0x41...0x5A).contains($0) }) else {
        return "its service name is not in normalized (lower-case) form"
    }
    return nil
}

/// Times a signed 64-bit clock can hold, the expiry after the creation.
private func timesProblem(_ bytes: [UInt8], at offset: Int) -> String? {
    let createdAt = littleEndian(bytes, at: offset, count: 8)
    let expiresAt = littleEndian(bytes, at: offset + 8, count: 8)
    guard createdAt <= UInt64(Int64.max), expiresAt <= UInt64(Int64.max) else {
        return "its creation or expiry time is out of range"
    }
    guard expiresAt > createdAt else {
        return "it expires no later than it was created"
    }
    return nil
}

/// Every field from `delivery_key_id`, at `offset`, to the signature. The
/// caller has checked that `bytes` is exactly as long as they need.
private func deliveryFields(_ bytes: [UInt8], service: [UInt8], secretName: String?, at start: Int, kind: DeliveryKind) -> DeliveryEnvelope {
    var offset = start
    func take(_ count: Int) -> [UInt8] {
        defer { offset += count }
        return Array(bytes[offset..<(offset + count)])
    }
    let deliveryKeyID = take(deliveryKeyIDLength)
    let signerPublicKey = take(deliverySignerPublicKeyLength)
    let envelopeID = take(deliveryEnvelopeIDLength)
    let createdAt = littleEndian(bytes, at: offset, count: 8)
    let expiresAt = littleEndian(bytes, at: offset + 8, count: 8)
    offset += 16
    let kemCiphertext = take(mlkem1024CiphertextLength)
    let nonce = take(deliveryNonceLength)
    let encryptedContent = take(kind.encryptedContentLength)
    let signature = take(deliverySignatureLength)
    return DeliveryEnvelope(
        bytes: bytes, service: String(decoding: service, as: UTF8.self), secretName: secretName,
        deliveryKeyID: deliveryKeyID, signerPublicKey: signerPublicKey, envelopeID: envelopeID,
        createdAt: createdAt, expiresAt: expiresAt, kemCiphertext: kemCiphertext, nonce: nonce,
        encryptedContent: encryptedContent, signature: signature)
}

// MARK: - The time rule (docs/specs/secret-delivery-v1.md §6.1)

/// `time` and `seconds` more, stopping at the largest time instead of
/// wrapping round.
func saturatingTime(_ time: UInt64, plus seconds: UInt64) -> UInt64 {
    let (sum, overflow) = time.addingReportingOverflow(seconds)
    return overflow ? .max : sum
}

/// Why a delivery is refused as ENVELOPE_EXPIRED at `now`, or nil: the one
/// rule both kinds are held to. It must not come from the future by more than
/// `skew` seconds, be past its sender's limit, or be of the age this Mac
/// stops at (`maxAge`), in that order. A lifetime longer than `maxAge` is no
/// reason to refuse by itself. The additions saturate (`saturatingTime`).
func deliveryTimeProblem(_ noun: String, createdAt: UInt64, expiresAt: UInt64, now: UInt64, skew: UInt64, maxAge: UInt64) -> String? {
    if createdAt > saturatingTime(now, plus: skew) {
        return "the \(noun) is not yet valid: it was created at \(createdAt), more than \(skew) seconds (DeliveryClockSkewSeconds) after this Mac's clock (\(now))"
    }
    if now >= expiresAt {
        return "the \(noun) has expired: it expired at \(expiresAt), as its sender's --expires-in set, and this Mac's clock is \(now)"
    }
    if now >= saturatingTime(createdAt, plus: maxAge) {
        return "the \(noun) is too old: it was created \(now - createdAt) seconds ago, and this Mac accepts none of \(maxAge) seconds or more (DeliveryMaxEnvelopeLifetimeSeconds), whatever its own expiry; seal a new one"
    }
    return nil
}

/// Builds an envelope's bytes from its parts, for the tests' sealer and the
/// fuzz seeds. Nil when a part has the wrong size. Nothing that ships seals.
func encodeDeliveryEnvelope(
    service: String, deliveryKeyID: [UInt8], signerPublicKey: [UInt8], envelopeID: [UInt8],
    createdAt: UInt64, expiresAt: UInt64, kemCiphertext: [UInt8], nonce: [UInt8],
    encryptedDek: [UInt8], signature: [UInt8]
) -> [UInt8]? {
    encodeDelivery(
        service: service, secretName: nil, deliveryKeyID: deliveryKeyID, signerPublicKey: signerPublicKey, envelopeID: envelopeID,
        createdAt: createdAt, expiresAt: expiresAt, kemCiphertext: kemCiphertext, nonce: nonce,
        encryptedContent: encryptedDek, signature: signature)
}

/// `encodeDeliveryEnvelope` for either kind: with a secret name, a sealed
/// secret.
func encodeDelivery(
    service: String, secretName: String?, deliveryKeyID: [UInt8], signerPublicKey: [UInt8], envelopeID: [UInt8],
    createdAt: UInt64, expiresAt: UInt64, kemCiphertext: [UInt8], nonce: [UInt8],
    encryptedContent: [UInt8], signature: [UInt8]
) -> [UInt8]? {
    let kind: DeliveryKind = secretName == nil ? .dek : .secret
    let serviceBytes = Array(service.utf8)
    let nameBytes = secretName.map { Array($0.utf8) } ?? []
    guard nameBytes.count <= secretNameMaxLength, kind == .dek || !nameBytes.isEmpty,
          serviceBytes.count >= 1, serviceBytes.count <= deliveryMaxServiceLength,
          deliveryKeyID.count == deliveryKeyIDLength, signerPublicKey.count == deliverySignerPublicKeyLength,
          envelopeID.count == deliveryEnvelopeIDLength, kemCiphertext.count == mlkem1024CiphertextLength,
          nonce.count == deliveryNonceLength, encryptedContent.count == kind.encryptedContentLength,
          signature.count == deliverySignatureLength else {
        return nil
    }
    var out = (kind == .dek ? envelopeMagic : sealedSecretMagic) + [0x01, 0x01]
    appendLittleEndian(UInt64(serviceBytes.count), count: 2, to: &out)
    out += serviceBytes
    if kind == .secret {
        out.append(UInt8(truncatingIfNeeded: nameBytes.count))
        out += nameBytes
    }
    out += deliveryKeyID
    out += signerPublicKey
    out += envelopeID
    appendLittleEndian(createdAt, count: 8, to: &out)
    appendLittleEndian(expiresAt, count: 8, to: &out)
    out += kemCiphertext
    out += nonce
    out += encryptedContent
    out += signature
    return out
}

// MARK: - A signer's public key (spec §8.4)

/// The DER `SubjectPublicKeyInfo` prefix for `id-ml-dsa-87`: the key's 2592
/// bytes follow it.
let mldsa87SubjectPublicKeyInfoPrefix: [UInt8] = [
    0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0A, 0x21, 0x00,
]

/// The raw 2592-byte ML-DSA-87 public key in `bytes`, which is either that
/// key or its DER `SubjectPublicKeyInfo`; nil for any other length or prefix.
func rawSignerPublicKey(_ bytes: [UInt8]) -> [UInt8]? {
    if bytes.count == deliverySignerPublicKeyLength {
        return bytes
    }
    let prefix = mldsa87SubjectPublicKeyInfoPrefix
    guard bytes.count == prefix.count + deliverySignerPublicKeyLength, Array(bytes.prefix(prefix.count)) == prefix else {
        return nil
    }
    return Array(bytes.dropFirst(prefix.count))
}

// MARK: - The stored delivery key (spec §5.2)

private let storedDeliveryKeyMagic: [UInt8] = Array("HKDK".utf8)
let storedDeliveryKeyFixedLength = 4 + 1 + 1 + 8 + mlkem1024PublicKeyLength + 2 // 1584
let storedDeliveryKeyMaxLength = 8192

/// A delivery key as stored: its public half, and the Secure Enclave blob
/// that is its private half on this Mac alone.
struct StoredDeliveryKey: Equatable {
    var createdAt: UInt64
    /// The ML-KEM-1024 encapsulation key, 1568 bytes. Public.
    var encapsulationKey: [UInt8]
    /// The Secure Enclave key's `dataRepresentation`: the credential.
    var blob: [UInt8]

    /// The delivery key ID: SHA-256 of the encapsulation key.
    var keyID: [UInt8] {
        Array(SHA256.hash(data: encapsulationKey))
    }

    mutating func zeroBlob() {
        secureZero(&blob)
    }
}

func encodeStoredDeliveryKey(_ key: StoredDeliveryKey) -> [UInt8]? {
    guard key.encapsulationKey.count == mlkem1024PublicKeyLength, !key.blob.isEmpty,
          storedDeliveryKeyFixedLength + key.blob.count <= storedDeliveryKeyMaxLength else {
        return nil
    }
    var out = storedDeliveryKeyMagic + [0x01, 0x01]
    appendLittleEndian(key.createdAt, count: 8, to: &out)
    out += key.encapsulationKey
    appendLittleEndian(UInt64(key.blob.count), count: 2, to: &out)
    out += key.blob
    return out
}

/// Nil for anything that is not exactly a stored delivery key: FILE_MALFORMED.
func decodeStoredDeliveryKey(_ bytes: [UInt8]) -> StoredDeliveryKey? {
    guard bytes.count > storedDeliveryKeyFixedLength, bytes.count <= storedDeliveryKeyMaxLength,
          Array(bytes[0..<4]) == storedDeliveryKeyMagic, bytes[4] == 0x01, bytes[5] == 0x01 else {
        return nil
    }
    let blobLength = Int(littleEndian(bytes, at: storedDeliveryKeyFixedLength - 2, count: 2))
    guard blobLength >= 1, bytes.count == storedDeliveryKeyFixedLength + blobLength else {
        return nil
    }
    return StoredDeliveryKey(
        createdAt: littleEndian(bytes, at: 6, count: 8),
        encapsulationKey: Array(bytes[14..<(14 + mlkem1024PublicKeyLength)]),
        blob: Array(bytes[storedDeliveryKeyFixedLength...]))
}

// MARK: - The replay state (spec §5.3)

private let replayStateMagic: [UInt8] = Array("HKDS".utf8)
let replayStateHeaderLength = 4 + 1 + 2 + 8 // 15
let replayStateEntryLength = 8 + deliveryEnvelopeIDLength // 24
let replayStateMaxEntries = 255

/// Which envelopes a service has accepted, as far as replay needs to know: a
/// DEK's, or the sealed secrets of one name.
struct ReplayState: Equatable {
    struct Entry: Equatable {
        var createdAt: UInt64
        var envelopeID: [UInt8]
    }

    /// No envelope created before this time is accepted any more.
    var floor: UInt64
    /// Every accepted envelope the floor does not refuse by itself.
    var entries: [Entry]

    /// Nothing accepted yet: what a missing file means.
    static let empty = ReplayState(floor: 0, entries: [])

    enum Verdict: Equatable {
        case fresh
        /// ENVELOPE_REPLAYED, and why.
        case replayed(String)
    }

    /// Whether an envelope may be accepted at `now`. Accepting it must also
    /// leave room to record it, or it is refused: an envelope the state can't
    /// remember could be delivered twice.
    /// `whose` is what the state is kept for, in the refusal's words.
    func verdict(createdAt: UInt64, envelopeID: [UInt8], now: UInt64, whose: String = "this service") -> Verdict {
        guard createdAt >= floor else {
            return .replayed("it was created before one already accepted for \(whose)")
        }
        // Spec §5.3: never older than the newest accepted (equal passes), or
        // an older envelope that was never delivered, dated between the
        // floor and a fast-clock envelope accepted earlier, would replace
        // that envelope's DEK. The newest accepted is always in `entries`
        // until the floor passes it.
        if let newest = entries.map(\.createdAt).max(), createdAt < newest {
            return .replayed("it was created before one already accepted for \(whose); deliveries resume with those created at or after \(newest) (Unix seconds)")
        }
        guard !entries.contains(where: { $0.envelopeID == envelopeID }) else {
            return .replayed("it has already been accepted")
        }
        guard recording(createdAt: createdAt, envelopeID: envelopeID, now: now).entries.count <= replayStateMaxEntries else {
            return .replayed("\(replayStateMaxEntries) created at about the same time have already been accepted for \(whose), and no more can be told apart")
        }
        return .fresh
    }

    /// The state once an envelope accepted at `now` is recorded: the floor
    /// rises to the later of itself and `min(createdAt, now)`, entries older
    /// than it are dropped, and the envelope is added. Raising the floor
    /// only to `min(createdAt, now)` keeps a sender whose clock runs ahead,
    /// within S, from shutting out envelopes a correct clock seals after it
    /// for longer than that lead: its own envelope stays in `entries`, so it
    /// is never accepted twice and `verdict` refuses anything older than it,
    /// until the floor passes it (spec §5.3).
    func recording(createdAt: UInt64, envelopeID: [UInt8], now: UInt64) -> ReplayState {
        let newFloor = max(floor, min(createdAt, now))
        var kept = entries.filter { $0.createdAt >= newFloor }
        kept.append(Entry(createdAt: createdAt, envelopeID: envelopeID))
        return ReplayState(floor: newFloor, entries: kept)
    }
}

/// Nil when the state holds nothing to write (no entry), or more than the
/// format can.
func encodeReplayState(_ state: ReplayState) -> [UInt8]? {
    guard !state.entries.isEmpty, state.entries.count <= replayStateMaxEntries,
          state.entries.allSatisfy({ $0.envelopeID.count == deliveryEnvelopeIDLength && $0.createdAt >= state.floor }) else {
        return nil
    }
    var out = replayStateMagic + [0x01]
    appendLittleEndian(UInt64(state.entries.count), count: 2, to: &out)
    appendLittleEndian(state.floor, count: 8, to: &out)
    for entry in state.entries {
        appendLittleEndian(entry.createdAt, count: 8, to: &out)
        out += entry.envelopeID
    }
    return out
}

/// Nil for anything that is not exactly a replay state: FILE_MALFORMED.
func decodeReplayState(_ bytes: [UInt8]) -> ReplayState? {
    guard bytes.count >= replayStateHeaderLength + replayStateEntryLength,
          Array(bytes[0..<4]) == replayStateMagic, bytes[4] == 0x01 else {
        return nil
    }
    let count = Int(littleEndian(bytes, at: 5, count: 2))
    guard count >= 1, count <= replayStateMaxEntries,
          bytes.count == replayStateHeaderLength + replayStateEntryLength * count else {
        return nil
    }
    let floor = littleEndian(bytes, at: 7, count: 8)
    var entries: [ReplayState.Entry] = []
    entries.reserveCapacity(count)
    for index in 0..<count {
        let offset = replayStateHeaderLength + replayStateEntryLength * index
        let createdAt = littleEndian(bytes, at: offset, count: 8)
        guard createdAt >= floor else {
            return nil
        }
        entries.append(ReplayState.Entry(createdAt: createdAt, envelopeID: Array(bytes[(offset + 8)..<(offset + replayStateEntryLength)])))
    }
    return ReplayState(floor: floor, entries: entries)
}
