//
//  Delivery.swift -- fuzz targets `envelope`, `sealed_secret`,
//  `delivery_key_file` and `delivery_state_file`
//
//  Signed, ML-KEM-encrypted delivery (docs/specs/dek-delivery-v1.md,
//  docs/specs/secret-delivery-v1.md): what `hkdfguard wrap --dek-envelope-*`
//  and `hkdfguard protect --secret-envelope-*` hand the library, and the two
//  forms delivery stores. (Linux's targets of the same names.) The delivery
//  key is a software key in memory and the KEK is the fuzz build's own, so
//  no keychain and no Secure Enclave is involved; the parser, the check
//  order, the key derivation, AES-GCM and the replay state are the code
//  that ships.
//
//  Beyond "no crash":
//  - `envelope`: nothing but the one envelope the harness sealed is ever
//    accepted -- any other input is refused before the delivery key's
//    private half or the KEK is touched (or, for an input that still verifies,
//    never exists: a change to a signed byte breaks the signature); what
//    parses re-encodes to the same bytes; the accepted envelope gives a
//    payload that opens to the DEK that was sealed, and is a replay from then
//    on.
//  - `sealed_secret`: the same, for a secret sealed under a name.
//  - `delivery_key_file`, `delivery_state_file`: decode and encode agree,
//    and nothing oversized or truncated decodes; the replay state never
//    accepts an envelope twice, never lowers its floor, and never grows past
//    what its file can hold.
//

import Foundation
import CryptoKit

// MARK: - envelope

private let envelopeNow: UInt64 = 1_800_000_000
private let envelopeDek: [UInt8] = (0..<32).map { UInt8(0xC0 ^ $0) }
private let sealedSecretName = "vault.password"
private let sealedSecretText: [UInt8] = Array("correct horse battery staple".utf8)

/// A delivery world: a software delivery key and a pinned signer for
/// `SERVICE`, and one envelope sealed to them -- or, with a `secretName`, one
/// sealed secret.
private struct EnvelopeWorld: @unchecked Sendable {
    // @unchecked: made once, read only.
    let store: MemoryDeliveryKeyStore
    let counters = DeliveryCounters()
    let stateFolder: String
    let policy: PolicyLoad
    let genuine: [UInt8]
    let secretName: String?

    var statePath: String { stateFolder + "/" + DeliveryStateFolder.stateName(SERVICE, secret: secretName) }
}

private func littleEndianBytes(_ value: UInt64, _ count: Int) -> [UInt8] {
    (0..<count).map { UInt8(truncatingIfNeeded: value >> (8 * UInt64($0))) }
}

private let envelopeWorld = makeWorld(secretName: nil)
private let sealedSecretWorld = makeWorld(secretName: sealedSecretName)

private func makeWorld(secretName: String?) -> EnvelopeWorld {
    setup()
    let support = fuzzDirectory + "/delivery-support"
    do {
        try FileManager.default.createDirectory(atPath: support, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    } catch {
        finding("envelope setup: can't create \(support): \(error)")
    }
    guard let deliveryKey = try? MLKEM1024.PrivateKey(), let signer = try? MLDSA87.PrivateKey(),
          let encapsulated = try? deliveryKey.publicKey.encapsulate() else {
        finding("envelope setup: the software keys could not be made")
    }
    let store = MemoryDeliveryKeyStore()
    let ek = [UInt8](deliveryKey.publicKey.rawRepresentation)
    guard let stored = encodeStoredDeliveryKey(StoredDeliveryKey(createdAt: 1, encapsulationKey: ek, blob: [UInt8](deliveryKey.seedRepresentation))),
          store.add(service: SERVICE, slot: .current, bytes: stored) == .done else {
        finding("envelope setup: the delivery key could not be stored")
    }
    var delivery = DeliveryPolicy()
    delivery.pinnedSigners[SERVICE] = [Data(SHA256.hash(data: signer.publicKey.rawRepresentation))]
    let policy = PolicyLoad.loaded(MachinePolicy(
        source: "fuzz", securityAdminGroup: nil, deploymentAdminGroup: nil, machineServices: [:], delivery: delivery))

    // Sealed from the specification's layout, not with the library's encoder.
    let envelopeID: [UInt8] = Array(1...16)
    var bytes: [UInt8] = Array((secretName == nil ? "HKDE" : "HKSE").utf8) + [0x01, 0x01]
    bytes += littleEndianBytes(UInt64(SERVICE.utf8.count), 2) + Array(SERVICE.utf8)
    if let secretName { bytes += [UInt8(secretName.utf8.count)] + Array(secretName.utf8) }
    bytes += Array(SHA256.hash(data: ek)) + [UInt8](signer.publicKey.rawRepresentation) + envelopeID
    bytes += littleEndianBytes(envelopeNow - 10, 8) + littleEndianBytes(envelopeNow + 600, 8)
    bytes += [UInt8](encapsulated.encapsulated)
    var kdfInput: [UInt8] = [0, 0, 0, 1] + Array((secretName == nil ? "hkdfguard-delivery-v1" : "hkdfguard-sealed-secret-v1").utf8) + [0]
    kdfInput += Array(SHA256.hash(data: bytes)) + [0, 0, 1, 0]
    let key = SymmetricKey(data: HMAC<SHA256>.authenticationCode(for: kdfInput, using: encapsulated.sharedSecret))
    let nonce: [UInt8] = Array(0x51...0x5C)
    bytes += nonce
    let content = secretName == nil ? envelopeDek
        : littleEndianBytes(UInt64(sealedSecretText.count), 2) + sealedSecretText + [UInt8](repeating: 0, count: 256 - sealedSecretText.count)
    guard let gcmNonce = try? AES.GCM.Nonce(data: nonce),
          let box = try? AES.GCM.seal(content, using: key, nonce: gcmNonce, authenticating: bytes) else {
        finding("envelope setup: the DEK could not be sealed")
    }
    bytes += [UInt8](box.ciphertext) + [UInt8](box.tag)
    guard let signature = try? signer.signature(for: Data(Array((secretName == nil ? "hkdfguard-dek-delivery-v1" : "hkdfguard-secret-delivery-v1").utf8) + [0] + bytes)) else {
        finding("envelope setup: the envelope could not be signed")
    }
    bytes += [UInt8](signature)
    return EnvelopeWorld(store: store, stateFolder: support + "/HkdfGuard/delivery", policy: policy, genuine: bytes, secretName: secretName)
}

private func inEnvelopeWorld<T>(_ world: EnvelopeWorld, _ body: () -> T) -> T {
    MachineScopeTestOverrides.$policy.withValue(world.policy) {
        DeliveryTestSeams.$now.withValue(envelopeNow) {
            DeliveryTestSeams.$store.withValue(world.store) {
                DeliveryTestSeams.$stateFolder.withValue(world.stateFolder) {
                    DeliveryTestSeams.$counters.withValue(world.counters, operation: body)
                }
            }
        }
    }
}

/// What the parser accepts is one spelling of one envelope.
private func checkEnvelopeParse(_ bytes: [UInt8], as kind: DeliveryKind) {
    guard case .envelope(let envelope) = parseDelivery(bytes, as: kind) else { return }
    if case .envelope = parseDelivery(bytes, as: kind == .dek ? .secret : .dek) {
        finding("one input is both a DEK's envelope and a sealed secret")
    }
    let serviceLength = envelope.service.utf8.count
    check((envelope.secretName == nil) == (kind == .dek) && envelope.secretName.map { isValidSecretName($0.utf8) } != false,
          "an envelope parsed with the secret name \(String(describing: envelope.secretName))")
    let fixedLength = envelope.secretName.map { sealedSecretFixedLength + $0.utf8.count } ?? deliveryEnvelopeFixedLength
    check(bytes.count == fixedLength + serviceLength && (1...deliveryMaxServiceLength).contains(serviceLength),
          "parseDelivery accepted \(bytes.count) bytes for a \(serviceLength)-byte service name")
    check(serviceNameIsValid(Array(envelope.service.utf8)) && Array(envelope.service.utf8) == asciiLowercased(Array(envelope.service.utf8)),
          "parseDelivery accepted the service name \(String(reflecting: envelope.service))")
    check(envelope.createdAt < envelope.expiresAt && envelope.expiresAt <= UInt64(Int64.max),
          "parseDelivery accepted the times \(envelope.createdAt) and \(envelope.expiresAt)")
    check(envelope.bytes == bytes, "a parsed envelope does not hold the bytes it was parsed from")
    let encoded = encodeDelivery(
        service: envelope.service, secretName: envelope.secretName, deliveryKeyID: envelope.deliveryKeyID, signerPublicKey: envelope.signerPublicKey,
        envelopeID: envelope.envelopeID, createdAt: envelope.createdAt, expiresAt: envelope.expiresAt,
        kemCiphertext: envelope.kemCiphertext, nonce: envelope.nonce, encryptedContent: envelope.encryptedContent,
        signature: envelope.signature)
    check(encoded == bytes, "an envelope re-encodes to other bytes: the format has two spellings")
    check(envelope.header.count + deliveryNonceLength == envelope.associatedData.count
          && envelope.signedMessage.count == (kind == .dek ? 26 : 29) + bytes.count - deliverySignatureLength
          && envelope.kdfInput.count == (kind == .dek ? 62 : 67),
          "an envelope's derived inputs have the wrong lengths")
}

private func deliverInWorld(_ world: EnvelopeWorld, _ bytes: [UInt8], service: String = SERVICE, secretName other: String? = nil) {
    let secretName = other ?? world.secretName
    let isGenuine = bytes == world.genuine && service == SERVICE && secretName == world.secretName
    let decapsulations = world.counters.decapsulations
    let kekUses = world.counters.kekUses
    let result = inEnvelopeWorld(world) { deliveryWrapEnvelope(service: service, secretName: secretName, envelopeBytes: bytes) }
    switch result {
    case .failure(let failure):
        check(failure.status != .success, "a refusal with the status OK")
        check(!isGenuine, "the genuine envelope was refused: \(failure.status) (\(failure.detail))")
        // An input that is not the genuine envelope fails a check before step 8.
        check(world.counters.decapsulations == decapsulations && world.counters.kekUses == kekUses,
              "a refused envelope reached the delivery key or the KEK: \(failure.status)")
    case .success(let pending):
        check(isGenuine, "an envelope the harness did not seal was accepted")
        if let secretName {
            check(pending.payload.count == secretWrappedLength, "a sealed secret gave a \(pending.payload.count)-byte payload")
            let opened = unwrapSecret([UInt8](pending.payload), name: secretName)
            check(opened.status == OK && opened.secret == sealedSecretText, "the payload from a sealed secret does not open to the secret that was sealed")
        } else {
            check(pending.payload.count == WRAPPED_LEN, "an accepted envelope gave a \(pending.payload.count)-byte payload")
            let opened = unwrap(.fuzz, [UInt8](pending.payload), .full)
            check(opened.rc == OK && opened.written == envelopeDek, "the payload from an envelope does not open to the DEK that was sealed")
        }
        // Recorded: from now on it is a replay, until the target removes the state.
        inEnvelopeWorld(world) {
            check(deliveryCommit(pending) == nil, "an accepted envelope could not be recorded")
        }
    }
}

/// One input of `envelope`, or of `sealed_secret`.
private func runDelivery(_ world: EnvelopeWorld, _ data: [UInt8]) {
    let kind: DeliveryKind = world.secretName == nil ? .dek : .secret
    var input = FuzzInput(data)
    switch input.choice(4) {
    case 0:
        // Arbitrary bytes: campaigns cap an input below an envelope's size, so
        // this exercises the length and prefix rules.
        let bytes = input.rest()
        checkEnvelopeParse(bytes, as: kind)
        deliverInWorld(world, bytes)

    case 1:
        // The genuine envelope with bytes changed, cut or extended.
        var bytes = world.genuine
        for _ in 0..<input.choice(6) {
            bytes[Int(input.u16()) % bytes.count] ^= input.u8()
        }
        if input.bool() { bytes = Array(bytes.prefix(Int(input.u16()))) }
        bytes += input.blob(max: 64)
        checkEnvelopeParse(bytes, as: kind)
        deliverInWorld(world, bytes)

    case 2:
        // The genuine envelope's fields, rearranged by the encoder: another
        // service, other times, another delivery key ID, under the same signature.
        guard case .envelope(let genuine) = parseDelivery(world.genuine, as: kind) else {
            finding("the genuine envelope does not parse")
        }
        let service = String(decoding: input.blob(max: 140), as: UTF8.self)
        let createdAt = input.bool() ? genuine.createdAt : UInt64(input.u16()) << 32 | UInt64(input.u16())
        let expiresAt = input.bool() ? genuine.expiresAt : createdAt &+ UInt64(input.u16())
        let keyID = input.bool() ? genuine.deliveryKeyID : input.fixed(deliveryKeyIDLength)
        let envelopeID = input.bool() ? genuine.envelopeID : input.fixed(deliveryEnvelopeIDLength)
        guard let bytes = encodeDelivery(
            service: input.bool() ? genuine.service : service, secretName: genuine.secretName, deliveryKeyID: keyID, signerPublicKey: genuine.signerPublicKey,
            envelopeID: envelopeID, createdAt: createdAt, expiresAt: expiresAt, kemCiphertext: genuine.kemCiphertext,
            nonce: genuine.nonce, encryptedContent: genuine.encryptedContent, signature: genuine.signature) else { return }
        checkEnvelopeParse(bytes, as: kind)
        deliverInWorld(world, bytes)

    default:
        // The genuine envelope, asked for under another name: accepted only as
        // SERVICE in its one spelling here (the entry points normalize).
        let service = input.bool() ? SERVICE : String(decoding: input.blob(max: 140), as: UTF8.self)
        var name = world.secretName
        if name != nil, input.bool() { name = String(decoding: input.blob(max: 70), as: UTF8.self) }
        deliverInWorld(world, world.genuine, service: service, secretName: name)
        // Accepting it recorded it: the same envelope is now a replay.
        if service == SERVICE && name == world.secretName {
            let again = inEnvelopeWorld(world) { deliveryWrapEnvelope(service: SERVICE, secretName: name, envelopeBytes: world.genuine) }
            if case .failure(let failure) = again {
                check(failure.status == .envelopeReplayed, "a delivered envelope was refused as \(failure.status), not as a replay")
            } else {
                finding("a delivered envelope was accepted again")
            }
        }
        _ = unlink(world.statePath)
    }
    // Whatever happened, nothing is left recorded for the next input.
    _ = unlink(world.statePath)
}

let envelopeTarget = FuzzTarget(name: "envelope", run: { runDelivery(envelopeWorld, $0) }, seeds: {
    var seeds: [NamedSeed] = []
    let magic = Array("HKDE".utf8)
    seeds.append(NamedSeed("empty") { $0.choice(0) })
    seeds.append(NamedSeed("magic-only") { $0.choice(0).rest(magic) })
    seeds.append(NamedSeed("prefix-with-a-service") { $0.choice(0).rest(magic + [1, 1, 18, 0] + Array(SERVICE.utf8)) })
    seeds.append(NamedSeed("version-2") { $0.choice(0).rest(magic + [2, 1, 1, 0, 0x61]) })
    seeds.append(NamedSeed("suite-2") { $0.choice(0).rest(magic + [1, 2, 1, 0, 0x61]) })
    seeds.append(NamedSeed("service-len-zero") { $0.choice(0).rest(magic + [1, 1, 0, 0]) })
    seeds.append(NamedSeed("service-len-129") { $0.choice(0).rest(magic + [1, 1, 129, 0] + [UInt8](repeating: 0x61, count: 129)) })
    seeds.append(NamedSeed("genuine-untouched") { $0.choice(1).choice(0).bool(false).blob([]) })
    seeds.append(NamedSeed("genuine-one-byte-short") { $0.choice(1).choice(0).bool(true).u16(8936).blob([]) })
    seeds.append(NamedSeed("genuine-one-byte-long") { $0.choice(1).choice(0).bool(false).blob([0]) })
    // One flipped bit in each field: magic, version, suite, service length,
    // service, key ID, signer, envelope ID, times, ciphertext, nonce, DEK, signature.
    for (name, offset) in [("magic", 0), ("version", 4), ("suite", 5), ("service-len", 6), ("service", 8), ("key-id", 30),
                           ("signer", 60), ("envelope-id", 2650), ("created-at", 2666), ("expires-at", 2674),
                           ("kem-ciphertext", 2690), ("nonce", 4252), ("encrypted-dek", 4262), ("tag", 4300),
                           ("signature", 4400), ("last-byte", 8936)] {
        seeds.append(NamedSeed("genuine-flipped-\(name)") { $0.choice(1).choice(1).u16(UInt16(offset)).u8(1).bool(false).blob([]) })
    }
    seeds.append(NamedSeed("reencoded-same") { $0.choice(2).blob([]).bool(true).bool(true).bool(true).bool(true).bool(true) })
    seeds.append(NamedSeed("reencoded-other-service") { $0.choice(2).blob(Array("com.hkdfguard.other".utf8)).bool(true).bool(true).bool(true).bool(true).bool(false) })
    seeds.append(NamedSeed("reencoded-other-times") { $0.choice(2).blob([]).bool(false).u16(1).u16(2).bool(false).u16(600).bool(true).bool(true).bool(true) })
    seeds.append(NamedSeed("reencoded-other-key") { $0.choice(2).blob([]).bool(true).bool(true).bool(false).fixed([UInt8](repeating: 7, count: 32)).bool(true).bool(true) })
    seeds.append(NamedSeed("reencoded-other-id") { $0.choice(2).blob([]).bool(true).bool(true).bool(true).bool(false).fixed([UInt8](repeating: 9, count: 16)).bool(true) })
    seeds.append(NamedSeed("genuine-delivered-and-replayed") { $0.choice(3).bool(true) })
    seeds.append(NamedSeed("genuine-for-another-service") { $0.choice(3).bool(false).blob(Array("com.hkdfguard.other".utf8)) })
    seeds.append(NamedSeed("genuine-for-the-upper-case-name") { $0.choice(3).bool(false).blob(Array(SERVICE_UPPER.utf8)) })
    return seeds
})

// MARK: - sealed_secret

let sealedSecretTarget = FuzzTarget(name: "sealed_secret", run: { runDelivery(sealedSecretWorld, $0) }, seeds: {
    var seeds: [NamedSeed] = []
    let magic = Array("HKSE".utf8)
    let length = sealedSecretFixedLength + SERVICE.utf8.count + sealedSecretName.utf8.count
    let nameLengthAt = 8 + SERVICE.utf8.count
    let fieldsAt = nameLengthAt + 1 + sealedSecretName.utf8.count
    seeds.append(NamedSeed("empty") { $0.choice(0) })
    seeds.append(NamedSeed("magic-only") { $0.choice(0).rest(magic) })
    seeds.append(NamedSeed("dek-envelope-magic") { $0.choice(0).rest(Array("HKDE".utf8) + [1, 1, 1, 0, 0x61]) })
    seeds.append(NamedSeed("genuine-untouched") { $0.choice(1).choice(0).bool(false).blob([]) })
    seeds.append(NamedSeed("genuine-one-byte-short") { $0.choice(1).choice(0).bool(true).u16(UInt16(length - 1)).blob([]) })
    seeds.append(NamedSeed("genuine-one-byte-long") { $0.choice(1).choice(0).bool(false).blob([0]) })
    for (name, offset) in [("magic", 0), ("version", 4), ("suite", 5), ("service-len", 6), ("service", 8),
                           ("name-len", nameLengthAt), ("name", nameLengthAt + 1), ("key-id", fieldsAt), ("signer", fieldsAt + 32),
                           ("envelope-id", fieldsAt + 2624), ("created-at", fieldsAt + 2640), ("expires-at", fieldsAt + 2648),
                           ("kem-ciphertext", fieldsAt + 2656), ("nonce", fieldsAt + 4224), ("encrypted-secret", fieldsAt + 4236),
                           ("tag", fieldsAt + 4494), ("signature", fieldsAt + 4510), ("last-byte", length - 1)] {
        seeds.append(NamedSeed("genuine-flipped-\(name)") { $0.choice(1).choice(1).u16(UInt16(offset)).u8(1).bool(false).blob([]) })
    }
    seeds.append(NamedSeed("reencoded-same") { $0.choice(2).blob([]).bool(true).bool(true).bool(true).bool(true).bool(true) })
    seeds.append(NamedSeed("reencoded-other-service") { $0.choice(2).blob(Array("com.hkdfguard.other".utf8)).bool(true).bool(true).bool(true).bool(true).bool(false) })
    seeds.append(NamedSeed("genuine-delivered-and-replayed") { $0.choice(3).bool(true).bool(false) })
    seeds.append(NamedSeed("genuine-for-another-service") { $0.choice(3).bool(false).blob(Array("com.hkdfguard.other".utf8)).bool(false) })
    seeds.append(NamedSeed("genuine-under-another-name") { $0.choice(3).bool(true).bool(true).blob(Array("vault.passwor".utf8)) })
    return seeds
})

// MARK: - delivery_key_file

private func checkStoredDeliveryKey(_ bytes: [UInt8]) {
    guard let key = decodeStoredDeliveryKey(bytes) else { return }
    check(bytes.count <= storedDeliveryKeyMaxLength && bytes.count > storedDeliveryKeyFixedLength,
          "decodeStoredDeliveryKey accepted \(bytes.count) bytes")
    check(key.encapsulationKey.count == 1568 && !key.blob.isEmpty && key.blob.count == bytes.count - storedDeliveryKeyFixedLength,
          "a stored delivery key of the wrong shape")
    check(key.keyID == Array(SHA256.hash(data: key.encapsulationKey)), "a delivery key's ID is not its encapsulation key's hash")
    guard let encoded = encodeStoredDeliveryKey(key) else {
        finding("decodeStoredDeliveryKey accepted a key encodeStoredDeliveryKey can't write")
    }
    check(encoded == bytes, "a stored delivery key re-encodes to other bytes: the format has two spellings")
}

let deliveryKeyFileTarget = FuzzTarget(name: "delivery_key_file", run: { data in
    var input = FuzzInput(data)
    switch input.choice(3) {
    case 0:
        checkStoredDeliveryKey(input.rest())

    case 1:
        // What the encoder writes for arbitrary fields.
        let createdAt = UInt64(input.u16()) << 16 | UInt64(input.u16())
        let fill = input.u8()
        var ek = [UInt8](repeating: fill, count: 1568)
        let head = input.blob(max: 64)
        ek.replaceSubrange(0..<head.count, with: head)
        if input.bool() { ek.removeLast(Int(input.u8()) % 4) }
        let blob = input.blob(max: 3000)
        let key = StoredDeliveryKey(createdAt: createdAt, encapsulationKey: ek, blob: blob)
        guard let encoded = encodeStoredDeliveryKey(key) else {
            check(ek.count != 1568 || blob.isEmpty, "encodeStoredDeliveryKey refused a well-formed key")
            return
        }
        check(ek.count == 1568 && !blob.isEmpty, "encodeStoredDeliveryKey wrote a malformed key")
        check(decodeStoredDeliveryKey(encoded) == key, "a stored delivery key does not decode to what was encoded")
        checkStoredDeliveryKey(encoded)

    default:
        // A well-formed key, mutated.
        guard var bytes = encodeStoredDeliveryKey(StoredDeliveryKey(
            createdAt: 1_800_000_000, encapsulationKey: [UInt8](repeating: 0x5A, count: 1568), blob: [UInt8](repeating: 0xB1, count: 64))) else {
            finding("a well-formed delivery key could not be encoded")
        }
        for _ in 0..<input.choice(5) {
            bytes[Int(input.u16()) % bytes.count] ^= input.u8()
        }
        if input.bool() { bytes = Array(bytes.prefix(Int(input.u16()))) }
        bytes += input.blob(max: 64)
        checkStoredDeliveryKey(bytes)
    }
}, seeds: {
    var seeds: [NamedSeed] = []
    let magic = Array("HKDK".utf8)
    seeds.append(NamedSeed("empty") { $0.choice(0) })
    seeds.append(NamedSeed("magic-only") { $0.choice(0).rest(magic + [1, 1]) })
    seeds.append(NamedSeed("version-2") { $0.choice(0).rest(magic + [2, 1] + [UInt8](repeating: 0, count: 1600)) })
    seeds.append(NamedSeed("no-blob") { $0.choice(0).rest(magic + [1, 1] + [UInt8](repeating: 0, count: 1578)) })
    seeds.append(NamedSeed("one-byte-blob") { $0.choice(0).rest(magic + [1, 1] + [UInt8](repeating: 0, count: 1576) + [1, 0, 9]) })
    seeds.append(NamedSeed("blob-length-one-more") { $0.choice(0).rest(magic + [1, 1] + [UInt8](repeating: 0, count: 1576) + [2, 0, 9]) })
    seeds.append(NamedSeed("encode") { $0.choice(1).u16(1).u16(2).u8(7).blob([1, 2, 3]).bool(false).blob([UInt8](repeating: 4, count: 200)) })
    seeds.append(NamedSeed("encode-short-ek") { $0.choice(1).u16(1).u16(2).u8(7).blob([]).bool(true).u8(1).blob([4]) })
    seeds.append(NamedSeed("encode-empty-blob") { $0.choice(1).u16(1).u16(2).u8(7).blob([]).bool(false).blob([]) })
    seeds.append(NamedSeed("mutated-untouched") { $0.choice(2).choice(0).bool(false).blob([]) })
    seeds.append(NamedSeed("mutated-truncated") { $0.choice(2).choice(0).bool(true).u16(1600).blob([]) })
    seeds.append(NamedSeed("mutated-extended") { $0.choice(2).choice(0).bool(false).blob([0]) })
    for (name, offset) in [("magic", 0), ("version", 4), ("suite", 5), ("created-at", 6), ("ek", 14), ("blob-length", 1582), ("blob", 1584)] {
        seeds.append(NamedSeed("mutated-\(name)") { $0.choice(2).choice(1).u16(UInt16(offset)).u8(1).bool(false).blob([]) })
    }
    return seeds
})

// MARK: - delivery_state_file

private func checkReplayStateShape(_ state: ReplayState, _ what: String) {
    check(state.entries.count <= replayStateMaxEntries, "\(what): \(state.entries.count) entries")
    check(state.entries.allSatisfy { $0.createdAt >= state.floor && $0.envelopeID.count == deliveryEnvelopeIDLength },
          "\(what): an entry older than the floor, or an ID of the wrong size")
}

private func checkReplayStateBytes(_ bytes: [UInt8]) {
    guard let state = decodeReplayState(bytes) else { return }
    check(!state.entries.isEmpty && bytes.count == replayStateHeaderLength + replayStateEntryLength * state.entries.count,
          "decodeReplayState accepted \(bytes.count) bytes for \(state.entries.count) entries")
    checkReplayStateShape(state, "decodeReplayState")
    guard let encoded = encodeReplayState(state) else {
        finding("decodeReplayState accepted a state encodeReplayState can't write")
    }
    check(encoded == bytes, "a replay state re-encodes to other bytes: the format has two spellings")
}

let deliveryStateFileTarget = FuzzTarget(name: "delivery_state_file", run: { data in
    var input = FuzzInput(data)
    switch input.choice(3) {
    case 0:
        checkReplayStateBytes(input.rest())

    case 1:
        // A well-formed state, mutated.
        let state = ReplayState(floor: 1_000, entries: (0..<3).map {
            ReplayState.Entry(createdAt: 1_000 + UInt64($0), envelopeID: [UInt8](repeating: UInt8($0), count: 16))
        })
        guard var bytes = encodeReplayState(state) else {
            finding("a well-formed replay state could not be encoded")
        }
        for _ in 0..<input.choice(5) {
            bytes[Int(input.u16()) % bytes.count] ^= input.u8()
        }
        if input.bool() { bytes = Array(bytes.prefix(Int(input.u16()))) }
        bytes += input.blob(max: 64)
        checkReplayStateBytes(bytes)

    default:
        // Deliveries in any order, from senders and a receiver whose clocks
        // agree or do not: the rules the state exists to keep.
        var state = ReplayState.empty
        var accepted: [[UInt8]] = []
        var now: UInt64 = 10_000
        for _ in 0..<(input.choice(64) + 1) {
            now &+= UInt64(input.u8() % 8)
            let createdAt = input.bool() ? now &- UInt64(input.u8()) : 10_000 &+ UInt64(input.u16())
            // A few IDs, so that the same one comes round again.
            var id = [UInt8](repeating: 0, count: 16)
            id[0] = input.u8() % 12
            let verdict = state.verdict(createdAt: createdAt, envelopeID: id, now: now)
            if state.entries.contains(where: { $0.envelopeID == id }) {
                check(verdict != .fresh, "an envelope the state holds was accepted again")
            }
            if createdAt < state.floor {
                check(verdict != .fresh, "an envelope older than the floor was accepted")
            }
            if let newest = state.entries.map(\.createdAt).max(), createdAt < newest {
                check(verdict != .fresh, "an envelope older than the newest accepted was accepted (spec §5.3)")
            }
            guard verdict == .fresh else { continue }
            let next = state.recording(createdAt: createdAt, envelopeID: id, now: now)
            check(next.floor >= state.floor, "the floor went down")
            check(next.floor <= max(state.floor, now), "the floor went past this Mac's clock")
            check(next.entries.contains { $0.envelopeID == id && $0.createdAt == createdAt }, "an accepted envelope was not recorded")
            checkReplayStateShape(next, "recording")
            // Everything accepted before is still refused: remembered, or under the floor.
            accepted.append(id + littleEndianBytes(createdAt, 8))
            for record in accepted {
                let earlierID = Array(record[0..<16])
                let earlierTime = record[16...].enumerated().reduce(UInt64(0)) { $0 | UInt64($1.element) << (8 * UInt64($1.offset)) }
                check(next.verdict(createdAt: earlierTime, envelopeID: earlierID, now: now) != .fresh,
                      "an envelope accepted earlier would be accepted again")
            }
            guard let encoded = encodeReplayState(next) else {
                finding("a state after an accepted envelope can't be written")
            }
            check(decodeReplayState(encoded) == next, "a replay state does not decode to what was encoded")
            state = next
        }
    }
}, seeds: {
    var seeds: [NamedSeed] = []
    let magic = Array("HKDS".utf8)
    let entry = [UInt8](repeating: 0, count: 8) + [UInt8](repeating: 1, count: 16)
    seeds.append(NamedSeed("empty") { $0.choice(0) })
    seeds.append(NamedSeed("header-only") { $0.choice(0).rest(magic + [1, 0, 0] + [UInt8](repeating: 0, count: 8)) })
    seeds.append(NamedSeed("one-entry") { $0.choice(0).rest(magic + [1, 1, 0] + [UInt8](repeating: 0, count: 8) + entry) })
    seeds.append(NamedSeed("count-one-more") { $0.choice(0).rest(magic + [1, 2, 0] + [UInt8](repeating: 0, count: 8) + entry) })
    seeds.append(NamedSeed("count-256") { $0.choice(0).rest(magic + [1, 0, 1] + [UInt8](repeating: 0, count: 8) + entry) })
    seeds.append(NamedSeed("entry-under-the-floor") { $0.choice(0).rest(magic + [1, 1, 0] + [9] + [UInt8](repeating: 0, count: 7) + entry) })
    seeds.append(NamedSeed("version-2") { $0.choice(0).rest(magic + [2, 1, 0] + [UInt8](repeating: 0, count: 8) + entry) })
    seeds.append(NamedSeed("mutated-untouched") { $0.choice(1).choice(0).bool(false).blob([]) })
    seeds.append(NamedSeed("mutated-truncated") { $0.choice(1).choice(0).bool(true).u16(40).blob([]) })
    seeds.append(NamedSeed("mutated-extended") { $0.choice(1).choice(0).bool(false).blob([0]) })
    for (name, offset) in [("magic", 0), ("version", 4), ("count", 5), ("floor", 7), ("created-at", 15), ("id", 23)] {
        seeds.append(NamedSeed("mutated-\(name)") { $0.choice(1).choice(1).u16(UInt16(offset)).u8(1).bool(false).blob([]) })
    }
    seeds.append(NamedSeed("deliveries-in-order") { seed in
        seed.choice(2).choice(5)
        for index in 0..<6 { seed.u8(1).bool(true).u8(0).u8(UInt8(index)) }
    })
    seeds.append(NamedSeed("the-same-envelope-twice") { $0.choice(2).choice(1).u8(1).bool(true).u8(0).u8(3).u8(0).bool(true).u8(0).u8(3) })
    seeds.append(NamedSeed("an-older-one-after-a-newer-one") { $0.choice(2).choice(1).u8(1).bool(true).u8(0).u8(1).u8(0).bool(true).u8(50).u8(2) })
    seeds.append(NamedSeed("a-sender-whose-clock-runs-ahead") { $0.choice(2).choice(1).u8(1).bool(false).u16(9000).u8(1).u8(1).bool(true).u8(0).u8(2) })
    seeds.append(NamedSeed("many-of-one-second") { seed in
        seed.choice(2).choice(11)
        for index in 0..<12 { seed.u8(0).bool(true).u8(0).u8(UInt8(index)) }
    })
    return seeds
})
