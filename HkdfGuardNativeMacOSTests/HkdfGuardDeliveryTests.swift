//
//  HkdfGuardDeliveryTests.swift
//  HkdfGuardNativeMacOSTests
//
//  Signed, ML-KEM-encrypted DEK delivery (docs/specs/dek-delivery-v1.md §12).
//
//  The checks, the formats and the state logic run everywhere macOS 26 does,
//  on software delivery keys in a store in memory (`DeliveryTestSeams`). An
//  envelope that passes every check then reaches the service's KEK, which
//  these tests' services do not have: `KEK_NOT_FOUND` after one
//  decapsulation is how "accepted" reads without a Secure Enclave. The
//  suite at the end uses a real KEK, and runs only where there is an enclave.
//

import Testing
import Foundation
import CryptoKit
import Security
import os
@testable import HkdfGuardNativeMacOS

// MARK: - The envelope vectors (the Linux repository's file, unmodified)

struct DeliveryVectorFile: Sendable {
    struct Valid: Sendable {
        var name: String
        var service: String
        var envelopeID: [UInt8]
        var createdAt: UInt64
        var expiresAt: UInt64
        var sharedSecret: [UInt8]
        var header: [UInt8]
        var kdfInput: [UInt8]
        var key: [UInt8]
        var aad: [UInt8]
        var message: [UInt8]
        var signature: [UInt8]
        var envelope: [UInt8]
    }

    struct Invalid: Sendable {
        var name: String
        var reason: String
        var service: String
        var envelope: [UInt8]
    }

    var dek: [UInt8]
    var deliverySeed: [UInt8]
    var deliveryEk: [UInt8]
    var deliveryID: [UInt8]
    var signerSeed: [UInt8]
    var signerPublicKey: [UInt8]
    var signerPublicKeyDER: [UInt8]
    var signerFingerprint: [UInt8]
    var otherSignerFingerprint: [UInt8]
    var now: UInt64
    var valid: [Valid]
    var invalid: [Invalid]

    static let macRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // HkdfGuardNativeMacOSTests
        .deletingLastPathComponent() // hkdfguard-native-mac
    static let url = macRoot.appendingPathComponent("docs/specs/dek-delivery-v1-vectors.json")
    static let linuxURL = macRoot.deletingLastPathComponent()
        .appendingPathComponent("hkdfguard-native-linux/docs/specs/dek-delivery-v1-vectors.json")
    static let acvpFolder = macRoot.deletingLastPathComponent()
        .appendingPathComponent("hkdfguard-native-linux/tests/data/acvp")

    static let shared: DeliveryVectorFile? = try? load()

    static func hex(_ text: String) -> [UInt8] {
        var out: [UInt8] = []
        var index = text.startIndex
        while index < text.endIndex, let next = text.index(index, offsetBy: 2, limitedBy: text.endIndex) {
            out.append(UInt8(text[index..<next], radix: 16) ?? 0)
            index = next
        }
        return out
    }

    private struct Missing: Error { let key: String }

    private static func load() throws -> DeliveryVectorFile {
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any] ?? [:]
        func table(_ any: Any?, _ key: String) throws -> [String: Any] {
            guard let value = (any as? [String: Any])?[key] as? [String: Any] else { throw Missing(key: key) }
            return value
        }
        func bytes(_ any: Any?, _ key: String) throws -> [UInt8] {
            guard let value = (any as? [String: Any])?[key] as? String else { throw Missing(key: key) }
            return hex(value)
        }
        func text(_ any: Any?, _ key: String) throws -> String {
            guard let value = (any as? [String: Any])?[key] as? String else { throw Missing(key: key) }
            return value
        }
        func number(_ any: Any?, _ key: String) throws -> UInt64 {
            guard let value = (any as? [String: Any])?[key] as? NSNumber else { throw Missing(key: key) }
            return value.uint64Value
        }
        let deliveryKey = try table(root, "delivery_key")
        let signer = try table(root, "signer")
        let other = try table(root, "other_signer")
        let host = try table(root, "host")
        // Typed in two steps: an older Xcode 26 took `(x as? [Any] ?? []).map`
        // for Optional's map.
        let validItems: [Any] = root["valid"] as? [Any] ?? []
        let valid: [Valid] = try validItems.map { item in
            try Valid(
                name: text(item, "name"), service: text(item, "service"), envelopeID: bytes(item, "envelope_id"),
                createdAt: number(item, "created_at"), expiresAt: number(item, "expires_at"),
                sharedSecret: bytes(item, "shared_secret"), header: bytes(item, "header"),
                kdfInput: bytes(item, "kdf_input"), key: bytes(item, "key"), aad: bytes(item, "aad"),
                message: bytes(item, "message"), signature: bytes(item, "signature"), envelope: bytes(item, "envelope"))
        }
        let invalidItems: [Any] = root["invalid"] as? [Any] ?? []
        let invalid: [Invalid] = try invalidItems.map { item in
            try Invalid(name: text(item, "name"), reason: text(item, "reason"), service: text(item, "service"),
                        envelope: bytes(item, "envelope"))
        }
        return try DeliveryVectorFile(
            dek: bytes(root, "dek"),
            deliverySeed: bytes(deliveryKey, "seed"), deliveryEk: bytes(deliveryKey, "ek"), deliveryID: bytes(deliveryKey, "id"),
            signerSeed: bytes(signer, "seed"), signerPublicKey: bytes(signer, "public_key"),
            signerPublicKeyDER: bytes(signer, "public_key_der"), signerFingerprint: bytes(signer, "fingerprint"),
            otherSignerFingerprint: bytes(other, "fingerprint"),
            now: number(host, "now"), valid: valid, invalid: invalid)
    }
}

// MARK: - Helpers

/// What a delivery under test saw of the DEK, while it was still held.
final class ObservedDek: @unchecked Sendable {
    // @unchecked: guarded by `lock`.
    private let lock = NSLock()
    private var seen: [[UInt8]] = []
    private var addresses: [UnsafeRawPointer] = []

    func note(_ pointer: UnsafeRawPointer, _ count: Int) {
        lock.lock()
        defer { lock.unlock() }
        seen.append(Array(UnsafeRawBufferPointer(start: pointer, count: count)))
        addresses.append(pointer)
    }

    var values: [[UInt8]] {
        lock.lock()
        defer { lock.unlock() }
        return seen
    }
}

/// A test's own delivery world: a service nobody else uses, delivery keys in
/// memory, a state folder of its own, counters, and a policy.
@available(macOS 26.0, *)
struct DeliveryFixture: Sendable {
    let service: String
    let store = MemoryDeliveryKeyStore()
    let counters = DeliveryCounters()
    let observed = ObservedDek()
    let root: URL
    let stateFolder: String

    init(service: String? = nil) throws {
        self.service = service ?? "delivery.test.\(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased())"
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("hkdfguard-delivery-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root.appendingPathComponent("support"), withIntermediateDirectories: true)
        stateFolder = root.appendingPathComponent("support/HkdfGuard/delivery").path
    }

    func cleanUp() {
        try? FileManager.default.removeItem(at: root)
    }

    /// Puts a software delivery key (its blob is its seed) in a slot.
    func install(_ key: MLKEM1024.PrivateKey, slot: DeliveryKeySlot = .current, forService other: String? = nil) throws {
        let stored = StoredDeliveryKey(
            createdAt: 1, encapsulationKey: [UInt8](key.publicKey.rawRepresentation), blob: [UInt8](key.seedRepresentation))
        let bytes = try #require(encodeStoredDeliveryKey(stored))
        #expect(store.add(service: other ?? service, slot: slot, bytes: bytes) == .done)
    }

    func policy(
        pinned: [[UInt8]], lifetime: UInt32 = 3_600, skew: UInt32 = 300,
        requireSigned: DeliveryPolicy.RequireSigned = .nobody, requireSignedSecrets: DeliveryPolicy.RequireSigned = .nobody,
        forService other: String? = nil
    ) -> PolicyLoad {
        var delivery = DeliveryPolicy()
        delivery.maxEnvelopeLifetimeSeconds = lifetime
        delivery.clockSkewSeconds = skew
        delivery.requireSigned = requireSigned
        delivery.requireSignedSecrets = requireSignedSecrets
        if !pinned.isEmpty {
            delivery.pinnedSigners[other ?? service] = pinned.map { Data($0) }
        }
        return .loaded(MachinePolicy(
            source: "test", securityAdminGroup: nil, deploymentAdminGroup: nil, machineServices: [:],
            delivery: delivery))
    }

    /// Runs `body` in this world.
    func run<T>(now: UInt64, policy: PolicyLoad, withoutMLKEM: Bool = false, _ body: () throws -> T) rethrows -> T {
        let observed = self.observed
        return try MachineScopeTestOverrides.$policy.withValue(policy) {
            try MachineScopeTestOverrides.$withoutMLKEM.withValue(withoutMLKEM) {
                try DeliveryTestSeams.$now.withValue(now) {
                    try DeliveryTestSeams.$store.withValue(store) {
                        try DeliveryTestSeams.$softwareKeys.withValue(true) {
                            try DeliveryTestSeams.$stateFolder.withValue(stateFolder) {
                                try DeliveryTestSeams.$counters.withValue(counters) {
                                    try DeliveryTestSeams.$observeDek.withValue({ observed.note($0, $1) }, operation: body)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// The status a delivery ended with: the failure's, or success. With
    /// `secret`, the bytes are a sealed secret for that name.
    func deliver(_ envelope: [UInt8], now: UInt64, policy: PolicyLoad, service other: String? = nil, secret: String? = nil) -> HKDFGuardStatus {
        run(now: now, policy: policy) {
            switch deliveryWrapEnvelope(service: other ?? service, secretName: secret, envelopeBytes: envelope) {
            case .success: return .success
            case .failure(let failure): return failure.status
            }
        }
    }

    /// Writes the service's replay state as a delivery would have left it.
    func writeState(_ state: ReplayState, secret: String? = nil) throws {
        try run(now: 0, policy: PolicyLoad.none) {
            let folder = try openDeliveryStateFolder().get()
            #expect(folder.writeState(state, service: service, secret: secret) == nil)
        }
    }

    var statePath: String { "\(stateFolder)/\(service).state" }
}

/// Seals envelopes for the tests, with CryptoKit's software keys, from the
/// specification's byte layout and not from the library's own encoder.
/// Nothing that ships seals: pipelines do that on Linux.
@available(macOS 26.0, *)
struct TestSealer {
    var signer: MLDSA87.PrivateKey
    var recipient: MLKEM1024.PublicKey

    /// What to get wrong.
    struct Faults {
        var deliveryKeyID: [UInt8]?
        var damageEncryptedDek = false // before signing: the signature is valid
        var damageSignature = false
        var signWith: MLDSA87.PrivateKey? // a signature by another key than the one named
    }

    static func littleEndian(_ value: UInt64, _ count: Int) -> [UInt8] {
        (0..<count).map { UInt8(truncatingIfNeeded: value >> (8 * UInt64($0))) }
    }

    func seal(
        service: String, dek: [UInt8], createdAt: UInt64, expiresAt: UInt64,
        envelopeID: [UInt8] = (0..<16).map { _ in UInt8.random(in: .min ... .max) },
        faults: Faults = Faults()
    ) throws -> [UInt8] {
        let names = Self.littleEndian(UInt64(service.utf8.count), 2) + Array(service.utf8)
        return try seal(magic: "HKDE", kdfLabel: "hkdfguard-delivery-v1", signatureLabel: "hkdfguard-dek-delivery-v1", names: names,
                        content: dek, createdAt: createdAt, expiresAt: expiresAt, envelopeID: envelopeID, faults: faults)
    }

    /// A secret sealed under `name` (docs/specs/secret-delivery-v1.md §4).
    /// `block`: what to encrypt in place of the padded secret.
    func sealSecret(
        service: String, name: String, secret: [UInt8], createdAt: UInt64, expiresAt: UInt64,
        envelopeID: [UInt8] = (0..<16).map { _ in UInt8.random(in: .min ... .max) },
        block: [UInt8]? = nil, faults: Faults = Faults()
    ) throws -> [UInt8] {
        let names = Self.littleEndian(UInt64(service.utf8.count), 2) + Array(service.utf8) + [UInt8(name.utf8.count)] + Array(name.utf8)
        let padded = Self.littleEndian(UInt64(secret.count), 2) + secret + [UInt8](repeating: 0, count: max(0, 256 - secret.count))
        return try seal(magic: "HKSE", kdfLabel: "hkdfguard-sealed-secret-v1", signatureLabel: "hkdfguard-secret-delivery-v1", names: names,
                        content: block ?? padded, createdAt: createdAt, expiresAt: expiresAt, envelopeID: envelopeID, faults: faults)
    }

    private func seal(
        magic: String, kdfLabel: String, signatureLabel: String, names: [UInt8], content: [UInt8],
        createdAt: UInt64, expiresAt: UInt64, envelopeID: [UInt8], faults: Faults
    ) throws -> [UInt8] {
        let encapsulated = try recipient.encapsulate()
        var bytes: [UInt8] = Array(magic.utf8) + [0x01, 0x01] + names
        bytes += faults.deliveryKeyID ?? Array(SHA256.hash(data: recipient.rawRepresentation))
        bytes += [UInt8](signer.publicKey.rawRepresentation)
        bytes += envelopeID
        bytes += Self.littleEndian(createdAt, 8) + Self.littleEndian(expiresAt, 8)
        bytes += [UInt8](encapsulated.encapsulated)
        let header = bytes
        let nonce = (0..<12).map { _ in UInt8.random(in: .min ... .max) }
        bytes += nonce

        var kdfInput: [UInt8] = [0, 0, 0, 1] + Array(kdfLabel.utf8) + [0]
        kdfInput += Array(SHA256.hash(data: header)) + [0, 0, 1, 0]
        let key = SymmetricKey(data: HMAC<SHA256>.authenticationCode(for: kdfInput, using: encapsulated.sharedSecret))
        let box = try AES.GCM.seal(content, using: key, nonce: AES.GCM.Nonce(data: nonce), authenticating: bytes)
        var encrypted = [UInt8](box.ciphertext) + [UInt8](box.tag)
        if faults.damageEncryptedDek { encrypted[0] ^= 0x01 }
        bytes += encrypted

        let message = Array(signatureLabel.utf8) + [0] + bytes
        var signature = [UInt8](try (faults.signWith ?? signer).signature(for: Data(message)))
        if faults.damageSignature { signature[100] ^= 0x01 }
        return bytes + signature
    }
}

/// The reason-code names the vectors use.
private func reasonName(_ status: HKDFGuardStatus) -> String {
    status.auditName
}

// MARK: - Formats and vectors

@Suite
struct HkdfGuardDeliveryFormatTests {
    @Test func theVectorFileIsTheLinuxRepositorysUnmodified() throws {
        guard FileManager.default.fileExists(atPath: DeliveryVectorFile.linuxURL.path) else {
            withKnownIssue("hkdfguard-native-linux is not checked out next to this repository", isIntermittent: true) {
                Issue.record("no Linux vector file to compare with")
            }
            return
        }
        #expect(try Data(contentsOf: DeliveryVectorFile.url) == Data(contentsOf: DeliveryVectorFile.linuxURL))
    }

    @Test func theVectorFileHoldsWhatTheSpecificationSaysItDoes() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        #expect(vectors.valid.count == 3)
        #expect(vectors.invalid.count == 47)
        #expect(vectors.dek == Array(0..<32))
        #expect(vectors.deliveryEk.count == mlkem1024PublicKeyLength)
        #expect(vectors.deliveryID == Array(SHA256.hash(data: vectors.deliveryEk)))
    }

    @Test func theLibraryComputesEachVectorsHeaderMessageAndKdfInput() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        for vector in vectors.valid {
            guard case .envelope(let envelope) = parseDeliveryEnvelope(vector.envelope) else {
                Issue.record("\(vector.name) did not parse")
                continue
            }
            #expect(envelope.service == vector.service, "\(vector.name)")
            #expect(envelope.deliveryKeyID == vectors.deliveryID, "\(vector.name)")
            #expect(envelope.signerPublicKey == vectors.signerPublicKey, "\(vector.name)")
            #expect(envelope.signerFingerprint == vectors.signerFingerprint, "\(vector.name)")
            #expect(envelope.envelopeID == vector.envelopeID, "\(vector.name)")
            #expect(envelope.createdAt == vector.createdAt, "\(vector.name)")
            #expect(envelope.expiresAt == vector.expiresAt, "\(vector.name)")
            #expect(envelope.signature == vector.signature, "\(vector.name)")
            #expect(envelope.header == vector.header, "\(vector.name)")
            #expect(envelope.associatedData == vector.aad, "\(vector.name)")
            #expect(envelope.signedMessage == vector.message, "\(vector.name)")
            #expect(envelope.kdfInput == vector.kdfInput, "\(vector.name)")
            // K from the vector's shared secret.
            let key = HMAC<SHA256>.authenticationCode(for: envelope.kdfInput, using: SymmetricKey(data: vector.sharedSecret))
            #expect(Array(key) == vector.key, "\(vector.name)")
            // The encoder, which the tests and fuzz seeds use, gives the same bytes back.
            let encoded = encodeDeliveryEnvelope(
                service: envelope.service, deliveryKeyID: envelope.deliveryKeyID, signerPublicKey: envelope.signerPublicKey,
                envelopeID: envelope.envelopeID, createdAt: envelope.createdAt, expiresAt: envelope.expiresAt,
                kemCiphertext: envelope.kemCiphertext, nonce: envelope.nonce, encryptedDek: envelope.encryptedContent,
                signature: envelope.signature)
            #expect(encoded == vector.envelope, "\(vector.name)")
            #expect(vector.envelope.count == deliveryEnvelopeFixedLength + vector.service.utf8.count, "\(vector.name)")
        }
    }

    @Test func everyStructurallyInvalidVectorIsRefusedByTheParser() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        for vector in vectors.invalid {
            let malformed: Bool
            if case .malformed = parseDeliveryEnvelope(vector.envelope) { malformed = true } else { malformed = false }
            #expect(malformed == (vector.reason == "ENVELOPE_MALFORMED"), "\(vector.name)")
        }
    }

    @available(macOS 26.0, *)
    @Test func theVectorsKeysComeFromTheirSeedsOnThisPlatform() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        let delivery = try MLKEM1024.PrivateKey(seedRepresentation: Data(vectors.deliverySeed), publicKey: nil)
        #expect([UInt8](delivery.publicKey.rawRepresentation) == vectors.deliveryEk)
        let signer = try MLDSA87.PrivateKey(seedRepresentation: Data(vectors.signerSeed), publicKey: nil)
        #expect([UInt8](signer.publicKey.rawRepresentation) == vectors.signerPublicKey)
    }

    /// The check that the operating system's ML-DSA is final FIPS 204, pure,
    /// with the context the specification fixes: empty.
    @available(macOS 26.0, *)
    @Test func theVectorsSignaturesVerifyUnderAnEmptyContextAndNoOther() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        let signer = try MLDSA87.PublicKey(rawRepresentation: Data(vectors.signerPublicKey))
        for vector in vectors.valid {
            let signature = Data(vector.signature)
            let message = Data(vector.message)
            #expect(signer.isValidSignature(signature, for: message), "\(vector.name)")
            #expect(signer.isValidSignature(signature, for: message, context: Data()), "\(vector.name)")
            #expect(!signer.isValidSignature(signature, for: message, context: Data("hkdfguard".utf8)), "\(vector.name)")
            #expect(!signer.isValidSignature(signature, for: message, context: Data([0])), "\(vector.name)")
        }
    }

    @Test func bothFormsOfTheSignersPublicKeyGiveTheVectorsFingerprint() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        #expect(rawSignerPublicKey(vectors.signerPublicKey) == vectors.signerPublicKey)
        #expect(rawSignerPublicKey(vectors.signerPublicKeyDER) == vectors.signerPublicKey)
        let raw = try #require(rawSignerPublicKey(vectors.signerPublicKeyDER))
        #expect(Array(SHA256.hash(data: raw)) == vectors.signerFingerprint)
        // Neither form, by a byte.
        #expect(rawSignerPublicKey(Array(vectors.signerPublicKey.dropLast())) == nil)
        #expect(rawSignerPublicKey(vectors.signerPublicKeyDER + [0]) == nil)
        var wrongPrefix = vectors.signerPublicKeyDER
        wrongPrefix[16] ^= 0x01 // the algorithm's object identifier
        #expect(rawSignerPublicKey(wrongPrefix) == nil)
    }

    // MARK: The stored delivery key (spec §5.2)

    @Test func aStoredDeliveryKeyRoundTripsAndEveryLengthRuleIsEnforced() throws {
        let ek = [UInt8](repeating: 0x5A, count: mlkem1024PublicKeyLength)
        let key = StoredDeliveryKey(createdAt: 1_797_000_000, encapsulationKey: ek, blob: Array(0..<200))
        let bytes = try #require(encodeStoredDeliveryKey(key))
        #expect(bytes.count == storedDeliveryKeyFixedLength + 200)
        #expect(Array(bytes[0..<6]) == Array("HKDK".utf8) + [1, 1])
        #expect(decodeStoredDeliveryKey(bytes) == key)
        #expect(key.keyID == Array(SHA256.hash(data: ek)))

        #expect(decodeStoredDeliveryKey(Array(bytes.dropLast())) == nil, "one byte short")
        #expect(decodeStoredDeliveryKey(bytes + [0]) == nil, "one byte long")
        #expect(decodeStoredDeliveryKey(Array(bytes[0..<storedDeliveryKeyFixedLength])) == nil, "no blob")
        #expect(decodeStoredDeliveryKey([]) == nil)
        for (offset, what) in [(0, "magic"), (4, "version"), (5, "suite"), (storedDeliveryKeyFixedLength - 2, "blob length")] {
            var damaged = bytes
            damaged[offset] ^= 0x01
            #expect(decodeStoredDeliveryKey(damaged) == nil, "\(what)")
        }
        // The largest blob that fits, and one byte more.
        let largest = storedDeliveryKeyMaxLength - storedDeliveryKeyFixedLength
        var big = StoredDeliveryKey(createdAt: 1, encapsulationKey: ek, blob: [UInt8](repeating: 1, count: largest))
        #expect(encodeStoredDeliveryKey(big).flatMap(decodeStoredDeliveryKey) == big)
        big.blob.append(1)
        #expect(encodeStoredDeliveryKey(big) == nil)
        // An encapsulation key of the wrong size, or no blob, is never encoded.
        #expect(encodeStoredDeliveryKey(StoredDeliveryKey(createdAt: 1, encapsulationKey: Array(ek.dropLast()), blob: [1])) == nil)
        #expect(encodeStoredDeliveryKey(StoredDeliveryKey(createdAt: 1, encapsulationKey: ek, blob: [])) == nil)
    }

    // MARK: The replay state (spec §5.3)

    static func id(_ byte: UInt8) -> [UInt8] { [UInt8](repeating: byte, count: 16) }

    @Test func aReplayStateRoundTripsAndEveryLengthRuleIsEnforced() throws {
        let state = ReplayState(floor: 100, entries: [
            .init(createdAt: 100, envelopeID: Self.id(1)), .init(createdAt: 140, envelopeID: Self.id(2)),
        ])
        let bytes = try #require(encodeReplayState(state))
        #expect(bytes.count == 15 + 24 * 2)
        #expect(Array(bytes[0..<5]) == Array("HKDS".utf8) + [1])
        #expect(decodeReplayState(bytes) == state)

        #expect(encodeReplayState(.empty) == nil, "nothing accepted is no file, not an empty one")
        #expect(decodeReplayState(Array(bytes[0..<15])) == nil, "a count of entries the file does not hold")
        #expect(decodeReplayState(Array(bytes.dropLast())) == nil)
        #expect(decodeReplayState(bytes + [0]) == nil)
        for (offset, what) in [(0, "magic"), (4, "version"), (5, "count")] {
            var damaged = bytes
            damaged[offset] ^= 0x01
            #expect(decodeReplayState(damaged) == nil, "\(what)")
        }
        // A count of zero, with nothing after the header.
        var none = Array(bytes[0..<15])
        none[5] = 0
        #expect(decodeReplayState(none) == nil)
        // An entry older than the floor is not a state this library writes.
        var early = bytes
        early[7] = 101
        #expect(decodeReplayState(early) == nil)
        // 255 entries is the most; 256 is not encoded.
        var full = ReplayState(floor: 5, entries: (0..<255).map { .init(createdAt: 5, envelopeID: Self.id(UInt8($0))) })
        #expect(encodeReplayState(full).flatMap(decodeReplayState) == full)
        full.entries.append(.init(createdAt: 5, envelopeID: Self.id(255)))
        #expect(encodeReplayState(full) == nil)
    }

    @Test func theFloorRisesToTheEarlierOfTheEnvelopesTimeAndTheClock() {
        // Accepted at its own time: the floor becomes that time.
        var state = ReplayState.empty.recording(createdAt: 100, envelopeID: Self.id(1), now: 130)
        #expect(state == ReplayState(floor: 100, entries: [.init(createdAt: 100, envelopeID: Self.id(1))]))
        // An older envelope is refused; the same one is; a newer one is fresh.
        #expect(state.verdict(createdAt: 99, envelopeID: Self.id(2), now: 130) != .fresh)
        #expect(state.verdict(createdAt: 100, envelopeID: Self.id(1), now: 130) != .fresh)
        #expect(state.verdict(createdAt: 100, envelopeID: Self.id(2), now: 130) == .fresh)
        #expect(state.verdict(createdAt: 101, envelopeID: Self.id(2), now: 130) == .fresh)
        // A newer one drops the entries the floor now covers.
        state = state.recording(createdAt: 120, envelopeID: Self.id(3), now: 130)
        #expect(state == ReplayState(floor: 120, entries: [.init(createdAt: 120, envelopeID: Self.id(3))]))
        // A sender whose clock runs ahead raises the floor only to this
        // Mac's clock, and its envelope stays remembered above the floor.
        state = state.recording(createdAt: 400, envelopeID: Self.id(4), now: 130)
        #expect(state.floor == 130)
        #expect(state.entries.map(\.createdAt) == [400])
        #expect(state.verdict(createdAt: 400, envelopeID: Self.id(4), now: 132) != .fresh, "still remembered")
    }

    // Spec §5.3, second rule: nothing older than the newest accepted.
    @Test func afterAFastClockEnvelopeAnOlderOneIsRefusedUntilTheClockPassesIt() {
        // B, dated 270 s ahead of the Mac's clock, is accepted at 130.
        var state = ReplayState.empty.recording(createdAt: 120, envelopeID: Self.id(1), now: 130)
        state = state.recording(createdAt: 400, envelopeID: Self.id(2), now: 130)
        #expect(state.floor == 130)
        // A, sealed before B and never delivered, dated above the floor but
        // before B: refused, so it can't replace B's DEK.
        let older = state.verdict(createdAt: 200, envelopeID: Self.id(3), now: 131)
        #expect(older != .fresh)
        if case .replayed(let why) = older {
            #expect(why.contains("400"), "names when deliveries resume: \(why)")
        }
        // A correctly dated envelope is refused while the clock is behind B...
        #expect(state.verdict(createdAt: 300, envelopeID: Self.id(4), now: 300) != .fresh)
        #expect(state.verdict(createdAt: 399, envelopeID: Self.id(4), now: 399) != .fresh)
        // ...and accepted once it is dated at or after B: equal passes.
        #expect(state.verdict(createdAt: 400, envelopeID: Self.id(4), now: 400) == .fresh)
        #expect(state.verdict(createdAt: 401, envelopeID: Self.id(4), now: 401) == .fresh)
        // An envelope dated after B is accepted at once, whatever the clock.
        #expect(state.verdict(createdAt: 401, envelopeID: Self.id(5), now: 131) == .fresh)
        // Accepting one dated at B keeps B remembered beside it.
        state = state.recording(createdAt: 400, envelopeID: Self.id(4), now: 400)
        #expect(state.floor == 400)
        #expect(Set(state.entries.map(\.envelopeID)) == [Self.id(2), Self.id(4)])
        #expect(state.verdict(createdAt: 400, envelopeID: Self.id(2), now: 401) != .fresh, "B still refused")
    }

    @Test func twoEnvelopesOfTheSameSecondAreBothAcceptedInEitherOrder() {
        for order in [[UInt8(1), 2], [2, 1]] {
            var state = ReplayState.empty
            for byte in order {
                #expect(state.verdict(createdAt: 50, envelopeID: Self.id(byte), now: 60) == .fresh)
                state = state.recording(createdAt: 50, envelopeID: Self.id(byte), now: 60)
            }
            #expect(state.entries.count == 2)
            #expect(state.verdict(createdAt: 50, envelopeID: Self.id(1), now: 60) != .fresh)
            #expect(state.verdict(createdAt: 50, envelopeID: Self.id(2), now: 60) != .fresh)
        }
    }

    @Test func the256thEnvelopeOfOneSecondIsRefused() {
        var state = ReplayState.empty
        for index in 0..<255 {
            var id = Self.id(0)
            id[0] = UInt8(index)
            #expect(state.verdict(createdAt: 50, envelopeID: id, now: 60) == .fresh)
            state = state.recording(createdAt: 50, envelopeID: id, now: 60)
        }
        #expect(state.entries.count == 255)
        #expect(state.verdict(createdAt: 50, envelopeID: Self.id(0xFF), now: 60) != .fresh)
        // A later second makes room: the floor passes the full one.
        #expect(state.verdict(createdAt: 51, envelopeID: Self.id(0xFF), now: 60) == .fresh)
    }
}

// MARK: - The checks, on software keys

@Suite
struct HkdfGuardDeliveryCheckTests {
    init() { HkdfGuardAuditTests.startCapturing() }

    static let dek: [UInt8] = (0..<32).map { UInt8(0xA0 ^ $0) }
    static let now: UInt64 = 1_800_000_000

    /// A fixture with a delivery key and a pinned signer, and a sealer for it.
    @available(macOS 26.0, *)
    static func world() throws -> (fixture: DeliveryFixture, sealer: TestSealer, policy: PolicyLoad) {
        let fixture = try DeliveryFixture()
        let key = try MLKEM1024.PrivateKey()
        try fixture.install(key)
        let signer = try MLDSA87.PrivateKey()
        let fingerprint = Array(SHA256.hash(data: signer.publicKey.rawRepresentation))
        return (fixture, TestSealer(signer: signer, recipient: key.publicKey), fixture.policy(pinned: [fingerprint]))
    }

    static func record(_ service: String) -> String {
        HkdfGuardAuditTests.records(containing: "service=\"\(service)\"").last ?? "(no record)"
    }

    // MARK: Vectors (spec §12.2)

    @available(macOS 26.0, *)
    @Test func everyValidVectorOpensToTheDek() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        let key = try MLKEM1024.PrivateKey(seedRepresentation: Data(vectors.deliverySeed), publicKey: nil)
        for vector in vectors.valid {
            // The vectors' own service names, on a store and a folder of this test's.
            let fixture = try DeliveryFixture(service: vector.service)
            defer { fixture.cleanUp() }
            try fixture.install(key)
            let status = fixture.deliver(vector.envelope, now: vectors.now, policy: fixture.policy(pinned: [vectors.signerFingerprint]))
            // Every check passed and the DEK was decrypted; this service has no KEK.
            #expect(status == .kekNotFound, "\(vector.name): \(status)")
            #expect(fixture.observed.values == [vectors.dek], "\(vector.name)")
            #expect(fixture.counters.decapsulations == 1, "\(vector.name)")
            #expect(fixture.counters.kekUses == 1, "\(vector.name)")
        }
    }

    @available(macOS 26.0, *)
    @Test func everyInvalidVectorIsRefusedWithItsReason() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        let key = try MLKEM1024.PrivateKey(seedRepresentation: Data(vectors.deliverySeed), publicKey: nil)
        for vector in vectors.invalid {
            let fixture = try DeliveryFixture(service: vector.service)
            defer { fixture.cleanUp() }
            try fixture.install(key)
            let status = fixture.deliver(vector.envelope, now: vectors.now, policy: fixture.policy(pinned: [vectors.signerFingerprint]))
            #expect(reasonName(status) == vector.reason, "\(vector.name): \(status)")
            #expect(fixture.observed.values.isEmpty, "\(vector.name): a DEK was decrypted")
            #expect(fixture.counters.kekUses == 0, "\(vector.name)")
            // Only a failure of the decryption itself comes after a decapsulation.
            #expect(fixture.counters.decapsulations == (vector.reason == "ENVELOPE_AUTH_FAILED" ? 1 : 0), "\(vector.name)")
        }
    }

    // MARK: The check order (spec §7.1)

    @available(macOS 26.0, *)
    @Test func eachRefusalHasItsReasonItsRecordAndItsSeverity() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        let service = fixture.service
        let now = Self.now
        let good = try sealer.seal(service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600)
        let stranger = try MLDSA87.PrivateKey()
        let unpinned = TestSealer(signer: stranger, recipient: sealer.recipient)

        let cases: [(what: String, envelope: [UInt8], status: HKDFGuardStatus, severity: String)] = [
            ("truncated", Array(good.dropLast()), .envelopeMalformed, "warning"),
            ("another service", try sealer.seal(service: service + "x", dek: Self.dek, createdAt: now - 10, expiresAt: now + 600),
             .envelopeWrongService, "warning"),
            ("another delivery key", try sealer.seal(service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600,
                                                     faults: .init(deliveryKeyID: [UInt8](repeating: 7, count: 32))),
             .envelopeWrongDeliveryKey, "warning"),
            ("an unpinned signer", try unpinned.seal(service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600),
             .envelopeSignerUntrusted, "error"),
            ("a damaged signature", try sealer.seal(service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600,
                                                    faults: .init(damageSignature: true)),
             .envelopeSignatureInvalid, "error"),
            ("a pinned signer's name on another key's signature",
             try sealer.seal(service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600, faults: .init(signWith: stranger)),
             .envelopeSignatureInvalid, "error"),
            ("expired", try sealer.seal(service: service, dek: Self.dek, createdAt: now - 700, expiresAt: now - 100),
             .envelopeExpired, "warning"),
            ("a damaged DEK under a valid signature",
             try sealer.seal(service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600,
                             faults: .init(damageEncryptedDek: true)),
             .envelopeAuthFailed, "error"),
        ]
        for (what, envelope, expected, severity) in cases {
            let before = HkdfGuardAuditTests.records(containing: "service=\"\(service)\"").count
            let status = fixture.deliver(envelope, now: now, policy: policy)
            #expect(status == expected, "\(what): \(status)")
            let records = HkdfGuardAuditTests.records(containing: "service=\"\(service)\"")
            #expect(records.count == before + 1, "\(what): one record for one refusal")
            let record = records.last ?? ""
            #expect(record.hasPrefix("[\(severity)] event=2012 op=wrap_envelope result=\(expected.auditName)(\(expected.rawValue)) service=\"\(service)\" reason=\(expected.auditName)"),
                    "\(what): \(record)")
            #expect(record.contains("nothing was unwrapped or written"), "\(what): \(record)")
        }
        #expect(fixture.observed.values.isEmpty)
        #expect(fixture.counters.kekUses == 0)
        #expect(fixture.counters.decapsulations == 1, "only the last case reached the delivery key")

        // Replay: an envelope the state already holds.
        let envelopeID = [UInt8](repeating: 9, count: 16)
        try fixture.writeState(ReplayState(floor: now - 10, entries: [.init(createdAt: now - 10, envelopeID: envelopeID)]))
        let replayed = try sealer.seal(service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600, envelopeID: envelopeID)
        #expect(fixture.deliver(replayed, now: now, policy: policy) == .envelopeReplayed)
        #expect(Self.record(service).hasPrefix("[error] event=2012 "), "\(Self.record(service))")
        #expect(Self.record(service).contains("envelope_id=\(auditHex(envelopeID))"), "\(Self.record(service))")
        #expect(fixture.counters.decapsulations == 1)

        // A service with no delivery key at all.
        let empty = try DeliveryFixture()
        defer { empty.cleanUp() }
        let other = try sealer.seal(service: empty.service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600)
        #expect(empty.deliver(other, now: now, policy: empty.policy(pinned: [[UInt8](repeating: 1, count: 32)])) == .deliveryKeyNotFound)
        #expect(Self.record(empty.service).hasPrefix("[warning] event=2012 "), "\(Self.record(empty.service))")

        // The good envelope passes every check.
        #expect(fixture.deliver(good, now: now, policy: policy) == .kekNotFound)
        #expect(fixture.observed.values == [Self.dek])
        // No record of any of this holds the DEK.
        let dekHex = auditHex(Self.dek)
        #expect(HkdfGuardAuditTests.records(containing: dekHex).isEmpty)
    }

    @available(macOS 26.0, *)
    @Test func anEnvelopeWrongInSeveralWaysIsRefusedForTheEarliestStep() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        let service = fixture.service
        let now = Self.now
        let stranger = TestSealer(signer: try MLDSA87.PrivateKey(), recipient: sealer.recipient)
        let unknownKey = [UInt8](repeating: 7, count: 32)
        let replayedID = [UInt8](repeating: 9, count: 16)
        try fixture.writeState(ReplayState(floor: now - 800, entries: [.init(createdAt: now - 10, envelopeID: replayedID)]))

        // Each envelope has every fault of the ones after it, and one more.
        let wrongEverywhere = try stranger.seal(
            service: service + "x", dek: Self.dek, createdAt: now - 700, expiresAt: now - 100, envelopeID: replayedID,
            faults: .init(deliveryKeyID: unknownKey, damageEncryptedDek: true, damageSignature: true))
        #expect(fixture.deliver(Array(wrongEverywhere.dropLast()), now: now, policy: policy) == .envelopeMalformed)
        #expect(fixture.deliver(wrongEverywhere, now: now, policy: policy) == .envelopeWrongService)
        let fromKeyOn = try stranger.seal(
            service: service, dek: Self.dek, createdAt: now - 700, expiresAt: now - 100, envelopeID: replayedID,
            faults: .init(deliveryKeyID: unknownKey, damageEncryptedDek: true, damageSignature: true))
        #expect(fixture.deliver(fromKeyOn, now: now, policy: policy) == .envelopeWrongDeliveryKey)
        let fromSignerOn = try stranger.seal(
            service: service, dek: Self.dek, createdAt: now - 700, expiresAt: now - 100, envelopeID: replayedID,
            faults: .init(damageEncryptedDek: true, damageSignature: true))
        #expect(fixture.deliver(fromSignerOn, now: now, policy: policy) == .envelopeSignerUntrusted)
        let fromSignatureOn = try sealer.seal(
            service: service, dek: Self.dek, createdAt: now - 700, expiresAt: now - 100, envelopeID: replayedID,
            faults: .init(damageEncryptedDek: true, damageSignature: true))
        #expect(fixture.deliver(fromSignatureOn, now: now, policy: policy) == .envelopeSignatureInvalid)
        let fromTimeOn = try sealer.seal(
            service: service, dek: Self.dek, createdAt: now - 700, expiresAt: now - 100, envelopeID: replayedID,
            faults: .init(damageEncryptedDek: true))
        #expect(fixture.deliver(fromTimeOn, now: now, policy: policy) == .envelopeExpired)
        let fromReplayOn = try sealer.seal(
            service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600, envelopeID: replayedID,
            faults: .init(damageEncryptedDek: true))
        #expect(fixture.deliver(fromReplayOn, now: now, policy: policy) == .envelopeReplayed)

        // Steps 1 to 7 never reach the delivery key's private half or the KEK.
        #expect(fixture.counters.privateKeyLoads == 0)
        #expect(fixture.counters.decapsulations == 0)
        #expect(fixture.counters.kekUses == 0)

        let onlyDamaged = try sealer.seal(
            service: service, dek: Self.dek, createdAt: now - 10, expiresAt: now + 600, faults: .init(damageEncryptedDek: true))
        #expect(fixture.deliver(onlyDamaged, now: now, policy: policy) == .envelopeAuthFailed)
        #expect(fixture.counters.decapsulations == 1)
        #expect(fixture.counters.kekUses == 0)
        #expect(fixture.observed.values.isEmpty)
    }

    // MARK: Time (spec §7.1 step 6)

    @available(macOS 26.0, *)
    @Test func eachTimeConditionHoldsAtItsBoundaryAndFailsPastIt() throws {
        let (fixture, sealer, _) = try Self.world()
        defer { fixture.cleanUp() }
        let service = fixture.service
        let now = Self.now
        let fingerprint = Array(SHA256.hash(data: sealer.signer.publicKey.rawRepresentation))
        let policy = fixture.policy(pinned: [fingerprint], lifetime: 600, skew: 120)
        func deliver(created: UInt64, expires: UInt64, at clock: UInt64 = now) throws -> HKDFGuardStatus {
            fixture.deliver(try sealer.seal(service: service, dek: Self.dek, createdAt: created, expiresAt: expires), now: clock, policy: policy)
        }
        let accepted = HKDFGuardStatus.kekNotFound // past every check: see this file's header

        // created_at <= now + S.
        #expect(try deliver(created: now + 120, expires: now + 400) == accepted)
        #expect(try deliver(created: now + 121, expires: now + 400) == .envelopeExpired)
        // now < expires_at.
        #expect(try deliver(created: now - 100, expires: now + 1) == accepted)
        #expect(try deliver(created: now - 100, expires: now) == .envelopeExpired)
        // now < created_at + T, whatever the sender allowed; a lifetime over T
        // is no reason to refuse by itself.
        #expect(try deliver(created: now - 599, expires: now + 1) == accepted)
        #expect(try deliver(created: now - 600, expires: now + 1) == .envelopeExpired)
        #expect(try deliver(created: now - 599, expires: now + 1_000_000) == accepted)
        #expect(try deliver(created: now - 600, expires: now + 1_000_000) == .envelopeExpired)
        // The additions stop at the largest time instead of wrapping round.
        #expect(deliveryTimeProblem("envelope", createdAt: .max - 1, expiresAt: .max, now: .max - 1, skew: 300, maxAge: 600) == nil)
        #expect(saturatingTime(.max - 1, plus: 300) == .max)
        #expect(saturatingTime(1_000, plus: 300) == 1_300)

        // With no skew allowed, an envelope of this very second is accepted and the next second's is not.
        let strict = fixture.policy(pinned: [fingerprint], lifetime: 600, skew: 0)
        #expect(fixture.deliver(try sealer.seal(service: service, dek: Self.dek, createdAt: now, expiresAt: now + 60), now: now, policy: strict) == accepted)
        #expect(fixture.deliver(try sealer.seal(service: service, dek: Self.dek, createdAt: now + 1, expiresAt: now + 60), now: now, policy: strict) == .envelopeExpired)
        #expect(fixture.counters.kekUses == 5)
    }

    // MARK: Replay state on disk (spec §7.1 step 7)

    @available(macOS 26.0, *)
    @Test func theReplayStateOnDiskDecidesAndABadOneRefusesEverything() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        let service = fixture.service
        let now = Self.now
        let accepted = HKDFGuardStatus.kekNotFound
        func envelope(created: UInt64, id: UInt8) throws -> [UInt8] {
            try sealer.seal(service: service, dek: Self.dek, createdAt: created, expiresAt: created + 900,
                            envelopeID: [UInt8](repeating: id, count: 16))
        }

        // No state file: nothing has been accepted.
        #expect(!FileManager.default.fileExists(atPath: fixture.statePath))
        #expect(fixture.deliver(try envelope(created: now - 50, id: 1), now: now, policy: policy) == accepted)
        // A check that passes writes nothing: only a commit does.
        #expect(!FileManager.default.fileExists(atPath: fixture.statePath))

        try fixture.writeState(ReplayState(floor: now - 50, entries: [
            .init(createdAt: now - 50, envelopeID: [UInt8](repeating: 1, count: 16)),
        ]))
        var info = stat()
        #expect(stat(fixture.statePath, &info) == 0 && info.st_mode & 0o777 == 0o600)
        #expect(stat(fixture.stateFolder, &info) == 0 && info.st_mode & 0o777 == 0o700)
        #expect(fixture.deliver(try envelope(created: now - 50, id: 1), now: now, policy: policy) == .envelopeReplayed, "the same envelope")
        #expect(fixture.deliver(try envelope(created: now - 51, id: 2), now: now, policy: policy) == .envelopeReplayed, "an older one")
        #expect(fixture.deliver(try envelope(created: now - 50, id: 2), now: now, policy: policy) == accepted, "another of the same second")
        #expect(fixture.deliver(try envelope(created: now - 49, id: 2), now: now, policy: policy) == accepted, "a newer one")

        // A floor ahead of the clock by more than S: the state or the clock is wrong.
        try fixture.writeState(ReplayState(floor: now + 300, entries: [.init(createdAt: now + 300, envelopeID: [UInt8](repeating: 3, count: 16))]))
        #expect(fixture.deliver(try envelope(created: now + 300, id: 4), now: now, policy: policy) == accepted, "exactly S ahead")
        try fixture.writeState(ReplayState(floor: now + 301, entries: [.init(createdAt: now + 301, envelopeID: [UInt8](repeating: 3, count: 16))]))
        #expect(fixture.deliver(try envelope(created: now - 5, id: 4), now: now, policy: policy) == .fileMalformed)
        #expect(Self.record(service).hasPrefix("[warning] event=2003 op=wrap_envelope result=FILE_MALFORMED(-38) "), "\(Self.record(service))")
        // An entry that far ahead, above a floor that isn't: the same, or it
        // would refuse every envelope until its date.
        func ahead(_ seconds: UInt64) -> ReplayState {
            ReplayState(floor: now - 50, entries: [
                .init(createdAt: now + seconds, envelopeID: [UInt8](repeating: 3, count: 16)),
                .init(createdAt: now - 50, envelopeID: [UInt8](repeating: 1, count: 16)),
            ])
        }
        try fixture.writeState(ahead(300))
        #expect(fixture.deliver(try envelope(created: now + 300, id: 4), now: now, policy: policy) == accepted, "an entry exactly S ahead")
        try fixture.writeState(ahead(301))
        #expect(fixture.deliver(try envelope(created: now + 300, id: 4), now: now, policy: policy) == .fileMalformed)

        // A file that is not a replay state.
        try Data("not a replay state".utf8).write(to: URL(fileURLWithPath: fixture.statePath))
        #expect(chmod(fixture.statePath, 0o600) == 0)
        #expect(fixture.deliver(try envelope(created: now - 5, id: 4), now: now, policy: policy) == .fileMalformed)

        // A state others could have written.
        try fixture.writeState(ReplayState(floor: now - 50, entries: [.init(createdAt: now - 50, envelopeID: [UInt8](repeating: 1, count: 16))]))
        #expect(chmod(fixture.statePath, 0o640) == 0)
        #expect(fixture.deliver(try envelope(created: now - 5, id: 4), now: now, policy: policy) == .fileInsecure)
        // A symbolic link where the state should be.
        try FileManager.default.removeItem(atPath: fixture.statePath)
        try FileManager.default.createSymbolicLink(atPath: fixture.statePath, withDestinationPath: "/dev/null")
        #expect(fixture.deliver(try envelope(created: now - 5, id: 4), now: now, policy: policy) == .fileInsecure)

        // None of the state failures reached the delivery key.
        #expect(fixture.counters.decapsulations == 5)
    }

    @available(macOS 26.0, *)
    @Test func aSecondDeliveryWaitsForTheLockTheFirstHolds() throws {
        let fixture = try DeliveryFixture()
        defer { fixture.cleanUp() }
        try fixture.run(now: Self.now, policy: PolicyLoad.none) {
            var first: DeliveryStateFolder? = try openDeliveryStateFolder().get()
            // Bounded: the wait ends in FILE_IO, never in a hang.
            let started = ContinuousClock().now
            switch openDeliveryStateFolder(timeout: 0.3) {
            case .success: Issue.record("the lock was taken twice")
            case .failure(let failure): #expect(failure.status == .fileIO, "\(failure.detail)")
            }
            #expect(ContinuousClock().now - started >= .milliseconds(250))
            _ = first
            first = nil
            _ = try openDeliveryStateFolder(timeout: 0.3).get()
        }
    }

    // MARK: Delivery keys

    @available(macOS 26.0, *)
    @Test func aStoredKeyThatNamesAnotherEncapsulationKeyIsRefusedBeforeDecapsulation() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        // The item names the key envelopes are sealed to, and holds the seed of another.
        let other = try MLKEM1024.PrivateKey()
        let forged = StoredDeliveryKey(
            createdAt: 1, encapsulationKey: [UInt8](sealer.recipient.rawRepresentation), blob: [UInt8](other.seedRepresentation))
        #expect(fixture.store.replace(service: fixture.service, slot: .current, bytes: try #require(encodeStoredDeliveryKey(forged))) == .done)
        let envelope = try sealer.seal(service: fixture.service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        #expect(fixture.deliver(envelope, now: Self.now, policy: policy) == .fileMalformed)
        #expect(fixture.counters.decapsulations == 0)

        // A blob that is no key at all, and an item that is no delivery key.
        let junk = StoredDeliveryKey(createdAt: 1, encapsulationKey: [UInt8](sealer.recipient.rawRepresentation), blob: [1, 2, 3])
        #expect(fixture.store.replace(service: fixture.service, slot: .current, bytes: try #require(encodeStoredDeliveryKey(junk))) == .done)
        #expect(fixture.deliver(envelope, now: Self.now, policy: policy) == .fileMalformed)
        #expect(fixture.store.replace(service: fixture.service, slot: .current, bytes: [1, 2, 3]) == .done)
        #expect(fixture.deliver(envelope, now: Self.now, policy: policy) == .fileMalformed)
        #expect(fixture.counters.decapsulations == 0)
        #expect(fixture.counters.kekUses == 0)
    }

    @available(macOS 26.0, *)
    @Test func envelopesToTheCurrentAndToThePreviousKeyAreBothAccepted() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        let previous = try MLKEM1024.PrivateKey()
        try fixture.install(previous, slot: .previous)
        let toPrevious = TestSealer(signer: sealer.signer, recipient: previous.publicKey)
        let now = Self.now
        #expect(fixture.deliver(try sealer.seal(service: fixture.service, dek: Self.dek, createdAt: now, expiresAt: now + 60), now: now, policy: policy) == .kekNotFound)
        #expect(fixture.deliver(try toPrevious.seal(service: fixture.service, dek: Self.dek, createdAt: now, expiresAt: now + 60), now: now, policy: policy) == .kekNotFound)
        #expect(fixture.observed.values == [Self.dek, Self.dek])
        // Once the previous key is gone, its envelopes are for a key this service does not have.
        #expect(fixture.store.remove(service: fixture.service, slot: .previous) == .done)
        #expect(fixture.deliver(try toPrevious.seal(service: fixture.service, dek: Self.dek, createdAt: now, expiresAt: now + 60), now: now, policy: policy) == .envelopeWrongDeliveryKey)
        // Another service's delivery key is not this one's.
        let elsewhere = try MLKEM1024.PrivateKey()
        try fixture.install(elsewhere, forService: fixture.service + "x")
        let toElsewhere = TestSealer(signer: sealer.signer, recipient: elsewhere.publicKey)
        #expect(fixture.deliver(try toElsewhere.seal(service: fixture.service, dek: Self.dek, createdAt: now, expiresAt: now + 60), now: now, policy: policy) == .envelopeWrongDeliveryKey)
    }

    @available(macOS 26.0, *)
    @Test func withoutAKekNoDeliveryKeyIsMadeRotatedOrRetired() throws {
        let fixture = try DeliveryFixture()
        defer { fixture.cleanUp() }
        fixture.run(now: Self.now, policy: PolicyLoad.none) {
            if case .failure(let failure) = deliveryKeyCreate(service: fixture.service) {
                #expect(failure.status == .kekNotFound, "\(failure.detail)")
            } else {
                Issue.record("a delivery key was made for a service with no KEK")
            }
            if case .failure(let failure) = deliveryKeyRotate(service: fixture.service) {
                #expect(failure.status == .kekNotFound, "\(failure.detail)")
            } else {
                Issue.record("a delivery key was rotated for a service with no KEK")
            }
            #expect(deliveryKeyRetire(service: fixture.service, fingerprint: [UInt8](repeating: 0, count: 32))?.status == .kekNotFound)
            if case .failure(let failure) = deliveryKeyShow(service: fixture.service, previous: false) {
                #expect(failure.status == .deliveryKeyNotFound)
            } else {
                Issue.record("a delivery key was shown where there is none")
            }
        }
        #expect(fixture.store.load(service: fixture.service, slot: .current).isNotFound)
    }

    @available(macOS 26.0, *)
    @Test func removingAServiceRemovesItsDeliveryKeysAndItsState() throws {
        let (fixture, _, _) = try Self.world()
        defer { fixture.cleanUp() }
        try fixture.install(try MLKEM1024.PrivateKey(), slot: .previous)
        let bystander = fixture.service + "x"
        try fixture.install(try MLKEM1024.PrivateKey(), forService: bystander)
        try fixture.writeState(ReplayState(floor: 5, entries: [.init(createdAt: 5, envelopeID: [UInt8](repeating: 1, count: 16))]))
        #expect(FileManager.default.fileExists(atPath: fixture.statePath))
        fixture.run(now: Self.now, policy: PolicyLoad.none) {
            #expect(deliveryRemoveService(service: fixture.service) == nil)
            // Again, with nothing left: still no failure.
            #expect(deliveryRemoveService(service: fixture.service) == nil)
        }
        #expect(fixture.store.load(service: fixture.service, slot: .current).isNotFound)
        #expect(fixture.store.load(service: fixture.service, slot: .previous).isNotFound)
        #expect(!fixture.store.load(service: bystander, slot: .current).isNotFound)
        #expect(!FileManager.default.fileExists(atPath: fixture.statePath))

        // A user who never received an envelope has no folder, and removing makes none.
        let untouched = try DeliveryFixture()
        defer { untouched.cleanUp() }
        untouched.run(now: Self.now, policy: PolicyLoad.none) {
            #expect(deliveryRemoveService(service: untouched.service) == nil)
        }
        #expect(!FileManager.default.fileExists(atPath: untouched.stateFolder))
    }

    // MARK: Policy at delivery time (spec §6)

    @available(macOS 26.0, *)
    @Test func withNoPolicyEveryEnvelopeIsUntrustedAndPlaintextIsAllowed() throws {
        let (fixture, sealer, _) = try Self.world()
        defer { fixture.cleanUp() }
        let envelope = try sealer.seal(service: fixture.service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        #expect(fixture.deliver(envelope, now: Self.now, policy: PolicyLoad.none) == .envelopeSignerUntrusted)
        // A policy that pins a signer for another service only.
        let elsewhere = fixture.policy(pinned: [Array(SHA256.hash(data: sealer.signer.publicKey.rawRepresentation))], forService: fixture.service + "x")
        #expect(fixture.deliver(envelope, now: Self.now, policy: elsewhere) == .envelopeSignerUntrusted)
        fixture.run(now: Self.now, policy: PolicyLoad.none) {
            #expect(deliveryPlaintextRefusal(service: fixture.service) == nil)
        }
        // An unusable policy refuses both.
        #expect(fixture.deliver(envelope, now: Self.now, policy: .invalid("test")) == .policyInvalid)
        fixture.run(now: Self.now, policy: .invalid("test")) {
            #expect(deliveryPlaintextRefusal(service: fixture.service)?.status == .policyInvalid)
        }
        #expect(fixture.counters.decapsulations == 0)
    }

    @available(macOS 26.0, *)
    @Test func aPinRemovedBetweenTwoDeliveriesTakesEffectAtTheSecond() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        let now = Self.now
        #expect(fixture.deliver(try sealer.seal(service: fixture.service, dek: Self.dek, createdAt: now, expiresAt: now + 60), now: now, policy: policy) == .kekNotFound)
        let repinned = fixture.policy(pinned: [[UInt8](repeating: 3, count: 32)])
        #expect(fixture.deliver(try sealer.seal(service: fixture.service, dek: Self.dek, createdAt: now, expiresAt: now + 60), now: now, policy: repinned) == .envelopeSignerUntrusted)
        #expect(fixture.counters.decapsulations == 1)
    }

    @available(macOS 26.0, *)
    @Test func aPlaintextDekIsRefusedForTheServicesThePolicyNamesAndTheRefusalIsAudited() throws {
        let fixture = try DeliveryFixture()
        defer { fixture.cleanUp() }
        let service = fixture.service
        let other = service + "x"
        let pin = [[UInt8](repeating: 3, count: 32)]

        let named = fixture.policy(pinned: pin, requireSigned: .services([service]))
        fixture.run(now: Self.now, policy: named) {
            #expect(deliveryPlaintextRefusal(service: other) == nil)
            let refusal = deliveryPlaintextRefusal(service: service)
            #expect(refusal?.status == .signedDeliveryRequired)
            #expect(refusal?.detail.contains("--dek-envelope-stdin") == true)
        }
        let record = Self.record(service)
        #expect(record.hasPrefix("[warning] event=2013 op=wrap_plaintext_refused result=SIGNED_DELIVERY_REQUIRED(-138) service=\"\(service)\" "), "\(record)")
        #expect(record.contains("the DEK was not read"), "\(record)")
        #expect(HkdfGuardAuditTests.records(containing: "service=\"\(other)\"").isEmpty)

        let everyone = fixture.policy(pinned: pin, requireSigned: .everyService)
        fixture.run(now: Self.now, policy: everyone) {
            #expect(deliveryPlaintextRefusal(service: other)?.status == .signedDeliveryRequired)
            #expect(deliveryPlaintextRefusal(service: service)?.status == .signedDeliveryRequired)
        }
        #expect(HkdfGuardAuditTests.records(containing: "service=\"\(other)\"").count == 1)
    }

    // MARK: What cannot receive an envelope (spec §7.4)

    @available(macOS 26.0, *)
    @Test func aMacWithoutMLKEMRefusesEnvelopesAndDeliveryKeys() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        let service = fixture.service
        let envelope = try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        fixture.run(now: Self.now, policy: policy, withoutMLKEM: true) {
            if case .failure(let failure) = deliveryWrapEnvelope(service: service, envelopeBytes: envelope) {
                #expect(failure.status == .deliveryUnsupported, "\(failure.detail)")
                #expect(failure.detail.contains("macOS 26"))
            } else {
                Issue.record("an envelope was opened without ML-KEM")
            }
            // Refused before the envelope is looked at.
            if case .failure(let failure) = deliveryWrapEnvelope(service: service, envelopeBytes: []) {
                #expect(failure.status == .deliveryUnsupported)
            }
            if case .failure(let failure) = deliveryKeyCreate(service: service) { #expect(failure.status == .deliveryUnsupported) } else { Issue.record("created") }
            if case .failure(let failure) = deliveryKeyRotate(service: service) { #expect(failure.status == .deliveryUnsupported) } else { Issue.record("rotated") }
            if case .failure(let failure) = deliveryKeyShow(service: service, previous: false) { #expect(failure.status == .deliveryUnsupported) } else { Issue.record("shown") }
            #expect(deliveryKeyRetire(service: service, fingerprint: [UInt8](repeating: 0, count: 32))?.status == .deliveryUnsupported)
            // Plaintext delivery is what such a Mac has.
            #expect(deliveryPlaintextRefusal(service: service) == nil)
        }
        #expect(Self.record(service).hasPrefix("[warning] event=2012 op=wrap_envelope result=DELIVERY_UNSUPPORTED(-128) "), "\(Self.record(service))")
        #expect(fixture.counters.decapsulations == 0)
    }

    @available(macOS 26.0, *)
    @Test func aMachineScopedServiceRefusesEnvelopesAndDeliveryKeys() throws {
        let (fixture, sealer, _) = try Self.world()
        defer { fixture.cleanUp() }
        let service = fixture.service
        let machine = PolicyLoad.loaded(MachinePolicy(
            source: "test", securityAdminGroup: nil, deploymentAdminGroup: nil,
            machineServices: [service: MachineServiceSettings(runnerGroup: nil)]))
        let envelope = try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        fixture.run(now: Self.now, policy: machine) {
            if case .failure(let failure) = deliveryWrapEnvelope(service: service, envelopeBytes: envelope) {
                #expect(failure.status == .deliveryUnsupported, "\(failure.detail)")
                #expect(failure.detail.contains("machine-scoped"))
            } else {
                Issue.record("an envelope was opened for a machine-scoped service")
            }
            if case .failure(let failure) = deliveryKeyCreate(service: service) { #expect(failure.status == .deliveryUnsupported) } else { Issue.record("created") }
            if case .failure(let failure) = deliveryKeyRotate(service: service) { #expect(failure.status == .deliveryUnsupported) } else { Issue.record("rotated") }
            if case .failure(let failure) = deliveryKeyShow(service: service, previous: false) { #expect(failure.status == .deliveryUnsupported) } else { Issue.record("shown") }
            #expect(deliveryKeyRetire(service: service, fingerprint: [UInt8](repeating: 0, count: 32))?.status == .deliveryUnsupported)
        }
        #expect(fixture.counters.decapsulations == 0)
    }

    // MARK: Memory (spec §8)

    @Test func theDekPageIsLockedGuardedNotInheritedAndZeroAfterAWipe() throws {
        let page = try #require(DeliveryDekPage.make())
        let size = Int(getpagesize())
        #expect(page.length == size)
        #expect(page.dek.count == 32)
        #expect(page.dek.allSatisfy { $0 == 0 })
        page.dek.copyBytes(from: [UInt8](repeating: 0xEE, count: 32))
        page.wipe()
        #expect(page.dek.allSatisfy { $0 == 0 })

        // The page and the two around it, as the kernel describes them.
        func region(at address: UnsafeMutableRawPointer) -> vm_region_basic_info_64? {
            var start = vm_address_t(UInt(bitPattern: address))
            var length: vm_size_t = 0
            var info = vm_region_basic_info_64()
            var count = mach_msg_type_number_t(MemoryLayout<vm_region_basic_info_64>.size / MemoryLayout<Int32>.size)
            var object: mach_port_t = 0
            let result = withUnsafeMutablePointer(to: &info) { pointer in
                pointer.withMemoryRebound(to: Int32.self, capacity: Int(count)) {
                    vm_region_64(mach_task_self_, &start, &length, VM_REGION_BASIC_INFO_64, $0, &count, &object)
                }
            }
            guard result == KERN_SUCCESS, start <= vm_address_t(UInt(bitPattern: address)) else { return nil }
            return info
        }
        let middle = try #require(region(at: page.base))
        #expect(middle.protection == VM_PROT_READ | VM_PROT_WRITE)
        #expect(middle.inheritance == VM_INHERIT_NONE)
        #expect(middle.user_wired_count >= 1, "the DEK's page is not locked into RAM")
        let before = try #require(region(at: page.base - size))
        let after = try #require(region(at: page.base + size))
        #expect(before.protection == VM_PROT_NONE)
        #expect(after.protection == VM_PROT_NONE)
    }

    @available(macOS 26.0, *)
    @Test func theDekIsGoneFromItsPageOnceTheDeliveryIsOver() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        final class Address: @unchecked Sendable { var value: UnsafeRawPointer? }
        let address = Address()
        let envelope = try sealer.seal(service: fixture.service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        let status: HKDFGuardStatus = fixture.run(now: Self.now, policy: policy) {
            DeliveryTestSeams.$observeDek.withValue({ pointer, count in
                address.value = pointer
                #expect(Array(UnsafeRawBufferPointer(start: pointer, count: count)) == Self.dek)
            }) {
                if case .failure(let failure) = deliveryWrapEnvelope(service: fixture.service, envelopeBytes: envelope) {
                    return failure.status
                }
                return .success
            }
        }
        #expect(status == .kekNotFound)
        // The mapping is gone with the delivery: the kernel has nothing readable there now, or
        // whatever has since been mapped there does not hold the DEK.
        let pointer = try #require(address.value)
        var readable = [UInt8](repeating: 0, count: 32)
        var copied: vm_size_t = 0
        let result = readable.withUnsafeMutableBytes { buffer in
            vm_read_overwrite(mach_task_self_, vm_address_t(UInt(bitPattern: pointer)), 32,
                              vm_address_t(UInt(bitPattern: buffer.baseAddress)), &copied)
        }
        #expect(result != KERN_SUCCESS || readable != Self.dek)
    }

    // MARK: The entry points the command-line tool calls (spec §9.1)

    static func detail() -> String {
        var buffer = [UInt8](repeating: 0, count: 1024)
        let count = buffer.withUnsafeMutableBufferPointer { hkdfguardDeliveryDetail($0.baseAddress, Int32($0.count)) }
        return String(decoding: buffer.prefix(Int(max(0, count))), as: UTF8.self)
    }

    @available(macOS 26.0, *)
    @Test func theEntryPointsValidateWhatTheyAreGivenAndAnswerWithStatusCodes() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { fixture.cleanUp() }
        let service = fixture.service
        var key = [UInt8](repeating: 0, count: mlkem1024PublicKeyLength)
        var payload = [UInt8](repeating: 0, count: 256)
        var payloadLength: Int32 = -1
        var handle: Int64 = -1
        let envelope = try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)

        try fixture.run(now: Self.now, policy: policy) {
            // No service, and one that is not a service name.
            #expect(hkdfguardDeliveryPlaintextAllowed(nil) == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
            #expect("bad name".withCString { hkdfguardDeliveryKeyShow($0, 0, &key, Int32(key.count)) } == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
            #expect("..".withCString { hkdfguardDeliveryRemoveService($0) } == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
            #expect(hkdfguardDeliveryWrapEnvelope(nil, envelope, Int32(envelope.count), &payload, Int32(payload.count), &payloadLength, &handle)
                == HKDFGuardStatus.invalidServiceIdentifier.rawValue)

            // show: the current key, by any spelling of the service's name.
            #expect(service.uppercased().withCString { hkdfguardDeliveryKeyShow($0, 0, &key, Int32(key.count)) } == 0)
            #expect(key == [UInt8](sealer.recipient.rawRepresentation))
            #expect(service.withCString { hkdfguardDeliveryKeyShow($0, 0, &key, Int32(key.count) - 1) } == HKDFGuardStatus.invalidInputLength.rawValue)
            #expect(service.withCString { hkdfguardDeliveryKeyShow($0, 0, nil, Int32(key.count)) } != 0)
            #expect(service.withCString { hkdfguardDeliveryKeyShow($0, 1, &key, Int32(key.count)) } == HKDFGuardStatus.deliveryKeyNotFound.rawValue)
            #expect(Self.detail().contains("no previous delivery key"), "\(Self.detail())")

            // retire: a fingerprint is 32 bytes.
            let short = [UInt8](repeating: 0, count: 31)
            #expect(service.withCString { hkdfguardDeliveryKeyRetire($0, short, 31) } == HKDFGuardStatus.invalidInputLength.rawValue)
            #expect(service.withCString { hkdfguardDeliveryKeyRetire($0, nil, 32) } == HKDFGuardStatus.invalidInputLength.rawValue)

            // wrap_envelope: a refusal leaves no handle and no payload.
            let malformed = Array(envelope.dropLast())
            #expect(service.withCString {
                hkdfguardDeliveryWrapEnvelope($0, malformed, Int32(malformed.count), &payload, Int32(payload.count), &payloadLength, &handle)
            } == HKDFGuardStatus.envelopeMalformed.rawValue)
            #expect(handle == 0)
            #expect(payloadLength == 0)
            #expect(payload.allSatisfy { $0 == 0 })
            #expect(Self.detail().contains("not a DEK envelope"), "\(Self.detail())")
            #expect(service.withCString {
                hkdfguardDeliveryWrapEnvelope($0, nil, 0, &payload, Int32(payload.count), &payloadLength, &handle)
            } == HKDFGuardStatus.envelopeMalformed.rawValue)
            #expect(service.withCString {
                hkdfguardDeliveryWrapEnvelope($0, envelope, -1, &payload, Int32(payload.count), &payloadLength, &handle)
            } == HKDFGuardStatus.invalidInputLength.rawValue)
            #expect(service.withCString {
                hkdfguardDeliveryWrapEnvelope($0, envelope, Int32(envelope.count), nil, 0, &payloadLength, &handle)
            } != 0)

            // A handle nobody was given.
            #expect(hkdfguardDeliveryCommit(0) != 0)
            #expect(hkdfguardDeliveryCommit(987_654_321) != 0)
            // Abandoning is safe to repeat: there is nothing to give up twice.
            #expect(hkdfguardDeliveryAbandon(987_654_321) == 0)

            // The detail is cut to the room given, and never written past it.
            _ = service.withCString { hkdfguardDeliveryKeyShow($0, 1, &key, Int32(key.count)) }
            var small = [UInt8](repeating: 0xAA, count: 8)
            #expect(hkdfguardDeliveryDetail(&small, 4) == 4)
            #expect(Array(small[4...]) == [0xAA, 0xAA, 0xAA, 0xAA])
            #expect(hkdfguardDeliveryDetail(nil, 4) == 0)
            #expect(hkdfguardDeliveryDetail(&small, -1) == 0)
        }
    }

    /// The Release dylib exports the header's functions under `_hkdfguard_`,
    /// the delivery entry points under names C cannot spell, and no seam.
    @Test func theReleaseDylibExportsNoDeliverySeamAndNoNewCFunction() throws {
        let dylib = DeliveryVectorFile.macRoot.appendingPathComponent("build/Release/libhkdfguard.dylib").path
        guard FileManager.default.fileExists(atPath: dylib) else {
            withKnownIssue("build/Release/libhkdfguard.dylib has not been built here", isIntermittent: true) {
                Issue.record("no Release dylib to check")
            }
            return
        }
        func nm(_ arguments: [String]) throws -> String {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/nm")
            process.arguments = arguments + [dylib]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = FileHandle.nullDevice
            try process.run()
            let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            return output
        }
        let all = try nm([])
        guard all.contains("hkdfguard.delivery.wrap_envelope") else {
            withKnownIssue("build/Release/libhkdfguard.dylib was built before envelope delivery", isIntermittent: true) {
                Issue.record("a stale Release dylib")
            }
            return
        }
        for seam in ["DeliveryTestSeams", "DeliveryCounters", "MemoryDeliveryKeyStore", "SoftwareDeliveryKeyProvider"] {
            #expect(!all.contains(seam), "the Release dylib contains \(seam)")
        }
        // Exported, defined symbols, one name a line (both architectures of a universal build).
        let exported = Set(try nm(["-gUj"]).split(separator: "\n").map(String.init))
        // Exactly the checked-in list build-dist.sh enforces (security review B6).
        let listed = try String(contentsOf: DeliveryVectorFile.macRoot.appendingPathComponent("HkdfGuardNativeMacOS/libhkdfguard.exports"), encoding: .utf8)
        let expected = Set(listed.split(separator: "\n").map(String.init).filter { !$0.hasPrefix("#") })
        #expect(exported.subtracting(expected).isEmpty, "exported but not in libhkdfguard.exports: \(exported.subtracting(expected).sorted())")
        #expect(expected.subtracting(exported).isEmpty, "in libhkdfguard.exports but not exported: \(expected.subtracting(exported).sorted())")
        let header = try String(contentsOf: DeliveryVectorFile.macRoot.appendingPathComponent("HkdfGuardNativeMacOS/hkdfguard.h"), encoding: .utf8)
        let cFunctions = Set(exported.filter { $0.hasPrefix("_hkdfguard_") })
        #expect(!cFunctions.isEmpty)
        for symbol in cFunctions {
            #expect(header.contains("\(symbol.dropFirst())("), "\(symbol) is exported and hkdfguard.h does not declare it")
            #expect(!symbol.contains("delivery") && !symbol.contains("envelope"), "\(symbol)")
        }
        let entryPoints = Set(exported.filter { $0.hasPrefix("_hkdfguard.") })
        #expect(entryPoints == Set(["plaintext_allowed", "plaintext_secret_allowed", "wrap_sealed_secret", "key_create", "key_rotate", "key_retire", "key_show", "remove_service",
                                    "wrap_envelope", "commit", "abandon", "detail"].map { "_hkdfguard.delivery.\($0)" }
                                   + ["_hkdfguard.rewrap.key_file", "_hkdfguard.rewrap.replaced", "_hkdfguard.rewrap.not_replaced"]))
        #expect(!header.contains("hkdfguard.delivery") && !header.contains("hkdfguard_delivery") && !header.contains("wrap_envelope"),
                "the header declares a delivery function")
        #expect(!header.contains("hkdfguard.rewrap"), "the header declares the command-line tool's rewrap entry points")
    }
}

extension DeliveryKeyLookup {
    var isNotFound: Bool {
        if case .notFound = self { return true }
        return false
    }
}

// MARK: - Policy (spec §6)

@Suite
struct HkdfGuardDeliveryPolicyTests {
    static let fingerprint = String(repeating: "ab", count: 32)
    static let other = String(repeating: "cd", count: 32)

    static func load(_ values: [String: Any], withoutMLKEM: Bool = false) -> PolicyLoad {
        MachineScopeTestOverrides.$withoutMLKEM.withValue(withoutMLKEM) {
            parseMachinePolicy(values, source: "test")
        }
    }

    static func delivery(_ values: [String: Any]) -> DeliveryPolicy? {
        if case .loaded(let policy) = load(values) { return policy.delivery }
        return nil
    }

    static func reason(_ values: [String: Any], withoutMLKEM: Bool = false) -> String {
        if case .invalid(let reason) = load(values, withoutMLKEM: withoutMLKEM) { return reason }
        return "(valid)"
    }

    /// Whether this Mac opens envelopes (macOS 26 and later). Before it, a
    /// policy that requires signed envelopes is refused (rule 6 below).
    static var envelopesOpenHere: Bool { deliverySupportedHere() }
    static let cannotOpen = "this macOS cannot open DEK envelopes"

    /// A policy that requires signed envelopes and is otherwise right: valid
    /// where envelopes open, refused by rule 6 where they don't.
    static func validWhereEnvelopesOpen(_ values: [String: Any]) -> Bool {
        let reason = reason(values)
        return envelopesOpenHere ? reason == "(valid)" : reason.contains(cannotOpen)
    }

    @Test func theSettingsDefaultWhenAbsent() {
        #expect(Self.delivery([:]) == DeliveryPolicy())
        let defaults = DeliveryPolicy()
        #expect(defaults.maxEnvelopeLifetimeSeconds == 3_600)
        #expect(defaults.clockSkewSeconds == 300)
        #expect(defaults.requireSigned == .nobody)
        #expect(defaults.pinnedSigners.isEmpty)
        #expect(!defaults.requiresSigned("any.service"))
        // False and an empty list are "nobody", and need no pins.
        #expect(Self.delivery(["DeliveryRequireSigned": false])?.requireSigned == .nobody)
        #expect(Self.delivery(["DeliveryRequireSigned": [String]()])?.requireSigned == .nobody)
    }

    @Test func eachRangeHoldsAtItsLimitsAndFailsBeyondThem() {
        #expect(Self.delivery(["DeliveryMaxEnvelopeLifetimeSeconds": 60])?.maxEnvelopeLifetimeSeconds == 60)
        #expect(Self.delivery(["DeliveryMaxEnvelopeLifetimeSeconds": 86_400])?.maxEnvelopeLifetimeSeconds == 86_400)
        #expect(Self.delivery(["DeliveryClockSkewSeconds": 0])?.clockSkewSeconds == 0)
        #expect(Self.delivery(["DeliveryClockSkewSeconds": 3_600])?.clockSkewSeconds == 3_600)
        for (key, value) in [("DeliveryMaxEnvelopeLifetimeSeconds", 59), ("DeliveryMaxEnvelopeLifetimeSeconds", 86_401),
                             ("DeliveryMaxEnvelopeLifetimeSeconds", -1), ("DeliveryClockSkewSeconds", -1),
                             ("DeliveryClockSkewSeconds", 3_601)] {
            #expect(Self.reason([key: value]).contains("\(key) must be between"), "\(key) = \(value): \(Self.reason([key: value]))")
        }
    }

    @Test func eachWrongTypeInvalidatesThePolicy() {
        let pins: [String: Any] = ["svc": [Self.fingerprint]]
        let cases: [(values: [String: Any], says: String)] = [
            (["DeliveryMaxEnvelopeLifetimeSeconds": 600.0], "DeliveryMaxEnvelopeLifetimeSeconds must be an integer"),
            (["DeliveryMaxEnvelopeLifetimeSeconds": "600"], "DeliveryMaxEnvelopeLifetimeSeconds must be an integer"),
            (["DeliveryMaxEnvelopeLifetimeSeconds": true], "DeliveryMaxEnvelopeLifetimeSeconds must be an integer"),
            (["DeliveryClockSkewSeconds": 1.5], "DeliveryClockSkewSeconds must be an integer"),
            (["DeliveryClockSkewSeconds": [300]], "DeliveryClockSkewSeconds must be an integer"),
            (["DeliveryPinnedSigners": [Self.fingerprint]], "DeliveryPinnedSigners must be a dictionary"),
            (["DeliveryPinnedSigners": ["svc": Self.fingerprint]], "DeliveryPinnedSigners.svc must be an array"),
            (["DeliveryPinnedSigners": ["svc": [1, 2]]], "DeliveryPinnedSigners.svc must be an array"),
            (["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": 1], "DeliveryRequireSigned must be a boolean or an array"),
            (["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": "svc"], "DeliveryRequireSigned must be a boolean or an array"),
            (["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": [1]], "DeliveryRequireSigned must be a boolean or an array"),
        ]
        for (values, says) in cases {
            #expect(Self.reason(values).contains(says), "\(values): \(Self.reason(values))")
        }
    }

    @Test func pinnedSignersAreNormalizedCountedAndChecked() throws {
        let policy = try #require(Self.delivery(["DeliveryPinnedSigners": ["Com.Example.Orders": [Self.fingerprint.uppercased(), Self.other]]]))
        #expect(policy.pinnedSigners == ["com.example.orders": [Data(repeating: 0xAB, count: 32), Data(repeating: 0xCD, count: 32)]])
        // 16 signers is the most.
        let sixteen = (0..<16).map { String(format: "%02x", $0) + String(repeating: "00", count: 31) }
        #expect(Self.delivery(["DeliveryPinnedSigners": ["svc": sixteen]])?.pinnedSigners["svc"]?.count == 16)
        let cases: [(table: [String: Any], says: String)] = [
            (["svc": sixteen + [Self.fingerprint]], "DeliveryPinnedSigners.svc must hold 1 to 16"),
            (["svc": [String]()], "DeliveryPinnedSigners.svc must hold 1 to 16"),
            (["svc": [String(Self.fingerprint.dropLast())]], "must be 64 hex characters"),
            (["svc": [Self.fingerprint + "0"]], "must be 64 hex characters"),
            (["svc": [String(repeating: "zz", count: 32)]], "must be 64 hex characters"),
            (["svc": [Self.fingerprint, Self.fingerprint.uppercased()]], "lists the same signer fingerprint twice"),
            (["bad name": [Self.fingerprint]], "\"bad name\" is not a valid service name"),
            (["svc": [Self.fingerprint], "SVC": [Self.other]], "names \"svc\" twice"),
        ]
        for (table, says) in cases {
            let reason = Self.reason(["DeliveryPinnedSigners": table])
            #expect(reason.contains(says), "\(table.keys.sorted()): \(reason)")
        }
    }

    @Test func requireSignedNamesServicesOrCoversThemAll() throws {
        let pins: [String: Any] = ["svc": [Self.fingerprint], "other.svc": [Self.other]]
        guard Self.envelopesOpenHere else {
            // Before macOS 26 neither form loads (rule 6).
            #expect(Self.reason(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": ["SVC"]]).contains(Self.cannotOpen))
            #expect(Self.reason(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": true]).contains(Self.cannotOpen))
            return
        }
        let named = try #require(Self.delivery(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": ["SVC"]]))
        #expect(named.requireSigned == .services(["svc"]))
        #expect(named.requiresSigned("svc"))
        #expect(!named.requiresSigned("other.svc"))
        let all = try #require(Self.delivery(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": true]))
        #expect(all.requireSigned == .everyService)
        #expect(all.requiresSigned("svc") && all.requiresSigned("never.heard.of"))
    }

    /// The rules that make a policy unusable (spec §6.3), each with a reason
    /// that names the setting and, where there is one, the service.
    @Test func eachInvalidatingRuleNamesWhatIsWrong() {
        let pins: [String: Any] = ["svc": [Self.fingerprint]]
        let machine: [String: Any] = ["MachineServices": ["daemon.svc": [String: Any]()]]
        func with(_ extra: [String: Any]) -> [String: Any] { machine.merging(extra) { $1 } }

        // 1. Required for a service nobody may sign for.
        #expect(Self.reason(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": ["unpinned.svc"]])
            .contains("DeliveryRequireSigned names \"unpinned.svc\", which has no entry in DeliveryPinnedSigners"))
        // 2. Required for every service, with nobody pinned at all.
        #expect(Self.reason(["DeliveryRequireSigned": true]).contains("DeliveryRequireSigned true needs DeliveryPinnedSigners"))
        // 3. A name that is not a service name, or is given twice.
        #expect(Self.reason(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": ["bad name"]]).contains("\"bad name\" is not a valid service name"))
        #expect(Self.reason(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": ["svc", "SVC"]]).contains("names \"svc\" twice"))
        // 4 and 5: ranges and types, above.
        // 6. Required on a Mac that cannot open an envelope.
        #expect(Self.reason(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": ["svc"]], withoutMLKEM: true)
            .contains("this macOS cannot open DEK envelopes"))
        #expect(Self.reason(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": true], withoutMLKEM: true)
            .contains("this macOS cannot open DEK envelopes"))
        // ... where pinning alone, which refuses nothing, stays valid.
        #expect(Self.reason(["DeliveryPinnedSigners": pins], withoutMLKEM: true) == "(valid)")
        #expect(Self.reason(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": false], withoutMLKEM: true) == "(valid)")
        // 7. A machine-scoped service in either setting, or covered by `true`.
        #expect(Self.reason(with(["DeliveryPinnedSigners": ["Daemon.Svc": [Self.fingerprint]]]))
            .contains("DeliveryPinnedSigners names \"daemon.svc\", a machine-scoped service"))
        #expect(Self.reason(with(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": ["svc", "daemon.svc"]]))
            .contains("DeliveryRequireSigned names \"daemon.svc\", a machine-scoped service"))
        #expect(Self.reason(with(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": true]))
            .contains("DeliveryRequireSigned true would cover the machine-scoped services"))
        // Machine services beside user-scoped delivery settings are fine.
        #expect(Self.validWhereEnvelopesOpen(with(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": ["svc"]])))
    }

    /// `DeliveryRequireSignedSecrets` follows `DeliveryRequireSigned`'s rules
    /// under its own name, and neither says anything about the other.
    @Test func requireSignedSecretsIsASettingOfItsOwnWithTheSameRules() throws {
        let setting = "DeliveryRequireSignedSecrets"
        let pins: [String: Any] = ["svc": [Self.fingerprint]]
        #expect(DeliveryPolicy().requireSignedSecrets == .nobody)
        #expect(Self.delivery([setting: false])?.requireSignedSecrets == .nobody)
        #expect(Self.reason(["DeliveryPinnedSigners": pins, setting: ["unpinned.svc"]])
            .contains("\(setting) names \"unpinned.svc\", which has no entry in DeliveryPinnedSigners"))
        #expect(Self.reason([setting: true]).contains("\(setting) true needs DeliveryPinnedSigners"))
        #expect(Self.reason(["DeliveryPinnedSigners": pins, setting: ["bad name"]]).contains("\"bad name\" is not a valid service name"))
        #expect(Self.reason(["DeliveryPinnedSigners": pins, setting: ["svc", "SVC"]]).contains("\(setting) names \"svc\" twice"))
        #expect(Self.reason(["DeliveryPinnedSigners": pins, setting: "svc"]).contains("\(setting) must be a boolean or an array"))
        #expect(Self.reason(["DeliveryPinnedSigners": pins, setting: ["svc"]], withoutMLKEM: true).contains("\(setting) is set, but"))
        #expect(Self.reason(["MachineServices": ["daemon.svc": [String: Any]()], "DeliveryPinnedSigners": pins, setting: true])
            .contains("\(setting) true would cover the machine-scoped services"))
        guard Self.envelopesOpenHere else { return }
        let secrets = try #require(Self.delivery(["DeliveryPinnedSigners": pins, setting: ["SVC"]]))
        #expect(secrets.requiresSigned("svc", .secret) && !secrets.requiresSigned("other.svc", .secret))
        #expect(!secrets.requiresSigned("svc"), "a DEK is the other setting's")
        let deks = try #require(Self.delivery(["DeliveryPinnedSigners": pins, "DeliveryRequireSigned": true]))
        #expect(deks.requiresSigned("svc") && !deks.requiresSigned("svc", .secret))
        #expect(try #require(Self.delivery(["DeliveryPinnedSigners": pins, setting: true])).requiresSigned("never.heard.of", .secret))
    }

    @Test func theDeliverySettingsAreKnownSettings() {
        // A misspelt one is refused as every unknown setting is.
        #expect(Self.reason(["DeliveryPinnedSigner": ["svc": [Self.fingerprint]]]).contains("DeliveryPinnedSigner"))
        #expect(Self.validWhereEnvelopesOpen(["DeliveryMaxEnvelopeLifetimeSeconds": 600, "DeliveryClockSkewSeconds": 10,
                                              "DeliveryPinnedSigners": ["svc": [Self.fingerprint]], "DeliveryRequireSigned": ["svc"]]))
    }
}

// MARK: - The operating system's algorithms (spec §12.1)

/// The ACVP files the Linux repository vendors, through the API CryptoKit
/// offers. CryptoKit cannot encapsulate with a given `m`, decapsulate from an
/// expanded decapsulation key alone, sign deterministically or with a given
/// `rnd`, or verify from `mu`: those groups are not run on macOS.
@Suite
struct HkdfGuardDeliveryAlgorithmTests {
    static let present = FileManager.default.fileExists(atPath: DeliveryVectorFile.acvpFolder.path)

    static func groups(_ file: String, parameterSet: String) throws -> [[String: Any]] {
        let data = try Data(contentsOf: DeliveryVectorFile.acvpFolder.appendingPathComponent(file))
        let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        return (root["testGroups"] as? [[String: Any]] ?? []).filter { $0["parameterSet"] as? String == parameterSet }
    }

    static func hex(_ test: [String: Any], _ key: String) -> Data {
        Data(DeliveryVectorFile.hex(test[key] as? String ?? ""))
    }

    @available(macOS 26.0, *)
    @Test(.enabled(if: present, "hkdfguard-native-linux is not checked out next to this repository"))
    func mlkem1024KeyGenerationMatchesAcvp() throws {
        var ran = 0
        for group in try Self.groups("ML-KEM-keyGen-FIPS203.json", parameterSet: "ML-KEM-1024") {
            for test in group["tests"] as? [[String: Any]] ?? [] {
                let key = try MLKEM1024.PrivateKey(seedRepresentation: Self.hex(test, "d") + Self.hex(test, "z"), publicKey: nil)
                #expect(key.publicKey.rawRepresentation == Self.hex(test, "ek"), "tcId \(test["tcId"] ?? "?")")
                // What it encapsulates, it decapsulates.
                let sealed = try key.publicKey.encapsulate()
                let opened = try key.decapsulate(sealed.encapsulated)
                #expect(opened.withUnsafeBytes { Data($0) } == sealed.sharedSecret.withUnsafeBytes { Data($0) })
                ran += 1
            }
        }
        #expect(ran == 25)
    }

    @available(macOS 26.0, *)
    @Test(.enabled(if: present, "hkdfguard-native-linux is not checked out next to this repository"))
    func mldsa87KeyGenerationMatchesAcvp() throws {
        var ran = 0
        for group in try Self.groups("ML-DSA-keyGen-FIPS204.json", parameterSet: "ML-DSA-87") {
            for test in group["tests"] as? [[String: Any]] ?? [] {
                let key = try MLDSA87.PrivateKey(seedRepresentation: Self.hex(test, "seed"), publicKey: nil)
                #expect(key.publicKey.rawRepresentation == Self.hex(test, "pk"), "tcId \(test["tcId"] ?? "?")")
                ran += 1
            }
        }
        #expect(ran == 25)
    }

    @available(macOS 26.0, *)
    @Test(.enabled(if: present, "hkdfguard-native-linux is not checked out next to this repository"))
    func mldsa87VerificationGivesEachAcvpVerdict() throws {
        var ran = 0
        var accepted = 0
        for group in try Self.groups("ML-DSA-sigVer-FIPS204.json", parameterSet: "ML-DSA-87") {
            // Pure ML-DSA through the external interface: what an envelope's signature is.
            guard group["signatureInterface"] as? String == "external", group["preHash"] as? String == "pure" else {
                continue
            }
            for test in group["tests"] as? [[String: Any]] ?? [] {
                let expected = test["testPassed"] as? Bool ?? false
                let verdict: Bool
                if let key = try? MLDSA87.PublicKey(rawRepresentation: Self.hex(test, "pk")) {
                    verdict = key.isValidSignature(Self.hex(test, "signature"), for: Self.hex(test, "message"), context: Self.hex(test, "context"))
                } else {
                    verdict = false
                }
                #expect(verdict == expected, "tcId \(test["tcId"] ?? "?"): \(test["reason"] ?? "")")
                ran += 1
                accepted += verdict ? 1 : 0
            }
        }
        #expect(ran == 15)
        #expect(accepted > 0 && accepted < ran, "the group holds both verdicts")
    }
}

// MARK: - With a real KEK (a Secure Enclave, macOS 26)

/// `.serialized` for the reason the other Secure Enclave suites are. The
/// delivery keys are still software keys in memory, except in the last test.
@Suite(.serialized)
struct HkdfGuardDeliveryEnclaveTests {
    static var enabled: Bool {
        guard #available(macOS 26.0, *) else { return false }
        return SecureEnclave.isAvailable
    }
    static let needsEnclave: Comment = "requires a real Secure Enclave and macOS 26 -- run on real Mac hardware"

    init() { HkdfGuardAuditTests.startCapturing() }

    static let dek = HkdfGuardDeliveryCheckTests.dek
    static let now = HkdfGuardDeliveryCheckTests.now

    static func deleteKeychainItems(service: String) {
        for account in [hkdfguardKeychainAccount, DeliveryKeySlot.current.account, DeliveryKeySlot.previous.account] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrSynchronizable as String: false,
            ]
            if case .dataProtection(let accessGroup) = hkdfguardKeychainMode {
                query[kSecUseDataProtectionKeychain as String] = true
                query[kSecAttrAccessGroup as String] = accessGroup
            }
            SecItemDelete(query as CFDictionary)
        }
    }

    static func createKEK(_ service: String) -> Int32 {
        service.withCString { hkdfguard_create_kek(servicePtr: $0) }
    }

    static func unwrap(_ payload: [UInt8], service: String) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: 32)
        var outLength = Int32(out.count)
        let status = service.withCString { hkdfguard_unwrap_dek(servicePtr: $0, wrappedPtr: payload, wrappedLen: Int32(payload.count), outPtr: &out, outLen: &outLength) }
        return status == 0 ? Array(out.prefix(Int(outLength))) : nil
    }

    @available(macOS 26.0, *)
    static func world() throws -> (fixture: DeliveryFixture, sealer: TestSealer, policy: PolicyLoad) {
        let fixture = try DeliveryFixture()
        #expect(createKEK(fixture.service) == 0)
        let signer = try MLDSA87.PrivateKey()
        let policy = fixture.policy(pinned: [Array(SHA256.hash(data: signer.publicKey.rawRepresentation))])
        let created = try fixture.run(now: now, policy: policy) { try deliveryKeyCreate(service: fixture.service).get() }
        #expect(created.created)
        let recipient = try MLKEM1024.PublicKey(rawRepresentation: Data(created.encapsulationKey))
        return (fixture, TestSealer(signer: signer, recipient: recipient), policy)
    }

    @available(macOS 26.0, *)
    @Test(.enabled(if: enabled, needsEnclave))
    func anEnvelopeAndAPlaintextDekGivePayloadsThatOpenToTheSameDek() throws {
        let (fixture, sealer, policy) = try Self.world()
        let service = fixture.service
        defer {
            Self.deleteKeychainItems(service: service)
            fixture.cleanUp()
        }
        let now = Self.now
        let envelopeID = [UInt8](repeating: 0x42, count: 16)
        let envelope = try sealer.seal(service: service, dek: Self.dek, createdAt: now - 5, expiresAt: now + 600, envelopeID: envelopeID)

        try fixture.run(now: now, policy: policy) {
            // Abandoned: the key file was never written, so the envelope stays deliverable.
            do {
                let abandoned = try deliveryWrapEnvelope(service: service, envelopeBytes: envelope).get()
                #expect(abandoned.payload.count == 133)
            }
            #expect(!FileManager.default.fileExists(atPath: fixture.statePath))
            #expect(HkdfGuardAuditTests.records(containing: "event=1015").filter { $0.contains("service=\"\(service)\"") }.isEmpty)

            let pending = try deliveryWrapEnvelope(service: service, envelopeBytes: envelope).get()
            let fromEnvelope = [UInt8](pending.payload)
            #expect(Self.unwrap(fromEnvelope, service: service) == Self.dek)

            // The same DEK, in the clear, through the C ABI.
            var fromPlaintext = [UInt8](repeating: 0, count: 256)
            var length = Int32(fromPlaintext.count)
            #expect(service.withCString { hkdfguard_wrap_dek(servicePtr: $0, dekPtr: Self.dek, dekLen: 32, outPtr: &fromPlaintext, outLen: &length) } == 0)
            fromPlaintext = Array(fromPlaintext.prefix(Int(length)))
            #expect(fromPlaintext != fromEnvelope)
            #expect(fromPlaintext.prefix(33) == fromEnvelope.prefix(33), "the same KEK and suite")
            #expect(Self.unwrap(fromPlaintext, service: service) == Self.dek)
            let plain = HkdfGuardAuditTests.records(containing: "payload_sha256=\(auditHex(SHA256.hash(data: fromPlaintext)))").first ?? ""
            #expect(plain.contains("event=1002 ") && plain.hasSuffix(" msg=\"DEK wrapped\"") && plain.contains(" delivery=plaintext "), "\(plain)")

            // Committed: recorded, audited, and from now on a replay.
            #expect(deliveryCommit(pending) == nil)
        }
        let wrapped = HkdfGuardAuditTests.records(containing: "event=1015").filter { $0.contains("service=\"\(service)\"") }
        #expect(wrapped.count == 1)
        let line = wrapped.first ?? ""
        #expect(line.hasPrefix("[info] event=1015 op=wrap_envelope result=OK service=\"\(service)\" delivery=envelope "), "\(line)")
        #expect(line.contains("envelope_id=\(auditHex(envelopeID))"), "\(line)")
        #expect(line.contains("signer=\(auditHex(SHA256.hash(data: sealer.signer.publicKey.rawRepresentation)))"), "\(line)")
        #expect(line.contains("kek_fingerprint="), "\(line)")
        #expect(HkdfGuardAuditTests.records(containing: auditHex(Self.dek)).isEmpty, "a record holds the DEK")

        let state = try #require(decodeReplayState([UInt8](try Data(contentsOf: URL(fileURLWithPath: fixture.statePath)))))
        #expect(state == ReplayState(floor: now - 5, entries: [.init(createdAt: now - 5, envelopeID: envelopeID)]))
        #expect(fixture.deliver(envelope, now: now, policy: policy) == .envelopeReplayed)
        // An older envelope after a newer one; a newer one is accepted and moves the floor.
        #expect(fixture.deliver(try sealer.seal(service: service, dek: Self.dek, createdAt: now - 6, expiresAt: now + 600), now: now, policy: policy) == .envelopeReplayed)
        try fixture.run(now: now, policy: policy) {
            let newer = try deliveryWrapEnvelope(
                service: service, envelopeBytes: try sealer.seal(service: service, dek: Self.dek, createdAt: now - 1, expiresAt: now + 600)).get()
            #expect(deliveryCommit(newer) == nil)
        }
        let moved = try #require(decodeReplayState([UInt8](try Data(contentsOf: URL(fileURLWithPath: fixture.statePath)))))
        #expect(moved.floor == now - 1 && moved.entries.count == 1)
    }

    @available(macOS 26.0, *)
    @Test(.enabled(if: enabled, needsEnclave))
    func aDeliveryKeysLifeCreateRotateRetire() throws {
        let (fixture, sealer, policy) = try Self.world()
        let service = fixture.service
        defer {
            Self.deleteKeychainItems(service: service)
            fixture.cleanUp()
        }
        let now = Self.now
        let firstKey = [UInt8](sealer.recipient.rawRepresentation)
        let firstID = Array(SHA256.hash(data: firstKey))
        let created = HkdfGuardAuditTests.records(containing: "event=1013").filter { $0.contains("service=\"\(service)\"") }
        #expect(created.count == 1)
        #expect(created.first?.contains("delivery_key_id=\(auditHex(firstID))") == true, "\(created)")

        try fixture.run(now: now, policy: policy) {
            // create again: the same key, and nothing made.
            let again = try deliveryKeyCreate(service: service).get()
            #expect(again.encapsulationKey == firstKey && !again.created)
            #expect(try deliveryKeyShow(service: service, previous: false).get() == firstKey)

            // retire refuses the current key, and a key the service does not have.
            #expect(deliveryKeyRetire(service: service, fingerprint: firstID)?.status == .invalidInputLength)
            #expect(deliveryKeyRetire(service: service, fingerprint: [UInt8](repeating: 1, count: 32))?.status == .deliveryKeyNotFound)

            // A rotation interrupted after its first step: the current key is also the previous one.
            let currentBytes: [UInt8]
            if case .found(let bytes) = fixture.store.load(service: service, slot: .current) { currentBytes = bytes } else { currentBytes = [] }
            #expect(fixture.store.add(service: service, slot: .previous, bytes: currentBytes) == .done)
            let rotated = try deliveryKeyRotate(service: service).get()
            #expect(rotated.previousKeyID == firstID)
            #expect(rotated.encapsulationKey != firstKey && rotated.encapsulationKey.count == mlkem1024PublicKeyLength)
            #expect(try deliveryKeyShow(service: service, previous: false).get() == rotated.encapsulationKey)
            #expect(try deliveryKeyShow(service: service, previous: true).get() == firstKey)

            // Both keys open envelopes.
            let toNew = TestSealer(signer: sealer.signer, recipient: try MLKEM1024.PublicKey(rawRepresentation: Data(rotated.encapsulationKey)))
            _ = try deliveryWrapEnvelope(service: service, envelopeBytes: try toNew.seal(service: service, dek: Self.dek, createdAt: now, expiresAt: now + 60)).get()
            _ = try deliveryWrapEnvelope(service: service, envelopeBytes: try sealer.seal(service: service, dek: Self.dek, createdAt: now, expiresAt: now + 60)).get()

            // A second rotation before the previous key is retired is refused, and changes nothing.
            if case .failure(let failure) = deliveryKeyRotate(service: service) {
                #expect(failure.status == .invalidInputLength)
                #expect(failure.detail.contains(auditHex(firstID)), "\(failure.detail)")
            } else {
                Issue.record("a third delivery key was made")
            }
            #expect(try deliveryKeyShow(service: service, previous: false).get() == rotated.encapsulationKey)

            // retire still refuses the current key; then removes the previous one, once.
            #expect(deliveryKeyRetire(service: service, fingerprint: Array(SHA256.hash(data: rotated.encapsulationKey)))?.status == .invalidInputLength)
            #expect(deliveryKeyRetire(service: service, fingerprint: firstID) == nil)
            #expect(deliveryKeyRetire(service: service, fingerprint: firstID)?.status == .deliveryKeyNotFound)
            if case .failure(let failure) = deliveryWrapEnvelope(
                service: service, envelopeBytes: try sealer.seal(service: service, dek: Self.dek, createdAt: now, expiresAt: now + 60)) {
                #expect(failure.status == .envelopeWrongDeliveryKey)
            } else {
                Issue.record("an envelope to a retired key was opened")
            }
            // And the service can rotate again.
            #expect(try deliveryKeyRotate(service: service).get().previousKeyID == Array(SHA256.hash(data: rotated.encapsulationKey)))
        }
        let changes = HkdfGuardAuditTests.records(containing: "event=1014").filter { $0.contains("service=\"\(service)\"") }
        #expect(changes.count == 3, "\(changes)")
        #expect(changes.allSatisfy { $0.hasPrefix("[warning] ") })
        #expect(changes.first?.contains("action=rotated") == true && changes.dropFirst().first?.contains("action=retired") == true)
    }

    @available(macOS 26.0, *)
    @Test(.enabled(if: enabled, needsEnclave))
    func theCFunctionsWrapForAServiceThatRequiresSignedDelivery() throws {
        let (fixture, _, _) = try Self.world()
        let service = fixture.service
        defer {
            Self.deleteKeychainItems(service: service)
            fixture.cleanUp()
        }
        let policy = fixture.policy(pinned: [[UInt8](repeating: 3, count: 32)], requireSigned: .everyService)
        fixture.run(now: Self.now, policy: policy) {
            // The command-line tool is told to refuse; a program holding its own DEK is not.
            #expect(deliveryPlaintextRefusal(service: service)?.status == .signedDeliveryRequired)
            var out = [UInt8](repeating: 0, count: 256)
            var length = Int32(out.count)
            #expect(service.withCString { hkdfguard_wrap_dek(servicePtr: $0, dekPtr: Self.dek, dekLen: 32, outPtr: &out, outLen: &length) } == 0)
            #expect(Self.unwrap(Array(out.prefix(Int(length))), service: service) == Self.dek)
        }
    }

    /// The whole thing for real: a delivery key in the Secure Enclave, stored
    /// in the keychain beside the KEK.
    @available(macOS 26.0, *)
    @Test(.enabled(if: enabled, needsEnclave))
    func aRealDeliveryKeyIsCreatedOpensAnEnvelopeAndIsRemoved() throws {
        let fixture = try DeliveryFixture()
        let service = fixture.service
        defer {
            Self.deleteKeychainItems(service: service)
            fixture.cleanUp()
        }
        #expect(Self.createKEK(service) == 0)
        let signer = try MLDSA87.PrivateKey()
        let policy = fixture.policy(pinned: [Array(SHA256.hash(data: signer.publicKey.rawRepresentation))])
        let now = Self.now
        // Only the clock, the policy and the state folder are the test's.
        try MachineScopeTestOverrides.$policy.withValue(policy) {
            try DeliveryTestSeams.$now.withValue(now) {
                try DeliveryTestSeams.$stateFolder.withValue(fixture.stateFolder) {
                    let created = try deliveryKeyCreate(service: service).get()
                    #expect(created.created && created.encapsulationKey.count == mlkem1024PublicKeyLength)
                    #expect(try deliveryKeyCreate(service: service).get() == DeliveryKeyResult(encapsulationKey: created.encapsulationKey))
                    // The item is beside the KEK, holds no seed, and is a well-formed delivery key.
                    let stored: StoredDeliveryKey
                    switch KeychainDeliveryKeyStore(mode: hkdfguardKeychainMode).load(service: service, slot: .current) {
                    case .found(let bytes): stored = try #require(decodeStoredDeliveryKey(bytes))
                    default: throw CocoaError(.fileNoSuchFile)
                    }
                    #expect(stored.encapsulationKey == created.encapsulationKey)
                    #expect(stored.createdAt == now)

                    let sealer = TestSealer(signer: signer, recipient: try MLKEM1024.PublicKey(rawRepresentation: Data(created.encapsulationKey)))
                    do { // the pending delivery holds the lock for as long as it lives
                        let pending = try deliveryWrapEnvelope(
                            service: service, envelopeBytes: try sealer.seal(service: service, dek: Self.dek, createdAt: now, expiresAt: now + 60)).get()
                        #expect(Self.unwrap([UInt8](pending.payload), service: service) == Self.dek)
                        #expect(deliveryCommit(pending) == nil)
                    }

                    let rotated = try deliveryKeyRotate(service: service).get()
                    #expect(rotated.previousKeyID == stored.keyID)
                    #expect(deliveryRemoveService(service: service) == nil)
                    if case .failure(let failure) = deliveryKeyShow(service: service, previous: false) {
                        #expect(failure.status == .deliveryKeyNotFound)
                    } else {
                        Issue.record("the delivery key outlived its service's removal")
                    }
                    if case .failure(let failure) = deliveryKeyShow(service: service, previous: true) {
                        #expect(failure.status == .deliveryKeyNotFound)
                    } else {
                        Issue.record("the previous delivery key outlived its service's removal")
                    }
                    #expect(!FileManager.default.fileExists(atPath: fixture.statePath))
                }
            }
        }
    }
}
