//
//  HkdfGuardSecretTests.swift
//  HkdfGuardNativeMacOSTests
//
//  Wrapped secrets (hkdfguard_wrap_secret, hkdfguard_unwrap_secret,
//  hkdfguard_open_secret_file) and secrets delivered sealed
//  (docs/specs/secret-delivery-v1.md §12), on software keys: a planted KEK,
//  and delivery keys in a store in memory, as HkdfGuardDeliveryFaultTests has
//  them. HkdfGuardDeliveryTests.swift tests what a sealed secret shares with
//  a DEK's envelope.
//

import Testing
import Foundation
import CryptoKit
@testable import HkdfGuardNativeMacOS

private let invalid = HKDFGuardStatus.invalidInputLength.rawValue

private func wrapSecret(_ secret: [UInt8], service: String, name: String, capacity: Int32 = 512) -> (status: Int32, payload: [UInt8], length: Int32) {
    var out = [UInt8](repeating: 0, count: 512)
    var length = capacity
    let status = service.withCString { servicePtr in
        name.withCString { hkdfguard_wrap_secret(servicePtr: servicePtr, secretNamePtr: $0, secretPtr: secret, secretLen: Int32(secret.count), outPtr: &out, outLen: &length) }
    }
    return (status, status == 0 ? Array(out.prefix(Int(length))) : [], length)
}

private func unwrapSecret(_ payload: [UInt8], service: String, name: String, capacity: Int32 = 256) -> (status: Int32, secret: [UInt8], length: Int32, buffer: [UInt8]) {
    var out = [UInt8](repeating: 0xA5, count: 512)
    var length = capacity
    let status = service.withCString { servicePtr in
        name.withCString { hkdfguard_unwrap_secret(servicePtr: servicePtr, secretNamePtr: $0, wrappedPtr: payload, wrappedLen: Int32(payload.count), outPtr: &out, outLen: &length) }
    }
    return (status, status == 0 ? Array(out.prefix(Int(length))) : [], length, out)
}

// MARK: - Wrapped secrets

@Suite
struct HkdfGuardSecretTests {
    init() { HkdfGuardAuditTests.startCapturing() }

    /// Runs `body` with a service that has a software KEK.
    @available(macOS 26.0, *)
    static func withService(_ body: (String) throws -> Void) throws {
        let service = "secret.test.\(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased())"
        SessionTestSeams.plantKEK(try HkdfGuardDeliveryFaultTests.softwareKEK(), service: service)
        defer { SessionTestSeams.plantKEK(nil, service: service) }
        try body(service)
    }

    @available(macOS 26.0, *)
    @Test func secretsOfEveryEdgeLengthComeBackExactlyAndAllPayloadsAreOneSize() throws {
        try Self.withService { service in
            for length in [1, 2, 31, 32, 33, 255, 256] {
                // Ends in zeros, which the padding must not swallow.
                let secret = (0..<length).map { $0 < length / 2 ? UInt8.random(in: 1 ... .max) : 0 }
                let wrapped = wrapSecret(secret, service: service.uppercased(), name: "vault.password")
                #expect(wrapped.status == 0, "\(length)")
                #expect(wrapped.payload.count == 359, "\(length)")
                let opened = unwrapSecret(wrapped.payload, service: service, name: "vault.password")
                #expect(opened.status == 0 && opened.secret == secret, "\(length)")
            }
        }
    }

    @available(macOS 26.0, *)
    @Test func aSecretOpensOnlyUnderItsNameItsServiceAndAsASecret() throws {
        try Self.withService { service in
            let secret = Array("hunter2".utf8)
            let payload = wrapSecret(secret, service: service, name: "a.name").payload
            let authFailed = HKDFGuardStatus.decryptionFailed.rawValue
            for name in ["a.nam", "a.name2", "b.name"] {
                let refused = unwrapSecret(payload, service: service, name: name)
                #expect(refused.status == authFailed, "\(name)")
                #expect(refused.buffer.prefix(256).allSatisfy { $0 == 0 } && refused.buffer[256] == 0xA5, "the declared capacity, and no more, is zeroed")
            }
            // Every byte is authenticated or checked.
            for index in payload.indices {
                var damaged = payload
                damaged[index] ^= 0x01
                #expect(unwrapSecret(damaged, service: service, name: "a.name").status != 0, "byte \(index)")
            }
            // A wrapped DEK is no secret, and the reverse, by length alone.
            var dek = [UInt8](repeating: 0, count: 512)
            var length = Int32(dek.count)
            let malformed = HKDFGuardStatus.payloadMalformed.rawValue
            #expect(service.withCString { hkdfguard_wrap_dek(servicePtr: $0, dekPtr: HkdfGuardDeliveryCheckTests.dek, dekLen: 32, outPtr: &dek, outLen: &length) } == 0)
            #expect(unwrapSecret(Array(dek.prefix(Int(length))), service: service, name: "a.name").status == malformed)
            length = 512
            #expect(service.withCString { hkdfguard_unwrap_dek(servicePtr: $0, wrappedPtr: payload, wrappedLen: 359, outPtr: &dek, outLen: &length) } == malformed)

            // The records name the secret and never hold it.
            let records = HkdfGuardAuditTests.records(containing: "service=\"\(service)\"")
            #expect(records.contains { $0.hasPrefix("[info] event=1002 op=hkdfguard_wrap_secret result=OK service=\"\(service)\" secret=\"a.name\" ") }, "\(records)")
            #expect(!records.contains { $0.contains("hunter2") || $0.contains(auditHex(secret)) })
        }
    }

    @available(macOS 26.0, *)
    @Test func arguments() throws {
        try Self.withService { service in
            for name in ["", "Vault", "a b", "a/b", "a@b", "é", String(repeating: "a", count: 65)] {
                #expect(wrapSecret([1], service: service, name: name).status == invalid, "\(name)")
                #expect(unwrapSecret([UInt8](repeating: 1, count: 359), service: service, name: name).status == invalid, "\(name)")
            }
            #expect(wrapSecret([1], service: service, name: String(repeating: "a", count: 64)).status == 0)
            #expect(wrapSecret([], service: service, name: "a").status == invalid)
            #expect(wrapSecret([UInt8](repeating: 1, count: 257), service: service, name: "a").status == invalid)
            #expect(wrapSecret([1], service: "bad name", name: "a").status == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
            let small = HKDFGuardStatus.outputBufferTooSmall.rawValue
            let short = wrapSecret([1], service: service, name: "a", capacity: 358)
            #expect(short.status == small && short.length == 359)
            #expect(wrapSecret([1], service: service, name: "a", capacity: -1).status == invalid)
            let payload = wrapSecret([1], service: service, name: "a").payload
            let tight = unwrapSecret(payload, service: service, name: "a", capacity: 255)
            #expect(tight.status == small && tight.length == 256)
            #expect(unwrapSecret(Array(payload.dropLast()), service: service, name: "a").status == HKDFGuardStatus.payloadMalformed.rawValue)
            // Asking for the sizes, with no buffer.
            var length: Int32 = 0
            #expect(service.withCString { s in "a".withCString { hkdfguard_wrap_secret(servicePtr: s, secretNamePtr: $0, secretPtr: [1], secretLen: 1, outPtr: nil, outLen: &length) } } == small)
            #expect(length == 359)
            #expect(service.withCString { hkdfguard_wrap_secret(servicePtr: $0, secretNamePtr: nil, secretPtr: [1], secretLen: 1, outPtr: nil, outLen: &length) } == invalid)
        }
        #expect(wrapSecret([1], service: "secret.test.never.provisioned", name: "a").status == HKDFGuardStatus.kekNotFound.rawValue)
    }

    @Test func aBlockIsASecretOnlyWithAPossibleLengthAndZeroPadding() {
        func secret(_ block: [UInt8]) -> [UInt8]? { block.withUnsafeBytes { secretInBlock($0).map { Array($0) } } }
        var block = [UInt8](repeating: 0, count: 258)
        #expect(secret(block) == nil, "length 0")
        block[0] = 3
        #expect(secret(block) == [0, 0, 0])
        block[5] = 1
        #expect(secret(block) == nil, "padding after the secret")
        block[5] = 0; block[257] = 1
        #expect(secret(block) == nil, "padding at the end")
        (block[0], block[1]) = (0, 1)
        #expect(secret(block)?.count == 256)
        block[0] = 1
        #expect(secret(block) == nil, "length 257")
        #expect(secret(Array(block.dropLast())) == nil)
    }

    @Test func eachKindOfFileIsReadByItsOwnFunctionOnly() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("hkdfguard.secretfile.\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        typealias Open = (UnsafePointer<CChar>?, UnsafeMutablePointer<UInt8>?, UnsafeMutablePointer<Int32>?) -> Int32
        func open(_ bytes: [UInt8], _ function: Open) throws -> (Int32, [UInt8]) {
            let file = folder.appendingPathComponent("wrapped")
            try Data(bytes).write(to: file)
            var out = [UInt8](repeating: 0xA5, count: 512)
            var length = Int32(out.count)
            let status = file.path.withCString { function($0, &out, &length) }
            return (status, status == 0 ? Array(out.prefix(Int(length))) : out)
        }
        let secret = [UInt8](repeating: 0x11, count: 32) + [0x02] + [UInt8](repeating: 0x22, count: 326)
        let key = Array(secret.prefix(133))
        let (tooShort, tooLong) = (HKDFGuardStatus.fileTooShort.rawValue, HKDFGuardStatus.fileTooLong.rawValue)
        #expect(try open(secret, hkdfguard_open_secret_file) == (0, secret))
        #expect(try open(key, hkdfguard_open_file) == (0, key))
        #expect(try open(key, hkdfguard_open_secret_file) == (tooShort, [UInt8](repeating: 0, count: 512)))
        #expect(try open(secret, hkdfguard_open_file).0 == tooLong)
        #expect(try open(secret + [0], hkdfguard_open_secret_file).0 == tooLong)
        #expect(try open(Array(secret.dropLast()), hkdfguard_open_secret_file).0 == tooShort)
        // A secret saved unwrapped is only too short: it has no form to recognise.
        #expect(try open([UInt8](repeating: 7, count: 32), hkdfguard_open_secret_file).0 == tooShort)
        var badSuite = secret
        badSuite[32] = 0x7F
        #expect(try open(badSuite, hkdfguard_open_secret_file).0 == HKDFGuardStatus.fileMalformed.rawValue)
        var length: Int32 = 358
        var out = [UInt8](repeating: 0, count: 358)
        #expect(folder.path.withCString { hkdfguard_open_secret_file(pathPtr: $0, outPtr: &out, outLen: &length) } == HKDFGuardStatus.outputBufferTooSmall.rawValue)
        #expect(length == 359)
    }
}

// MARK: - The sealed-secret vectors (the Linux repository's file, unmodified)

struct SecretVectorFile: Decodable {
    struct Key: Decodable { var seed: String; var ek: String?; var id: String?; var fingerprint: String? }
    struct Host: Decodable { var now: UInt64; var max_envelope_lifetime_seconds: UInt32; var clock_skew_seconds: UInt32 }
    struct Valid: Decodable {
        var name, service, secret_name, secret, envelope_id, header, kdf_input, aad, message, signature, envelope: String
        var created_at, expires_at: UInt64
    }
    struct Invalid: Decodable { var name, reason, service, secret_name, envelope: String; var after_decryption: Bool }
    var delivery_key: Key
    var signer: Key
    var host: Host
    var valid: [Valid]
    var invalid: [Invalid]

    static let path = "docs/specs/secret-delivery-v1-vectors.json"
    static let url = DeliveryVectorFile.macRoot.appendingPathComponent(path)
    static let linuxURL = DeliveryVectorFile.macRoot.deletingLastPathComponent().appendingPathComponent("hkdfguard-native-linux/" + path)
    static func load() throws -> SecretVectorFile { try JSONDecoder().decode(SecretVectorFile.self, from: Data(contentsOf: url)) }
}

private let hex = DeliveryVectorFile.hex

// MARK: - Sealed secrets

@Suite
struct HkdfGuardSealedSecretTests {
    init() { HkdfGuardAuditTests.startCapturing() }

    static let secret = Array("correct horse battery staple".utf8)
    static let now = HkdfGuardDeliveryCheckTests.now
    static let name = "vault.password"

    @Test func theVectorFileIsTheLinuxRepositorysUnmodified() throws {
        guard FileManager.default.fileExists(atPath: SecretVectorFile.linuxURL.path) else {
            withKnownIssue("hkdfguard-native-linux is not checked out next to this repository", isIntermittent: true) {
                Issue.record("no Linux vector file to compare with")
            }
            return
        }
        #expect(try Data(contentsOf: SecretVectorFile.url) == Data(contentsOf: SecretVectorFile.linuxURL))
        let vectors = try SecretVectorFile.load()
        #expect(vectors.valid.count == 7 && vectors.invalid.count == 51)
    }

    @Test func theParserReadsEachVectorsFieldsAndTheEncoderGivesItsBytesBack() throws {
        for vector in try SecretVectorFile.load().valid {
            guard case .envelope(let sealed) = parseSealedSecret(hex(vector.envelope)) else {
                Issue.record("\(vector.name) did not parse")
                continue
            }
            #expect(sealed.service == vector.service && sealed.secretName == vector.secret_name, "\(vector.name)")
            #expect(sealed.createdAt == vector.created_at && sealed.expiresAt == vector.expires_at, "\(vector.name)")
            #expect(sealed.envelopeID == hex(vector.envelope_id) && sealed.signature == hex(vector.signature), "\(vector.name)")
            #expect(sealed.header == hex(vector.header), "\(vector.name)")
            #expect(sealed.kdfInput == hex(vector.kdf_input), "\(vector.name)")
            #expect(sealed.associatedData == hex(vector.aad), "\(vector.name)")
            #expect(sealed.signedMessage == hex(vector.message), "\(vector.name)")
            #expect(sealed.bytes.count == 9146 + vector.service.utf8.count + vector.secret_name.utf8.count, "\(vector.name)")
            #expect(encodeDelivery(
                service: sealed.service, secretName: sealed.secretName, deliveryKeyID: sealed.deliveryKeyID, signerPublicKey: sealed.signerPublicKey,
                envelopeID: sealed.envelopeID, createdAt: sealed.createdAt, expiresAt: sealed.expiresAt, kemCiphertext: sealed.kemCiphertext,
                nonce: sealed.nonce, encryptedContent: sealed.encryptedContent, signature: sealed.signature) == sealed.bytes, "\(vector.name)")
        }
    }

    @Test func neitherParserTakesTheOtherFormatAndEachNamesTheCommandThatDoes() throws {
        let sealed = hex(try #require(try SecretVectorFile.load().valid.first).envelope)
        let envelope = try #require(DeliveryVectorFile.shared?.valid.first).envelope
        guard case .malformed(let why) = parseDeliveryEnvelope(sealed), case .malformed(let other) = parseSealedSecret(envelope) else {
            Issue.record("one format was read as the other")
            return
        }
        #expect(why.contains("protect --secret-envelope-file"), "\(why)")
        #expect(other.contains("wrap --dek-envelope-file"), "\(other)")
    }

    @available(macOS 26.0, *)
    @Test func everyVectorGivesItsSecretOrIsRefusedWithItsReason() throws {
        let vectors = try SecretVectorFile.load()
        let key = try MLKEM1024.PrivateKey(seedRepresentation: Data(hex(vectors.delivery_key.seed)), publicKey: nil)
        let pin = hex(try #require(vectors.signer.fingerprint))
        func world(_ service: String) throws -> (DeliveryFixture, PolicyLoad) {
            let fixture = try DeliveryFixture(service: service)
            try fixture.install(key)
            return (fixture, fixture.policy(pinned: [pin], lifetime: vectors.host.max_envelope_lifetime_seconds, skew: vectors.host.clock_skew_seconds))
        }
        for vector in vectors.valid {
            let (fixture, policy) = try world(vector.service)
            defer { fixture.cleanUp() }
            // Every check passed and the secret was decrypted; this service has no KEK.
            #expect(fixture.deliver(hex(vector.envelope), now: vectors.host.now, policy: policy, secret: vector.secret_name) == .kekNotFound, "\(vector.name)")
            let block = try #require(fixture.observed.values.first, "\(vector.name)")
            #expect(block.withUnsafeBytes { secretInBlock($0).map { Array($0) } } == hex(vector.secret), "\(vector.name)")
        }
        for vector in vectors.invalid {
            let (fixture, policy) = try world(vector.service)
            defer { fixture.cleanUp() }
            let status = fixture.deliver(hex(vector.envelope), now: vectors.host.now, policy: policy, secret: vector.secret_name)
            #expect(status.auditName == vector.reason, "\(vector.name): \(status)")
            #expect(fixture.counters.decapsulations == (vector.after_decryption ? 1 : 0), "\(vector.name)")
            #expect(fixture.counters.kekUses == 0, "\(vector.name)")
        }
    }

    // MARK: The host's steps (spec §7.1)

    @available(macOS 26.0, *)
    @Test func aSealedSecretIsWrappedRecordedAuditedAndOpensOnlyUnderItsName() throws {
        let (fixture, sealer, policy) = try HkdfGuardDeliveryFaultTests.world()
        defer { HkdfGuardDeliveryFaultTests.cleanUp(fixture) }
        let (service, now, name) = (fixture.service, Self.now, Self.name)
        let id = [UInt8](repeating: 0x42, count: 16)
        let sealed = try sealer.sealSecret(service: service, name: name, secret: Self.secret, createdAt: now - 5, expiresAt: now + 600, envelopeID: id)
        let state = "\(fixture.stateFolder)/\(service)@\(name).state"
        try fixture.run(now: now, policy: policy) {
            // Not committed: still deliverable, and nothing recorded.
            do { _ = try deliveryWrapEnvelope(service: service, secretName: name, envelopeBytes: sealed).get() }
            #expect(!FileManager.default.fileExists(atPath: state))
            let pending = try deliveryWrapEnvelope(service: service, secretName: name, envelopeBytes: sealed).get()
            let payload = [UInt8](pending.payload)
            #expect(payload.count == 359)
            #expect(unwrapSecret(payload, service: service, name: name).secret == Self.secret)
            #expect(unwrapSecret(payload, service: service, name: "other").status == HKDFGuardStatus.decryptionFailed.rawValue)
            #expect(deliveryCommit(pending) == nil)
        }
        #expect(FileManager.default.fileExists(atPath: state) && !FileManager.default.fileExists(atPath: fixture.statePath))
        #expect(fixture.deliver(sealed, now: now, policy: policy, secret: name) == .envelopeReplayed)
        let records = HkdfGuardAuditTests.records(containing: "service=\"\(service)\"")
        let wrapped = records.filter { $0.contains("event=1017 ") }
        #expect(wrapped.count == 1, "\(records)")
        #expect(wrapped.first?.hasPrefix("[info] event=1017 op=protect_envelope result=OK service=\"\(service)\" secret=\"\(name)\" delivery=envelope ") == true, "\(wrapped)")
        #expect(wrapped.first?.contains("envelope_id=\(auditHex(id))") == true)
        #expect(!records.contains { $0.contains("event=1002 ") }, "one record for one wrap")
        #expect(HkdfGuardAuditTests.records(containing: auditHex(Self.secret)).isEmpty)
    }

    @available(macOS 26.0, *)
    @Test func eachRefusalIsForTheEarliestStepAndIsAuditedWithBothNames() throws {
        let (fixture, sealer, policy) = try HkdfGuardDeliveryFaultTests.world()
        defer { HkdfGuardDeliveryFaultTests.cleanUp(fixture) }
        let (service, now, name) = (fixture.service, Self.now, Self.name)
        let stranger = TestSealer(signer: try MLDSA87.PrivateKey(), recipient: sealer.recipient)
        let badKey = TestSealer.Faults(deliveryKeyID: [UInt8](repeating: 7, count: 32), damageEncryptedDek: true, damageSignature: true)
        let badSignature = TestSealer.Faults(damageEncryptedDek: true, damageSignature: true)
        let badContent = TestSealer.Faults(damageEncryptedDek: true)
        func seal(_ sealer: TestSealer, service other: String? = nil, name other2: String? = nil, old: Bool = true, _ faults: TestSealer.Faults) throws -> [UInt8] {
            try sealer.sealSecret(service: other ?? service, name: other2 ?? name, secret: Self.secret,
                                  createdAt: old ? now - 700 : now - 10, expiresAt: old ? now - 100 : now + 600, faults: faults)
        }
        let everything = try seal(stranger, service: service + "x", name: "other", badKey)
        var badBlock = [UInt8](repeating: 0, count: 258)
        badBlock[0] = 1
        badBlock[257] = 1
        // Each has every fault of the ones after it, and one more.
        let cases: [(sealed: [UInt8], status: HKDFGuardStatus, severity: String)] = [
            (Array(everything.dropLast()), .envelopeMalformed, "warning"),
            (everything, .envelopeWrongService, "warning"),
            (try seal(stranger, name: "other", badKey), .envelopeWrongSecret, "warning"),
            (try seal(stranger, badKey), .envelopeWrongDeliveryKey, "warning"),
            (try seal(stranger, badSignature), .envelopeSignerUntrusted, "error"),
            (try seal(sealer, badSignature), .envelopeSignatureInvalid, "error"),
            (try seal(sealer, badContent), .envelopeExpired, "warning"),
            (try seal(sealer, old: false, badContent), .envelopeAuthFailed, "error"),
            (try sealer.sealSecret(service: service, name: name, secret: [1], createdAt: now, expiresAt: now + 60, block: badBlock), .envelopeMalformed, "warning"),
        ]
        for (sealed, expected, severity) in cases {
            #expect(fixture.deliver(sealed, now: now, policy: policy, secret: name) == expected)
            let record = HkdfGuardDeliveryCheckTests.record(service)
            #expect(record.hasPrefix("[\(severity)] event=2012 op=protect_envelope result=\(expected.auditName)(\(expected.rawValue)) service=\"\(service)\" secret=\"\(name)\" reason=\(expected.auditName)"), "\(record)")
            if expected == .envelopeWrongSecret {
                #expect(record.contains("envelope_secret=\"other\""), "\(record)")
            }
        }
        #expect(fixture.counters.kekUses == 0)
        #expect(fixture.counters.decapsulations == 2, "only the last two reached the delivery key")
    }

    @available(macOS 26.0, *)
    @Test func aSecretIsHeldToTheSameTimeRule() throws {
        let (fixture, sealer, _) = try HkdfGuardDeliveryFaultTests.world()
        defer { HkdfGuardDeliveryFaultTests.cleanUp(fixture) }
        let now = Self.now
        let policy = fixture.policy(pinned: [Array(SHA256.hash(data: sealer.signer.publicKey.rawRepresentation))], lifetime: 600, skew: 120)
        for (created, expires, expected) in [
            (now + 120, now + 400, HKDFGuardStatus.success), (now + 121, now + 400, .envelopeExpired),
            (now - 100, now + 1, .success), (now - 100, now, .envelopeExpired),
            (now - 599, now + 1_000_000, .success), (now - 600, now + 1_000_000, .envelopeExpired),
        ] {
            let sealed = try sealer.sealSecret(service: fixture.service, name: Self.name, secret: [1], createdAt: created, expiresAt: expires)
            #expect(fixture.deliver(sealed, now: now, policy: policy, secret: Self.name) == expected, "\(created) \(expires)")
        }
    }

    // MARK: Replay state per secret (spec §5)

    @available(macOS 26.0, *)
    @Test func eachSecretAndTheDekHasAnOrderOfItsOwnAndRetireRemovesThemAll() throws {
        let (fixture, sealer, policy) = try HkdfGuardDeliveryFaultTests.world()
        defer { HkdfGuardDeliveryFaultTests.cleanUp(fixture) }
        let (service, now) = (fixture.service, Self.now)
        func deliver(_ name: String?, created: UInt64) throws -> HKDFGuardStatus {
            let sealed = try name.map { try sealer.sealSecret(service: service, name: $0, secret: Self.secret, createdAt: created, expiresAt: now + 600) }
                ?? sealer.seal(service: service, dek: HkdfGuardDeliveryCheckTests.dek, createdAt: created, expiresAt: now + 600)
            return fixture.run(now: now, policy: policy) {
                switch deliveryWrapEnvelope(service: service, secretName: name, envelopeBytes: sealed) {
                case .failure(let failure): return failure.status
                case .success(let pending): return deliveryCommit(pending)?.status ?? .success
                }
            }
        }
        #expect(try deliver("a", created: now - 10) == .success)
        // An older one of another name, and an older DEK, are not barred by it...
        #expect(try deliver("b", created: now - 20) == .success)
        #expect(try deliver(nil, created: now - 30) == .success)
        // ...and an older one of its own name is.
        #expect(try deliver("a", created: now - 11) == .envelopeReplayed)
        #expect(try deliver("b", created: now - 15) == .success)

        // An entry of its own dated further ahead than an envelope may be is
        // no order to keep: refused as a bad state, and only for that name.
        func ahead(_ seconds: UInt64) -> ReplayState {
            ReplayState(floor: 5, entries: [.init(createdAt: now + seconds, envelopeID: [UInt8](repeating: 1, count: 16))])
        }
        try fixture.writeState(ahead(301), secret: "d")
        #expect(try deliver("d", created: now) == .fileMalformed)
        #expect(try deliver("b", created: now - 14) == .success)
        try fixture.writeState(ahead(300), secret: "d")
        #expect(try deliver("d", created: now) == .envelopeReplayed, "exactly S ahead: a real entry, and later than this one")
        #expect(try deliver("d", created: now + 300) == .success)

        // retire removes exactly this service's.
        try fixture.writeState(ReplayState(floor: 5, entries: [.init(createdAt: 5, envelopeID: [UInt8](repeating: 1, count: 16))]), secret: "c")
        let folder = fixture.stateFolder
        let bystanders = ["\(service)x@a.state", "x\(service)@a.state", "\(service)@Not.A.Name.state", "\(service)@a.state.bak"]
        for file in bystanders { try Data([1]).write(to: URL(fileURLWithPath: "\(folder)/\(file)")) }
        fixture.run(now: now, policy: PolicyLoad.none) { #expect(deliveryRemoveService(service: service) == nil) }
        let left = try FileManager.default.contentsOfDirectory(atPath: folder).filter { !$0.hasPrefix(".") }
        #expect(Set(left) == Set(bystanders))
    }

    // MARK: Policy and entry points

    @available(macOS 26.0, *)
    @Test func aPlaintextSecretIsRefusedForTheServicesThePolicyNamesAndTheRefusalIsAudited() throws {
        let fixture = try DeliveryFixture()
        defer { fixture.cleanUp() }
        let service = fixture.service
        let policy = fixture.policy(pinned: [[UInt8](repeating: 3, count: 32)], requireSignedSecrets: .services([service]))
        fixture.run(now: Self.now, policy: policy) {
            #expect(deliveryPlaintextRefusal(service: service) == nil, "its DEK is not covered")
            #expect(deliveryPlaintextRefusal(service: service + "x", secretName: "a") == nil)
            func allowed(_ service: String, _ name: String?) -> Int32 {
                service.withCString { servicePtr in
                    name?.withCString { hkdfguardDeliveryPlaintextSecretAllowed(servicePtr, $0) } ?? hkdfguardDeliveryPlaintextSecretAllowed(servicePtr, nil)
                }
            }
            #expect(allowed(service.uppercased(), "a") == HKDFGuardStatus.signedDeliveryRequired.rawValue)
            #expect(HkdfGuardDeliveryCheckTests.detail().contains("--secret-envelope-stdin"))
            #expect(allowed(service + "x", "a") == 0)
            #expect(allowed("bad name", "a") == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
            #expect(allowed(service, "Bad") == invalid && allowed(service, nil) == invalid)
        }
        let record = HkdfGuardDeliveryCheckTests.record(service)
        #expect(record.hasPrefix("[warning] event=2013 op=protect_plaintext_refused result=SIGNED_DELIVERY_REQUIRED(-138) service=\"\(service)\" secret=\"a\" "), "\(record)")
    }

    @available(macOS 26.0, *)
    @Test func theEntryPointWrapsASealedSecretAndRefusesWhatItIsNotGiven() throws {
        let (fixture, sealer, policy) = try HkdfGuardDeliveryFaultTests.world()
        defer { HkdfGuardDeliveryFaultTests.cleanUp(fixture) }
        let service = fixture.service
        let sealed = try sealer.sealSecret(service: service, name: Self.name, secret: Self.secret, createdAt: Self.now, expiresAt: Self.now + 60)
        var payload = [UInt8](repeating: 0, count: 512)
        var (length, handle) = (Int32(-1), Int64(-1))
        func wrap(_ name: String, capacity: Int32 = 512) -> Int32 {
            service.withCString { servicePtr in
                name.withCString { hkdfguardDeliveryWrapSealedSecret(servicePtr, $0, sealed, Int32(sealed.count), &payload, capacity, &length, &handle) }
            }
        }
        fixture.run(now: Self.now, policy: policy) {
            for (name, capacity, expected) in [("Bad", Int32(512), HKDFGuardStatus.invalidInputLength), (Self.name, 358, .invalidInputLength), ("other", 512, .envelopeWrongSecret)] {
                #expect(wrap(name, capacity: capacity) == expected.rawValue, "\(name)")
                #expect(handle == 0 && length == 0 && payload.allSatisfy { $0 == 0 }, "\(name)")
            }
            #expect(wrap(Self.name) == 0)
            #expect(length == 359 && handle > 0)
            #expect(unwrapSecret(Array(payload.prefix(359)), service: service, name: Self.name).secret == Self.secret)
            #expect(hkdfguardDeliveryCommit(handle) == 0)
            #expect(wrap(Self.name) == HKDFGuardStatus.envelopeReplayed.rawValue)
        }
    }
}
