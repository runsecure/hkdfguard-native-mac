//
//  HkdfGuardSessionTests.swift
//  HkdfGuardNativeMacOSTests
//
//  hkdfguard_encrypt / hkdfguard_decrypt and their sessions
//  (docs/specs/aead-sessions-v1.md section 11).
//
//  The tests that open a session use a software ML-KEM KEK planted through
//  SessionTestSeams.plantKEK, so they need no Secure Enclave and no keychain
//  and run on CI's VMs -- but software ML-KEM needs macOS 26, so they are
//  skipped before it. The known-answer tests need no KEK and run everywhere.
//

import Testing
import Foundation
import CryptoKit
import Darwin
import os
@testable import HkdfGuardNativeMacOS

// MARK: - The vectors

struct AeadVectors {
    struct Valid {
        let id: String
        let algorithm: Int32
        let nonce: [UInt8]
        let aad: [UInt8]
        let plaintext: [UInt8]
        let value: String
    }

    struct Invalid {
        let id: String
        let algorithm: Int32
        let aad: [UInt8]
        let value: String
        let expect: String
    }

    let dek: [UInt8]
    let chachaKDFInput: [UInt8]
    let chachaKey: [UInt8]
    let valid: [Valid]
    let invalid: [Invalid]

    static func hex(_ text: String) -> [UInt8] {
        let digits = Array(text.utf8)
        return stride(from: 0, to: digits.count, by: 2).compactMap {
            UInt8(String(decoding: digits[$0 ..< $0 + 2], as: UTF8.self), radix: 16)
        }
    }

    static let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()

    static func load() throws -> AeadVectors {
        let url = repoRoot.appendingPathComponent("docs/specs/aead-sessions-v1-vectors.json")
        let root = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let chacha = try #require(root["chachapoly_key"] as? [String: String])
        let valid = try #require(root["valid"] as? [[String: Any]]).map { v in
            Valid(id: v["id"] as? String ?? "", algorithm: Int32(v["algorithm"] as? Int ?? -99),
                  nonce: hex(v["nonce"] as? String ?? ""), aad: hex(v["aad"] as? String ?? ""),
                  plaintext: hex(v["plaintext"] as? String ?? ""), value: v["value"] as? String ?? "")
        }
        let invalid = try #require(root["invalid"] as? [[String: Any]]).map { v in
            Invalid(id: v["id"] as? String ?? "", algorithm: Int32(v["algorithm"] as? Int ?? -99),
                    aad: hex(v["aad"] as? String ?? ""), value: v["value"] as? String ?? "",
                    expect: v["expect"] as? String ?? "")
        }
        return AeadVectors(dek: hex(try #require(root["dek"] as? String)),
                           chachaKDFInput: hex(try #require(chacha["kdf_input"])),
                           chachaKey: hex(try #require(chacha["key"])),
                           valid: valid, invalid: invalid)
    }

    static func code(_ name: String) -> Int32? {
        switch name {
        case "CIPHERTEXT_MALFORMED": return HKDFGuardStatus.ciphertextMalformed.rawValue
        case "CIPHERTEXT_AUTH_FAILED": return HKDFGuardStatus.ciphertextAuthFailed.rawValue
        case "ALGORITHM_UNSUPPORTED": return HKDFGuardStatus.algorithmUnsupported.rawValue
        default: return nil
        }
    }
}

// MARK: - Known answers (section 11.1 items 1 and 2): no KEK, run everywhere

@Suite
struct HkdfGuardAeadKnownAnswerTests {
    @Test func theChachaKeyIsDerivedFromTheDek() throws {
        let vectors = try AeadVectors.load()
        #expect(chachaKDFInput == vectors.chachaKDFInput)
        var key = [UInt8](repeating: 0, count: 32)
        let derived = vectors.dek.withUnsafeBytes { dek in
            key.withUnsafeMutableBufferPointer { deriveChachaKey(dek: dek, into: $0.baseAddress!) }
        }
        #expect(derived)
        #expect(key == vectors.chachaKey)
    }

    @Test func encryptionWithAFixedNonceGivesEveryVectorExactly() throws {
        let vectors = try AeadVectors.load()
        var chacha = [UInt8](repeating: 0, count: 32)
        _ = vectors.dek.withUnsafeBytes { dek in
            chacha.withUnsafeMutableBufferPointer { deriveChachaKey(dek: dek, into: $0.baseAddress!) }
        }
        for vector in vectors.valid {
            let algorithm = try #require(AeadAlgorithm(rawValue: vector.algorithm))
            let key = algorithm == .aesGcm256 ? vectors.dek : chacha
            let capacity = aeadValueLength(vector.plaintext.count) + 1
            var out = [CChar](repeating: 0x41, count: capacity)
            let (status, length) = AeadNonceSeam.$fixed.withValue(vector.nonce) {
                key.withUnsafeBytes { k in
                    vector.aad.withUnsafeBytes { aad in
                        vector.plaintext.withUnsafeBytes { plaintext in
                            out.withUnsafeMutableBufferPointer {
                                aeadSeal(algorithm, key: k, aad: aad, plaintext: plaintext, into: $0.baseAddress!, capacity: capacity)
                            }
                        }
                    }
                }
            }
            #expect(status == .success, "\(vector.id)")
            #expect(length == vector.value.utf8.count, "\(vector.id)")
            #expect(String(decoding: out.prefix(length).map { UInt8(bitPattern: $0) }, as: UTF8.self) == vector.value, "\(vector.id)")
            #expect(out[length] == 0, "\(vector.id): NUL-terminated")
        }
    }

    @Test func strictBase64RefusesEverythingButCanonicalPaddedText() {
        func decodes(_ text: String) -> Bool {
            Array(text.utf8).withUnsafeBytes { strictBase64Decode($0) != nil }
        }
        #expect(decodes("AAAA"))
        #expect(decodes("AA=="))
        #expect(decodes("AAA="))
        for bad in ["", "A", "AA", "AAA", "AB==", "AAB=", "AA=A", "=AAA", "A===", "-_AA", "AA\nA", " AAA", "AAAA ", "AA\0A", "AAAA===="] {
            #expect(!decodes(bad), "\(bad.debugDescription)")
        }
    }

    @Test func theValueLengthMacroMatchesTheFormat() {
        for n in [0, 1, 2, 3, 15, 16, 17, 4096, 1 << 20, aeadMaxPlaintextLength] {
            #expect(aeadValueLength(n) == 4 * ((n + 28 + 2) / 3), "\(n)")
        }
        #expect(aeadValueLength(aeadMaxPlaintextLength) + 1 <= Int(Int32.max))
    }

    @Test func noSeamIsInTheReleaseDylib() throws {
        // Section 11.3: the seams are absent from shipped binaries. The
        // Release dylib is built by the CLI suite (and build-dist.sh); when
        // it hasn't been built in this checkout there is nothing to check.
        let dylib = AeadVectors.repoRoot.appendingPathComponent("build/Release/libhkdfguard.dylib").path
        guard FileManager.default.fileExists(atPath: dylib) else {
            withKnownIssue("build/Release/libhkdfguard.dylib has not been built here", isIntermittent: true) {
                Issue.record("no Release dylib to check")
            }
            return
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/nm")
        process.arguments = [dylib]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        try process.run()
        let symbols = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        #expect(symbols.contains("_hkdfguard_encrypt"), "nm saw no hkdfguard_encrypt: not the dylib expected")
        for seam in ["SessionTestSeams", "AeadNonceSeam", "plantedKEK", "resetForTests", "dropSlabForTests", "peekForTests"] {
            #expect(!symbols.contains(seam), "the Release dylib contains \(seam)")
        }
    }

    @Test func sealAndOpenRefuseAKeyOrBufferOfTheWrongSizeAsInternalErrors() throws {
        let empty = UnsafeRawBufferPointer(start: nil, count: 0)
        let key = [UInt8](repeating: 0x11, count: 32)
        let shortKey = [UInt8](repeating: 0x11, count: 31)
        let plaintext: [UInt8] = [1, 2, 3]
        let decoded = try #require(try AES.GCM.seal(Data(plaintext), using: SymmetricKey(data: key)).combined)
        var text = [CChar](repeating: 0x5A, count: 64)
        var out = [UInt8](repeating: 0xA5, count: 8)

        for algorithm in AeadAlgorithm.allCases {
            // A key that is not 32 bytes.
            let shortKeySeal = shortKey.withUnsafeBytes { short in
                plaintext.withUnsafeBytes { aeadSeal(algorithm, key: short, aad: empty, plaintext: $0, into: &text, capacity: text.count) }
            }
            #expect(shortKeySeal.status == .unexpectedOutputLength)
            let shortKeyOpen = shortKey.withUnsafeBytes { short in
                aeadOpen(algorithm, key: short, aad: empty, decoded: decoded, into: &out, capacity: out.count)
            }
            #expect(shortKeyOpen.status == .unexpectedOutputLength)
            // No room for the value and its terminator, or for the plaintext.
            let noRoomSeal = key.withUnsafeBytes { key in
                plaintext.withUnsafeBytes { aeadSeal(algorithm, key: key, aad: empty, plaintext: $0, into: &text, capacity: aeadValueLength(3)) }
            }
            #expect(noRoomSeal.status == .unexpectedOutputLength)
            let noRoomOpen = key.withUnsafeBytes { aeadOpen(algorithm, key: $0, aad: empty, decoded: decoded, into: &out, capacity: 2) }
            #expect(noRoomOpen.status == .unexpectedOutputLength)
            // Fewer bytes than a nonce and a tag.
            let tooShort = key.withUnsafeBytes { aeadOpen(algorithm, key: $0, aad: empty, decoded: Data(count: 27), into: &out, capacity: out.count) }
            #expect(tooShort.status == .unexpectedOutputLength)
        }
        #expect(text.allSatisfy { $0 == 0x5A } && out.allSatisfy { $0 == 0xA5 }, "a refused call wrote to its buffer")

        // Plaintext to return and nowhere to put it.
        let nowhere = key.withUnsafeBytes { aeadOpen(.aesGcm256, key: $0, aad: empty, decoded: decoded, into: nil, capacity: 3) }
        #expect(nowhere.status == .unexpectedOutputLength)
        // The same call with a buffer opens it.
        let opened = key.withUnsafeBytes { aeadOpen(.aesGcm256, key: $0, aad: empty, decoded: decoded, into: &out, capacity: out.count) }
        #expect(opened.status == .success && opened.length == 3)
        #expect(Array(out.prefix(3)) == plaintext)
    }
}

// MARK: - Sessions, through the public ABI

/// Every test opens sessions through the process-wide cache, with process-wide
/// seams: serialized, and each one starts from an empty cache and the default
/// seams (refresher manual, real clock, no injected failures).
@Suite(.serialized)
final class HkdfGuardSessionTests {
    let folder: URL

    init() throws {
        Self.resetSeams()
        sessionCache().resetForTests()
        auditCapture.withLock { if $0 == nil { $0 = [] } }
        folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("hkdfguard.sessions.\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
    }

    deinit {
        Self.resetSeams()
        sessionCache().resetForTests()
        try? FileManager.default.removeItem(at: folder)
    }

    static func resetSeams() {
        SessionTestSeams.manual = true
        SessionTestSeams.setHang(false)
        _ = SessionTestSeams.settle()
        SessionTestSeams.clock = nil
        SessionTestSeams.budgetLimits = nil
        SessionTestSeams.budgetKeepThreshold = nil
        SessionTestSeams.refresherStartFails = false
        SessionTestSeams.failWith = 0
        SessionTestSeams.substituteDek = false
        SessionTestSeams.lockFails = false
        SessionTestSeams.mapFails = false
        SessionTestSeams.protectFails = false
        SessionTestSeams.slabRandomFails = false
        SessionTestSeams.policy = nil
        SessionTestSeams.identity = nil
        SessionTestSeams.setProbe(false)
    }

    // MARK: Fixtures

    /// A fresh service name, lowercase as the library stores it.
    static func service(_ tag: String) -> String {
        "com.hkdfguard.tests.session.\(tag).\(UInt32.random(in: 0 ... .max))"
    }

    @available(macOS 26.0, *)
    static func softwareKEK() throws -> KEK {
        let key = try MLKEM1024.PrivateKey()
        let encapsulated = try key.publicKey.encapsulate().encapsulated
        return .mlkem1024(KEMKEK(key: key, publicKey: key.publicKey.rawRepresentation, encapsulated: encapsulated,
                                 classical: P256.KeyAgreement.PrivateKey()))
    }

    /// Wraps `dek` with hkdfguard_wrap_dek under `service`'s planted KEK.
    static func wrap(_ dek: [UInt8], service: String) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 512)
        var outLen = Int32(out.count)
        let status = service.withCString { s in
            dek.withUnsafeBufferPointer { d in
                out.withUnsafeMutableBufferPointer {
                    hkdfguard_wrap_dek(servicePtr: s, dekPtr: d.baseAddress, dekLen: Int32(dek.count), outPtr: $0.baseAddress, outLen: &outLen)
                }
            }
        }
        try #require(status == 0, "hkdfguard_wrap_dek: \(status)")
        return Array(out.prefix(Int(outLen)))
    }

    /// Writes `bytes` to `name` in this test's folder, mode `mode`, and
    /// returns its path.
    @discardableResult
    func write(_ bytes: [UInt8], _ name: String, mode: mode_t = 0o600) throws -> String {
        let path = folder.appendingPathComponent(name).path
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        try #require(fd >= 0, "open \(path): \(errno)")
        defer { close(fd) }
        let written = bytes.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        try #require(written == bytes.count)
        try #require(fchmod(fd, mode) == 0)
        return path
    }

    /// Replaces `path` with `bytes`, atomically: a new file (a new inode),
    /// renamed over it.
    func replace(_ path: String, with bytes: [UInt8]) throws {
        let temp = try write(bytes, "replacement.\(UUID().uuidString)")
        try #require(rename(temp, path) == 0)
    }

    /// A service with a planted KEK and a key file holding `dek` wrapped for it.
    @available(macOS 26.0, *)
    func keyFile(_ tag: String, dek: [UInt8]? = nil, name: String? = nil) throws -> (service: String, path: String, dek: [UInt8]) {
        let service = Self.service(tag)
        SessionTestSeams.plantKEK(try Self.softwareKEK(), service: service)
        let dek = dek ?? (0..<32).map { _ in UInt8.random(in: .min ... .max) }
        let path = try write(try Self.wrap(dek, service: service), name ?? "\(tag).key")
        return (service, path, dek)
    }

    struct Result {
        var status: Int32
        var bytes: [UInt8]
        var outLen: Int32
        var buffer: [UInt8]
    }

    /// hkdfguard_encrypt into a buffer of `capacity` (default: exactly enough)
    /// filled with 0xA5; `bytes` is the value without its NUL.
    static func encrypt(_ service: String?, _ path: String?, _ algorithm: Int32, aad: [UInt8] = [],
                        _ plaintext: [UInt8], capacity: Int? = nil, nullOut: Bool = false) -> Result {
        let capacity = capacity ?? aeadValueLength(plaintext.count) + 1
        var out = [CChar](repeating: CChar(bitPattern: 0xA5), count: max(capacity, 1))
        var outLen = Int32(capacity)
        let status = withOptionalCString(service) { s in
            withOptionalCString(path) { p in
                aad.withUnsafeBufferPointer { a in
                    plaintext.withUnsafeBufferPointer { pt in
                        out.withUnsafeMutableBufferPointer { o in
                            hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm,
                                              aadPtr: a.baseAddress, aadLen: Int32(aad.count),
                                              plaintextPtr: pt.baseAddress, plaintextLen: Int32(plaintext.count),
                                              outPtr: nullOut ? nil : o.baseAddress, outLen: &outLen)
                        }
                    }
                }
            }
        }
        let buffer = out.map { UInt8(bitPattern: $0) }
        let bytes = status == 0 ? Array(buffer.prefix(Int(outLen))) : []
        return Result(status: status, bytes: bytes, outLen: outLen, buffer: buffer)
    }

    static func decrypt(_ service: String?, _ path: String?, _ algorithm: Int32, aad: [UInt8] = [],
                        _ value: [UInt8], capacity: Int = 1 << 20 + 64, nullOut: Bool = false) -> Result {
        var out = [UInt8](repeating: 0xA5, count: max(capacity, 1))
        var outLen = Int32(capacity)
        let status = withOptionalCString(service) { s in
            withOptionalCString(path) { p in
                aad.withUnsafeBufferPointer { a in
                    value.withUnsafeBufferPointer { v in
                        out.withUnsafeMutableBufferPointer { o in
                            v.withMemoryRebound(to: CChar.self) { vc in
                                hkdfguard_decrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm,
                                                  aadPtr: a.baseAddress, aadLen: Int32(aad.count),
                                                  valuePtr: vc.baseAddress, valueLen: Int32(value.count),
                                                  outPtr: nullOut ? nil : o.baseAddress, outLen: &outLen)
                            }
                        }
                    }
                }
            }
        }
        let bytes = status == 0 ? Array(out.prefix(Int(outLen))) : []
        return Result(status: status, bytes: bytes, outLen: outLen, buffer: out)
    }

    static func withOptionalCString<T>(_ text: String?, _ body: (UnsafePointer<CChar>?) -> T) -> T {
        guard let text else { return body(nil) }
        return text.withCString { body($0) }
    }

    static func records(_ needle: String) -> [String] {
        auditCapture.withLock { ($0 ?? []).filter { $0.contains(needle) } }
    }

    static func events(_ event: Int, _ service: String) -> [String] {
        records("event=\(event) ").filter { $0.contains("service=\"\(service)\"") }
    }

    static let aes: Int32 = 1
    static let chacha: Int32 = 2
    static let missingPath = "/nonexistent/hkdfguard/session-tests/missing.key"

    /// One refresh round on the frozen clock: forward `seconds`, tick, and
    /// wait for the attempts it started.
    static func refreshRound(_ seconds: UInt64) {
        SessionTestSeams.advance(seconds: seconds)
        sessionRefreshTick()
        #expect(SessionTestSeams.settle(), "a refresh attempt did not finish")
    }

    static func slotIsZero(_ session: Session, region: Int) -> Bool {
        UnsafeRawBufferPointer(start: session.slot.region(region), count: SessionSlab.regionSize).allSatisfy { $0 == 0 }
    }

    static func slotBytes(_ session: Session, region: Int) -> [UInt8] {
        Array(UnsafeRawBufferPointer(start: session.slot.region(region), count: SessionSlab.regionSize))
    }

    static func policy(_ edit: (inout SessionPolicy) -> Void) -> PolicyLoad {
        var policy = MachinePolicy(source: "session-tests", securityAdminGroup: nil, deploymentAdminGroup: nil, machineServices: [:])
        edit(&policy.sessions)
        return .loaded(policy)
    }

    // MARK: Section 11.1 item 3: the vectors through the ABI

    @available(macOS 26.0, *)
    @Test func everyVectorDecryptsAndRoundTripsThroughTheABI() throws {
        let vectors = try AeadVectors.load()
        let (service, path, _) = try keyFile("vectors", dek: vectors.dek)
        for vector in vectors.valid {
            let opened = Self.decrypt(service, path, vector.algorithm, aad: vector.aad, Array(vector.value.utf8))
            #expect(opened.status == 0, "\(vector.id)")
            #expect(opened.bytes == vector.plaintext, "\(vector.id)")
            let sealed = Self.encrypt(service, path, vector.algorithm, aad: vector.aad, vector.plaintext)
            #expect(sealed.status == 0, "\(vector.id)")
            let again = Self.decrypt(service, path, vector.algorithm, aad: vector.aad, sealed.bytes)
            #expect(again.status == 0 && again.bytes == vector.plaintext, "\(vector.id): round trip")
        }
        for vector in vectors.invalid {
            let expected = try #require(AeadVectors.code(vector.expect), "\(vector.id): unknown expect \(vector.expect)")
            let result = Self.decrypt(service, path, vector.algorithm, aad: vector.aad, Array(vector.value.utf8), capacity: 4096)
            #expect(result.status == expected, "\(vector.id): \(result.status)")
            #expect(result.buffer.allSatisfy { $0 == 0 }, "\(vector.id): out not zeroed")
        }
        // No record holds a plaintext, an AAD or a value (section 11.2, Audit).
        let all = auditCapture.withLock { $0 ?? [] }.joined(separator: "\n")
        for vector in vectors.valid {
            for secret in [vector.value, vector.plaintext.map { String(format: "%02x", $0) }.joined()] where secret.count >= 8 {
                #expect(!all.contains(secret), "\(vector.id) appears in an audit record")
            }
            if vector.plaintext.count >= 8, let text = String(bytes: vector.plaintext, encoding: .utf8) {
                #expect(!all.contains(text), "\(vector.id): plaintext in an audit record")
            }
            if vector.aad.count >= 4, let text = String(bytes: vector.aad, encoding: .utf8) {
                #expect(!all.contains(text), "\(vector.id): AAD in an audit record")
            }
        }
    }

    // MARK: Round trips and the value format

    @available(macOS 26.0, *)
    @Test func everyLengthRoundTripsWithAndWithoutAad() throws {
        let (service, path, dek) = try keyFile("roundtrip")
        for algorithm in [Self.aes, Self.chacha] {
            for length in [0, 1, 15, 16, 17, 4096, 1 << 20] {
                for aad in [[], Array("orders/v1".utf8)] {
                    let plaintext = (0..<length).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) }
                    let sealed = Self.encrypt(service, path, algorithm, aad: aad, plaintext)
                    #expect(sealed.status == 0, "alg \(algorithm) n \(length)")
                    #expect(Int(sealed.outLen) == aeadValueLength(length), "alg \(algorithm) n \(length)")
                    #expect(sealed.buffer[Int(sealed.outLen)] == 0, "NUL-terminated")
                    let text = String(decoding: sealed.bytes, as: UTF8.self)
                    let decoded = try #require(Data(base64Encoded: text), "not base64")
                    #expect(decoded.base64EncodedString() == text, "not canonical base64")
                    #expect(decoded.count == length + 28)
                    let opened = Self.decrypt(service, path, algorithm, aad: aad, sealed.bytes)
                    #expect(opened.status == 0 && opened.bytes == plaintext, "alg \(algorithm) n \(length)")
                    if length == 17 {
                        // The platform AEAD agrees: the DEK, and HMAC-derived K_chacha.
                        let nonce = decoded.prefix(12), body = decoded.dropFirst(12)
                        if algorithm == Self.aes {
                            let box = try AES.GCM.SealedBox(combined: decoded)
                            #expect(try AES.GCM.open(box, using: SymmetricKey(data: dek), authenticating: aad) == Data(plaintext))
                        } else {
                            let kChacha = HMAC<SHA256>.authenticationCode(for: chachaKDFInput, using: SymmetricKey(data: dek))
                            let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce), ciphertext: body.dropLast(16), tag: body.suffix(16))
                            #expect(try ChaChaPoly.open(box, using: SymmetricKey(data: Data(kChacha)), authenticating: aad) == Data(plaintext))
                        }
                    }
                }
            }
        }
    }

    @available(macOS 26.0, *)
    @Test func tenThousandEncryptionsUseTenThousandNonces() throws {
        let (service, path, _) = try keyFile("nonces")
        var nonces = Set<Data>()
        for _ in 0..<10_000 {
            let sealed = Self.encrypt(service, path, Self.aes, Array("same".utf8))
            let decoded = try #require(Data(base64Encoded: String(decoding: sealed.bytes, as: UTF8.self)))
            nonces.insert(decoded.prefix(12))
        }
        #expect(nonces.count == 10_000)
    }

    // MARK: Buffers

    @Test func aSizeProbeNeedsNoKeyFile() {
        let reads = SessionTestSeams.keyFileReads
        let probe = Self.encrypt("com.hkdfguard.tests.session.probe", Self.missingPath, Self.aes, [1, 2, 3], capacity: 0, nullOut: true)
        #expect(probe.status == HKDFGuardStatus.outputBufferTooSmall.rawValue)
        #expect(Int(probe.outLen) == aeadValueLength(3) + 1)
        let value = Array(String(repeating: "A", count: aeadValueLength(5)).utf8)
        let decryptProbe = Self.decrypt("com.hkdfguard.tests.session.probe", Self.missingPath, Self.aes, value, capacity: 0, nullOut: true)
        #expect(decryptProbe.status == HKDFGuardStatus.outputBufferTooSmall.rawValue)
        #expect(decryptProbe.outLen == 5)
        #expect(SessionTestSeams.keyFileReads == reads, "a probe read a key file")
    }

    @available(macOS 26.0, *)
    @Test func capacitiesAreExactAndFailuresZeroTheBuffer() throws {
        let (service, path, _) = try keyFile("buffers")
        let plaintext = Array("exactly enough".utf8)
        let exact = aeadValueLength(plaintext.count) + 1
        #expect(Self.encrypt(service, path, Self.aes, plaintext, capacity: exact).status == 0)
        let short = Self.encrypt(service, path, Self.aes, plaintext, capacity: exact - 1)
        #expect(short.status == HKDFGuardStatus.outputBufferTooSmall.rawValue)
        #expect(Int(short.outLen) == exact)
        #expect(short.buffer.allSatisfy { $0 == 0xA5 }, "BUFFER_TOO_SMALL writes nothing and zeroes nothing (spec 4.3)")

        let value = Self.encrypt(service, path, Self.chacha, plaintext).bytes
        #expect(Self.decrypt(service, path, Self.chacha, value, capacity: plaintext.count).bytes == plaintext)
        let tight = Self.decrypt(service, path, Self.chacha, value, capacity: plaintext.count - 1)
        #expect(tight.status == HKDFGuardStatus.outputBufferTooSmall.rawValue)
        #expect(tight.outLen == Int32(plaintext.count))
        #expect(tight.buffer.allSatisfy { $0 == 0xA5 })
        let unsupported = Self.decrypt(service, path, 9, value, capacity: plaintext.count)
        #expect(unsupported.status == HKDFGuardStatus.algorithmUnsupported.rawValue)
        #expect(unsupported.buffer.allSatisfy { $0 == 0 }, "every other failure zeroes out")

        let negative = Self.encrypt(service, path, Self.aes, plaintext, capacity: -1)
        #expect(negative.status == HKDFGuardStatus.invalidInputLength.rawValue)
        #expect(Self.decrypt(service, path, Self.aes, value, capacity: -1).status == HKDFGuardStatus.invalidInputLength.rawValue)
        #expect(Self.encrypt(nil, path, Self.aes, plaintext).status == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
        #expect(Self.decrypt(nil, path, Self.aes, value).status == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
        #expect(Self.encrypt(service, nil, Self.aes, plaintext).status == HKDFGuardStatus.invalidInputLength.rawValue)
        #expect(Self.decrypt(service, nil, Self.aes, value).status == HKDFGuardStatus.invalidInputLength.rawValue)

        // NULL pointers with non-zero lengths.
        var outLen: Int32 = 256
        var out = [CChar](repeating: 0x41, count: 256)
        let nullPlaintext = service.withCString { s in
            path.withCString { p in
                hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: Self.aes, aadPtr: nil, aadLen: 0,
                                  plaintextPtr: nil, plaintextLen: 4, outPtr: &out, outLen: &outLen)
            }
        }
        #expect(nullPlaintext == HKDFGuardStatus.invalidInputLength.rawValue)
        #expect(out.allSatisfy { $0 == 0 })
        outLen = 256
        let nullAad = service.withCString { s in
            path.withCString { p in
                plaintext.withUnsafeBufferPointer { pt in
                    hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: Self.aes, aadPtr: nil, aadLen: 3,
                                      plaintextPtr: pt.baseAddress, plaintextLen: Int32(plaintext.count), outPtr: &out, outLen: &outLen)
                }
            }
        }
        #expect(nullAad == HKDFGuardStatus.invalidInputLength.rawValue)
        var plainOut = [UInt8](repeating: 0, count: 8)
        outLen = 8
        let nullValue = service.withCString { s in
            path.withCString { p in
                hkdfguard_decrypt(servicePtr: s, keyFilePathPtr: p, algorithm: Self.aes, aadPtr: nil, aadLen: 0,
                                  valuePtr: nil, valueLen: 40, outPtr: &plainOut, outLen: &outLen)
            }
        }
        #expect(nullValue == HKDFGuardStatus.invalidInputLength.rawValue)
        // A NULL out_len.
        let nullOutLen = service.withCString { s in
            path.withCString { p in
                hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: Self.aes, aadPtr: nil, aadLen: 0,
                                  plaintextPtr: nil, plaintextLen: 0, outPtr: &out, outLen: nil)
            }
        }
        #expect(nullOutLen == HKDFGuardStatus.invalidInputLength.rawValue)
    }

    @available(macOS 26.0, *)
    @Test func aNullAadWorksWithBothAlgorithms() throws {
        // CryptoKit's ChaChaPoly traps on an empty AAD buffer with a nil base
        // address; the library must hand it one that has a base.
        let (service, path, _) = try keyFile("nullaad")
        for algorithm in [Self.aes, Self.chacha] {
            for plaintext in [[], Array("x".utf8)] as [[UInt8]] {
                var out = [CChar](repeating: 0, count: aeadValueLength(plaintext.count) + 1)
                var outLen = Int32(out.count)
                let sealed = service.withCString { s in
                    path.withCString { p in
                        plaintext.withUnsafeBufferPointer { pt in
                            hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm, aadPtr: nil, aadLen: 0,
                                              plaintextPtr: plaintext.isEmpty ? nil : pt.baseAddress, plaintextLen: Int32(plaintext.count),
                                              outPtr: &out, outLen: &outLen)
                        }
                    }
                }
                #expect(sealed == 0, "alg \(algorithm) n \(plaintext.count)")
                var plain = [UInt8](repeating: 0, count: 8)
                var plainLen: Int32 = 8
                let opened = service.withCString { s in
                    path.withCString { p in
                        hkdfguard_decrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm, aadPtr: nil, aadLen: 0,
                                          valuePtr: out, valueLen: outLen, outPtr: &plain, outLen: &plainLen)
                    }
                }
                #expect(opened == 0, "alg \(algorithm) n \(plaintext.count)")
                #expect(Array(plain.prefix(Int(plainLen))) == plaintext)
            }
        }
    }

    @available(macOS 26.0, *)
    @Test func overlappingBuffersAreRefusedAndNothingIsWritten() throws {
        let (service, path, _) = try keyFile("overlap")
        let capacity = aeadValueLength(64) + 1
        var shared = [UInt8](repeating: 0x5A, count: capacity + 64)
        func encryptIn(plaintextAt: Int, outAt: Int, aadAt: Int? = nil) -> Int32 {
            var outLen = Int32(capacity)
            return service.withCString { s in
                path.withCString { p in
                    shared.withUnsafeMutableBufferPointer { buffer in
                        let base = buffer.baseAddress!
                        return hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: Self.aes,
                                                 aadPtr: aadAt.map { UnsafePointer(base + $0) }, aadLen: aadAt == nil ? 0 : 8,
                                                 plaintextPtr: base + plaintextAt, plaintextLen: 64,
                                                 outPtr: UnsafeMutableRawPointer(base + outAt).assumingMemoryBound(to: CChar.self), outLen: &outLen)
                    }
                }
            }
        }
        let before = shared
        #expect(encryptIn(plaintextAt: 0, outAt: 10) == HKDFGuardStatus.invalidInputLength.rawValue, "out inside plaintext")
        #expect(encryptIn(plaintextAt: 10, outAt: 0) == HKDFGuardStatus.invalidInputLength.rawValue, "plaintext inside out")
        #expect(encryptIn(plaintextAt: capacity, outAt: 0, aadAt: capacity - 4) == HKDFGuardStatus.invalidInputLength.rawValue, "aad overlapping out")
        #expect(shared == before, "an overlap wrote to the buffers")

        var value = Self.encrypt(service, path, Self.aes, (0..<64).map { UInt8($0) }).bytes
        let original = value
        var outLen = Int32(value.count)
        let sameBuffer = service.withCString { s in
            path.withCString { p in
                value.withUnsafeMutableBufferPointer { v in
                    hkdfguard_decrypt(servicePtr: s, keyFilePathPtr: p, algorithm: Self.aes, aadPtr: nil, aadLen: 0,
                                      valuePtr: UnsafeRawPointer(v.baseAddress!).assumingMemoryBound(to: CChar.self), valueLen: Int32(v.count),
                                      outPtr: v.baseAddress, outLen: &outLen)
                }
            }
        }
        #expect(sameBuffer == HKDFGuardStatus.invalidInputLength.rawValue, "out == value")
        #expect(value == original)
    }

    // MARK: Algorithms and malformed values: refused before any key file is read

    @Test func unknownAlgorithmsAreRefusedBeforeAnyKeyFileIsRead() {
        let reads = SessionTestSeams.keyFileReads
        let value = Array(String(repeating: "A", count: aeadValueLength(4)).utf8)
        for algorithm: Int32 in [0, 3, 127, 128, 129, -1] {
            let sealed = Self.encrypt("com.hkdfguard.tests.session.alg", Self.missingPath, algorithm, [1, 2, 3, 4])
            #expect(sealed.status == HKDFGuardStatus.algorithmUnsupported.rawValue, "encrypt \(algorithm)")
            #expect(sealed.buffer.allSatisfy { $0 == 0 })
            let opened = Self.decrypt("com.hkdfguard.tests.session.alg", Self.missingPath, algorithm, value, capacity: 64)
            #expect(opened.status == HKDFGuardStatus.algorithmUnsupported.rawValue, "decrypt \(algorithm)")
        }
        #expect(SessionTestSeams.keyFileReads == reads)
    }

    @Test func malformedValuesAreRefusedBeforeAnyKeyFileIsRead() throws {
        let vectors = try AeadVectors.load()
        let reads = SessionTestSeams.keyFileReads
        var values = vectors.invalid.filter { $0.expect == "CIPHERTEXT_MALFORMED" }.map { Array($0.value.utf8) }
        var withNul = Array(vectors.valid[1].value.utf8)
        withNul[8] = 0
        values.append(withNul)
        for value in values {
            let result = Self.decrypt("com.hkdfguard.tests.session.malformed", Self.missingPath, Self.aes, value, capacity: 256)
            #expect(result.status == HKDFGuardStatus.ciphertextMalformed.rawValue, "\(String(decoding: value, as: UTF8.self).debugDescription): \(result.status)")
            #expect(result.buffer.allSatisfy { $0 == 0 })
        }
        #expect(SessionTestSeams.keyFileReads == reads)
    }

    // MARK: Session identity and caching

    @available(macOS 26.0, *)
    @Test func aSecondCallReadsNeitherTheFileNorTheKek() throws {
        let (service, path, _) = try keyFile("cache")
        let (reads, reveals) = (SessionTestSeams.keyFileReads, SessionTestSeams.reveals)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        #expect(SessionTestSeams.keyFileReads == reads + 1)
        #expect(SessionTestSeams.reveals == reveals + 1)
        #expect(Self.encrypt(service, path, Self.chacha, [2]).status == 0)
        #expect(Self.decrypt(service, path, Self.aes, Self.encrypt(service, path, Self.aes, [3]).bytes).bytes == [3])
        #expect(SessionTestSeams.keyFileReads == reads + 1, "a cached session read its file again")
        #expect(SessionTestSeams.reveals == reveals + 1, "a cached session reached the KEK again")

        // Another spelling of the same file is another session; so is the
        // service in other letter case? No: the service is normalized.
        let other = folder.path + "/./" + (path as NSString).lastPathComponent
        #expect(Self.encrypt(service, other, Self.aes, [4]).status == 0)
        #expect(sessionCache().countForTests == 2)
        #expect(Self.encrypt(service.uppercased(), path, Self.aes, [5]).status == 0)
        #expect(sessionCache().countForTests == 2, "the service name is normalized")
        let opened = Self.events(1008, service)
        #expect(opened.count == 2)
        let first = try #require(opened.first)
        #expect(first.hasPrefix("[info] event=1008 op=hkdfguard_encrypt result=OK service=\"\(service)\" "), "\(first)")
        #expect(first.contains(" key_file=\"\(path)\" "), "\(first)")
        #expect(first.contains(" refresh_seconds=60 max_refresh_failures=3 idle_seconds=900 memory_protection=0x15"), "\(first)")
        #expect(first.contains(" kek_fingerprint=") && first.contains(" payload_sha256="), "\(first)")
    }

    @available(macOS 26.0, *)
    @Test func sixteenThreadsOpenOneSessionOnce() throws {
        let (service, path, _) = try keyFile("single")
        let reveals = SessionTestSeams.reveals
        let statuses = OSAllocatedUnfairLock(initialState: [Int32]())
        DispatchQueue.concurrentPerform(iterations: 16) { i in
            let status = Self.encrypt(service, path, i % 2 == 0 ? Self.aes : Self.chacha, [UInt8(i)]).status
            statuses.withLock { $0.append(status) }
        }
        #expect(statuses.withLock { $0 } == [Int32](repeating: 0, count: 16))
        #expect(SessionTestSeams.reveals == reveals + 1, "more than one open")
        #expect(Self.events(1008, service).count == 1)

        // A failing open: every thread gets its error, and nothing is cached.
        let broken = try write([UInt8](repeating: 0x7E, count: 133), "broken.key")
        statuses.withLock { $0.removeAll() }
        DispatchQueue.concurrentPerform(iterations: 16) { _ in
            let status = Self.encrypt(service, broken, Self.aes, [1]).status
            statuses.withLock { $0.append(status) }
        }
        let failed = statuses.withLock { $0 }
        #expect(failed.count == 16 && Set(failed).count == 1 && failed[0] != 0, "\(failed)")
        #expect(sessionCache().countForTests == 1, "a failed open was cached")
    }

    @available(macOS 26.0, *)
    @Test func keyFileErrorsAreOpenFilesCodes() throws {
        let (service, _, _) = try keyFile("files")
        let payload = try Self.wrap((0..<32).map { _ in UInt8.random(in: .min ... .max) }, service: service)
        let groupWritable = try write(payload, "group-writable.key", mode: 0o620)
        let plaintextKey = try write((0..<32).map { _ in UInt8.random(in: .min ... .max) }, "plaintext.key")
        let target = try write(payload, "target.key")
        let link = folder.appendingPathComponent("link.key").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: target)
        let tooShort = try write(Array(payload.prefix(100)), "short.key")
        for path in [Self.missingPath, groupWritable, plaintextKey, link, tooShort] {
            var out = [UInt8](repeating: 0, count: 256)
            var outLen: Int32 = 256
            let expected = path.withCString { hkdfguard_open_file(pathPtr: $0, outPtr: &out, outLen: &outLen) }
            #expect(expected != 0, "\(path)")
            #expect(Self.encrypt(service, path, Self.aes, [1]).status == expected, "\(path)")
            #expect(Self.decrypt(service, path, Self.aes, Array(String(repeating: "A", count: 40).utf8), capacity: 16).status == expected, "\(path)")
        }
        #expect(sessionCache().countForTests == 0)
        #expect(!Self.records("event=2006 ").filter { $0.contains("plaintext.key") && $0.contains("op=hkdfguard_encrypt") }.isEmpty, "no 2006 for the plaintext key")
        #expect(!Self.records("event=2003 ").filter { $0.contains("group-writable.key") }.isEmpty, "no 2003 for the group-writable file")

        // Outside every key file root: -40 at open, audited as 2003, as
        // hkdfguard_open_file's is.
        KeyFileRootsTestSeam.$only.withValue([folder.appendingPathComponent("nowhere").path]) {
            #expect(Self.encrypt(service, target, Self.aes, [1]).status == -40)
            #expect(Self.decrypt(service, target, Self.aes, Array(String(repeating: "A", count: 40).utf8), capacity: 16).status == -40)
        }
        #expect(sessionCache().countForTests == 0)
        #expect(!Self.records("event=2003 ").filter { $0.contains("target.key") && $0.contains("op=hkdfguard_encrypt result=FILE_OUTSIDE_ROOTS(-40)") }.isEmpty, "no 2003 for the file outside the roots")
    }

    // MARK: Limits and idle eviction

    @available(macOS 26.0, *)
    @Test func theSessionLimitHoldsUntilAnIdleSessionEnds() throws {
        SessionTestSeams.policy = Self.policy { $0.maxSessions = 2; $0.idleSeconds = 10 }
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let a = try keyFile("limit.a"), b = try keyFile("limit.b"), c = try keyFile("limit.c")
        #expect(Self.encrypt(a.service, a.path, Self.aes, [1]).status == 0)
        #expect(Self.encrypt(b.service, b.path, Self.aes, [1]).status == 0)
        #expect(Self.encrypt(c.service, c.path, Self.aes, [1]).status == HKDFGuardStatus.sessionLimitReached.rawValue)
        SessionTestSeams.advance(seconds: 11)
        #expect(Self.encrypt(c.service, c.path, Self.aes, [1]).status == 0, "idle sessions hold no place")
    }

    @available(macOS 26.0, *)
    @Test func anIdleSessionIsWipedAndReopened() throws {
        SessionTestSeams.policy = Self.policy { $0.idleSeconds = 10 }
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("idle")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let first = try #require(sessionCache().peekForTests(service: service, path: path))
        // Used every I - 1 seconds: never evicted.
        for _ in 0..<5 {
            SessionTestSeams.advance(seconds: 9)
            #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        }
        #expect(sessionCache().peekForTests(service: service, path: path) === first)
        #expect(Self.events(1008, service).count == 1)
        // Unused for I: wiped, and the next call opens a new one.
        SessionTestSeams.advance(seconds: 11)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let second = try #require(sessionCache().peekForTests(service: service, path: path))
        #expect(second !== first)
        #expect(first.status == .ended)
        #expect(Self.slotIsZero(first, region: 0) && Self.slotIsZero(first, region: 1), "the idle session's keys were not wiped")
        #expect(Self.events(1008, service).count == 2)
        // The refresher ends idle sessions too.
        SessionTestSeams.advance(seconds: 11)
        sessionRefreshTick()
        #expect(sessionCache().countForTests == 0)
        #expect(second.status == .ended)
    }

    @available(macOS 26.0, *)
    @Test func aSuspendedSessionIsEvictedAfterTheIdleTimeoutToo() throws {
        SessionTestSeams.policy = Self.policy { $0.idleSeconds = 600; $0.refreshSeconds = 60; $0.maxRefreshFailures = 1 }
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("idle.suspended")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        SessionTestSeams.failWith = HKDFGuardStatus.kekNotFound.rawValue
        Self.refreshRound(60)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.sessionSuspended.rawValue)
        SessionTestSeams.failWith = 0
        SessionTestSeams.advance(seconds: 601)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0, "an idle suspended session is evicted and reopened")
    }

    // MARK: Key file changes

    @available(macOS 26.0, *)
    @Test func aReplacedKeyFileEndsTheSessionAtTheNextRefresh() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("change")
        let oldValue = Self.encrypt(service, path, Self.aes, Array("old".utf8)).bytes
        let first = try #require(sessionCache().peekForTests(service: service, path: path))

        // Another DEK.
        try replace(path, with: try Self.wrap((0..<32).map { _ in UInt8.random(in: .min ... .max) }, service: service))
        Self.refreshRound(60)
        #expect(first.status == .ended)
        #expect(sessionCache().countForTests == 0)
        #expect(Self.decrypt(service, path, Self.aes, oldValue).status == HKDFGuardStatus.ciphertextAuthFailed.rawValue)
        let second = try #require(sessionCache().peekForTests(service: service, path: path))

        // The same bytes in a new file (a new inode): ended too.
        try replace(path, with: Array(try Data(contentsOf: URL(fileURLWithPath: path))))
        Self.refreshRound(60)
        #expect(second.status == .ended)

        // Removed: a refresh failure, not an end.
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let third = try #require(sessionCache().peekForTests(service: service, path: path))
        #expect(unlink(path) == 0)
        Self.refreshRound(60)
        #expect(third.status == .active)
        #expect(third.failureState.failures == 1)
        #expect(third.failureState.lastResult == HKDFGuardStatus.fileNotFound.rawValue)
    }

    // MARK: Budgets

    @available(macOS 26.0, *)
    @Test func theEncryptionBudgetWarnsRefusesAndIsSharedByTheKey() throws {
        SessionTestSeams.budgetLimits = (warnAt: 4, limit: 8)
        SessionTestSeams.budgetKeepThreshold = 8 // a count at the limit is at the keep threshold (spec §8)
        SessionTestSeams.policy = Self.policy { $0.idleSeconds = 10 }
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("budget")
        var values: [[UInt8]] = []
        for i in 1...8 {
            let sealed = Self.encrypt(service, path, Self.aes, [UInt8(i)])
            #expect(sealed.status == 0, "encryption \(i)")
            values.append(sealed.bytes)
            #expect(Self.events(1011, service).count == (i >= 4 ? 1 : 0), "after encryption \(i)")
        }
        let warning = try #require(Self.events(1011, service).first)
        #expect(warning.hasPrefix("[warning] event=1011 op=hkdfguard_encrypt result=OK service=\"\(service)\" "), "\(warning)")
        #expect(warning.contains(" algorithm=aesgcm256 count=4 limit=8 "), "\(warning)")
        #expect(Self.encrypt(service, path, Self.aes, [9]).status == HKDFGuardStatus.encryptionLimitReached.rawValue)
        #expect(Self.encrypt(service, path, Self.aes, [10]).status == HKDFGuardStatus.encryptionLimitReached.rawValue)
        let limit = Self.events(2010, service)
        #expect(limit.count == 1, "2010 once")
        #expect(limit.first?.contains("result=ENCRYPTION_LIMIT_REACHED(-114)") == true, "\(limit)")
        #expect(Self.decrypt(service, path, Self.aes, values[0]).bytes == [1], "decrypt still works")
        #expect(Self.encrypt(service, path, Self.chacha, [1]).status == 0, "the other algorithm has its own count")
        let other = folder.path + "/./" + (path as NSString).lastPathComponent
        #expect(Self.encrypt(service, other, Self.aes, [1]).status == HKDFGuardStatus.encryptionLimitReached.rawValue, "another spelling shares the count")
        SessionTestSeams.advance(seconds: 11)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.encryptionLimitReached.rawValue, "a reopen doesn't reset it")
        #expect(Self.events(1008, service).count == 3)
    }

    // Spec §8: an entry is removed when its last session ends below the keep
    // threshold, and kept once it reaches it. Either way the count goes on.
    @available(macOS 26.0, *)
    @Test func aCountSurvivesAReopenBelowTheKeepThresholdAndAtIt() throws {
        SessionTestSeams.budgetLimits = (warnAt: 100, limit: 9)
        SessionTestSeams.budgetKeepThreshold = 4
        SessionTestSeams.policy = Self.policy { $0.idleSeconds = 10 }
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let budgets = sessionCache().budgets
        let (service, path, _) = try keyFile("budget.keep")
        for i in 1...3 {
            #expect(Self.encrypt(service, path, Self.aes, [UInt8(i)]).status == 0)
        }
        #expect(budgets.countForTests == 1, "taken at the first encryption")
        sessionCache().end(try #require(sessionCache().peekForTests(service: service, path: path)))
        #expect(budgets.countForTests == 0, "3 < 4: removed")
        for i in 4...7 {
            #expect(Self.encrypt(service, path, Self.aes, [UInt8(i)]).status == 0, "encryption \(i)")
        }
        SessionTestSeams.advance(seconds: 11) // idle: the next call ends the session and opens another
        for i in 8...9 {
            #expect(Self.encrypt(service, path, Self.aes, [UInt8(i)]).status == 0, "encryption \(i)")
            #expect(budgets.countForTests == 1, "it counted 4 itself: kept")
        }
        #expect(Self.encrypt(service, path, Self.aes, [10]).status == HKDFGuardStatus.encryptionLimitReached.rawValue)
    }

    // Spec §8: a session opened and released for every value reaches the
    // warning and the limit at the same encryption as one session would, and
    // reports each once.
    @available(macOS 26.0, *)
    @Test func aSessionPerEncryptionStillReachesTheWarningAndTheLimit() throws {
        SessionTestSeams.budgetLimits = (warnAt: 4, limit: 8)
        let (service, kek) = try Self.plantedService("budget.released")
        let payload = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow())
        for i in 1...12 {
            let status = Self.encryptWrapped(service, payload, Self.aes, [1]).status
            #expect(status == (i <= 8 ? 0 : HKDFGuardStatus.encryptionLimitReached.rawValue), "encryption \(i)")
            #expect(Self.release(service, payload) == 0)
            #expect(sessionCache().budgets.countForTests == 0)
            #expect(Self.events(1011, service).count == (i >= 4 ? 1 : 0), "after encryption \(i)")
            #expect(Self.events(2010, service).count == (i >= 9 ? 1 : 0), "after encryption \(i)")
        }
    }

    // Spec §8: whether an entry is kept depends on what it counted itself,
    // and keys share a carried count only with others of their slot.
    @Test func carriedCountsAreSharedBySlotAndDoNotKeepAnEntry() {
        SessionTestSeams.budgetLimits = (warnAt: 5, limit: 1_000)
        SessionTestSeams.budgetKeepThreshold = 4
        let budgets = EncryptionBudgets()
        func index(_ first: UInt8, _ second: UInt8, _ last: UInt8) -> [UInt8] {
            [first, second] + [UInt8](repeating: 0, count: 29) + [last]
        }
        #expect(EncryptionBudgets.slot(of: index(0xFF, 0xFF, 0)) == EncryptionBudgets.carrySlots - 1)
        #expect(EncryptionBudgets.slot(of: index(0x12, 0x3F, 0)) == 0x123)
        func use(_ index: [UInt8], times: Int) -> [EncryptionBudget.Consumed] {
            let budget = budgets.acquire(index)
            defer { budgets.release(index) }
            return (0..<times).map { _ in budget.consume() }
        }
        let (a, sameSlot, otherSlot) = (index(0x12, 0x30, 1), index(0x12, 0x3F, 2), index(0x12, 0x40, 3))
        #expect(use(a, times: 3) == [.ok, .ok, .ok])
        #expect(use(sameSlot, times: 3) == [.ok, .warning(count: 5, limit: 1_000), .ok], "it starts from the 3 carried")
        #expect(use(a, times: 1) == [.ok], "the slot has warned")
        #expect(budgets.countForTests == 0, "7 in the slot, but no entry counted 4 itself")
        #expect(use(otherSlot, times: 4) == [.ok, .ok, .ok, .ok], "another slot's count is its own")
        #expect(budgets.countForTests == 1, "4 of its own: kept")
        #expect(use(otherSlot, times: 1) == [.warning(count: 5, limit: 1_000)], "the kept entry carries on")
        // At the limit, an entry that refuses everything leaves its report behind.
        SessionTestSeams.budgetLimits = (warnAt: 5, limit: 7)
        #expect(use(a, times: 2) == [.refused(first: true, limit: 7), .refused(first: false, limit: 7)])
        #expect(use(sameSlot, times: 1) == [.refused(first: false, limit: 7)])
        // Two holders: the first to leave removes nothing.
        let shared = index(0x55, 0, 4)
        let held = budgets.acquire(shared)
        #expect(use(shared, times: 1) == [.ok])
        #expect(budgets.countForTests == 2)
        #expect(held.counted.own == 1)
        budgets.release(shared)
        #expect(budgets.countForTests == 1)
    }

    // Spec §8, §11.2: sessions that end leave the registry as they found it,
    // and an entry another live session holds stays.
    @available(macOS 26.0, *)
    @Test func endedSessionsLeaveNoBudgetEntriesAndASharedOneStays() throws {
        SessionTestSeams.budgetLimits = (warnAt: 1_000, limit: 2_000) // past what 1,000 keys could carry in one slot
        let budgets = sessionCache().budgets
        let (service, kek) = try Self.plantedService("budget.registry")
        let now = wallClockNow()
        // Encrypting once with each of many wrapped keys, then releasing.
        for _ in 0..<1_000 {
            let payload = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: now)
            let value = Self.encryptWrapped(service, payload, Self.aes, [1])
            #expect(value.status == 0)
            #expect(Self.decryptWrapped(service, payload, Self.aes, value.bytes).bytes == [1])
            #expect(Self.release(service, payload) == 0)
        }
        #expect(budgets.countForTests == 0, "encrypted once with each, then released")
        #expect(sessionCache().wrappedCountForTests == 0)

        // Two payloads of one DEK: two sessions, one count.
        SessionTestSeams.budgetLimits = (warnAt: 100, limit: 6)
        let dek = Self.randomDek()
        let first = try Self.sealed(dek, kek, service: service, createdAt: now)
        let second = try Self.sealed(dek, kek, service: service, createdAt: now + 1)
        let value = Self.encryptWrapped(service, first, Self.aes, [2])
        #expect(value.status == 0)
        #expect(Self.release(service, first) == 0)
        #expect(budgets.countForTests == 0)
        // Decrypting only creates no entry.
        for _ in 0..<1_000 {
            let payload = try Self.sealed(dek, kek, service: service, createdAt: now)
            #expect(Self.decryptWrapped(service, payload, Self.aes, value.bytes).bytes == [2])
            #expect(Self.release(service, payload) == 0)
        }
        #expect(Self.decryptWrapped(service, second, Self.aes, value.bytes).bytes == [2])
        #expect(budgets.countForTests == 0, "a session that only decrypts creates none")
        for _ in 0..<2 {
            #expect(Self.encryptWrapped(service, first, Self.aes, [3]).status == 0)
            #expect(Self.encryptWrapped(service, second, Self.aes, [3]).status == 0)
        }
        #expect(budgets.countForTests == 1)
        #expect(Self.release(service, first) == 0)
        #expect(budgets.countForTests == 1, "the other session still holds it")
        #expect(Self.encryptWrapped(service, second, Self.aes, [4]).status == 0, "the count carries on: 6 of 6")
        #expect(Self.encryptWrapped(service, second, Self.aes, [5]).status == HKDFGuardStatus.encryptionLimitReached.rawValue)
        #expect(Self.release(service, second) == 0)
        #expect(budgets.countForTests == 0, "its last session ended below the keep threshold")
    }

    // MARK: Refresh, suspension and expiry

    @available(macOS 26.0, *)
    @Test func refreshFailuresSuspendAndOneSuccessResumes() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("suspend")
        let value = Self.encrypt(service, path, Self.aes, [7]).bytes
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        let active = Self.slotBytes(session, region: session.active)
        SessionTestSeams.failWith = HKDFGuardStatus.keychainAccessDenied.rawValue
        for round in 1...2 {
            Self.refreshRound(60)
            #expect(session.status == .active, "round \(round)")
            #expect(session.failureState.failures == UInt32(round))
            #expect(Self.slotBytes(session, region: session.active) == active, "a failure changed the active keys")
            #expect(Self.slotIsZero(session, region: 1 - session.active), "staging not wiped")
        }
        Self.refreshRound(60)
        #expect(session.status == .suspended)
        #expect(Self.slotIsZero(session, region: 0) && Self.slotIsZero(session, region: 1), "suspension didn't wipe the keys")
        let suspended = try #require(Self.events(2009, service).last)
        #expect(suspended.hasPrefix("[error] event=2009 op=session_refresh result=SESSION_SUSPENDED(-112) service=\"\(service)\" "), "\(suspended)")
        #expect(suspended.contains(" reason=refresh_failures failures=3 last_result=KEK_ACCESS_DENIED"), "\(suspended)")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.sessionSuspended.rawValue)
        #expect(Self.decrypt(service, path, Self.aes, value).status == HKDFGuardStatus.sessionSuspended.rawValue)

        SessionTestSeams.failWith = 0
        Self.refreshRound(60)
        #expect(session.status == .active)
        #expect(Self.decrypt(service, path, Self.aes, value).bytes == [7])
        let resumed = try #require(Self.events(1009, service).last)
        #expect(resumed.hasPrefix("[info] event=1009 op=session_refresh result=OK service=\"\(service)\" "), "\(resumed)")
        #expect(resumed.contains(" failures=3"), "\(resumed)")
    }

    @available(macOS 26.0, *)
    @Test func aHungAttemptFailsAtEachDueTickAndItsLateResultIsWiped() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("hang")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        let active = Self.slotBytes(session, region: session.active)
        let reads = SessionTestSeams.keyFileReads
        SessionTestSeams.setHang(true)
        Self.refreshRound(60) // starts the attempt, which hangs
        Self.refreshRound(60) // due again: a failure, no second attempt
        Self.refreshRound(60)
        #expect(session.failureState.failures == 2)
        #expect(session.failureState.lastResult == sessionResultTimeout)
        #expect(SessionTestSeams.keyFileReads == reads, "a second attempt started")
        SessionTestSeams.setHang(false)
        #expect(SessionTestSeams.settle())
        #expect(SessionTestSeams.keyFileReads == reads + 1)
        #expect(Self.slotIsZero(session, region: 1 - session.active), "the late result was not wiped")
        #expect(Self.slotBytes(session, region: session.active) == active)
        #expect(session.failureState.failures == 2, "the late result counted as a success")
    }

    @available(macOS 26.0, *)
    @Test func hardExpiryWithTheRefresherStoppedSuspends() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("expiry")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        SessionTestSeams.advance(seconds: 60 * 4) // exactly R x (F + 1): not yet
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        SessionTestSeams.advance(seconds: 1)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.sessionSuspended.rawValue)
        let expired = try #require(Self.events(2009, service).last)
        #expect(expired.contains("op=hkdfguard_encrypt") && expired.contains(" reason=expired "), "\(expired)")
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        #expect(Self.slotIsZero(session, region: 0) && Self.slotIsZero(session, region: 1))
    }

    @available(macOS 26.0, *)
    @Test func aPolicyChangeTakesEffectAtTheNextAttempt() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("policy")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        SessionTestSeams.policy = Self.policy { $0.refreshSeconds = 10; $0.maxRefreshFailures = 1 }
        Self.refreshRound(60)
        #expect(session.refreshNs == 10 * nanosecondsPerSecond)
        #expect(session.maxFailures == 1)
        // The new R schedules the very next attempt: at the old one, 60 s
        // away, the session would have expired under the new R x (F + 1).
        SessionTestSeams.failWith = HKDFGuardStatus.kekNotFound.rawValue
        Self.refreshRound(9)
        #expect(session.failureState.failures == 0, "an attempt ran before its due time")
        Self.refreshRound(1)
        #expect(session.status == .suspended, "F = 1 reached at once")
        SessionTestSeams.failWith = 0
        Self.refreshRound(10)
        #expect(session.status == .active, "the next attempt came R = 10 later")

        // An invalid policy: no session opens, and attempts fail.
        SessionTestSeams.policy = .invalid("session-tests")
        let (other, otherPath, _) = try keyFile("policy.invalid")
        #expect(Self.encrypt(other, otherPath, Self.aes, [1]).status == HKDFGuardStatus.policyInvalid.rawValue)
    }

    @available(macOS 26.0, *)
    @Test func failOpenSurvivesAnyNumberOfFailures() throws {
        SessionTestSeams.policy = Self.policy { $0.maxRefreshFailures = 0; $0.allowFailOpen = true; $0.refreshSeconds = 1 }
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("failopen")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let failOpen = try #require(Self.events(1010, service).first)
        #expect(failOpen.hasPrefix("[warning] event=1010 "), "\(failOpen)")
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        SessionTestSeams.failWith = HKDFGuardStatus.kekNotFound.rawValue
        for _ in 0..<12 {
            Self.refreshRound(1)
        }
        SessionTestSeams.advance(seconds: 100_000)
        #expect(session.status == .active)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
    }

    @available(macOS 26.0, *)
    @Test func aRefreshRevealingAnotherDekIsAFailureAuditedAs2003() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("mismatch")
        let value = Self.encrypt(service, path, Self.aes, [9]).bytes
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        let active = Self.slotBytes(session, region: session.active)
        SessionTestSeams.substituteDek = true
        Self.refreshRound(60)
        #expect(session.failureState.failures == 1)
        #expect(session.failureState.lastResult == sessionResultDekMismatch)
        #expect(Self.slotBytes(session, region: session.active) == active)
        #expect(Self.slotIsZero(session, region: 1 - session.active))
        let mismatch = try #require(Self.events(2003, service).last)
        #expect(mismatch.contains("result=DEK_MISMATCH") && mismatch.contains("op=session_refresh"), "\(mismatch)")
        #expect(Self.decrypt(service, path, Self.aes, value).bytes == [9])
    }

    @available(macOS 26.0, *)
    @Test func aRevokedKekSuspendsTheSession() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("revoked")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        SessionTestSeams.plantKEK(try Self.softwareKEK(), service: service) // the KEK is replaced: unwrap fails
        for _ in 0..<3 {
            Self.refreshRound(60)
        }
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.sessionSuspended.rawValue)
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        #expect(session.failureState.lastResult == HKDFGuardStatus.fingerprintMismatch.rawValue)
    }

    // MARK: Memory protection and the reveal path

    @available(macOS 26.0, *)
    @Test func mlockWorksHereAndALockFailureIsRefusedByDefault() throws {
        // The brief: confirm mlock works in this test host before relying on
        // SessionRequireLockedMemory's default.
        let (service, path, _) = try keyFile("mlock")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let slab = try #require(sessionCache().existingSlab)
        #expect(slab.isLocked, "mlock failed in this host: SessionRequireLockedMemory's default would refuse every session")
        #expect(slab.protectionBits == 0x15)

        sessionCache().resetForTests()
        sessionCache().dropSlabForTests()
        defer {
            SessionTestSeams.lockFails = false
            sessionCache().resetForTests()
            sessionCache().dropSlabForTests()
        }
        SessionTestSeams.lockFails = true
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.memoryProtectionFailed.rawValue)
        #expect(sessionCache().countForTests == 0)
        SessionTestSeams.policy = Self.policy { $0.requireLockedMemory = false }
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let unlocked = try #require(Self.records("event=1012 ").last)
        #expect(unlocked.hasPrefix("[warning] event=1012 "), "\(unlocked)")
        #expect(unlocked.contains("ENOMEM"), "\(unlocked)")
        #expect(Self.events(1008, service).last?.contains("memory_protection=0x14") == true)
    }

    @available(macOS 26.0, *)
    @Test func everyRevealBufferIsInsideTheSlab() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        SessionTestSeams.setProbe(true)
        let (service, path, _) = try keyFile("probe")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        Self.refreshRound(60)
        #expect(session.failureState.failures == 0)
        #expect(Self.slotIsZero(session, region: 1 - session.active), "staging not zero after a successful reveal")
        let records = SessionTestSeams.probeRecords
        let slab = try #require(sessionCache().existingSlab)
        let staging = records.filter { $0.kind == .staging }
        #expect(staging.count == 4, "the DEK and K_chacha, for the open and the refresh: \(records)")
        #expect(records.filter { $0.kind == .cryptoKitPlaintext }.count == 2, "\(records)")
        for record in staging {
            #expect(slab.contains(UnsafeRawPointer(bitPattern: record.address)!, count: record.count), "a reveal buffer outside the slab")
        }
        // The only other buffers are the documented uncontrolled copy.
        #expect(records.allSatisfy { $0.kind == .staging || $0.kind == .cryptoKitPlaintext })
    }

    @available(macOS 26.0, *)
    @Test func theRevealPathFailsAsUnwrapDoes() throws {
        // A payload for another service, and a tampered one: the session's
        // reveal reports what hkdfguard_open_file + hkdfguard_unwrap_dek do.
        let (service, _, dek) = try keyFile("parity")
        let other = try keyFile("parity.other")
        var tampered = try Self.wrap(dek, service: service)
        tampered[100] ^= 0x01
        let wrongKek = try write(try Self.wrap(dek, service: other.service), "wrong-kek.key")
        let tamperedPath = try write(tampered, "tampered.key")
        for path in [wrongKek, tamperedPath] {
            var payload = [UInt8](repeating: 0, count: 256)
            var payloadLen: Int32 = 256
            #expect(path.withCString { hkdfguard_open_file(pathPtr: $0, outPtr: &payload, outLen: &payloadLen) } == 0)
            var out = [UInt8](repeating: 0, count: 32)
            var outLen: Int32 = 32
            let unwrap = service.withCString { s in
                hkdfguard_unwrap_dek(servicePtr: s, wrappedPtr: payload, wrappedLen: payloadLen, outPtr: &out, outLen: &outLen)
            }
            #expect(unwrap != 0)
            #expect(Self.encrypt(service, path, Self.aes, [1]).status == unwrap, "\(path)")
        }
        #expect(sessionCache().countForTests == 0)
    }

    // MARK: Fork

    @available(macOS 26.0, *)
    @Test func aForkedChildOpensItsOwnSession() throws {
        let (service, path, _) = try keyFile("fork")
        let value = Self.encrypt(service, path, Self.aes, Array("from the parent".utf8)).bytes
        let parentPid = getpid()
        typealias Fork = @convention(c) () -> pid_t
        // fork() is unavailable to Swift; called as C would.
        let symbol = try #require(dlsym(UnsafeMutableRawPointer(bitPattern: -2), "fork"))
        let pid = unsafeBitCast(symbol, to: Fork.self)()
        if pid == 0 {
            // The child: nothing but this, then _exit. Its cache is new: the
            // parent's session (and slab, not even mapped here) are gone.
            var code: Int32 = 0
            if sessionCache().countForTests != 0 { code |= 1 }
            let opened = Self.decrypt(service, path, Self.aes, value)
            if opened.status != 0 || opened.bytes != Array("from the parent".utf8) { code |= 2 }
            let records = auditCapture.withLock { $0 ?? [] }
            let childOpen = records.filter { $0.contains("event=1008 ") && $0.contains("service=\"\(service)\"") && $0.contains(" pid=\(getpid()) ") }
            if childOpen.count != 1 { code |= 4 }
            if sessionCache().countForTests != 1 { code |= 8 }
            _exit(code)
        }
        try #require(pid > 0, "fork failed: \(errno)")
        var status: Int32 = 0
        let deadline = Date().addingTimeInterval(60)
        while waitpid(pid, &status, WNOHANG) == 0 {
            if Date() > deadline {
                kill(pid, SIGKILL)
                waitpid(pid, &status, 0)
                Issue.record("the forked child hung (a lock held at fork?)")
                return
            }
            usleep(10_000)
        }
        #expect(status & 0x7F == 0, "the child died of signal \(status & 0x7F)")
        #expect((status >> 8) & 0xFF == 0, "child checks failed: \((status >> 8) & 0xFF)")
        #expect(getpid() == parentPid)
        // The parent's session is untouched.
        #expect(Self.decrypt(service, path, Self.aes, value).status == 0)
        #expect(sessionCache().countForTests == 1)
    }

    // MARK: Starting the refresher

    // A process that keeps using the session it has never opens another, so
    // reusing one must also retry a scheduler that could not start.
    @available(macOS 26.0, *)
    @Test func reusingASessionStartsARefresherThatCouldNotStartWhenItOpened() throws {
        let (service, path, _) = try keyFile("refresher.retry")
        let refresher = sessionCache().refresher
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        SessionTestSeams.refresherStartFails = true
        SessionTestSeams.manual = false
        defer {
            SessionTestSeams.refresherStartFails = false
            SessionTestSeams.manual = true
            refresher.kick(sessionCache()) // wakes it to stop
            for _ in 0..<200 where refresher.isStarted { usleep(10_000) }
            _ = SessionTestSeams.settle()
        }
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0, "a session works without it")
        #expect(!refresher.isStarted)
        SessionTestSeams.refresherStartFails = false
        #expect(Self.encrypt(service, path, Self.aes, [2]).status == 0)
        #expect(!refresher.isStarted, "tried at most once a second")
        SessionTestSeams.advance(seconds: 1)
        #expect(Self.encrypt(service, path, Self.aes, [3]).status == 0)
        #expect(refresher.isStarted)
        #expect(Self.events(1008, service).count == 1, "one session throughout")
    }

    // MARK: Concurrency

    @available(macOS 26.0, *)
    @Test func concurrentCallsWithRefreshesAndEndsAllSucceed() throws {
        // Section 11.2 asks for at least 10 s under a sanitizer; set
        // HKDFGUARD_STRESS_SECONDS for that (the TSan run does). 3 s by default.
        let seconds = Double(ProcessInfo.processInfo.environment["HKDFGUARD_STRESS_SECONDS"] ?? "") ?? 3
        SessionTestSeams.policy = Self.policy { $0.refreshSeconds = 1; $0.idleSeconds = 1 }
        let a = try keyFile("stress.a"), b = try keyFile("stress.b")
        SessionTestSeams.manual = false // the real refresher, at R = 1
        defer {
            SessionTestSeams.manual = true
            sessionCache().refresher.kick(sessionCache()) // wakes it to stop
            usleep(50_000)
            _ = SessionTestSeams.settle()
        }
        let failures = OSAllocatedUnfairLock(initialState: [String]())
        let deadline = Date().addingTimeInterval(seconds)
        DispatchQueue.concurrentPerform(iterations: 21) { worker in
            if worker == 20 {
                // Ends sessions under the callers, as idle eviction and key
                // file changes do.
                while Date() < deadline {
                    if let session = sessionCache().openSessions().randomElement() {
                        sessionCache().end(session)
                    }
                    usleep(20_000)
                }
                return
            }
            let file = worker < 16 ? a : b
            var i: UInt32 = 0
            while Date() < deadline {
                i &+= 1
                let algorithm = i % 2 == 0 ? Self.aes : Self.chacha
                let plaintext = withUnsafeBytes(of: i) { Array($0) } + [UInt8(worker)]
                let sealed = Self.encrypt(file.service, file.path, algorithm, aad: [UInt8(worker)], plaintext)
                guard sealed.status == 0 else {
                    failures.withLock { $0.append("encrypt \(sealed.status)") }
                    continue
                }
                let opened = Self.decrypt(file.service, file.path, algorithm, aad: [UInt8(worker)], sealed.bytes, capacity: 64)
                if opened.status != 0 || opened.bytes != plaintext {
                    failures.withLock { $0.append("decrypt \(opened.status)") }
                }
            }
        }
        let all = failures.withLock { $0 }
        #expect(all.isEmpty, "\(all.count) failures, first: \(all.prefix(5))")
    }

    // MARK: Audit: 2011's rate limit

    @available(macOS 26.0, *)
    @Test func authenticationFailuresAreAuditedOnceAMinute() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("authfail")
        var value = Self.encrypt(service, path, Self.chacha, Array("secret".utf8)).bytes
        value[20] = value[20] == UInt8(ascii: "A") ? UInt8(ascii: "B") : UInt8(ascii: "A")
        for _ in 0..<5 {
            #expect(Self.decrypt(service, path, Self.chacha, value).status == HKDFGuardStatus.ciphertextAuthFailed.rawValue)
        }
        #expect(Self.events(2011, service).count == 1, "the first failure, then nothing for a minute")
        SessionTestSeams.advance(seconds: 61)
        #expect(Self.decrypt(service, path, Self.chacha, value).status == HKDFGuardStatus.ciphertextAuthFailed.rawValue)
        let events = Self.events(2011, service)
        #expect(events.count == 2)
        #expect(events.first?.contains(" algorithm=chachapoly failures=1 ") == true, "\(events)")
        #expect(events.last?.contains(" failures=5 ") == true, "\(events)")
        #expect(events.allSatisfy { !$0.contains(String(decoding: value, as: UTF8.self)) })
    }

    // MARK: States only a direct call reaches

    @available(macOS 26.0, *)
    @Test func aRefreshAttemptUnderAnInvalidPolicyIsAFailure() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("refresh.invalid.policy")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        let active = Self.slotBytes(session, region: session.active)
        SessionTestSeams.policy = .invalid("session-tests")
        Self.refreshRound(60)
        #expect(session.failureState.failures == 1)
        #expect(session.failureState.lastResult == HKDFGuardStatus.policyInvalid.rawValue)
        #expect(session.status == .active)
        #expect(Self.slotBytes(session, region: session.active) == active, "a failure changed the active keys")
        let failed = Self.records("op=session_refresh").last { $0.contains("service=\"\(service)\"") } ?? "(no record)"
        #expect(failed.contains("result=POLICY_INVALID(-9)"), "\(failed)")
        // The policy comes back: the next attempt succeeds.
        SessionTestSeams.policy = nil
        Self.refreshRound(60)
        #expect(session.failureState.failures == 0)
    }

    @available(macOS 26.0, *)
    @Test func anAttemptFinishingPastItsDeadlineBeforeAnyTickIsATimeout() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("late")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        let active = Self.slotBytes(session, region: session.active)
        SessionTestSeams.setHang(true)
        Self.refreshRound(60) // starts the attempt, which hangs
        SessionTestSeams.advance(seconds: 61) // past its deadline, and no tick has said so
        SessionTestSeams.setHang(false)
        #expect(SessionTestSeams.settle())
        #expect(session.failureState.failures == 1)
        #expect(session.failureState.lastResult == sessionResultTimeout)
        #expect(Self.slotIsZero(session, region: 1 - session.active), "the late result was not wiped")
        #expect(Self.slotBytes(session, region: session.active) == active)
    }

    @available(macOS 26.0, *)
    @Test func expiringASessionThatHasNotExpiredChangesNothing() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("not.expired")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        let active = Self.slotBytes(session, region: session.active)
        session.expire(.encrypt)
        #expect(session.status == .active)
        #expect(Self.slotBytes(session, region: session.active) == active)
        #expect(Self.events(2009, service).isEmpty)
        #expect(sessionCache().peekForTests(service: service, path: path + ".other") == nil)
    }

    @Test func aKeyFilePathWithoutItsTerminatorIsAnInternalError() {
        let reads = SessionTestSeams.keyFileReads
        let (status, payload, _) = readSessionKeyFile(.encrypt, path: [], pathBytes: [0x41])
        #expect(status == HKDFGuardStatus.unexpectedOutputLength.rawValue)
        #expect(payload == nil)
        #expect(SessionTestSeams.keyFileReads == reads + 1)
    }

    @Test func decryptWithoutAnOutLengthIsAnArgumentError() {
        var out = [UInt8](repeating: 0xA5, count: 16)
        let status = "svc".withCString { s in
            "/nonexistent/key".withCString { p in
                "AAAA".withCString { v in
                    hkdfguard_decrypt(servicePtr: s, keyFilePathPtr: p, algorithm: Self.aes, aadPtr: nil, aadLen: 0,
                                      valuePtr: v, valueLen: 4, outPtr: &out, outLen: nil)
                }
            }
        }
        #expect(status == HKDFGuardStatus.invalidInputLength.rawValue)
        #expect(out.allSatisfy { $0 == 0xA5 }, "with no capacity given, nothing is written")
    }

    // MARK: Caller identity (spec §5.1, §11.2; ADR-0003 decision 9)

    /// An identity that differs from `identity` in its effective uid only.
    static func otherUser(_ identity: SessionIdentity) -> SessionIdentity {
        SessionIdentity(euid: identity.euid &+ 1000, egid: identity.egid, groups: identity.groups)
    }

    @Test func theCallersIdentityIsItsEffectiveUidGidAndSortedGroups() throws {
        let own = try #require(SessionIdentity.current())
        #expect(own.euid == geteuid() && own.egid == getegid())
        var groups = [gid_t](repeating: 0, count: Int(NGROUPS_MAX))
        let count = getgroups(Int32(groups.count), &groups)
        try #require(count >= 0)
        #expect(own.groups == Array(Set(groups.prefix(Int(count)))).sorted())
        #expect(processRunsAs(own))
        // The same groups in any order, listed any number of times, are one identity.
        #expect(SessionIdentity(euid: 1, egid: 2, groups: [5, 3, 5, 1]).groups == [1, 3, 5])
        #expect(SessionIdentity(euid: 1, egid: 2, groups: [5, 3, 1]) == SessionIdentity(euid: 1, egid: 2, groups: [1, 5, 3, 3]))
        #expect(!processRunsAs(Self.otherUser(own)))
        // The seam stands in for the process's credentials everywhere.
        SessionTestSeams.identity = Self.otherUser(own)
        #expect(SessionIdentity.current() == Self.otherUser(own))
        #expect(!processRunsAs(own))
    }

    @available(macOS 26.0, *)
    @Test func aCallUnderAnotherIdentityOpensItsOwnSession() throws {
        let (service, path, _) = try keyFile("identity")
        let own = try #require(SessionIdentity.current())
        let value = Self.encrypt(service, path, Self.aes, [9]).bytes
        let first = try #require(sessionCache().peekForTests(service: service, path: path))
        #expect(first.identity == own)
        var (reads, reveals) = (SessionTestSeams.keyFileReads, SessionTestSeams.reveals)

        // Another effective uid, another effective gid, one group more and
        // (where there is one) one group fewer: none finds the session, and
        // each opens its own, with the file read and the KEK reached for it.
        var others = [
            Self.otherUser(own),
            SessionIdentity(euid: own.euid, egid: own.egid &+ 1000, groups: own.groups),
            SessionIdentity(euid: own.euid, egid: own.egid, groups: own.groups + [(own.groups.max() ?? 0) &+ 1000]),
        ]
        if !own.groups.isEmpty {
            others.append(SessionIdentity(euid: own.euid, egid: own.egid, groups: Array(own.groups.dropLast())))
        }
        var sessions = [first]
        for other in others {
            SessionTestSeams.identity = other
            #expect(sessionCache().peekForTests(service: service, path: path) == nil, "\(other) found another identity's session")
            #expect(Self.decrypt(service, path, Self.aes, value).bytes == [9])
            reads += 1
            reveals += 1
            #expect(SessionTestSeams.keyFileReads == reads, "\(other) did not read the key file for itself")
            #expect(SessionTestSeams.reveals == reveals, "\(other) did not reach the KEK for itself")
            let session = try #require(sessionCache().peekForTests(service: service, path: path))
            #expect(session.identity == other)
            #expect(!sessions.contains { $0 === session })
            sessions.append(session)
        }
        #expect(sessionCache().countForTests == sessions.count)
        let opened = Self.events(1008, service)
        #expect(opened.count == sessions.count, "one 1008 for each identity's session")
        #expect(!opened.contains { $0.contains("session_euid") }, "a call's own record names its caller as uid and euid")

        // Back under the first identity: its session, with nothing read.
        SessionTestSeams.identity = nil
        #expect(sessionCache().peekForTests(service: service, path: path) === first)
        #expect(Self.decrypt(service, path, Self.aes, value).bytes == [9])
        #expect(SessionTestSeams.keyFileReads == reads && SessionTestSeams.reveals == reveals)
    }

    @available(macOS 26.0, *)
    @Test func everyIdentitysSessionCountsAgainstTheLimit() throws {
        SessionTestSeams.policy = Self.policy { $0.maxSessions = 1 }
        let (service, path, _) = try keyFile("identity.limit")
        let own = try #require(SessionIdentity.current())
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        SessionTestSeams.identity = Self.otherUser(own)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.sessionLimitReached.rawValue)
        #expect(sessionCache().countForTests == 1)
        SessionTestSeams.identity = nil
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
    }

    @available(macOS 26.0, *)
    @Test func aRefreshUnderOtherCredentialsReadsNothingAndSuspendsTheSession() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("identity.refresh")
        let own = try #require(SessionIdentity.current())
        let opener = Self.otherUser(own)

        // Opened under one identity; then the process runs as another, as
        // after a privilege drop.
        SessionTestSeams.identity = opener
        let value = Self.encrypt(service, path, Self.aes, [7]).bytes
        let session = try #require(sessionCache().peekForTests(service: service, path: path))
        SessionTestSeams.identity = nil
        let (reads, reveals) = (SessionTestSeams.keyFileReads, SessionTestSeams.reveals)
        for round in 1...2 {
            Self.refreshRound(60)
            #expect(session.status == .active, "round \(round)")
            #expect(session.failureState.failures == UInt32(round))
        }
        Self.refreshRound(60)
        #expect(session.status == .suspended)
        #expect(Self.slotIsZero(session, region: 0) && Self.slotIsZero(session, region: 1), "suspension didn't wipe the keys")
        #expect(SessionTestSeams.keyFileReads == reads, "an attempt under other credentials read the key file")
        #expect(SessionTestSeams.reveals == reveals, "an attempt under other credentials reached the KEK")

        let named = " session_euid=\(opener.euid) session_egid=\(opener.egid) "
        let denied = Self.events(2000, service)
        #expect(denied.count == 3, "one record for each attempt: \(denied)")
        let code = HKDFGuardStatus.keychainAccessDenied.rawValue
        for record in denied {
            #expect(record.hasPrefix("[warning] event=2000 op=session_refresh result=KEK_ACCESS_DENIED(\(code)) service=\"\(service)\" uid=\(getuid()) euid=\(geteuid())\(named)"), "\(record)")
        }
        let suspended = try #require(Self.events(2009, service).last)
        #expect(suspended.contains(" reason=refresh_failures failures=3 last_result=IDENTITY_CHANGED"), "\(suspended)")
        #expect(suspended.contains(named), "\(suspended)")

        // The process's own identity never had that session: it opens one,
        // with every check made for it, and that one refreshes.
        #expect(Self.decrypt(service, path, Self.aes, value).bytes == [7])
        #expect(SessionTestSeams.keyFileReads == reads + 1 && SessionTestSeams.reveals == reveals + 1)
        let mine = try #require(sessionCache().peekForTests(service: service, path: path))
        #expect(mine !== session && mine.identity == own)
        Self.refreshRound(60)
        #expect(mine.status == .active && mine.failureState.failures == 0)
        #expect(session.status == .suspended)

        // Running as the opener again: suspended until a refresh, which now
        // may check for it, succeeds.
        SessionTestSeams.identity = opener
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.sessionSuspended.rawValue)
        Self.refreshRound(60)
        #expect(session.status == .active)
        #expect(Self.decrypt(service, path, Self.aes, value).bytes == [7])
        let resumed = try #require(Self.events(1009, service).last)
        #expect(resumed.contains(named), "\(resumed)")
    }

    @available(macOS 26.0, *)
    @Test func aSessionExpiringUnderItsOwnIdentityNamesItToo() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, path, _) = try keyFile("identity.expired")
        let own = try #require(SessionIdentity.current())
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        SessionTestSeams.advance(seconds: 60 * 4 + 1) // past R x (F + 1), with no tick
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.sessionSuspended.rawValue)
        let suspended = try #require(Self.events(2009, service).last)
        #expect(suspended.contains(" reason=expired "), "\(suspended)")
        #expect(suspended.contains(" session_euid=\(own.euid) session_egid=\(own.egid) "), "\(suspended)")
    }

    @Test func keysAreComparedWholeWhateverTheirBytes() {
        func equal(_ a: [UInt8], _ b: [UInt8]) -> Bool {
            a.withUnsafeBytes { x in b.withUnsafeBytes { y in constantTimeEqual(x, y) } }
        }
        let key = (0..<32).map { UInt8($0) }
        #expect(equal(key, key))
        for index in [0, 15, 31] {
            var other = key
            other[index] ^= 0x80
            #expect(!equal(key, other), "a difference at byte \(index) was missed")
        }
        #expect(!equal(key, Array(key.dropLast())))
        #expect(equal([], []))
    }

    @Test func aLockFailureIsNamedByItsErrno() {
        #expect(errnoName(ENOMEM) == "ENOMEM")
        #expect(errnoName(EPERM) == "EPERM")
        #expect(errnoName(EAGAIN) == "EAGAIN")
        #expect(errnoName(EINVAL) == "EINVAL")
        #expect(errnoName(EIO) == "ERRNO_\(EIO)")
    }
}

// MARK: - The session policy keys

@Suite
struct HkdfGuardSessionPolicyTests {
    static func parse(_ values: [String: Any]) -> PolicyLoad {
        parseMachinePolicy(values, source: "p")
    }

    @Test func theDefaultsAreTheSpecs() {
        guard case .loaded(let policy) = Self.parse([:]) else {
            Issue.record("an empty policy did not load")
            return
        }
        #expect(policy.sessions == SessionPolicy())
        #expect(policy.sessions.refreshSeconds == 60 && policy.sessions.maxRefreshFailures == 3)
        #expect(!policy.sessions.allowFailOpen && policy.sessions.idleSeconds == 900)
        #expect(policy.sessions.maxSessions == 8 && policy.sessions.requireLockedMemory)
    }

    @Test func everyKeyIsReadAndRangeChecked() {
        let good: [String: Any] = [
            "SessionRefreshSeconds": 300, "SessionMaxRefreshFailures": 0, "SessionAllowFailOpen": true,
            "SessionIdleSeconds": 86_400, "SessionMaxSessions": 64, "SessionRequireLockedMemory": false,
        ]
        guard case .loaded(let policy) = Self.parse(good) else {
            Issue.record("a valid policy did not load")
            return
        }
        #expect(policy.sessions == SessionPolicy(refreshSeconds: 300, maxRefreshFailures: 0, allowFailOpen: true,
                                                 idleSeconds: 86_400, maxSessions: 64, requireLockedMemory: false))
        let bad: [[String: Any]] = [
            ["SessionRefreshSeconds": 0], ["SessionRefreshSeconds": 301], ["SessionRefreshSeconds": "60"],
            ["SessionRefreshSeconds": 1.5], ["SessionMaxRefreshFailures": 101], ["SessionMaxRefreshFailures": -1],
            ["SessionMaxRefreshFailures": 0], // fail-open without SessionAllowFailOpen
            ["SessionMaxRefreshFailures": 0, "SessionAllowFailOpen": false],
            ["SessionIdleSeconds": 0], ["SessionIdleSeconds": 86_401], ["SessionMaxSessions": 0], ["SessionMaxSessions": 65],
            ["SessionAllowFailOpen": 1], ["SessionRequireLockedMemory": "yes"],
        ]
        for values in bad {
            guard case .invalid = Self.parse(values) else {
                Issue.record("accepted \(values)")
                continue
            }
        }
    }
}
