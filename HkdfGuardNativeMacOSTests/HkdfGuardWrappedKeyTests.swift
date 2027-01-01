//
//  HkdfGuardWrappedKeyTests.swift
//  HkdfGuardNativeMacOSTests
//
//  Wrapped-key sessions, DEK age, and re-wrapping
//  (docs/specs/aead-sessions-v1.md sections 16 and 17; ADR-0005 in
//  hkdfguard-native-linux).
//
//  The session tests extend `HkdfGuardSessionTests`, so they run serialized
//  with the other tests that use the sessions' process-wide seams. Calls
//  outside a session -- unwrap, wrap, re-wrap -- take their policy and wall
//  clock from task-local overrides, which never reach a test running beside
//  them.
//

import Testing
import Foundation
import CryptoKit
import Darwin
import os
@testable import HkdfGuardNativeMacOS

// MARK: - Pure functions and the policy keys

@Suite
struct HkdfGuardDekAgeTests {
    static let now: UInt64 = 1_800_000_000

    @Test func noLimitMeansNoCheck() {
        let none = DekAgeLimits()
        #expect(!none.any)
        #expect(dekAgeRefusal(none, createdAt: 0, encrypt: true, now: Self.now) == nil)
        #expect(dekAgeRefusal(none, createdAt: .max, encrypt: true, now: Self.now) == nil)
    }

    @Test func aDekExactlyAtALimitPassesAndOneSecondPastItDoesNot() {
        let limits = DekAgeLimits(encryptMaxAge: 60, maxAge: 120)
        #expect(limits.any)
        #expect(dekAgeRefusal(limits, createdAt: Self.now - 120, encrypt: false, now: Self.now) == nil)
        #expect(dekAgeRefusal(limits, createdAt: Self.now - 121, encrypt: false, now: Self.now) == .maxAge)
        #expect(dekAgeRefusal(limits, createdAt: Self.now - 60, encrypt: true, now: Self.now) == nil)
        #expect(dekAgeRefusal(limits, createdAt: Self.now - 61, encrypt: true, now: Self.now) == .encryptAge)
        #expect(dekAgeRefusal(limits, createdAt: Self.now - 61, encrypt: false, now: Self.now) == nil, "decrypt ignores the encrypt limit")
        #expect(dekAgeRefusal(limits, createdAt: Self.now - 121, encrypt: true, now: Self.now) == .maxAge, "max age first")
        // Only the encrypt limit set: max age never refuses.
        let encryptOnly = DekAgeLimits(encryptMaxAge: 60, maxAge: nil)
        #expect(dekAgeRefusal(encryptOnly, createdAt: 0, encrypt: false, now: Self.now) == nil)
    }

    @Test func aFutureDateIsRefusedPastTheSkewWhileALimitIsSet() {
        let limits = DekAgeLimits(encryptMaxAge: nil, maxAge: 3600)
        #expect(dekAgeRefusal(limits, createdAt: Self.now + dekFutureSkewSeconds, encrypt: false, now: Self.now) == nil)
        #expect(dekAgeRefusal(limits, createdAt: Self.now + dekFutureSkewSeconds + 1, encrypt: false, now: Self.now) == .future)
        // A clock at the end of time: no horizon to be past.
        #expect(dekAgeRefusal(limits, createdAt: .max, encrypt: false, now: .max) == nil)
    }

    @Test func eachRefusalNamesItsCodeLimitAndMeaning() {
        let limits = DekAgeLimits(encryptMaxAge: 60, maxAge: 120)
        #expect(DekAgeRefusal.maxAge.status == .payloadExpired && DekAgeRefusal.maxAge.limit == "max")
        #expect(DekAgeRefusal.future.status == .payloadExpired && DekAgeRefusal.future.limit == "max")
        #expect(DekAgeRefusal.encryptAge.status == .keyRotationRequired && DekAgeRefusal.encryptAge.limit == "encrypt")
        #expect(DekAgeRefusal.maxAge.describe(limits, createdAt: 7).contains("PayloadMaxAgeSeconds = 120"))
        #expect(DekAgeRefusal.future.describe(limits, createdAt: 7).contains("ahead of this Mac's clock"))
        #expect(DekAgeRefusal.encryptAge.describe(limits, createdAt: 7).contains("PayloadEncryptMaxAgeSeconds = 60"))
        #expect(DekAgeRefusal.maxAge.describe(DekAgeLimits(), createdAt: 7).contains("= 0"))
        #expect(DekAgeRefusal.encryptAge.describe(DekAgeLimits(), createdAt: 7).contains("= 0"))
        #expect(HKDFGuardStatus.keyRotationRequired.rawValue == -119 && HKDFGuardStatus.keyRotationRequired.sharedName == "ERR_KEY_ROTATION_REQUIRED")
        #expect(HKDFGuardStatus.payloadExpired.rawValue == -120 && HKDFGuardStatus.payloadExpired.sharedName == "ERR_PAYLOAD_EXPIRED")
    }

    @Test func aFirstWrapNeedsASetClock() {
        #expect(wallClockNow() >= wallClockFloor, "this Mac's clock reads before 2026")
        WallClockTestSeam.$frozen.withValue(wallClockFloor - 1) {
            #expect(firstWrapTime() == nil)
        }
        WallClockTestSeam.$frozen.withValue(wallClockFloor) {
            #expect(firstWrapTime() == wallClockFloor)
        }
    }

    @Test func wrapRefusesToDateADekBeforeTheFloorAsAnInternalError() {
        // Checked before any KEK is looked for: no keychain is touched.
        let service = "com.hkdfguard.tests.dekage.floor"
        let dek = [UInt8](repeating: 0x42, count: 32)
        var out = [UInt8](repeating: 0xA5, count: 512)
        var outLen = Int32(out.count)
        let wrapped = WallClockTestSeam.$frozen.withValue(1_000) {
            service.withCString { hkdfguard_wrap_dek(servicePtr: $0, dekPtr: dek, dekLen: 32, outPtr: &out, outLen: &outLen) }
        }
        #expect(wrapped == HKDFGuardStatus.unexpectedOutputLength.rawValue)
        outLen = Int32(out.count)
        let generated = WallClockTestSeam.$frozen.withValue(1_000) {
            service.withCString { hkdfguard_generate_and_wrap_dek(servicePtr: $0, outPtr: &out, outLen: &outLen) }
        }
        #expect(generated == HKDFGuardStatus.unexpectedOutputLength.rawValue)
    }

    @Test func theCreationTimeIsReadOnlyFromAPayloadOfTheRightLength() {
        var payload = [UInt8](repeating: 0, count: hkdfguardWrappedLength)
        withUnsafeBytes(of: UInt64(0x0102_0304_0506_0708).littleEndian) { bytes in
            payload.replaceSubrange(hkdfguardCreatedAtOffset ..< hkdfguardCreatedAtOffset + 8, with: bytes)
        }
        #expect(payloadDekCreatedAt(payload) == 0x0102_0304_0506_0708)
        #expect(payloadDekCreatedAt(payload.dropLast()) == nil)
        #expect(hkdfguardCreatedAtOffset == 77 && hkdfguardWrappedLength == 133)
    }

    // The policy keys (spec §16.7, §17.3).

    static func parse(_ values: [String: Any]) -> PolicyLoad {
        parseMachinePolicy(values, source: "p")
    }

    @Test func theNewKeysDefaultToTheSpecs() throws {
        guard case .loaded(let policy) = Self.parse([:]) else {
            Issue.record("an empty policy did not load"); return
        }
        #expect(policy.sessions.maxWrappedSessions == 16)
        #expect(policy.sessions.ages == DekAgeLimits())
    }

    @Test func theNewKeysAreReadAndRangeChecked() throws {
        let good: [String: Any] = ["SessionMaxWrappedSessions": 256, "PayloadEncryptMaxAgeSeconds": 60, "PayloadMaxAgeSeconds": 315_360_000]
        guard case .loaded(let policy) = Self.parse(good) else {
            Issue.record("a valid policy did not load"); return
        }
        #expect(policy.sessions.maxWrappedSessions == 256)
        #expect(policy.sessions.ages == DekAgeLimits(encryptMaxAge: 60, maxAge: 315_360_000))
        guard case .loaded(let equal) = Self.parse(["PayloadEncryptMaxAgeSeconds": 600, "PayloadMaxAgeSeconds": 600]) else {
            Issue.record("equal limits did not load"); return
        }
        #expect(equal.sessions.ages == DekAgeLimits(encryptMaxAge: 600, maxAge: 600))
        let bad: [[String: Any]] = [
            ["SessionMaxWrappedSessions": 0], ["SessionMaxWrappedSessions": 257], ["SessionMaxWrappedSessions": "16"],
            ["PayloadEncryptMaxAgeSeconds": 59], ["PayloadEncryptMaxAgeSeconds": 315_360_001], ["PayloadEncryptMaxAgeSeconds": true],
            ["PayloadMaxAgeSeconds": 59], ["PayloadMaxAgeSeconds": 315_360_001], ["PayloadMaxAgeSeconds": 1.5],
            ["PayloadEncryptMaxAgeSeconds": 601, "PayloadMaxAgeSeconds": 600], // encrypt past max
        ]
        for values in bad {
            guard case .invalid = Self.parse(values) else {
                Issue.record("accepted \(values)"); continue
            }
        }
    }
}

// MARK: - Sessions with a wrapped key, through the public ABI

extension HkdfGuardSessionTests {
    /// A service with a planted software KEK, and that KEK.
    @available(macOS 26.0, *)
    static func plantedService(_ tag: String) throws -> (service: String, kek: KEK) {
        let service = Self.service(tag)
        let kek = try Self.softwareKEK()
        SessionTestSeams.plantKEK(kek, service: service)
        return (service, kek)
    }

    /// `dek` sealed under `kek` with the given creation time: a payload as
    /// old, or as far ahead, as a test needs.
    static func sealed(_ dek: [UInt8], _ kek: KEK, service: String, createdAt: UInt64) throws -> [UInt8] {
        let sealed = dek.withUnsafeBytes { sealDek($0, kek: kek, service: service, createdAt: createdAt) }
        return Array(try #require(sealed.payload))
    }

    static func randomDek() -> [UInt8] {
        (0..<32).map { _ in UInt8.random(in: .min ... .max) }
    }

    static func encryptWrapped(_ service: String?, _ payload: [UInt8]?, payloadLen: Int32? = nil, _ algorithm: Int32,
                               aad: [UInt8] = [], _ plaintext: [UInt8], capacity: Int? = nil) -> Result {
        let capacity = capacity ?? aeadValueLength(plaintext.count) + 1
        var out = [CChar](repeating: CChar(bitPattern: 0xA5), count: max(capacity, 1))
        var outLen = Int32(capacity)
        let status = withOptionalCString(service) { s in
            withOptionalBytes(payload) { p in
                aad.withUnsafeBufferPointer { a in
                    plaintext.withUnsafeBufferPointer { pt in
                        out.withUnsafeMutableBufferPointer { o in
                            hkdfguard_encrypt_wrapped(servicePtr: s, payloadPtr: p, payloadLen: payloadLen ?? Int32(payload?.count ?? 0),
                                                      algorithm: algorithm, aadPtr: a.baseAddress, aadLen: Int32(aad.count),
                                                      plaintextPtr: pt.baseAddress, plaintextLen: Int32(plaintext.count),
                                                      outPtr: o.baseAddress, outLen: &outLen)
                        }
                    }
                }
            }
        }
        let buffer = out.map { UInt8(bitPattern: $0) }
        return Result(status: status, bytes: status == 0 ? Array(buffer.prefix(Int(outLen))) : [], outLen: outLen, buffer: buffer)
    }

    static func decryptWrapped(_ service: String?, _ payload: [UInt8]?, payloadLen: Int32? = nil, _ algorithm: Int32,
                               aad: [UInt8] = [], _ value: [UInt8], capacity: Int = 4096) -> Result {
        var out = [UInt8](repeating: 0xA5, count: max(capacity, 1))
        var outLen = Int32(capacity)
        let status = withOptionalCString(service) { s in
            withOptionalBytes(payload) { p in
                aad.withUnsafeBufferPointer { a in
                    value.withUnsafeBufferPointer { v in
                        v.withMemoryRebound(to: CChar.self) { vc in
                            out.withUnsafeMutableBufferPointer { o in
                                hkdfguard_decrypt_wrapped(servicePtr: s, payloadPtr: p, payloadLen: payloadLen ?? Int32(payload?.count ?? 0),
                                                          algorithm: algorithm, aadPtr: a.baseAddress, aadLen: Int32(aad.count),
                                                          valuePtr: vc.baseAddress, valueLen: Int32(value.count),
                                                          outPtr: o.baseAddress, outLen: &outLen)
                            }
                        }
                    }
                }
            }
        }
        return Result(status: status, bytes: status == 0 ? Array(out.prefix(Int(outLen))) : [], outLen: outLen, buffer: out)
    }

    static func release(_ service: String?, _ payload: [UInt8]?, payloadLen: Int32? = nil) -> Int32 {
        withOptionalCString(service) { s in
            withOptionalBytes(payload) { p in
                hkdfguard_wrapped_key_release(servicePtr: s, payloadPtr: p, payloadLen: payloadLen ?? Int32(payload?.count ?? 0))
            }
        }
    }

    static func withOptionalBytes<T>(_ bytes: [UInt8]?, _ body: (UnsafePointer<UInt8>?) -> T) -> T {
        guard let bytes else { return body(nil) }
        return bytes.withUnsafeBufferPointer { body($0.baseAddress) }
    }

    static func unwrap(_ service: String, _ payload: [UInt8]) -> (status: Int32, dek: [UInt8], zeroed: Bool) {
        var out = [UInt8](repeating: 0xA5, count: 32)
        var outLen: Int32 = 32
        let status = service.withCString { hkdfguard_unwrap_dek(servicePtr: $0, wrappedPtr: payload, wrappedLen: Int32(payload.count), outPtr: &out, outLen: &outLen) }
        return (status, status == 0 ? out : [], out.allSatisfy { $0 == 0 })
    }

    static func rewrap(_ service: String, _ payload: [UInt8], capacity: Int32 = 512) -> (status: Int32, payload: [UInt8], outLen: Int32, zeroed: Bool) {
        var out = [UInt8](repeating: 0xA5, count: 512)
        var outLen = capacity
        let status = service.withCString { hkdfguard_rewrap_dek(servicePtr: $0, payloadPtr: payload, payloadLen: Int32(payload.count), outPtr: &out, outLen: &outLen) }
        return (status, status == 0 ? Array(out.prefix(Int(outLen))) : [], outLen, out.prefix(Int(max(capacity, 0))).allSatisfy { $0 == 0 })
    }

    /// A machine policy with these session settings, for the calls outside
    /// a session (task-local).
    static func payloadPolicy(_ edit: (inout SessionPolicy) -> Void) -> PolicyLoad {
        Self.policy(edit)
    }

    // MARK: Section 16: the round trip, identity and interoperability

    @available(macOS 26.0, *)
    @Test func aWrappedKeyEncryptsAndDecryptsAndMatchesItsKeyFile() throws {
        let (service, _) = try Self.plantedService("wrapped.roundtrip")
        let dek = Self.randomDek()
        let payload = try Self.wrap(dek, service: service)
        let value = Self.encryptWrapped(service, payload, Self.aes, aad: [1, 2], Array("hello".utf8))
        #expect(value.status == 0)
        #expect(Self.decryptWrapped(service, payload, Self.aes, aad: [1, 2], value.bytes).bytes == Array("hello".utf8))
        #expect(sessionCache().wrappedCountForTests == 1 && sessionCache().countForTests == 0, "counted apart from key files")

        // A copy of the payload in another buffer is the same session.
        let reveals = SessionTestSeams.reveals
        let copy = Array(payload)
        #expect(Self.encryptWrapped(service, copy, Self.chacha, [7]).status == 0)
        #expect(SessionTestSeams.reveals == reveals && sessionCache().wrappedCountForTests == 1)
        let session = try #require(sessionCache().peekForTests(service: service, source: .payload(payload)))
        #expect(session.dekCreatedAt == payloadDekCreatedAt(payload))

        // A key file holding the same payload: another session, the same DEK.
        let path = try write(payload, "same.key")
        #expect(Self.decrypt(service, path, Self.aes, aad: [1, 2], value.bytes).bytes == Array("hello".utf8))
        let fileValue = Self.encrypt(service, path, Self.chacha, [9]).bytes
        #expect(Self.decryptWrapped(service, payload, Self.chacha, fileValue).bytes == [9])
        #expect(sessionCache().wrappedCountForTests == 1 && sessionCache().countForTests == 1)

        // Its 1008 names the payload, not a file.
        let opened = try #require(Self.events(1008, service).first { $0.contains("key_source=payload") })
        #expect(opened.contains("op=hkdfguard_encrypt_wrapped") && !opened.contains("key_file="), "\(opened)")
        #expect(opened.contains("payload_sha256=\(Data(SHA256.hash(data: payload)).map { String(format: "%02x", $0) }.joined())"), "\(opened)")
        #expect(opened.contains("dek_created_at=\(payloadDekCreatedAt(payload) ?? 0)"), "\(opened)")
    }

    @available(macOS 26.0, *)
    @Test func theWrappedCallsCheckTheirArgumentsInOrder() throws {
        let (service, kek) = try Self.plantedService("wrapped.args")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        let invalid = HKDFGuardStatus.invalidInputLength.rawValue
        #expect(Self.encryptWrapped(service, nil, payloadLen: 133, Self.aes, [1]).status == invalid)
        #expect(Self.encryptWrapped(service, payload, payloadLen: 0, Self.aes, [1]).status == invalid)
        #expect(Self.decryptWrapped(service, nil, payloadLen: 133, Self.aes, Array("AAAA".utf8)).status == invalid)
        #expect(Self.encryptWrapped(service, payload, 99, [1]).status == HKDFGuardStatus.algorithmUnsupported.rawValue)
        #expect(Self.encryptWrapped(nil, payload, Self.aes, [1]).status == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
        #expect(Self.encryptWrapped("Bad Service", payload, Self.aes, [1]).status == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
        let tooLong = payload + [0]
        #expect(Self.encryptWrapped(service, tooLong, Self.aes, [1]).status == HKDFGuardStatus.payloadMalformed.rawValue)
        #expect(Self.decryptWrapped(service, tooLong, Self.aes, Array("AAAA".utf8)).status == HKDFGuardStatus.payloadMalformed.rawValue)
        // A malformed value, then capacity: neither opens a session.
        #expect(Self.decryptWrapped(service, payload, Self.aes, Array("not base64".utf8)).status == HKDFGuardStatus.ciphertextMalformed.rawValue)
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1], capacity: 4).status == HKDFGuardStatus.outputBufferTooSmall.rawValue)
        #expect(sessionCache().wrappedCountForTests == 0)
        // The payload's own codes, on the call that opens: nothing cached.
        #expect(Self.encryptWrapped(service, Array(payload.dropLast()), Self.aes, [1]).status == HKDFGuardStatus.payloadMalformed.rawValue)
        var unknownSuite = payload
        unknownSuite[32] = 0x09
        #expect(Self.encryptWrapped(service, unknownSuite, Self.aes, [1]).status == HKDFGuardStatus.unsupportedCiphersuite.rawValue)
        var tampered = payload
        tampered[100] ^= 1
        #expect(Self.encryptWrapped(service, tampered, Self.aes, [1]).status == HKDFGuardStatus.decryptionFailed.rawValue)
        let other = try Self.plantedService("wrapped.args.other")
        let foreign = try Self.sealed(Self.randomDek(), other.kek, service: service, createdAt: wallClockNow())
        #expect(Self.encryptWrapped(service, foreign, Self.aes, [1]).status == HKDFGuardStatus.fingerprintMismatch.rawValue)
        #expect(sessionCache().wrappedCountForTests == 0)
        _ = kek

        // `out` overlapping the payload: refused, with nothing written.
        var shared = payload + [UInt8](repeating: 0xA5, count: 400)
        var outLen: Int32 = 400
        let overlapped = service.withCString { s in
            shared.withUnsafeMutableBufferPointer { buffer in
                buffer.baseAddress!.withMemoryRebound(to: CChar.self, capacity: buffer.count) { chars in
                    hkdfguard_encrypt_wrapped(servicePtr: s, payloadPtr: buffer.baseAddress, payloadLen: 133, algorithm: Self.aes,
                                              aadPtr: nil, aadLen: 0, plaintextPtr: nil, plaintextLen: 0,
                                              outPtr: chars + 100, outLen: &outLen)
                }
            }
        }
        #expect(overlapped == invalid)
        #expect(Array(shared.prefix(133)) == payload)
        outLen = 400
        let overlappedDecrypt = service.withCString { s in
            shared.withUnsafeMutableBufferPointer { buffer in
                hkdfguard_decrypt_wrapped(servicePtr: s, payloadPtr: buffer.baseAddress, payloadLen: 133, algorithm: Self.aes,
                                          aadPtr: nil, aadLen: 0, valuePtr: nil, valueLen: 0,
                                          outPtr: buffer.baseAddress! + 50, outLen: &outLen)
            }
        }
        #expect(overlappedDecrypt == invalid)
    }

    @available(macOS 26.0, *)
    @Test func wrappedSessionsHaveTheirOwnLimit() throws {
        SessionTestSeams.policy = Self.policy { $0.maxWrappedSessions = 2; $0.maxSessions = 1 }
        let (service, _) = try Self.plantedService("wrapped.limit")
        let payloads = try (0..<3).map { _ in try Self.wrap(Self.randomDek(), service: service) }
        #expect(Self.encryptWrapped(service, payloads[0], Self.aes, [1]).status == 0)
        #expect(Self.encryptWrapped(service, payloads[1], Self.aes, [1]).status == 0)
        #expect(Self.encryptWrapped(service, payloads[2], Self.aes, [1]).status == HKDFGuardStatus.sessionLimitReached.rawValue)
        // A key file session counts against the other limit.
        let path = try write(payloads[2], "limit.key")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        // Released, a place is free again.
        #expect(Self.release(service, payloads[0]) == 0)
        #expect(Self.encryptWrapped(service, payloads[2], Self.aes, [1]).status == 0)
    }

    @available(macOS 26.0, *)
    @Test func releaseEndsOnlyTheCallersSessionAndIsIdempotent() throws {
        let (service, _) = try Self.plantedService("wrapped.release")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, source: .payload(payload)))

        // Another identity's release ends nothing.
        let own = try #require(SessionIdentity.current())
        SessionTestSeams.identity = Self.otherUser(own)
        #expect(Self.release(service, payload) == 0)
        SessionTestSeams.identity = nil
        #expect(sessionCache().wrappedCountForTests == 1)

        #expect(Self.release(service.uppercased(), payload) == 0)
        #expect(sessionCache().wrappedCountForTests == 0)
        #expect(session.status == .ended)
        #expect(Self.slotIsZero(session, region: 0) && Self.slotIsZero(session, region: 1))
        #expect(Self.release(service, payload) == 0, "releasing twice")
        #expect(Self.release(service, try Self.wrap(Self.randomDek(), service: service)) == 0, "a payload never used")
        let reveals = SessionTestSeams.reveals
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        #expect(SessionTestSeams.reveals == reveals + 1, "the next call opens a new session")

        #expect(Self.release(service, nil, payloadLen: 133) == HKDFGuardStatus.invalidInputLength.rawValue)
        #expect(Self.release(service, payload, payloadLen: 0) == HKDFGuardStatus.invalidInputLength.rawValue)
        #expect(Self.release(nil, payload) == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
        #expect(Self.release(service, payload + [0]) == HKDFGuardStatus.payloadMalformed.rawValue)
    }

    @available(macOS 26.0, *)
    @Test func releaseDuringAFirstOpenEndsTheSessionItOpens() throws {
        let (service, _) = try Self.plantedService("wrapped.release.opening")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        SessionTestSeams.setHoldOpens(true)
        defer { SessionTestSeams.setHoldOpens(false) }
        let opened = OSAllocatedUnfairLock<Int32?>(initialState: nil)
        let released = OSAllocatedUnfairLock(initialState: false)
        let opener = Thread { opened.withLock { $0 = Self.encryptWrapped(service, payload, Self.aes, [1]).status } }
        opener.start()
        let deadline = Date().addingTimeInterval(10)
        while SessionTestSeams.heldOpens == 0 && Date() < deadline { usleep(1_000) }
        try #require(SessionTestSeams.heldOpens == 1)
        let releaser = Thread {
            _ = Self.release(service, payload)
            released.withLock { $0 = true }
        }
        releaser.start()
        usleep(200_000)
        #expect(!released.withLock { $0 }, "release waits for the open")
        SessionTestSeams.setHoldOpens(false)
        while (opened.withLock { $0 } == nil || !released.withLock { $0 }) && Date() < deadline { usleep(1_000) }
        #expect(opened.withLock { $0 } == 0, "the call that opened it still succeeds")
        #expect(released.withLock { $0 })
        #expect(sessionCache().wrappedCountForTests == 0, "once release returns no session holds the keys")
    }

    @available(macOS 26.0, *)
    @Test func aWrappedSessionIsRefreshedFromItsPayloadAndSuspendedWithoutItsKEK() throws {
        SessionTestSeams.policy = Self.policy { $0.refreshSeconds = 60; $0.maxRefreshFailures = 1 }
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, _) = try Self.plantedService("wrapped.refresh")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        let (reads, reveals) = (SessionTestSeams.keyFileReads, SessionTestSeams.reveals)
        Self.refreshRound(60)
        #expect(SessionTestSeams.reveals == reveals + 1 && SessionTestSeams.keyFileReads == reads, "a refresh reads no file")
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)

        // The KEK replaced: the payload no longer reveals, and the session suspends.
        SessionTestSeams.plantKEK(try Self.softwareKEK(), service: service)
        Self.refreshRound(60)
        Self.refreshRound(60)
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == HKDFGuardStatus.sessionSuspended.rawValue)
        let suspended = try #require(Self.events(2009, service).first)
        #expect(suspended.contains("key_source=payload") && !suspended.contains("key_file="), "\(suspended)")
    }

    @available(macOS 26.0, *)
    @Test func anIdleWrappedSessionIsWiped() throws {
        SessionTestSeams.policy = Self.policy { $0.idleSeconds = 10 }
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, _) = try Self.plantedService("wrapped.idle")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        SessionTestSeams.advance(seconds: 11)
        sessionRefreshTick()
        #expect(sessionCache().wrappedCountForTests == 0)
    }

    @available(macOS 26.0, *)
    @Test func aSlabThatCantBeGuardedOrGivenItsKeysIsRefused() throws {
        sessionCache().dropSlabForTests()
        let (service, _) = try Self.plantedService("slab.faults")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        defer {
            SessionTestSeams.protectFails = false
            SessionTestSeams.slabRandomFails = false
        }
        // The guard pages or minherit refused: nothing mapped stays.
        SessionTestSeams.protectFails = true
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == HKDFGuardStatus.memoryProtectionFailed.rawValue)
        #expect(sessionCache().existingSlab == nil)
        // The RNG failing to fill the process keys: the slab is dropped.
        SessionTestSeams.protectFails = false
        SessionTestSeams.slabRandomFails = true
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == HKDFGuardStatus.encryptionFailed.rawValue)
        #expect(sessionCache().existingSlab == nil)
        SessionTestSeams.slabRandomFails = false
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        #expect(sessionCache().existingSlab != nil)
    }

    @available(macOS 26.0, *)
    @Test func aWrappedSessionsKeysAreInItsChunkAndANewChunkThatCantBeMappedIsRefused() throws {
        SessionTestSeams.policy = Self.policy { $0.maxWrappedSessions = 256 }
        sessionCache().dropSlabForTests()
        let (service, _) = try Self.plantedService("wrapped.chunks")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        SessionTestSeams.mapFails = true
        defer { SessionTestSeams.mapFails = false }
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == HKDFGuardStatus.memoryProtectionFailed.rawValue)
        #expect(sessionCache().wrappedCountForTests == 0)
        // The slab mapped, and only a chunk failing: refused, and audited.
        SessionTestSeams.mapFails = false
        let path = try write(payload, "chunks.key")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        SessionTestSeams.mapFails = true
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == HKDFGuardStatus.memoryProtectionFailed.rawValue)
        #expect(Self.records("op=hkdfguard_encrypt_wrapped").contains { $0.contains("MEMORY_PROTECTION_FAILED") && $0.contains(service) })
        SessionTestSeams.mapFails = false
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, source: .payload(payload)))
        #expect(sessionCache().protectedMemoryContains(session.slot.region(0), count: SessionSlab.blockSize))
    }

    @available(macOS 26.0, *)
    @Test func aWrappedSessionThatCantBeLockedIsRefusedOrUnlockedAsThePolicySays() throws {
        let (service, _) = try Self.plantedService("wrapped.lock")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        sessionCache().dropSlabForTests()
        SessionTestSeams.lockFails = true
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == HKDFGuardStatus.memoryProtectionFailed.rawValue)
        SessionTestSeams.policy = Self.policy { $0.requireLockedMemory = false }
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        let opened = try #require(Self.events(1008, service).first)
        #expect(!opened.contains("memory_protection=0x15"), "\(opened)")
    }

    // Wrapped-key slot chunks (spec §16.8): process-wide seams, so here.

    @Test func wrappedSlotsComeFromChunksThatGrowToTheCeiling() throws {
        let chunks = WrappedSlotChunks()
        #expect(chunks.mapped == 0)
        let perChunk = SessionSlab.chunkSlotCount
        #expect(WrappedSlotChunks.maxChunks * perChunk >= 512)
        var held: [SessionSlot] = []
        for _ in 0 ..< perChunk + 1 {
            let (status, slot, chunk) = chunks.allocate()
            #expect(status == .success && chunk != nil)
            held.append(try #require(slot))
        }
        #expect(chunks.mapped == 2)
        #expect(chunks.contains(try #require(held.last).region(0), count: SessionSlab.blockSize))
        #expect(!chunks.contains(UnsafeRawPointer(bitPattern: 0x1000)!, count: 1))
        // A freed slot is used again before any chunk is mapped.
        held.removeLast()
        _ = try #require(chunks.allocate().slot).region(0)
        #expect(chunks.mapped == 2)
        // Every chunk mapped and full: the limit.
        while held.count < WrappedSlotChunks.maxChunks * perChunk {
            held.append(try #require(chunks.allocate().slot))
        }
        let full = chunks.allocate()
        #expect(full.status == .sessionLimitReached && full.slot == nil && full.chunk == nil)
    }

    // MARK: Section 17: DEK age in sessions

    @available(macOS 26.0, *)
    @Test func anExpiredDekOpensNoSessionAndIsAuditedOnce() throws {
        SessionTestSeams.policy = Self.policy { $0.ages = DekAgeLimits(encryptMaxAge: nil, maxAge: 60) }
        let (service, kek) = try Self.plantedService("age.expired")
        let old = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow() - 1_000)
        #expect(Self.encryptWrapped(service, old, Self.aes, [1]).status == HKDFGuardStatus.payloadExpired.rawValue)
        #expect(Self.decryptWrapped(service, old, Self.aes, Array("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".utf8)).status == HKDFGuardStatus.payloadExpired.rawValue)
        #expect(sessionCache().wrappedCountForTests == 0)
        let refused = Self.events(2014, service)
        #expect(refused.count == 1, "\(refused)")
        #expect(refused.first?.contains("limit=max") == true && refused.first?.contains("key_source=payload") == true, "\(refused)")

        // A key file holding it: refused the same way.
        let path = try write(old, "old.key")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.payloadExpired.rawValue)
        #expect(sessionCache().countForTests == 0)

        // Future-dated, while a limit is set.
        let ahead = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow() + 10_000)
        #expect(Self.encryptWrapped(service, ahead, Self.aes, [1]).status == HKDFGuardStatus.payloadExpired.rawValue)
        #expect(Self.events(2014, service).contains { $0.contains("future=true") })
        // With no limit, neither is refused.
        SessionTestSeams.policy = nil
        #expect(Self.encryptWrapped(service, old, Self.aes, [1]).status == 0)
        #expect(Self.encryptWrapped(service, ahead, Self.aes, [1]).status == 0)
    }

    @available(macOS 26.0, *)
    @Test func aDekPastTheEncryptLimitStillDecrypts() throws {
        let (service, kek) = try Self.plantedService("age.encrypt")
        let old = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow() - 1_000)
        let value = Self.encryptWrapped(service, old, Self.aes, Array("v".utf8))
        #expect(value.status == 0)
        #expect(Self.release(service, old) == 0)
        SessionTestSeams.policy = Self.policy { $0.ages = DekAgeLimits(encryptMaxAge: 60, maxAge: nil) }
        let refused = Self.encryptWrapped(service, old, Self.aes, [1])
        #expect(refused.status == HKDFGuardStatus.keyRotationRequired.rawValue)
        #expect(refused.buffer.allSatisfy { $0 == 0 })
        #expect(sessionCache().wrappedCountForTests == 1, "the session stays open for decryption")
        #expect(Self.decryptWrapped(service, old, Self.aes, value.bytes).bytes == Array("v".utf8))
        #expect(Self.encryptWrapped(service, old, Self.aes, [1]).status == HKDFGuardStatus.keyRotationRequired.rawValue)
        let events = Self.events(2014, service)
        #expect(events.count == 1 && events[0].contains("limit=encrypt"), "\(events)")
    }

    @available(macOS 26.0, *)
    @Test func aSessionThatAgesPastTheLimitIsEndedAtTheNextCall() throws {
        SessionTestSeams.policy = Self.policy { $0.ages = DekAgeLimits(encryptMaxAge: nil, maxAge: 60) }
        let (service, kek) = try Self.plantedService("age.call")
        let t: UInt64 = 1_800_000_000
        let payload = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: t - 30)
        let opened = WallClockTestSeam.$frozen.withValue(t) { Self.encryptWrapped(service, payload, Self.aes, [1]).status }
        #expect(opened == 0)
        let session = try #require(sessionCache().peekForTests(service: service, source: .payload(payload)))
        let later = WallClockTestSeam.$frozen.withValue(t + 100) { Self.decryptWrapped(service, payload, Self.aes, Array("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".utf8)).status }
        #expect(later == HKDFGuardStatus.payloadExpired.rawValue)
        #expect(session.status == .ended)
        #expect(sessionCache().wrappedCountForTests == 0)
        #expect(Self.events(2014, service).first?.contains("session was ended") == true)
    }

    @available(macOS 26.0, *)
    @Test func aRefreshPastTheLimitEndsTheSessionInsteadOfCountingAFailure() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let (service, kek) = try Self.plantedService("age.refresh")
        let old = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow() - 1_000)
        let path = try write(old, "aging.key")
        #expect(Self.encryptWrapped(service, old, Self.aes, [1]).status == 0)
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == 0)
        let wrapped = try #require(sessionCache().peekForTests(service: service, source: .payload(old)))
        let file = try #require(sessionCache().peekForTests(service: service, path: path))
        // The policy changes; it reaches the sessions at their next refresh.
        SessionTestSeams.policy = Self.policy { $0.ages = DekAgeLimits(encryptMaxAge: nil, maxAge: 60) }
        Self.refreshRound(60)
        #expect(wrapped.status == .ended && file.status == .ended)
        #expect(sessionCache().wrappedCountForTests == 0 && sessionCache().countForTests == 0)
        #expect(Self.encryptWrapped(service, old, Self.aes, [1]).status == HKDFGuardStatus.payloadExpired.rawValue)

        // A refresh that succeeds takes the new limits into the session.
        let (fresh, freshKek) = try Self.plantedService("age.refresh.fresh")
        let young = try Self.sealed(Self.randomDek(), freshKek, service: fresh, createdAt: wallClockNow() - 1_000)
        SessionTestSeams.policy = nil
        #expect(Self.encryptWrapped(fresh, young, Self.aes, [1]).status == 0)
        SessionTestSeams.policy = Self.policy { $0.ages = DekAgeLimits(encryptMaxAge: 60, maxAge: nil) }
        Self.refreshRound(60)
        #expect(Self.encryptWrapped(fresh, young, Self.aes, [1]).status == HKDFGuardStatus.keyRotationRequired.rawValue)
    }

    // Spec §17.4 and §17.8: an attempt that read the policy applies its age
    // limits whatever its outcome, so a tightened limit reaches a fail-open
    // session whose refreshes are failing.
    @available(macOS 26.0, *)
    @Test func aTightenedAgeLimitReachesAFailOpenSessionWhoseRefreshesFail() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let failOpen: (inout SessionPolicy) -> Void = { $0.maxRefreshFailures = 0; $0.allowFailOpen = true; $0.refreshSeconds = 60 }
        SessionTestSeams.policy = Self.policy(failOpen)
        defer { SessionTestSeams.failWith = 0 }

        // PayloadMaxAgeSeconds lowered below the DEK's age: the session ends
        // at the next refresh, though the provider did not answer.
        let (service, kek) = try Self.plantedService("age.failopen.max")
        let old = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow() - 1_000)
        let path = try write(old, "failopen.key")
        let value = Self.encrypt(service, path, Self.aes, Array("v".utf8))
        #expect(value.status == 0)
        let file = try #require(sessionCache().peekForTests(service: service, path: path))
        SessionTestSeams.failWith = HKDFGuardStatus.kekNotFound.rawValue
        Self.refreshRound(60)
        #expect(file.status == .active, "fail-open: a failing refresh alone changes nothing")
        SessionTestSeams.policy = Self.policy { failOpen(&$0); $0.ages = DekAgeLimits(encryptMaxAge: nil, maxAge: 60) }
        Self.refreshRound(60)
        #expect(file.status == .ended)
        #expect(sessionCache().countForTests == 0)
        #expect(Self.events(2014, service).contains { $0.contains("limit=max") && $0.contains("session was ended") }, "\(Self.events(2014, service))")
        #expect(Self.encrypt(service, path, Self.aes, [1]).status == HKDFGuardStatus.payloadExpired.rawValue)
        #expect(Self.decrypt(service, path, Self.aes, value.bytes).status == HKDFGuardStatus.payloadExpired.rawValue)

        // PayloadEncryptMaxAgeSeconds lowered: encrypt stops, decrypt works.
        SessionTestSeams.failWith = 0
        SessionTestSeams.policy = Self.policy(failOpen)
        let (other, otherKek) = try Self.plantedService("age.failopen.encrypt")
        let young = try Self.sealed(Self.randomDek(), otherKek, service: other, createdAt: wallClockNow() - 1_000)
        let sealed = Self.encryptWrapped(other, young, Self.aes, Array("w".utf8))
        #expect(sealed.status == 0)
        SessionTestSeams.failWith = HKDFGuardStatus.kekNotFound.rawValue
        SessionTestSeams.policy = Self.policy { failOpen(&$0); $0.ages = DekAgeLimits(encryptMaxAge: 60, maxAge: nil) }
        Self.refreshRound(60)
        #expect(Self.encryptWrapped(other, young, Self.aes, [1]).status == HKDFGuardStatus.keyRotationRequired.rawValue)
        #expect(Self.decryptWrapped(other, young, Self.aes, sealed.bytes).bytes == Array("w".utf8))
    }

    // MARK: Section 17: unwrap and re-wrap

    // Security review L3: the unwrap record names the payload that was
    // opened, even if the caller rewrites its buffer before the record.
    @available(macOS 26.0, *)
    @Test func theUnwrapRecordNamesThePayloadOpenedNotTheBufferAfterwards() throws {
        let (service, kek) = try Self.plantedService("unwrap.audit")
        let payload = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow())
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: payload.count)
        defer { buffer.deallocate() }
        buffer.initialize(from: payload, count: payload.count)
        let address = UInt(bitPattern: buffer)
        let count = payload.count
        var out = [UInt8](repeating: 0, count: 32)
        var outLen: Int32 = 32
        let status = DekCallTestSeam.$beforeRecord.withValue({
            UnsafeMutablePointer<UInt8>(bitPattern: address)!.update(repeating: 0xEE, count: count)
        }) {
            service.withCString { hkdfguard_unwrap_dek(servicePtr: $0, wrappedPtr: buffer, wrappedLen: Int32(count), outPtr: &out, outLen: &outLen) }
        }
        #expect(status == 0)
        #expect(buffer.pointee == 0xEE, "the seam ran before the record")
        let hex = { (bytes: [UInt8]) in bytes.map { String(format: "%02x", $0) }.joined() }
        let record = try #require(Self.events(1003, service).last)
        #expect(record.contains(" payload_sha256=\(hex(Array(SHA256.hash(data: payload)))) "), "\(record)")
        #expect(record.contains(" kek_fingerprint=\(hex(Array(kek.fingerprint))) "), "\(record)")
    }

    // The same for wrap, and for the service either names: a caller that
    // rewrites its buffers can neither misname a record nor suppress one.
    @available(macOS 26.0, *)
    @Test func wrapAndFailureRecordsReadNothingFromTheCallerAgain() throws {
        let (service, kek) = try Self.plantedService("wrap.audit")
        let name = UnsafeMutablePointer<CChar>(mutating: strdup(service)!)
        defer { free(name) }
        let out = UnsafeMutablePointer<UInt8>.allocate(capacity: 133)
        defer { out.deallocate() }
        let outLen = UnsafeMutablePointer<Int32>.allocate(capacity: 1)
        defer { outLen.deallocate() }
        let copy = UnsafeMutablePointer<UInt8>.allocate(capacity: 133)
        defer { copy.deallocate() }
        let (nameAt, outAt, lenAt, copyAt) = (UInt(bitPattern: name), UInt(bitPattern: out), UInt(bitPattern: outLen), UInt(bitPattern: copy))
        let clobber: @Sendable () -> Void = {
            UnsafeMutablePointer<CChar>(bitPattern: nameAt)![0] = 0x21 // '!': no valid service name
            let out = UnsafeMutablePointer<UInt8>(bitPattern: outAt)!
            UnsafeMutablePointer<UInt8>(bitPattern: copyAt)!.update(from: out, count: 133)
            out.update(repeating: 0xEE, count: 133)
            UnsafeMutablePointer<Int32>(bitPattern: lenAt)!.pointee = -1
        }
        let hex = { (bytes: [UInt8]) in bytes.map { String(format: "%02x", $0) }.joined() }

        out.initialize(repeating: 0, count: 133)
        copy.initialize(repeating: 0, count: 133)
        outLen.initialize(to: 133)
        let dek = Self.randomDek()
        #expect(DekCallTestSeam.$beforeRecord.withValue(clobber) {
            hkdfguard_wrap_dek(servicePtr: name, dekPtr: Array(dek), dekLen: 32, outPtr: out, outLen: outLen)
        } == 0)
        let record = try #require(Self.events(1002, service).last)
        #expect(record.contains(" payload_sha256=\(hex(Array(SHA256.hash(data: Array(UnsafeBufferPointer(start: copy, count: 133)))))) "), "\(record)")

        // A failure: an altered payload.
        name[0] = service.utf8CString[0]
        var altered = Array(try Self.sealed(dek, kek, service: service, createdAt: wallClockNow()))
        altered[132] ^= 1
        outLen.pointee = 32
        #expect(DekCallTestSeam.$beforeRecord.withValue(clobber) {
            hkdfguard_unwrap_dek(servicePtr: name, wrappedPtr: altered, wrappedLen: 133, outPtr: out, outLen: outLen)
        } == HKDFGuardStatus.decryptionFailed.rawValue)
        #expect(Self.events(2003, service).count == 1, "the failure is recorded, under the service that was used")
    }

    @available(macOS 26.0, *)
    @Test func rewrapReadsNothingOfAPayloadOfTheWrongLength() throws {
        // One readable byte, and a length claiming 2 GiB of them.
        let byte: [UInt8] = [0]
        var out = [UInt8](repeating: 0xAA, count: 133)
        var outLen: Int32 = 133
        #expect("com.hkdfguard.tests.rewrap.length".withCString {
            hkdfguard_rewrap_dek(servicePtr: $0, payloadPtr: byte, payloadLen: Int32.max, outPtr: &out, outLen: &outLen)
        } != 0)
    }

    // Security review L1a: an attempt that hangs once it has read the policy
    // has already applied it, a fail-open session's included.
    @available(macOS 26.0, *)
    @Test func aTightenedAgeLimitReachesAFailOpenSessionWhoseRefreshHangs() throws {
        SessionTestSeams.clock = 1_000 * nanosecondsPerSecond
        let failOpen: (inout SessionPolicy) -> Void = { $0.maxRefreshFailures = 0; $0.allowFailOpen = true; $0.refreshSeconds = 60 }
        SessionTestSeams.policy = Self.policy(failOpen)
        let (service, kek) = try Self.plantedService("age.hang")
        let old = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow() - 1_000)
        #expect(Self.encryptWrapped(service, old, Self.aes, [1]).status == 0)
        SessionTestSeams.policy = Self.policy { failOpen(&$0); $0.ages = DekAgeLimits(encryptMaxAge: nil, maxAge: 60) }
        SessionTestSeams.setHang(true)
        defer { SessionTestSeams.setHang(false) }
        SessionTestSeams.advance(seconds: 60)
        sessionRefreshTick()
        let session = try #require(sessionCache().peekForTests(service: service, source: .payload(old)))
        let deadline = ContinuousClock.now + .seconds(10)
        while session.ages.maxAge == nil && ContinuousClock.now < deadline { usleep(1_000) }
        #expect(Self.encryptWrapped(service, old, Self.aes, [1]).status == HKDFGuardStatus.payloadExpired.rawValue)
    }

    // A shorter SessionRefreshSeconds must not expire a healthy session: not
    // while the attempt that reads it runs, nor before the next one is due.
    @available(macOS 26.0, *)
    @Test func aShorterRefreshIntervalDoesNotExpireAHealthySession() throws {
        SessionTestSeams.clock = 10_000 * nanosecondsPerSecond
        SessionTestSeams.policy = Self.policy { $0.refreshSeconds = 3_600; $0.maxRefreshFailures = 3; $0.idleSeconds = 86_400 }
        let (service, kek) = try Self.plantedService("refresh.shorter")
        let payload = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow())
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        let session = try #require(sessionCache().peekForTests(service: service, source: .payload(payload)))

        SessionTestSeams.policy = Self.policy { $0.refreshSeconds = 60; $0.maxRefreshFailures = 3; $0.idleSeconds = 86_400 }
        SessionTestSeams.setHang(true)
        SessionTestSeams.advance(seconds: 3_600)
        sessionRefreshTick()
        let deadline = ContinuousClock.now + .seconds(10)
        while session.schedule.withLock({ session.scheduleRefreshNs }) != 60 * nanosecondsPerSecond && ContinuousClock.now < deadline { usleep(1_000) }
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0, "while the attempt runs")
        SessionTestSeams.setHang(false)
        #expect(SessionTestSeams.settle())
        #expect(session.schedule.withLock { session.nextDue } == (10_000 + 3_600 + 60) * nanosecondsPerSecond)
        for _ in 0..<6 {
            Self.refreshRound(60)
            #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == 0)
        }
        #expect(session.status == .active && Self.events(2009, service).isEmpty)
        // And it is the new interval that expires it once refreshes stop.
        SessionTestSeams.advance(seconds: 60 * 4 + 1)
        #expect(Self.encryptWrapped(service, payload, Self.aes, [1]).status == HKDFGuardStatus.sessionSuspended.rawValue)
    }

    @available(macOS 26.0, *)
    @Test func unwrapRefusesAnExpiredDekBeforeWritingIt() throws {
        let (service, kek) = try Self.plantedService("age.unwrap")
        let dek = Self.randomDek()
        let old = try Self.sealed(dek, kek, service: service, createdAt: wallClockNow() - 1_000)
        let ahead = try Self.sealed(dek, kek, service: service, createdAt: wallClockNow() + 1_000)
        let limited = Self.payloadPolicy { $0.ages = DekAgeLimits(encryptMaxAge: 60, maxAge: 120) }
        MachineScopeTestOverrides.$policy.withValue(limited) {
            let expired = Self.unwrap(service, old)
            #expect(expired.status == HKDFGuardStatus.payloadExpired.rawValue && expired.zeroed)
            #expect(Self.unwrap(service, ahead).status == HKDFGuardStatus.payloadExpired.rawValue)
            let fresh = Self.sealed(dek, kek, service: service, createdAt: wallClockNow() - 100, orFail: ())
            #expect(Self.unwrap(service, fresh).dek == dek, "the encrypt limit does not apply to unwrap")
        }
        #expect(Self.events(2014, service).contains { $0.contains("op=hkdfguard_unwrap_dek") && $0.contains("payload_sha256=") })
        #expect(Self.unwrap(service, old).dek == dek, "no limit, no refusal")
        MachineScopeTestOverrides.$policy.withValue(.invalid("tests")) {
            #expect(Self.unwrap(service, old).status == HKDFGuardStatus.policyInvalid.rawValue)
        }
    }

    @available(macOS 26.0, *)
    @Test func rewrapKeepsTheDekAndItsAgeInANewPayload() throws {
        let (service, kek) = try Self.plantedService("rewrap.ok")
        let dek = Self.randomDek()
        let created = wallClockNow() - 5_000
        let old = try Self.sealed(dek, kek, service: service, createdAt: created)
        // The encrypt limit doesn't stop a re-wrap.
        let result = MachineScopeTestOverrides.$policy.withValue(Self.payloadPolicy { $0.ages = DekAgeLimits(encryptMaxAge: 60, maxAge: nil) }) {
            Self.rewrap(service, old)
        }
        #expect(result.status == 0 && result.outLen == 133)
        let new = result.payload
        #expect(new != old && new.prefix(33) == old.prefix(33))
        #expect(payloadDekCreatedAt(new) == created)
        #expect(Self.unwrap(service, new).dek == dek)
        #expect(SessionTestSeams.rewrapPage != nil)
        // The probe sees the DEK only in the re-wrap's page and CryptoKit's buffer.
        SessionTestSeams.setProbe(true)
        #expect(Self.rewrap(service, old).status == 0)
        let page = try #require(SessionTestSeams.rewrapPage)
        #expect(!SessionTestSeams.probeRecords.isEmpty && page.count > 0)
        SessionTestSeams.setProbe(false)
        let event = try #require(Self.events(1016, service).first)
        #expect(event.contains("op=hkdfguard_rewrap_dek result=OK"), "\(event)")
        #expect(event.contains("old_payload_sha256=\(Data(SHA256.hash(data: old)).map { String(format: "%02x", $0) }.joined())"), "\(event)")
        #expect(event.contains("dek_created_at=\(created)") && !event.contains("key_file="), "\(event)")
        // Only the wrapped output changes: the same DEK, under the same KEK.
        let fingerprint = kek.fingerprint.map { String(format: "%02x", $0) }.joined()
        #expect(event.contains(" old_kek_fingerprint=\(fingerprint) ") && event.contains(" kek_fingerprint=\(fingerprint) "), "\(event)")
        // Spec §17.7: old_provider before provider. A Mac re-wrap never
        // changes provider, so the record stays at info.
        #expect(event.hasPrefix("[info] event=1016 "), "\(event)")
        #expect(event.contains(" kek_fingerprint=\(fingerprint) old_provider=SECURE_ENCLAVE provider=SECURE_ENCLAVE dek_created_at="), "\(event)")
    }

    // Spec §17.6 step 7: the command-line tool's event 2005 for a key file
    // it re-wrapped but did not replace names the file, and is no 1016.
    @Test func aRewrapThatWasNotPublishedIsRecordedAsAFailureNamingTheKeyFile() {
        let service = "com.hkdfguard.tests.rewrap.notreplaced"
        let status = service.withCString { s in
            "/etc/example/ingest.key".withCString { hkdfguardRewrapNotReplaced(s, HKDFGuardStatus.fileIO.rawValue, $0) }
        }
        #expect(status == 0)
        let failed = Self.events(2005, service)
        #expect(failed.count == 1, "\(failed)")
        #expect(failed.first?.hasPrefix("[error] event=2005 op=hkdfguard_rewrap_dek result=FILE_IO(-34) service=\"\(service)\" ") == true, "\(failed)")
        #expect(failed.first?.contains(" key_file=\"/etc/example/ingest.key\" ") == true, "\(failed)")
        #expect(Self.events(1016, service).isEmpty)
        // Its arguments are checked as the other entry points' are.
        #expect(service.withCString { hkdfguardRewrapNotReplaced($0, 0, nil) } == HKDFGuardStatus.invalidInputLength.rawValue)
        #expect("/k".withCString { hkdfguardRewrapNotReplaced(nil, 0, $0) } == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
    }

    @available(macOS 26.0, *)
    @Test func rewrapChecksInOrderAndZeroesItsOutputOnFailure() throws {
        let (service, kek) = try Self.plantedService("rewrap.order")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        let invalid = HKDFGuardStatus.invalidInputLength.rawValue
        var out = [UInt8](repeating: 0xA5, count: 512)
        var outLen: Int32 = 512
        func call(_ s: String?, _ p: UnsafePointer<UInt8>?, _ len: Int32, _ o: UnsafeMutablePointer<UInt8>?, _ l: UnsafeMutablePointer<Int32>?) -> Int32 {
            Self.withOptionalCString(s) { hkdfguard_rewrap_dek(servicePtr: $0, payloadPtr: p, payloadLen: len, outPtr: o, outLen: l) }
        }
        // 1. Arguments: nothing written.
        #expect(call(service, nil, 133, &out, &outLen) == invalid)
        #expect(payload.withUnsafeBufferPointer { call(service, $0.baseAddress, 0, &out, &outLen) } == invalid)
        #expect(payload.withUnsafeBufferPointer { call(service, $0.baseAddress, 133, &out, nil) } == invalid)
        outLen = -1
        #expect(payload.withUnsafeBufferPointer { call(service, $0.baseAddress, 133, &out, &outLen) } == invalid)
        outLen = 512
        #expect(payload.withUnsafeBufferPointer { call(service, $0.baseAddress, 133, nil, &outLen) } == invalid)
        var shared = payload + [UInt8](repeating: 0xA5, count: 400)
        outLen = 400
        let overlapped = shared.withUnsafeMutableBufferPointer { call(service, $0.baseAddress, 133, $0.baseAddress! + 10, &outLen) }
        #expect(overlapped == invalid && Array(shared.prefix(133)) == payload)
        #expect(out.allSatisfy { $0 == 0xA5 })
        // 2. Service. 3. Capacity, nothing parsed.
        outLen = 512
        #expect(payload.withUnsafeBufferPointer { call("..", $0.baseAddress, 133, &out, &outLen) } == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
        let probe = Self.rewrap(service, payload, capacity: 132)
        #expect(probe.status == HKDFGuardStatus.outputBufferTooSmall.rawValue && probe.outLen == 133)
        outLen = 0
        #expect(payload.withUnsafeBufferPointer { call(service, $0.baseAddress, 133, nil, &outLen) } == HKDFGuardStatus.outputBufferTooSmall.rawValue)
        #expect(outLen == 133)
        // 4. Structure, 5. policy, 6. unwrap, 7. age: `out` zeroed each time.
        let short = Self.rewrap(service, Array(payload.dropLast()))
        #expect(short.status == HKDFGuardStatus.payloadMalformed.rawValue && short.zeroed)
        var suite = payload
        suite[32] = 0x7F
        let unsupported = Self.rewrap(service, suite)
        #expect(unsupported.status == HKDFGuardStatus.unsupportedCiphersuite.rawValue && unsupported.zeroed)
        MachineScopeTestOverrides.$policy.withValue(.invalid("tests")) {
            let refused = Self.rewrap(service, payload)
            #expect(refused.status == HKDFGuardStatus.policyInvalid.rawValue && refused.zeroed)
        }
        var tampered = payload
        tampered[120] ^= 1
        let failed = Self.rewrap(service, tampered)
        #expect(failed.status == HKDFGuardStatus.decryptionFailed.rawValue && failed.zeroed)
        let old = try Self.sealed(Self.randomDek(), kek, service: service, createdAt: wallClockNow() - 1_000)
        MachineScopeTestOverrides.$policy.withValue(Self.payloadPolicy { $0.ages = DekAgeLimits(encryptMaxAge: nil, maxAge: 60) }) {
            let expired = Self.rewrap(service, old)
            #expect(expired.status == HKDFGuardStatus.payloadExpired.rawValue && expired.zeroed)
        }
        // 8. The wrap: the KEK gone between the unwrap and the wrap.
        let gone = RewrapTestSeam.$beforeSeal.withValue({ SessionTestSeams.plantKEK(nil, service: service) }) {
            Self.rewrap(service, payload)
        }
        #expect(gone.status == HKDFGuardStatus.kekNotFound.rawValue && gone.zeroed)
        // The KEK replaced between the unwrap and the wrap: refused, never
        // moved to, since a re-wrap keeps the KEK.
        SessionTestSeams.plantKEK(kek, service: service)
        let other = try Self.softwareKEK()
        let replaced = RewrapTestSeam.$beforeSeal.withValue({ SessionTestSeams.plantKEK(other, service: service) }) {
            Self.rewrap(service, payload)
        }
        #expect(replaced.status == HKDFGuardStatus.fingerprintMismatch.rawValue && replaced.zeroed)
        SessionTestSeams.plantKEK(kek, service: service)
        let unknown = Self.rewrap(Self.service("rewrap.nokek"), payload)
        #expect(unknown.status != 0 && unknown.zeroed)
        let failures = Self.records("op=hkdfguard_rewrap_dek").filter { $0.contains("service=\"\(service)\"") && !$0.contains("event=2014") }
        #expect(!failures.isEmpty)
        #expect(Self.events(1016, service).isEmpty)
    }

    @available(macOS 26.0, *)
    @Test func rewrapRefusesWhenItsMemoryCantBeLockedAndThePolicyRequiresIt() throws {
        let (service, _) = try Self.plantedService("rewrap.lock")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        // No memory-lock limit can be lowered for one task: the policy's
        // rule is what's under test, through the page's own seam.
        DeliveryTestSeams.$dekPageCannotBeLocked.withValue(true) {
            let refused = Self.rewrap(service, payload)
            #expect(refused.status == HKDFGuardStatus.memoryProtectionFailed.rawValue && refused.zeroed)
            MachineScopeTestOverrides.$policy.withValue(Self.payloadPolicy { $0.requireLockedMemory = false }) {
                #expect(Self.rewrap(service, payload).status == 0)
            }
        }
    }

    @available(macOS 26.0, *)
    @Test func theCommandLineToolsRewrapEntryPointsLeaveEvent1016ToTheReplacement() throws {
        let (service, _) = try Self.plantedService("rewrap.cli")
        let payload = try Self.wrap(Self.randomDek(), service: service)
        var new = [UInt8](repeating: 0, count: 133)
        let invalid = HKDFGuardStatus.invalidInputLength.rawValue
        #expect(service.withCString { hkdfguardRewrapKeyFile($0, nil, 133, &new) } == invalid)
        #expect(service.withCString { hkdfguardRewrapKeyFile($0, payload, 0, &new) } == invalid)
        #expect(service.withCString { hkdfguardRewrapKeyFile($0, payload, 133, nil) } == invalid)
        #expect(hkdfguardRewrapKeyFile(nil, payload, 133, &new) == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
        #expect(service.withCString { hkdfguardRewrapKeyFile($0, payload, 132, &new) } == HKDFGuardStatus.payloadMalformed.rawValue)
        #expect(service.withCString { hkdfguardRewrapKeyFile($0, payload, 133, &new) } == 0)
        #expect(payloadDekCreatedAt(new) == payloadDekCreatedAt(payload))
        #expect(Self.events(1016, service).isEmpty, "1016 waits for the key file")

        #expect(service.withCString { hkdfguardRewrapReplaced($0, nil, new, "/k") } == invalid)
        #expect(service.withCString { hkdfguardRewrapReplaced($0, payload, nil, "/k") } == invalid)
        #expect(service.withCString { hkdfguardRewrapReplaced($0, payload, new, nil) } == invalid)
        #expect(hkdfguardRewrapReplaced(nil, payload, new, "/k") == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
        #expect(service.withCString { hkdfguardRewrapReplaced($0, payload, new, "/keys/svc.key") } == 0)
        let event = try #require(Self.events(1016, service).first)
        #expect(event.contains("key_file=\"/keys/svc.key\""), "\(event)")
    }
}

extension HkdfGuardSessionTests {
    /// `sealed`, for use inside a non-throwing closure.
    static func sealed(_ dek: [UInt8], _ kek: KEK, service: String, createdAt: UInt64, orFail: Void) -> [UInt8] {
        let sealed = dek.withUnsafeBytes { sealDek($0, kek: kek, service: service, createdAt: createdAt) }
        return Array(sealed.payload ?? Data())
    }
}
