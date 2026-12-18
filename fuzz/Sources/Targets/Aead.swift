//
//  Aead.swift -- fuzz targets `decrypt`, `encrypt_round_trip`, `aead_threads`,
//  `session_states`, `aead_format`, `decrypt_wrapped`, `wrapped_threads`
//
//  hkdfguard_encrypt and hkdfguard_decrypt (docs/specs/aead-sessions-v1.md
//  section 11.4), through the key file sessions they open.
//
//  decrypt             a fixed key file; the input supplies the algorithm,
//                      the AAD, the value text and the output buffer. Every
//                      answer is checked against an oracle written here with
//                      CryptoKit and Foundation: OK only for a value that
//                      really opens under the key file's DEK, with exactly
//                      that plaintext; `out` zeroed on every other failure,
//                      and untouched on BUFFER_TOO_SMALL.
//  encrypt_round_trip  arbitrary plaintext, AAD and algorithm: the value is
//                      strict base64 of exactly HKDFGUARD_AEAD_VALUE_LEN(n)
//                      characters, NUL-terminated, opens with CryptoKit, and
//                      decrypts back to the input.
//  aead_threads        several threads encrypting and decrypting over three
//                      key files while the harness drives refreshes, the
//                      clock (idle evictions, hard expiry) and key file
//                      replacements, or leaves the refreshing to the
//                      library's own thread. No crash, no hang, and every
//                      answer one the state allows.
//  session_states      one thread, so every answer can be held to a model:
//                      refreshes that succeed, fail, hang or reveal another
//                      DEK; suspension and resumption; hard expiry and idle
//                      eviction; the session and encryption limits; key
//                      memory that can't be locked; key files replaced,
//                      damaged or removed; a KEK revoked or replaced under a
//                      session; the caller's identity changed, so that each
//                      identity has its own sessions and a refresh under
//                      other credentials fails. A suspended session holds no key bytes, and
//                      every reveal goes into the protected slab.
//  aead_format         aeadSeal, aeadOpen and strictBase64Decode themselves,
//                      with keys, buffers and texts of any size.
//  decrypt_wrapped     hkdfguard_decrypt_wrapped (section 16.2.3): the
//                      payload genuine, edited, arbitrary, over-long or
//                      NULL, with the service, algorithm, AAD, value and
//                      buffer; held to the order of checks, and to the
//                      oracle for the harness's own payloads.
//  wrapped_threads     the wrapped-key calls from several threads over four
//                      payloads of one DEK and its key file: round trips,
//                      cross-decryption, releases racing the calls, and
//                      corrupted payloads.
//

import Foundation
import CryptoKit

// MARK: - Shared

private let ALG_AES: Int32 = 1
private let ALG_CHACHA: Int32 = 2
private let OVERHEAD = 28
private let ALGORITHM_UNSUPPORTED = HKDFGuardStatus.algorithmUnsupported.rawValue
private let CIPHERTEXT_MALFORMED = HKDFGuardStatus.ciphertextMalformed.rawValue
private let CIPHERTEXT_AUTH_FAILED = HKDFGuardStatus.ciphertextAuthFailed.rawValue
private let SESSION_SUSPENDED = HKDFGuardStatus.sessionSuspended.rawValue

/// HKDFGUARD_AEAD_VALUE_LEN, restated.
private func valueLength(_ n: Int) -> Int { 4 * ((n + OVERHEAD + 2) / 3) }

/// K_chacha, restated from the spec (section 3.2).
private func chachaKey(_ dek: [UInt8]) -> SymmetricKey {
    let input: [UInt8] = [0, 0, 0, 1] + Array("hkdfguard-aead-v1".utf8) + [0x00, 0x02, 0, 0, 1, 0]
    return SymmetricKey(data: Data(HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: dek))))
}

/// Strict padded standard base64, judged without the library's decoder:
/// Foundation decodes it, and only the canonical text re-encodes the same.
private func strictDecode(_ text: [UInt8]) -> Data? {
    guard !text.isEmpty, text.count % 4 == 0, let string = String(bytes: text, encoding: .ascii),
          let data = Data(base64Encoded: string), data.base64EncodedString() == string else {
        return nil
    }
    return data
}

/// What a value opens to under `dek`, as CryptoKit says: the plaintext, or
/// nil when the tag doesn't verify.
private func oracleOpen(_ algorithm: Int32, dek: [UInt8], aad: [UInt8], decoded: Data) -> [UInt8]? {
    do {
        if algorithm == ALG_AES {
            return Array(try AES.GCM.open(AES.GCM.SealedBox(combined: decoded), using: SymmetricKey(data: dek), authenticating: Data(aad)))
        }
        return Array(try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: decoded), using: chachaKey(dek), authenticating: Data(aad)))
    } catch {
        return nil
    }
}

/// A value sealed here, with CryptoKit and a random nonce.
private func oracleSeal(_ algorithm: Int32, dek: [UInt8], aad: [UInt8], plaintext: [UInt8]) -> [UInt8] {
    let combined: Data?
    if algorithm == ALG_AES {
        combined = try? AES.GCM.seal(Data(plaintext), using: SymmetricKey(data: dek), authenticating: Data(aad)).combined
    } else {
        combined = try? ChaChaPoly.seal(Data(plaintext), using: chachaKey(dek), authenticating: Data(aad)).combined
    }
    guard let combined else { finding("harness: CryptoKit could not seal") }
    return Array(combined.base64EncodedString().utf8)
}

/// One key file under `SERVICE`, holding `knownDek`, made once.
private let aeadKeyFile: String = {
    let path = fuzzDirectory + "/aead-key.bin"
    writeFile(path, genuinePayload, mode: 0o600)
    return path
}()

/// Once per process: no refresher thread (the harnesses step it), so a run
/// is the same however long the process has lived.
private let aeadSetupOnce: Void = {
    setup()
    SessionTestSeams.manual = true
    _ = aeadKeyFile
}()

// nonisolated(unsafe): read and written only by the engine's one calling
// thread, one input at a time.
nonisolated(unsafe) private var runsSinceReset = 0

/// Budgets count every encryption of a key for the life of the process;
/// a long campaign must not reach the limit it is not testing. And the
/// session clock stands still: with no refresher (manual) a session on the
/// real clock passes its hard expiry, R x (F + 1) = 240 seconds, a few
/// minutes into a campaign, and every call after is SESSION_SUSPENDED.
private func bound() {
    if SessionTestSeams.clock == nil {
        SessionTestSeams.clock = 1_000_000 * nanosecondsPerSecond
    }
    runsSinceReset += 1
    if runsSinceReset >= 1 << 20 {
        runsSinceReset = 0
        sessionCache().resetForTests()
    }
}

/// hkdfguard_decrypt of `value` into the buffer `call` describes. The value
/// and AAD get one spare byte each, so an empty one still has an address
/// unless `null` asks for NULL.
private func decrypt(_ algorithm: Int32, aad: [UInt8], aadNull: Bool = false, value: [UInt8], valueNull: Bool = false,
                     _ call: Call, path: String = aeadKeyFile, service: String = SERVICE) -> Ret {
    service.withCString { s in
        path.withCString { p in
            (aad + [0]).withUnsafeBufferPointer { a in
                (value + [0]).withUnsafeBufferPointer { v in
                    withBuffer(call) { out, outLen in
                        v.withMemoryRebound(to: CChar.self) { vc in
                            hkdfguard_decrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm,
                                              aadPtr: aadNull ? nil : a.baseAddress, aadLen: Int32(aad.count),
                                              valuePtr: valueNull ? nil : vc.baseAddress, valueLen: Int32(value.count),
                                              outPtr: out, outLen: outLen)
                        }
                    }
                }
            }
        }
    }
}

private func encrypt(_ algorithm: Int32, aad: [UInt8], aadNull: Bool = false, plaintext: [UInt8], _ call: Call,
                     path: String = aeadKeyFile, service: String = SERVICE) -> Ret {
    service.withCString { s in
        path.withCString { p in
            (aad + [0]).withUnsafeBufferPointer { a in
                (plaintext + [0]).withUnsafeBufferPointer { pt in
                    withBuffer(call) { out, outLen in
                        hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm,
                                          aadPtr: aadNull ? nil : a.baseAddress, aadLen: Int32(aad.count),
                                          plaintextPtr: pt.baseAddress, plaintextLen: Int32(plaintext.count),
                                          outPtr: out.map { UnsafeMutableRawPointer($0).assumingMemoryBound(to: CChar.self) },
                                          outLen: outLen)
                    }
                }
            }
        }
    }
}

/// The AEAD calls' buffer contract (spec section 4.3): never past the
/// capacity; BUFFER_TOO_SMALL writes nothing but the size; every other
/// failure zeroes the declared capacity and leaves *out_len alone.
private func checkAeadContract(_ ret: Ret, _ call: Call, _ what: String, file: StaticString = #fileID, line: UInt = #line) {
    func require(_ condition: Bool, _ message: @autoclosure () -> String) {
        check(condition, "\(what): \(message())", file: file, line: line)
    }
    require(HKDFGuardStatus(rawValue: ret.rc) != nil, "returned \(ret.rc), which hkdfguard.h does not define")
    require(ret.rc != INTERNAL_ERROR, "INTERNAL_ERROR")
    require(ret.canaryIntact, "wrote past the declared capacity \(call.cap) (rc \(statusName(ret.rc)))")
    if call.outLenNull || call.cap < 0 || (call.outNull && call.cap > 0) {
        require(ret.rc == INVALID_ARGUMENT, "a NULL out_len, a negative capacity or a NULL out with a capacity must be INVALID_ARGUMENT, not \(statusName(ret.rc))")
    }
    if call.outLenNull {
        require(ret.untouched, "out_len NULL, but the buffer was written")
        return
    }
    let outLen = ret.outLen ?? call.capacity
    switch ret.rc {
    case OK:
        require(outLen >= 0 && outLen <= max(call.capacity, 0), "OK but *out_len \(outLen) exceeds the capacity \(call.cap)")
    case BUFFER_TOO_SMALL:
        require(outLen > call.capacity, "BUFFER_TOO_SMALL asks for \(outLen), not more than \(call.cap)")
        require(ret.untouched, "BUFFER_TOO_SMALL wrote to the buffer")
    default:
        require(outLen == call.capacity, "\(statusName(ret.rc)) changed *out_len from \(call.cap) to \(outLen)")
        require(call.outNull || ret.zeroed, "\(statusName(ret.rc)) left bytes in the caller's buffer")
    }
}

// MARK: - decrypt

private enum DecryptMode {
    /// The value text as the input gives it.
    case raw(value: [UInt8])
    /// A value sealed here, then one byte XORed (0: none) and the text cut.
    case sealed(plaintext: [UInt8], patchAt: UInt16, xor: UInt8, cut: UInt8)
}

private func runDecrypt(_ data: [UInt8]) {
    _ = aeadSetupOnce
    bound()
    var input = FuzzInput(data)
    let algorithmChoice = input.u8()
    let algorithm: Int32 = algorithmChoice < 120 ? ALG_AES : algorithmChoice < 240 ? ALG_CHACHA : Int32(input.i16())
    let aad = input.blob(max: 256)
    let aadNull = aad.isEmpty && input.bool()
    let call = Call.decode(&input)
    let mode: DecryptMode = input.bool()
        ? .sealed(plaintext: input.blob(max: 512), patchAt: input.u16(), xor: input.u8(), cut: input.u8())
        : .raw(value: input.rest())

    var value: [UInt8]
    switch mode {
    case .raw(let text):
        value = text
    case .sealed(let plaintext, let patchAt, let xor, let cut):
        guard algorithm == ALG_AES || algorithm == ALG_CHACHA else { return }
        value = oracleSeal(algorithm, dek: knownDek, aad: aad, plaintext: plaintext)
        if xor != 0, !value.isEmpty {
            value[Int(patchAt) % value.count] ^= xor
        }
        if cut != 0 {
            value.removeLast(min(Int(cut % 8), value.count))
        }
    }

    let ret = decrypt(algorithm, aad: aad, aadNull: aadNull, value: value, call)
    checkAeadContract(ret, call, "decrypt")
    let allowed: Set<Int32> = [OK, CIPHERTEXT_MALFORMED, CIPHERTEXT_AUTH_FAILED, ALGORITHM_UNSUPPORTED, BUFFER_TOO_SMALL, INVALID_ARGUMENT]
    check(allowed.contains(ret.rc), "decrypt returned \(statusName(ret.rc))")

    // The oracle, in the spec's order of checks (section 4.4).
    let expected: Int32
    var plaintext: [UInt8]?
    if call.outLenNull || call.cap < 0 || (call.outNull && call.cap > 0) {
        expected = INVALID_ARGUMENT
    } else if algorithm != ALG_AES && algorithm != ALG_CHACHA {
        expected = ALGORITHM_UNSUPPORTED
    } else if let decoded = strictDecode(value), decoded.count >= OVERHEAD {
        if Int(call.cap) < decoded.count - OVERHEAD {
            expected = BUFFER_TOO_SMALL
        } else {
            plaintext = oracleOpen(algorithm, dek: knownDek, aad: aad, decoded: decoded)
            expected = plaintext == nil ? CIPHERTEXT_AUTH_FAILED : OK
        }
    } else {
        expected = CIPHERTEXT_MALFORMED
    }
    check(ret.rc == expected, "decrypt returned \(statusName(ret.rc)), the oracle says \(statusName(expected))")
    if ret.rc == OK {
        check(ret.written == plaintext, "decrypt's plaintext is not CryptoKit's")
    }
}

private func decryptSeeds() -> [NamedSeed] {
    var seeds: [NamedSeed] = []
    func raw(_ name: String, algorithm: UInt8, aad: [UInt8] = [], cap: Int16 = 1024, _ value: String) {
        seeds.append(NamedSeed(name) { seed in
            seed.u8(algorithm)
            if algorithm >= 240 { seed.i16(3) }
            seed.blob(aad)
            if aad.isEmpty { seed.bool(false) }
            Call(cap: cap).encode(seed)
            seed.bool(false).rest(Array(value.utf8))
        })
    }
    func sealed(_ name: String, algorithm: UInt8, aad: [UInt8] = [], aadNull: Bool = false, cap: Int16 = 1024,
                _ plaintext: [UInt8], patchAt: UInt16 = 0, xor: UInt8 = 0, cut: UInt8 = 0) {
        seeds.append(NamedSeed(name) { seed in
            seed.u8(algorithm).blob(aad)
            if aad.isEmpty { seed.bool(aadNull) }
            Call(cap: cap).encode(seed)
            seed.bool(true).blob(plaintext).u16(patchAt).u8(xor).u8(cut)
        })
    }
    let text = Array("Server=db.internal;Password=correct horse battery staple".utf8)
    for (name, alg) in [("aes", UInt8(0)), ("chacha", UInt8(200))] {
        sealed("\(name)-genuine", algorithm: alg, aad: Array("orders/v1".utf8), text)
        sealed("\(name)-empty-plaintext", algorithm: alg, [])
        sealed("\(name)-null-aad", algorithm: alg, aadNull: true, text)
        sealed("\(name)-tag-flipped", algorithm: alg, text, patchAt: UInt16(valueLength(text.count) - 3), xor: 1)
        sealed("\(name)-nonce-flipped", algorithm: alg, text, patchAt: 0, xor: 2)
        sealed("\(name)-truncated", algorithm: alg, text, cut: 4)
        sealed("\(name)-padding-cut", algorithm: alg, text, cut: 1)
        sealed("\(name)-cap-exact", algorithm: alg, cap: Int16(text.count), text)
        sealed("\(name)-cap-short", algorithm: alg, cap: Int16(text.count - 1), text)
        sealed("\(name)-cap-zero", algorithm: alg, cap: 0, text)
        sealed("\(name)-cap-negative", algorithm: alg, cap: -1, text)
    }
    raw("bad-base64", algorithm: 0, "not*base64")
    raw("enc-prefix", algorithm: 0, "enc::v3::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    raw("too-short", algorithm: 0, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    raw("unpadded", algorithm: 0, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    raw("url-safe", algorithm: 0, "-_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    raw("embedded-nul", algorithm: 0, "AAAAAAAA\0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    raw("trailing-newline", algorithm: 0, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
    raw("noncanonical-bits", algorithm: 0, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB==")
    raw("empty", algorithm: 0, "")
    raw("unknown-algorithm", algorithm: 250, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    return seeds
}

let decryptTarget = FuzzTarget(name: "decrypt", run: runDecrypt, seeds: decryptSeeds)

// MARK: - encrypt_round_trip

private func runEncryptRoundTrip(_ data: [UInt8]) {
    _ = aeadSetupOnce
    bound()
    var input = FuzzInput(data)
    let choice = input.u8()
    let algorithm: Int32 = choice < 120 ? ALG_AES : choice < 240 ? ALG_CHACHA : Int32(input.i16())
    let aad = input.blob(max: 512)
    let aadNull = aad.isEmpty && input.bool()
    let plaintext = input.rest()
    let needed = valueLength(plaintext.count) + 1
    guard needed <= Int(Int16.max) else { return }

    let ret = encrypt(algorithm, aad: aad, aadNull: aadNull, plaintext: plaintext, Call(cap: Int16(needed)))
    checkAeadContract(ret, Call(cap: Int16(needed)), "encrypt")
    guard algorithm == ALG_AES || algorithm == ALG_CHACHA else {
        check(ret.rc == ALGORITHM_UNSUPPORTED, "encrypt with algorithm \(algorithm): \(statusName(ret.rc))")
        return
    }
    check(ret.rc == OK, "encrypt: \(statusName(ret.rc))")
    check(Int(ret.outLen ?? -1) == needed - 1, "encrypt wrote \(String(describing: ret.outLen)) characters, not \(needed - 1)")
    check(ret.buffer[needed - 1] == 0, "the value is not NUL-terminated")
    let value = ret.written
    guard let decoded = strictDecode(value) else { finding("encrypt wrote text that is not strict padded base64") }
    check(decoded.count == plaintext.count + OVERHEAD, "the value decodes to \(decoded.count) bytes")
    check(oracleOpen(algorithm, dek: knownDek, aad: aad, decoded: decoded) == plaintext, "CryptoKit does not open the value to the plaintext")

    let back = decrypt(algorithm, aad: aad, aadNull: aadNull, value: value, Call(cap: Int16(max(plaintext.count, 1))))
    check(back.rc == OK && back.written == plaintext, "decrypt of a fresh value: \(statusName(back.rc))")
    let other = decrypt(algorithm == ALG_AES ? ALG_CHACHA : ALG_AES, aad: aad, value: value, Call(cap: Int16(max(plaintext.count, 1))))
    check(other.rc == CIPHERTEXT_AUTH_FAILED && other.zeroed, "a value opened under the other algorithm: \(statusName(other.rc))")
    // The size probe.
    let probe = encrypt(algorithm, aad: aad, plaintext: plaintext, Call(cap: 0, outNull: true))
    check(probe.rc == BUFFER_TOO_SMALL && probe.outLen == Int32(needed), "encrypt's size probe: \(statusName(probe.rc)), \(String(describing: probe.outLen))")
    checkArgumentErrors(algorithm, aad: aad, plaintext: plaintext, value: value)
}

/// One of the pointers or lengths wrong, with everything else as in a call
/// that works: the answer is the argument's own (spec section 4.3's order),
/// and the buffer is zeroed, or untouched when there is no capacity to zero.
private func checkArgumentErrors(_ algorithm: Int32, aad: [UInt8], plaintext: [UInt8], value: [UInt8]) {
    struct Wrong {
        var name: String
        var serviceNull = false, pathNull = false, pathEmpty = false, badService = false
        var inputNull = false, inputLength: Int32?, aadNull = false, aadLength: Int32?
        var call = Call.full
        var expected: Int32
    }
    let cases = [
        Wrong(name: "NULL service", serviceNull: true, expected: INVALID_SERVICE_NAME),
        Wrong(name: "a service that is no name", badService: true, expected: INVALID_SERVICE_NAME),
        Wrong(name: "NULL path", pathNull: true, expected: INVALID_ARGUMENT),
        Wrong(name: "empty path", pathEmpty: true, expected: INVALID_ARGUMENT),
        Wrong(name: "NULL input with a length", inputNull: true, inputLength: 1, expected: INVALID_ARGUMENT),
        Wrong(name: "negative input length", inputLength: -1, expected: INVALID_ARGUMENT),
        Wrong(name: "NULL AAD with a length", aadNull: true, aadLength: 1, expected: INVALID_ARGUMENT),
        Wrong(name: "negative AAD length", aadLength: -1, expected: INVALID_ARGUMENT),
        Wrong(name: "NULL out_len", call: Call(cap: 1024, outLenNull: true), expected: INVALID_ARGUMENT),
        Wrong(name: "negative capacity", call: Call(cap: -1), expected: INVALID_ARGUMENT),
        Wrong(name: "NULL out with a capacity", call: Call(cap: 1024, outNull: true), expected: INVALID_ARGUMENT),
    ]
    for wrong in cases {
        for decrypting in [false, true] {
            let input = decrypting ? value : plaintext
            let ret = (wrong.badService ? "not a service" : SERVICE).withCString { s in
                (wrong.pathEmpty ? "" : aeadKeyFile).withCString { p in
                    (aad + [0]).withUnsafeBufferPointer { a in
                        (input + [0]).withUnsafeBufferPointer { i in
                            withBuffer(wrong.call) { out, outLen in
                                let service = wrong.serviceNull ? nil : s
                                let path = wrong.pathNull ? nil : p
                                let aadPtr = wrong.aadNull ? nil : a.baseAddress
                                let aadLen = wrong.aadLength ?? Int32(aad.count)
                                let inputLen = wrong.inputLength ?? Int32(input.count)
                                if decrypting {
                                    return i.withMemoryRebound(to: CChar.self) { text in
                                        hkdfguard_decrypt(servicePtr: service, keyFilePathPtr: path, algorithm: algorithm, aadPtr: aadPtr, aadLen: aadLen,
                                                          valuePtr: wrong.inputNull ? nil : text.baseAddress, valueLen: inputLen, outPtr: out, outLen: outLen)
                                    }
                                }
                                return hkdfguard_encrypt(servicePtr: service, keyFilePathPtr: path, algorithm: algorithm, aadPtr: aadPtr, aadLen: aadLen,
                                                         plaintextPtr: wrong.inputNull ? nil : i.baseAddress, plaintextLen: inputLen,
                                                         outPtr: out.map { UnsafeMutableRawPointer($0).assumingMemoryBound(to: CChar.self) }, outLen: outLen)
                            }
                        }
                    }
                }
            }
            let what = "\(decrypting ? "decrypt" : "encrypt") with \(wrong.name)"
            checkAeadContract(ret, wrong.call, what)
            check(ret.rc == wrong.expected, "\(what): \(statusName(ret.rc)), expected \(statusName(wrong.expected))")
        }
    }
    // The output buffer laid over an input: refused, and nothing written,
    // as zeroing the buffer would destroy the caller's input.
    for decrypting in [false, true] {
        var shared = [UInt8](repeating: FILL, count: 256)
        var sharedLen = Int32(shared.count)
        let rc = SERVICE.withCString { s in
            aeadKeyFile.withCString { p in
                shared.withUnsafeMutableBytes { b -> Int32 in
                    guard let base = b.baseAddress else { return OK }
                    let input = UnsafeRawPointer(base) + 8
                    if decrypting {
                        return hkdfguard_decrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm, aadPtr: nil, aadLen: 0,
                                                 valuePtr: input.assumingMemoryBound(to: CChar.self), valueLen: 40,
                                                 outPtr: base.assumingMemoryBound(to: UInt8.self), outLen: &sharedLen)
                    }
                    return hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm, aadPtr: nil, aadLen: 0,
                                             plaintextPtr: input.assumingMemoryBound(to: UInt8.self), plaintextLen: 16,
                                             outPtr: base.assumingMemoryBound(to: CChar.self), outLen: &sharedLen)
                }
            }
        }
        let what = decrypting ? "decrypt" : "encrypt"
        check(rc == INVALID_ARGUMENT, "\(what) into its own input: \(statusName(rc))")
        check(shared.allSatisfy { $0 == FILL } && sharedLen == 256, "\(what) refused an overlapping buffer but wrote to it")
    }
}

private func encryptRoundTripSeeds() -> [NamedSeed] {
    var seeds: [NamedSeed] = []
    for (name, alg) in [("aes", UInt8(0)), ("chacha", UInt8(200))] {
        for length in [0, 1, 15, 16, 17, 255, 4096] {
            for (aadName, aad) in [("", [UInt8]()), ("-aad", Array("orders/v1".utf8))] {
                seeds.append(NamedSeed("\(name)-\(length)\(aadName)") { seed in
                    seed.u8(alg).blob(aad)
                    if aad.isEmpty { seed.bool(false) }
                    seed.rest((0..<length).map { UInt8(truncatingIfNeeded: $0 &* 7) })
                })
            }
        }
        seeds.append(NamedSeed("\(name)-null-aad") { $0.u8(alg).blob([]).bool(true).rest(Array("x".utf8)) })
    }
    for algorithm: Int16 in [0, 3, 127, 128, 129, -1] {
        seeds.append(NamedSeed("algorithm-\(algorithm)") { $0.u8(250).i16(algorithm).blob([]).bool(false).rest([1, 2, 3]) })
    }
    return seeds
}

let encryptRoundTripTarget = FuzzTarget(name: "encrypt_round_trip", run: runEncryptRoundTrip, seeds: encryptRoundTripSeeds)

// MARK: - aead_threads

private let threadFiles = 3
private let maxAeadThreads = 4
private let maxAeadOps = 32

/// The key files the threads share, by index, and how many times each has
/// been replaced in this run (a value sealed before a replacement may no
/// longer open).
private let replacements = KeyFileReplacements()

private final class KeyFileReplacements: @unchecked Sendable {
    // @unchecked: `generations` is guarded by `lock`.
    private let lock = NSLock()
    private var generations = [Int](repeating: 0, count: threadFiles)

    func generation(_ file: Int) -> Int {
        lock.lock()
        defer { lock.unlock() }
        return generations[file]
    }

    /// Every file back to the genuine payload (`knownDek`), never replaced:
    /// between runs, with no session open.
    func restore() {
        lock.lock()
        defer { lock.unlock() }
        for file in 0..<threadFiles {
            writeFile(threadFilePath(file), genuinePayload, mode: 0o600)
            generations[file] = 0
        }
    }

    /// Replaces key file `file` with another wrap of a fresh DEK.
    func replace(_ file: Int) {
        lock.lock()
        defer { lock.unlock() }
        let dek = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
        let ret = wrap(.fuzz, dek: dek, call: .full)
        check(ret.rc == OK, "harness: wrap for a replacement: \(statusName(ret.rc))")
        let temp = threadFilePath(file) + ".new"
        writeFile(temp, ret.written, mode: 0o600)
        check(rename(temp, threadFilePath(file)) == 0, "harness: rename over a key file")
        generations[file] += 1
    }
}

private func threadFilePath(_ file: Int) -> String {
    fuzzDirectory + "/aead-thread-\(file).bin"
}

private enum ThreadOp {
    case roundTrip(file: Int, chacha: Bool, plaintext: [UInt8])
    case tick
    case advance(seconds: UInt16)
    case replace(file: Int)
    case end(file: Int)
    /// The library's own refresher thread takes over the ticking, or
    /// hands it back.
    case ownRefresher(Bool)

    static let count = 6

    static func decode(_ input: inout FuzzInput) -> ThreadOp {
        switch input.choice(9) {
        case 8: return .ownRefresher(input.bool())
        case 0, 1, 2, 3: return .roundTrip(file: input.choice(threadFiles), chacha: input.bool(), plaintext: input.blob(max: 64))
        case 4: return .tick
        case 5: return .advance(seconds: input.u16())
        case 6: return .replace(file: input.choice(threadFiles))
        default: return .end(file: input.choice(threadFiles))
        }
    }

    func encode(_ seed: Seed) {
        switch self {
        case .roundTrip(let file, let chacha, let plaintext): seed.choice(0).choice(file).bool(chacha).blob(plaintext)
        case .tick: seed.choice(4)
        case .advance(let seconds): seed.choice(5).u16(seconds)
        case .replace(let file): seed.choice(6).choice(file)
        case .end(let file): seed.choice(7).choice(file)
        case .ownRefresher(let on): seed.choice(8).bool(on)
        }
    }
}

private func runThreadOp(_ op: ThreadOp) {
    switch op {
    case .roundTrip(let file, let chacha, let plaintext):
        let algorithm = chacha ? ALG_CHACHA : ALG_AES
        let path = threadFilePath(file)
        let sealed = encrypt(algorithm, aad: [UInt8(file)], plaintext: plaintext, .full, path: path)
        checkAeadContract(sealed, .full, "encrypt")
        // Suspended: the clock passed the hard expiry, or a refresh saw a
        // file mid-replacement fail; the next good refresh resumes it.
        guard sealed.rc != SESSION_SUSPENDED else { return }
        check(sealed.rc == OK, "encrypt under key file \(file): \(statusName(sealed.rc))")
        let opened = decrypt(algorithm, aad: [UInt8(file)], value: sealed.written, .full, path: path)
        checkAeadContract(opened, .full, "decrypt")
        switch opened.rc {
        case OK:
            check(opened.written == plaintext, "decrypt returned another plaintext")
        case CIPHERTEXT_AUTH_FAILED:
            // Only for a file replaced in this run: the value may have been
            // sealed by a session still holding the old DEK, and opened by
            // one a refresh reopened with the new. A file never replaced
            // holds one DEK throughout, so this is a finding.
            check(replacements.generation(file) != 0, "a fresh value failed authentication under a key file never replaced")
        case SESSION_SUSPENDED:
            break
        default:
            finding("decrypt under key file \(file): \(statusName(opened.rc))")
        }
    case .tick:
        sessionRefreshTick()
    case .advance(let seconds):
        SessionTestSeams.advance(seconds: UInt64(seconds % 600))
    case .replace(let file):
        replacements.replace(file)
    case .end(let file):
        if let session = sessionCache().openSessions().first(where: { $0.key.source == .keyFile(Array(threadFilePath(file).utf8)) }) {
            sessionCache().end(session)
        }
    case .ownRefresher(let on):
        // Started by the next session to open; it stops at its next wake
        // once the harness has the ticking back.
        SessionTestSeams.manual = !on
    }
}

private func runAeadThreads(_ data: [UInt8]) {
    _ = aeadSetupOnce
    replacements.restore()
    var input = FuzzInput(data)
    let threadCount = 2 + input.choice(maxAeadThreads - 1)
    let threads = (0..<threadCount).map { _ in
        (0..<input.choice(maxAeadOps + 1)).map { _ in ThreadOp.decode(&input) }
    }
    SessionTestSeams.clock = 1_000_000 * nanosecondsPerSecond
    DispatchQueue.concurrentPerform(iterations: threadCount) { index in
        withNoPolicy { threads[index].forEach(runThreadOp) }
    }
    // Every attempt a tick started has finished (none hang here); then a
    // clean cache, so the next run doesn't depend on this one.
    SessionTestSeams.manual = true
    check(SessionTestSeams.settle(), "a refresh attempt never finished")
    sessionCache().resetForTests()
    SessionTestSeams.clock = nil
}

private func aeadThreadsSeeds() -> [NamedSeed] {
    var seeds: [NamedSeed] = []
    func add(_ name: String, _ threads: [[ThreadOp]]) {
        seeds.append(NamedSeed(name) { seed in
            seed.choice(threads.count - 2)
            for ops in threads {
                seed.choice(ops.count)
                for op in ops { op.encode(seed) }
            }
        })
    }
    let trips: (Int) -> [ThreadOp] = { file in
        (0..<12).map { .roundTrip(file: file, chacha: $0 % 2 == 1, plaintext: [UInt8](repeating: UInt8($0), count: $0 * 3)) }
    }
    add("round-trips", [trips(0), trips(1), trips(2), trips(0)])
    add("ticks-and-trips", [trips(0), [.tick, .advance(seconds: 61), .tick, .advance(seconds: 61), .tick], trips(0)])
    add("replacements", [trips(1), [.replace(file: 1), .advance(seconds: 61), .tick, .replace(file: 1), .advance(seconds: 61), .tick], trips(1)])
    add("idle-evictions", [trips(2), [.advance(seconds: 901), .end(file: 2), .advance(seconds: 901)], trips(2)])
    add("expiry", [trips(0), [.advance(seconds: 241), .advance(seconds: 241)], trips(0), [.tick, .tick]])
    add("ends", [trips(0) + trips(1), [.end(file: 0), .end(file: 1), .end(file: 0), .end(file: 1)]])
    add("own-refresher", [[.ownRefresher(true)] + trips(0) + [.advance(seconds: 61)] + trips(1) + [.advance(seconds: 61)] + trips(2) + [.ownRefresher(false)],
                          trips(0) + trips(1)])
    add("own-refresher-with-replacements", [[.ownRefresher(true)] + trips(1) + [.replace(file: 1), .advance(seconds: 61), .end(file: 1)] + trips(1),
                                            trips(1), [.advance(seconds: 241), .tick, .ownRefresher(false), .tick]])
    return seeds
}

let aeadThreadsTarget = FuzzTarget(name: "aead_threads", run: runAeadThreads, seeds: aeadThreadsSeeds)

// MARK: - session_states

private let SESSION_LIMIT_REACHED = HKDFGuardStatus.sessionLimitReached.rawValue
private let ENCRYPTION_LIMIT_REACHED = HKDFGuardStatus.encryptionLimitReached.rawValue
private let MEMORY_PROTECTION_FAILED = HKDFGuardStatus.memoryProtectionFailed.rawValue
private let KEK_ACCESS_DENIED = HKDFGuardStatus.keychainAccessDenied.rawValue
private let CRYPTO_ERROR = HKDFGuardStatus.encryptionFailed.rawValue

private let stateFiles = 3
private let maxStateOps = 48
private let maxKept = 8

/// The identities a run can switch between: the process's own, another
/// user, and the same user in another set of groups.
private let stateIdentities = 3

private func stateIdentity(_ which: Int) -> SessionIdentity? {
    guard which != 0 else { return nil }
    let (euid, egid) = (geteuid(), getegid())
    return which == 1 ? SessionIdentity(euid: euid &+ 1000, egid: egid, groups: [egid])
        : SessionIdentity(euid: euid, egid: egid, groups: [egid, egid &+ 1000])
}

private func stateFilePath(_ file: Int) -> String {
    fuzzDirectory + "/aead-state-\(file).bin"
}

/// The last key file's service has a KEK of its own, which a run can
/// revoke and replace without touching the one every other target uses.
private let STATES_SERVICE = "com.hkdfguard.fuzz.states"
private let revocableFile = stateFiles - 1

private func stateService(_ file: Int) -> String {
    file == revocableFile ? STATES_SERVICE : SERVICE
}

/// hkdfguard_wrap_dek under `file`'s service: the payload, or nil when the
/// service has no KEK.
private func wrapForStateFile(_ file: Int, _ dek: [UInt8]) -> [UInt8]? {
    let ret = stateService(file).withCString { s in
        dek.withUnsafeBufferPointer { d in
            withBuffer(.full) { out, outLen in hkdfguard_wrap_dek(servicePtr: s, dekPtr: d.baseAddress, dekLen: Int32(dek.count), outPtr: out, outLen: outLen) }
        }
    }
    check(ret.rc == OK || ret.rc == KEK_NOT_FOUND, "harness: wrap for a state file: \(statusName(ret.rc))")
    return ret.rc == OK ? ret.written : nil
}

/// What a refresh attempt is made to fail with (0: nothing).
private let forcedFailures: [Int32] = [0, KEK_ACCESS_DENIED, KEK_NOT_FOUND, CRYPTO_ERROR]

/// The session settings in effect (`SessionTestSeams.policy`).
private enum StatePolicy: Int, CaseIterable {
    case none, invalid, fastAndStrict, failOpen, oneSession, shortIdle, unlockedAllowed

    var load: PolicyLoad? {
        var sessions = SessionPolicy()
        switch self {
        case .none: return nil
        case .invalid: return .invalid("fuzz")
        case .fastAndStrict: sessions.refreshSeconds = 1; sessions.maxRefreshFailures = 1
        case .failOpen: sessions.maxRefreshFailures = 0; sessions.allowFailOpen = true
        case .oneSession: sessions.maxSessions = 1
        case .shortIdle: sessions.idleSeconds = 1
        case .unlockedAllowed: sessions.requireLockedMemory = false
        }
        var policy = MachinePolicy(source: "fuzz", securityAdminGroup: nil, deploymentAdminGroup: nil, machineServices: [:])
        policy.sessions = sessions
        return .loaded(policy)
    }
}

/// What is at a key file's path.
private enum FileState: Int, CaseIterable {
    /// The genuine payload: `knownDek`.
    case genuine
    /// Well formed, with a tag that doesn't verify.
    case tampered
    /// Too short to be a payload.
    case truncated
    /// 32 raw bytes: a key someone wrote unwrapped.
    case plaintextKey
    case missing
    /// The genuine payload, writable by everyone.
    case worldWritable

    /// What opening a session on it fails with (OK: it opens).
    var openStatus: Int32 {
        switch self {
        case .genuine: return OK
        case .tampered: return PAYLOAD_AUTH_FAILED
        case .truncated: return FILE_TOO_SHORT
        case .plaintextKey: return FILE_PLAINTEXT_KEY
        case .missing: return FILE_NOT_FOUND
        case .worldWritable: return FILE_UNTRUSTED
        }
    }
}

private enum StateOp {
    case roundTrip(file: Int, chacha: Bool, plaintext: [UInt8], keep: Bool)
    case openKept(index: Int)
    case tick
    case advance(seconds: UInt16)
    case replace(file: Int)
    case end(file: Int)
    case failRefreshes(choice: Int)
    case hang(Bool)
    case policy(StatePolicy)
    case lowBudget(Bool)
    case lockFails(Bool)
    case freshSlab
    case substituteDek(Bool)
    case setFile(file: Int, state: FileState)
    /// The last file's KEK is removed, as a retired one is.
    case revokeKek
    /// And a new one provisioned under the same service.
    case provisionKek
    /// The process runs as another identity from now on (0: its own), as
    /// after a change of credentials.
    case identity(Int)

    static func decode(_ input: inout FuzzInput) -> StateOp {
        switch input.choice(23) {
        case 22: return .identity(input.choice(stateIdentities))
        case 20: return .revokeKek
        case 21: return .provisionKek
        case 0, 1, 2, 3, 4, 5:
            let file = input.choice(stateFiles)
            let flags = input.u8()
            return .roundTrip(file: file, chacha: flags & 1 == 1, plaintext: input.blob(max: 64), keep: flags & 2 == 2)
        case 6: return .openKept(index: input.choice(maxKept))
        case 7, 8: return .tick
        case 9, 10: return .advance(seconds: input.u16())
        case 11: return .replace(file: input.choice(stateFiles))
        case 12: return .end(file: input.choice(stateFiles))
        case 13: return .failRefreshes(choice: input.choice(forcedFailures.count))
        case 14: return .hang(input.bool())
        case 15: return .policy(StatePolicy(rawValue: input.choice(StatePolicy.allCases.count)) ?? .none)
        case 16: return .lowBudget(input.bool())
        case 17: return input.bool() ? .freshSlab : .lockFails(input.bool())
        case 18: return .substituteDek(input.bool())
        default:
            let file = input.choice(stateFiles)
            return .setFile(file: file, state: FileState(rawValue: input.choice(FileState.allCases.count)) ?? .genuine)
        }
    }

    func encode(_ seed: Seed) {
        switch self {
        case .roundTrip(let file, let chacha, let plaintext, let keep):
            seed.choice(0).choice(file).u8((chacha ? 1 : 0) | (keep ? 2 : 0)).blob(plaintext)
        case .openKept(let index): seed.choice(6).choice(index)
        case .tick: seed.choice(7)
        case .advance(let seconds): seed.choice(9).u16(seconds)
        case .replace(let file): seed.choice(11).choice(file)
        case .end(let file): seed.choice(12).choice(file)
        case .failRefreshes(let choice): seed.choice(13).choice(choice)
        case .hang(let on): seed.choice(14).bool(on)
        case .policy(let policy): seed.choice(15).choice(policy.rawValue)
        case .lowBudget(let on): seed.choice(16).bool(on)
        case .lockFails(let on): seed.choice(17).bool(false).bool(on)
        case .freshSlab: seed.choice(17).bool(true)
        case .substituteDek(let on): seed.choice(18).bool(on)
        case .setFile(let file, let state): seed.choice(19).choice(file).choice(state.rawValue)
        case .revokeKek: seed.choice(20)
        case .provisionKek: seed.choice(21)
        case .identity(let which): seed.choice(22).choice(which)
        }
    }
}

/// One run's model of what the library has been told: enough to say which
/// answers a call may give, and under which DEKs a value may have been
/// sealed. Everything happens on the engine's one thread, and every refresh
/// attempt has finished (or is held by the hang seam, before it has done
/// anything) when a call is made, so an answer outside the model's set is a
/// finding, not a race.
private struct StateModel {
    struct Kept {
        let file: Int
        let algorithm: Int32
        let plaintext: [UInt8]
        let value: [UInt8]
    }

    var files = [FileState](repeating: .genuine, count: stateFiles)
    /// Each file's genuine payload: `knownDek` wrapped for its service at
    /// the start of the run.
    var payloads: [[UInt8]]
    /// The revocable service's KEK: there, and the one the payloads were
    /// wrapped under.
    var kekPresent = true
    var kekReplaced = false
    /// Every DEK each path has held in this run.
    var deks = [[[UInt8]]](repeating: [knownDek], count: stateFiles)
    var kept: [Kept] = []
    var policy = StatePolicy.none
    var lowBudget = false
    var lockFails = false
    /// Sessions may have been opened holding a DEK that is not the file's.
    var substituted = false
    /// Something has happened that can wipe a session's keys: time passing,
    /// a refresh made to fail or hang, a key file changed.
    var maySuspend = false
    var hanging = false
    /// Which identity the process runs as (`stateIdentity`), and how many
    /// it has run as: each holds sessions of its own.
    var identity = 0
    var identitiesUsed: Set<Int> = [0]

    /// The failures a call on `file` may answer with, besides those its
    /// own arguments explain.
    func allowedFailures(file: Int) -> Set<Int32> {
        var allowed: Set<Int32> = []
        if maySuspend { allowed.insert(SESSION_SUSPENDED) }
        if policy == .invalid { allowed.insert(POLICY_INVALID) }
        // The default limit is 8, and every identity's sessions count.
        if policy == .oneSession || identitiesUsed.count * stateFiles > 8 { allowed.insert(SESSION_LIMIT_REACHED) }
        if lockFails && policy != .unlockedAllowed { allowed.insert(MEMORY_PROTECTION_FAILED) }
        if files[file] != .genuine { allowed.insert(files[file].openStatus) }
        if file == revocableFile {
            if !kekPresent { allowed.insert(KEK_NOT_FOUND) }
            // A payload from before the new KEK names the old one.
            if kekReplaced { allowed.insert(KEK_FINGERPRINT_MISMATCH) }
        }
        return allowed
    }
}

private func writeStateFile(_ file: Int, _ state: FileState, genuine: [UInt8]) {
    let path = stateFilePath(file)
    switch state {
    case .genuine: writeFile(path, genuine, mode: 0o600)
    case .tampered:
        var payload = genuine
        payload[WRAPPED_LEN - 1] ^= 0x01
        writeFile(path, payload, mode: 0o600)
    case .truncated: writeFile(path, Array(genuine.prefix(100)), mode: 0o600)
    case .plaintextKey: writeFile(path, knownDek, mode: 0o600)
    case .missing:
        _ = unlink(path)
    case .worldWritable: writeFile(path, genuine, mode: 0o666)
    }
}

/// What must hold of every open session between calls: a suspended one
/// holds no key at all, and an active one holds its keys in one region and
/// nothing in the other (a staged reveal is installed or wiped, never left).
private func checkSessionMemory() {
    func isZero(_ session: Session, _ region: Int) -> Bool {
        UnsafeRawBufferPointer(start: session.slot.region(region), count: SessionSlab.regionSize).allSatisfy { $0 == 0 }
    }
    let sessions = sessionCache().openSessions()
    check(sessions.count <= stateFiles * stateIdentities, "\(sessions.count) sessions are open over \(stateFiles) key files and \(stateIdentities) identities")
    // One session at most for each (identity, service, key file).
    check(Set(sessions.map(\.key)).count == sessions.count, "two sessions are open for one identity and key file")
    for session in sessions {
        session.keys.readLock()
        let status = session.status
        let active = session.active
        let zero = (isZero(session, 0), isZero(session, 1))
        session.keys.unlock()
        switch status {
        case .suspended:
            check(zero.0 && zero.1, "a suspended session still holds key bytes")
        case .active:
            check(active == 0 ? !zero.0 && zero.1 : zero.0 && !zero.1, "an active session's regions are not one key and one wiped region")
        case .ended:
            check(zero.0 && zero.1, "an ended session still holds key bytes")
        }
    }
}

private func runStateOp(_ op: StateOp, _ model: inout StateModel) {
    switch op {
    case .roundTrip(let file, let chacha, let plaintext, let keep):
        let algorithm = chacha ? ALG_CHACHA : ALG_AES
        let path = stateFilePath(file)
        let aad = [UInt8(file)]
        var allowed = model.allowedFailures(file: file)
        if model.lowBudget { allowed.insert(ENCRYPTION_LIMIT_REACHED) }
        let sealed = encrypt(algorithm, aad: aad, plaintext: plaintext, .full, path: path, service: stateService(file))
        checkAeadContract(sealed, .full, "encrypt")
        guard sealed.rc == OK else {
            check(allowed.contains(sealed.rc), "encrypt under key file \(file) (\(model.files[file]), policy \(model.policy)): \(statusName(sealed.rc))")
            return
        }
        // The session that sealed it is this identity's own.
        if let current = SessionIdentity.current() {
            let mine = sessionCache().openSessions().filter { $0.key.source == .keyFile(Array(path.utf8)) && $0.identity == current }
            check(mine.count == 1, "\(mine.count) sessions for the calling identity and key file \(file) after an encrypt that worked")
        }
        // Sealed under a DEK this path has held -- never under another
        // file's, or one nothing wrapped -- unless the harness itself
        // substituted one.
        if !model.substituted {
            guard let decoded = strictDecode(sealed.written) else { finding("encrypt wrote a value that is not strict base64") }
            check(model.deks[file].contains { oracleOpen(algorithm, dek: $0, aad: aad, decoded: decoded) == plaintext },
                  "a value sealed under key file \(file) opens under none of the DEKs the file has held")
        }
        // The same session, with nothing in between: it must open.
        let opened = decrypt(algorithm, aad: aad, value: sealed.written, .full, path: path, service: stateService(file))
        checkAeadContract(opened, .full, "decrypt")
        check(opened.rc == OK && opened.written == plaintext, "decrypt straight after encrypt under key file \(file): \(statusName(opened.rc))")
        if keep && model.kept.count < maxKept {
            model.kept.append(.init(file: file, algorithm: algorithm, plaintext: plaintext, value: sealed.written))
        }
    case .openKept(let index):
        guard index < model.kept.count else { return }
        let kept = model.kept[index]
        let opened = decrypt(kept.algorithm, aad: [UInt8(kept.file)], value: kept.value, .full, path: stateFilePath(kept.file), service: stateService(kept.file))
        checkAeadContract(opened, .full, "decrypt of a kept value")
        if opened.rc == OK {
            check(opened.written == kept.plaintext, "a kept value opened to another plaintext")
            return
        }
        var allowed = model.allowedFailures(file: kept.file)
        // Only when the path has held more than one DEK, or the harness
        // swapped one in: otherwise a value this process sealed must open.
        if model.deks[kept.file].count > 1 || model.substituted { allowed.insert(CIPHERTEXT_AUTH_FAILED) }
        check(allowed.contains(opened.rc), "decrypt of a kept value under key file \(kept.file) (\(model.files[kept.file]), policy \(model.policy)): \(statusName(opened.rc))")
    case .tick:
        sessionRefreshTick()
        check(SessionTestSeams.settle(), "a refresh attempt never finished")
    case .advance(let seconds):
        SessionTestSeams.advance(seconds: UInt64(seconds % 1000))
        model.maySuspend = true
    case .replace(let file):
        let dek = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
        // With its KEK revoked there is nothing to wrap a new DEK under.
        guard let payload = wrapForStateFile(file, dek) else { return }
        let temp = stateFilePath(file) + ".new"
        writeFile(temp, payload, mode: 0o600)
        check(rename(temp, stateFilePath(file)) == 0, "harness: rename over a key file")
        model.files[file] = .genuine
        model.deks[file].append(dek)
        model.maySuspend = true
    case .end(let file):
        if let session = sessionCache().openSessions().first(where: { $0.key.source == .keyFile(Array(stateFilePath(file).utf8)) }) {
            sessionCache().end(session)
        }
    case .failRefreshes(let choice):
        SessionTestSeams.failWith = forcedFailures[choice]
        if choice != 0 { model.maySuspend = true }
    case .hang(let on):
        SessionTestSeams.setHang(on)
        model.hanging = on
        if on { model.maySuspend = true }
        check(SessionTestSeams.settle(), "a released refresh attempt never finished")
    case .policy(let policy):
        SessionTestSeams.policy = policy.load
        model.policy = policy
        // A refresh under an invalid policy fails, and one under a stricter
        // one suspends sooner.
        model.maySuspend = true
    case .lowBudget(let on):
        // Warn at the second encryption of a key, refuse the fifth.
        SessionTestSeams.budgetLimits = on ? (warnAt: 2, limit: 4) : nil
        model.lowBudget = on
    case .lockFails(let on):
        SessionTestSeams.lockFails = on
        model.lockFails = on
    case .freshSlab:
        // As a process that has mapped no key memory yet: the next open
        // maps and locks a new slab. Never with an attempt in flight.
        guard !model.hanging else { return }
        sessionCache().resetForTests()
        sessionCache().dropSlabForTests()
    case .substituteDek(let on):
        SessionTestSeams.substituteDek = on
        if on {
            model.substituted = true
            model.maySuspend = true // a refresh then reveals "another" DEK: a failure
        }
    case .setFile(let file, let state):
        writeStateFile(file, state, genuine: model.payloads[file])
        model.files[file] = state
        model.maySuspend = true
    case .identity(let which):
        SessionTestSeams.identity = stateIdentity(which)
        model.identity = which
        model.identitiesUsed.insert(which)
        // Every other identity's sessions now fail their refreshes.
        model.maySuspend = true
    case .revokeKek:
        FuzzKEKStore.removeAll(except: SERVICE)
        model.kekPresent = false
        model.maySuspend = true
    case .provisionKek:
        let rc = STATES_SERVICE.withCString { hkdfguard_create_kek(servicePtr: $0) }
        check(rc == OK, "harness: create_kek: \(statusName(rc))")
        if !model.kekPresent {
            model.kekPresent = true
            model.kekReplaced = true
        }
    }
    if !model.hanging {
        checkSessionMemory()
    }
    // Wherever a reveal put the DEK and K_chacha, it was inside the slab.
    if let slab = sessionCache().existingSlab {
        for record in SessionTestSeams.probeRecords where record.kind == .staging {
            guard let address = UnsafeRawPointer(bitPattern: record.address) else { finding("a reveal into a NULL buffer") }
            check(slab.contains(address, count: record.count), "a reveal wrote key bytes outside the protected slab")
        }
    }
}

private func resetSessionSeams() {
    SessionTestSeams.setHang(false)
    check(SessionTestSeams.settle(), "a refresh attempt never finished")
    SessionTestSeams.failWith = 0
    SessionTestSeams.policy = nil
    SessionTestSeams.budgetLimits = nil
    SessionTestSeams.lockFails = false
    SessionTestSeams.substituteDek = false
    SessionTestSeams.identity = nil
}

private func runSessionStates(_ data: [UInt8]) {
    _ = aeadSetupOnce
    // The revocable service's KEK, whatever the last run did to it, and a
    // payload under it.
    let created = STATES_SERVICE.withCString { hkdfguard_create_kek(servicePtr: $0) }
    check(created == OK, "harness: create_kek: \(statusName(created))")
    guard let revocable = wrapForStateFile(revocableFile, knownDek) else { finding("harness: no KEK to wrap under") }
    var model = StateModel(payloads: (0..<stateFiles).map { $0 == revocableFile ? revocable : genuinePayload })
    for file in 0..<stateFiles { writeStateFile(file, .genuine, genuine: model.payloads[file]) }
    var input = FuzzInput(data)
    let ops = (0..<input.choice(maxStateOps + 1)).map { _ in StateOp.decode(&input) }
    SessionTestSeams.clock = 1_000_000 * nanosecondsPerSecond
    for op in ops {
        // A new slab's reveals are judged against that slab: the records
        // start again with each operation.
        SessionTestSeams.setProbe(true)
        runStateOp(op, &model)
    }
    SessionTestSeams.setProbe(false)
    // A clean cache and a slab mapped with nothing failing, so the next run
    // doesn't depend on this one.
    resetSessionSeams()
    sessionCache().resetForTests()
    sessionCache().dropSlabForTests()
    SessionTestSeams.clock = nil
}

private func sessionStatesSeeds() -> [NamedSeed] {
    var seeds: [NamedSeed] = []
    func add(_ name: String, _ ops: [StateOp]) {
        seeds.append(NamedSeed(name) { seed in
            seed.choice(ops.count)
            for op in ops { op.encode(seed) }
        })
    }
    func trip(_ file: Int = 0, chacha: Bool = false, keep: Bool = false) -> StateOp {
        .roundTrip(file: file, chacha: chacha, plaintext: Array("secret-\(file)".utf8), keep: keep)
    }
    /// One refresh interval, and the tick that runs what is due.
    let round: [StateOp] = [.advance(seconds: 61), .tick]

    add("round-trips", [trip(0), trip(1, chacha: true), trip(2), trip(0, chacha: true)])
    add("refresh-installs-the-same-keys", [trip(keep: true)] + round + [trip(), .openKept(index: 0)] + round + [.openKept(index: 0)])
    add("refresh-failures-suspend-then-resume", [trip(keep: true), .failRefreshes(choice: 1)] + round + round + round
        + [trip(), .openKept(index: 0), .failRefreshes(choice: 0)] + round + [trip(), .openKept(index: 0)])
    for choice in 1..<forcedFailures.count {
        add("refresh-fails-with-\(choice)", [trip(), .failRefreshes(choice: choice)] + round + round + [trip()])
    }
    add("hard-expiry-then-resume", [trip(keep: true), .advance(seconds: 241), trip(), .tick, trip(), .openKept(index: 0)])
    add("expiry-exact-boundary", [trip(), .advance(seconds: 240), trip(), .advance(seconds: 1), trip()])
    add("hung-attempt-times-out", [trip(), .hang(true)] + round + round + round + round + [trip(), .hang(false), trip()] + round + [trip()])
    add("late-result-is-wiped", [trip(), .hang(true)] + round + [.advance(seconds: 61), .hang(false), trip()])
    add("hung-attempt-of-an-ended-session", [trip(), .hang(true)] + round + [.end(file: 0), .hang(false), trip()])
    add("replaced-file-ends-the-session", [trip(keep: true), .replace(file: 0)] + round + [trip(keep: true), .openKept(index: 0), .openKept(index: 1)])
    add("replaced-twice", [trip(1, keep: true), .replace(file: 1)] + round + [trip(1), .replace(file: 1)] + round + [trip(1), .openKept(index: 0)])
    add("idle-evicted-by-a-tick", [trip(2), .advance(seconds: 901), .tick, trip(2)])
    add("idle-evicted-by-a-call", [trip(2, keep: true), .advance(seconds: 901), trip(2), .openKept(index: 0)])
    add("idle-suspended-session", [trip(), .advance(seconds: 241), trip(), .advance(seconds: 700), .tick, trip()])
    add("ends", [trip(0), trip(1), .end(file: 0), .end(file: 1), .end(file: 2), trip(0), trip(1)])
    add("decrypt-opens-the-session", [trip(keep: true), .end(file: 0), .openKept(index: 0), .openKept(index: 0)])

    add("policy-invalid-at-open", [.policy(.invalid), trip(), .policy(.none), trip()])
    add("policy-invalid-at-refresh", [trip(), .policy(.invalid)] + round + round + round + [trip(), .policy(.none)] + round + [trip()])
    add("policy-fast-and-strict", [trip(), .policy(.fastAndStrict)] + round + [.failRefreshes(choice: 1), .advance(seconds: 1), .tick, trip(),
                                   .failRefreshes(choice: 0), .advance(seconds: 1), .tick, trip()])
    add("policy-fail-open", [.policy(.failOpen), trip(keep: true), .failRefreshes(choice: 2)] + round + round + round + round + round
        + [trip(), .openKept(index: 0)])
    add("policy-one-session", [.policy(.oneSession), trip(0), trip(1), trip(0), .advance(seconds: 901), trip(1), trip(0), .end(file: 1), trip(0)])
    add("policy-one-session-suspended-evicted", [.policy(.oneSession), trip(0), .advance(seconds: 241), trip(0), trip(1)])
    add("policy-short-idle", [.policy(.shortIdle), trip(), .advance(seconds: 1), trip(), .advance(seconds: 2), .tick, trip()])

    add("budget-warns-then-refuses", [.lowBudget(true), trip(keep: true), trip(), trip(), trip(), trip(), trip(), .openKept(index: 0), .lowBudget(false), trip()])
    add("budget-is-the-keys-not-the-sessions", [.lowBudget(true), trip(), trip(), .end(file: 0), trip(), trip(), trip(), trip(chacha: true)])
    add("budget-per-algorithm", [.lowBudget(true), trip(), trip(chacha: true), trip(), trip(chacha: true), trip(), trip(chacha: true), trip(), trip(chacha: true), trip(), trip(chacha: true)])

    add("lock-failure-refused", [.freshSlab, .lockFails(true), trip(), trip(1), .lockFails(false), trip()])
    add("lock-failure-allowed-by-policy", [.freshSlab, .lockFails(true), .policy(.unlockedAllowed), trip(keep: true), trip(1), .openKept(index: 0),
                                           .policy(.none), trip(2), .lockFails(false), trip(2)])
    add("fresh-slab-mid-run", [trip(keep: true), .freshSlab, trip(), .openKept(index: 0), .freshSlab, .freshSlab, trip(1)])
    add("fresh-slab-while-hung", [trip(), .hang(true)] + round + [.freshSlab, .hang(false), trip()])

    add("substituted-dek-at-refresh", [trip(keep: true), .substituteDek(true)] + round + round + round + [trip(), .substituteDek(false)] + round + [trip(), .openKept(index: 0)])
    add("substituted-dek-at-open", [.substituteDek(true), trip(keep: true), .end(file: 0), .substituteDek(false), trip(), .openKept(index: 0)])

    for state in FileState.allCases where state != .genuine {
        add("file-\(state)-at-open", [.setFile(file: 0, state: state), trip(), trip(chacha: true), .setFile(file: 0, state: .genuine), trip()])
        add("file-\(state)-at-refresh", [trip(keep: true), .setFile(file: 0, state: state)] + round + round + round
            + [trip(), .openKept(index: 0), .setFile(file: 0, state: .genuine)] + round + [trip(), .openKept(index: 0)])
    }
    add("file-missing-then-decrypt", [trip(1, keep: true), .end(file: 1), .setFile(file: 1, state: .missing), .openKept(index: 0)])
    add("kek-revoked-under-a-session", [trip(revocableFile, keep: true), .revokeKek] + round + round + round
        + [trip(revocableFile), .openKept(index: 0), .provisionKek] + round + [trip(revocableFile), .openKept(index: 0)])
    add("kek-revoked-before-opening", [.revokeKek, trip(revocableFile), trip(0), .provisionKek, trip(revocableFile), .replace(file: revocableFile), trip(revocableFile)])
    add("kek-replaced-then-key-file-rewrapped", [trip(revocableFile, keep: true), .revokeKek, .replace(file: revocableFile), .provisionKek,
                                                 .replace(file: revocableFile)] + round + [trip(revocableFile), .openKept(index: 0)])
    // Identities: each has its own sessions; the ones the process no longer
    // runs as fail their refreshes and are suspended, then resume.
    add("identity-each-opens-its-own", [trip(0, keep: true), .identity(1), trip(0), .openKept(index: 0), .identity(2), trip(0), .openKept(index: 0),
                                        .identity(0), trip(0), .openKept(index: 0)])
    add("identity-changed-suspends-the-old-session", [trip(1, keep: true), .identity(1)] + round + round + round + round
        + [trip(1), .identity(0), trip(1), .openKept(index: 0)] + round + [trip(1), .openKept(index: 0)])
    add("identity-every-file-under-each", [.identity(0), trip(0), trip(1), trip(2), .identity(1), trip(0), trip(1), trip(2),
                                           .identity(2), trip(0), trip(1), trip(2)] + round + [.identity(0), trip(0), trip(1), trip(2)])
    add("identity-one-session-limit", [.policy(.oneSession), trip(0), .identity(1), trip(0), .identity(0), trip(0)])
    add("identity-with-a-replaced-key-file", [trip(0, keep: true), .identity(2), trip(0), .replace(file: 0)] + round + [trip(0), .openKept(index: 0),
                                                                                                                    .identity(0), trip(0), .openKept(index: 0)])
    add("identity-with-a-revoked-kek", [.identity(1), trip(revocableFile), .revokeKek, .identity(0), trip(revocableFile)] + round + round
        + [.identity(1), trip(revocableFile), .provisionKek, trip(revocableFile)])
    add("kek-provisioned-twice", [.provisionKek, trip(revocableFile), .provisionKek, trip(revocableFile)])
    add("everything-at-once", [trip(0, keep: true), trip(1, keep: true), trip(2, keep: true), .lowBudget(true), .policy(.fastAndStrict), .failRefreshes(choice: 3),
                               .advance(seconds: 2), .tick, .replace(file: 1), .setFile(file: 2, state: .tampered), .advance(seconds: 2), .tick,
                               .openKept(index: 0), .openKept(index: 1), .openKept(index: 2), .failRefreshes(choice: 0), .policy(.none)] + round
        + [trip(0), trip(1), trip(2), .openKept(index: 0), .openKept(index: 1), .openKept(index: 2)])
    return seeds
}

let sessionStatesTarget = FuzzTarget(name: "session_states", run: runSessionStates, seeds: sessionStatesSeeds)

// MARK: - aead_format

/// What CryptoKit opens `decoded` to under `key` itself: for ChaCha20 the
/// key is used as given, as aeadOpen is handed K_chacha.
private func openWithKey(_ algorithm: AeadAlgorithm, key: [UInt8], aad: [UInt8], decoded: Data) -> [UInt8]? {
    let symmetric = SymmetricKey(data: key)
    do {
        switch algorithm {
        case .aesGcm256: return Array(try AES.GCM.open(AES.GCM.SealedBox(combined: decoded), using: symmetric, authenticating: Data(aad)))
        case .chachaPoly: return Array(try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: decoded), using: symmetric, authenticating: Data(aad)))
        }
    } catch {
        return nil
    }
}

private func runAeadFormat(_ data: [UInt8]) {
    var input = FuzzInput(data)
    let algorithm: AeadAlgorithm = input.bool() ? .chachaPoly : .aesGcm256
    // Mostly a key of the right size, so the sealing and opening are reached.
    let keyChoice = input.u8()
    let key = keyChoice < 200 ? input.fixed(32) : input.blob(max: 64)
    let aad = input.blob(max: 64)
    let capacity = Int(input.i16())
    let outNull = input.u8() == 1
    let mode = input.choice(3)
    let rest = input.rest()
    let canary = 32

    // strictBase64Decode against Foundation: only canonical padded text.
    let decodedText = rest.withUnsafeBytes { strictBase64Decode($0) }
    check(decodedText == strictDecode(rest), "strictBase64Decode disagrees with Foundation about \(rest.count) bytes of text")

    if mode == 0 {
        // Seal `rest`.
        let needed = valueLength(rest.count)
        var out = [CChar](repeating: CChar(bitPattern: FILL), count: max(capacity, 0) + canary)
        let sealed = key.withUnsafeBytes { k in
            aad.withUnsafeBytes { a in
                rest.withUnsafeBytes { p in
                    out.withUnsafeMutableBufferPointer { o in
                        o.baseAddress.map { aeadSeal(algorithm, key: k, aad: a, plaintext: p, into: $0, capacity: capacity) }
                    }
                }
            }
        }
        guard let sealed else { finding("harness: no buffer") }
        let bytes = out.map { UInt8(bitPattern: $0) }
        check(bytes[max(capacity, 0)...].allSatisfy { $0 == FILL }, "aeadSeal wrote past the capacity \(capacity)")
        guard key.count == 32, capacity > needed else {
            check(sealed.status == .unexpectedOutputLength && sealed.length == 0, "aeadSeal with a \(key.count)-byte key and capacity \(capacity) for \(needed): \(sealed)")
            check(bytes.allSatisfy { $0 == FILL }, "a refused aeadSeal wrote to the buffer")
            return
        }
        check(sealed.status == .success && sealed.length == needed, "aeadSeal: \(sealed)")
        check(bytes[needed] == 0, "aeadSeal's value is not NUL-terminated")
        guard let decoded = strictDecode(Array(bytes[0..<needed])) else { finding("aeadSeal wrote text that is not strict padded base64") }
        check(openWithKey(algorithm, key: key, aad: aad, decoded: decoded) == rest, "CryptoKit does not open aeadSeal's value to the plaintext")
        return
    }

    // Open: a value CryptoKit sealed under this key (with one byte changed,
    // or not), or the input's own bytes as the decoded value.
    var decoded: Data
    if mode == 1, key.count == 32 {
        let symmetric = SymmetricKey(data: key)
        let combined = algorithm == .aesGcm256
            ? try? AES.GCM.seal(Data(rest.dropFirst(2)), using: symmetric, authenticating: Data(aad)).combined
            : try? ChaChaPoly.seal(Data(rest.dropFirst(2)), using: symmetric, authenticating: Data(aad)).combined
        guard let combined else { finding("harness: CryptoKit could not seal") }
        decoded = combined
        if rest.count >= 2, rest[1] != 0 {
            decoded[Int(rest[0]) % decoded.count] ^= rest[1]
        }
    } else {
        decoded = Data(rest)
    }
    let plaintextLength = decoded.count - OVERHEAD
    var out = [UInt8](repeating: FILL, count: max(capacity, 0) + canary)
    let opened = key.withUnsafeBytes { k in
        aad.withUnsafeBytes { a in
            out.withUnsafeMutableBufferPointer { o in
                aeadOpen(algorithm, key: k, aad: a, decoded: decoded, into: outNull ? nil : o.baseAddress, capacity: capacity)
            }
        }
    }
    check(out[max(capacity, 0)...].allSatisfy { $0 == FILL }, "aeadOpen wrote past the capacity \(capacity)")
    guard key.count == 32, plaintextLength >= 0, capacity >= plaintextLength else {
        check(opened.status == .unexpectedOutputLength && opened.length == 0, "aeadOpen with a \(key.count)-byte key, \(decoded.count) bytes and capacity \(capacity): \(opened)")
        check(out.allSatisfy { $0 == FILL }, "a refused aeadOpen wrote to the buffer")
        return
    }
    guard let expected = openWithKey(algorithm, key: key, aad: aad, decoded: decoded) else {
        check(opened.status == .ciphertextAuthFailed && opened.length == 0, "aeadOpen of a value CryptoKit refuses: \(opened)")
        check(out.allSatisfy { $0 == FILL }, "aeadOpen released bytes of a value that did not authenticate")
        return
    }
    if outNull && plaintextLength > 0 {
        check(opened.status == .unexpectedOutputLength, "aeadOpen with plaintext to return and no buffer: \(opened)")
        return
    }
    check(opened.status == .success && opened.length == plaintextLength, "aeadOpen: \(opened)")
    check(outNull || Array(out[0..<plaintextLength]) == expected, "aeadOpen's plaintext is not CryptoKit's")
}

private func aeadFormatSeeds() -> [NamedSeed] {
    var seeds: [NamedSeed] = []
    func add(_ name: String, chacha: Bool, key: [UInt8]? = nil, aad: [UInt8] = [], capacity: Int16, outNull: Bool = false, mode: Int, _ rest: [UInt8]) {
        seeds.append(NamedSeed(name) { seed in
            seed.bool(chacha)
            if let key { seed.u8(250).blob(key) } else { seed.u8(0).fixed(knownDek) }
            seed.blob(aad)
            seed.i16(capacity).u8(outNull ? 1 : 0).choice(mode).rest(rest)
        })
    }
    let text = Array("the quick brown fox".utf8)
    for (name, chacha) in [("aes", false), ("chacha", true)] {
        add("\(name)-seal", chacha: chacha, capacity: 1024, mode: 0, text)
        add("\(name)-seal-empty", chacha: chacha, capacity: 41, mode: 0, [])
        add("\(name)-seal-aad", chacha: chacha, aad: Array("orders/v1".utf8), capacity: 1024, mode: 0, text)
        add("\(name)-seal-exact-capacity", chacha: chacha, capacity: Int16(valueLength(text.count) + 1), mode: 0, text)
        add("\(name)-seal-no-room-for-the-nul", chacha: chacha, capacity: Int16(valueLength(text.count)), mode: 0, text)
        add("\(name)-seal-capacity-0", chacha: chacha, capacity: 0, mode: 0, text)
        add("\(name)-seal-capacity-negative", chacha: chacha, capacity: -1, mode: 0, text)
        for count in [0, 16, 31, 33, 64] {
            add("\(name)-seal-key-\(count)", chacha: chacha, key: [UInt8](repeating: 7, count: count), capacity: 1024, mode: 0, text)
            add("\(name)-open-key-\(count)", chacha: chacha, key: [UInt8](repeating: 7, count: count), capacity: 1024, mode: 2, [UInt8](repeating: 0, count: 40))
        }
        add("\(name)-open", chacha: chacha, capacity: 1024, mode: 1, [0, 0] + text)
        add("\(name)-open-aad", chacha: chacha, aad: Array("orders/v1".utf8), capacity: 1024, mode: 1, [0, 0] + text)
        add("\(name)-open-empty", chacha: chacha, capacity: 0, mode: 1, [0, 0])
        add("\(name)-open-empty-no-buffer", chacha: chacha, capacity: 0, outNull: true, mode: 1, [0, 0])
        add("\(name)-open-no-buffer", chacha: chacha, capacity: 1024, outNull: true, mode: 1, [0, 0] + text)
        add("\(name)-open-exact-capacity", chacha: chacha, capacity: Int16(text.count), mode: 1, [0, 0] + text)
        add("\(name)-open-one-short", chacha: chacha, capacity: Int16(text.count - 1), mode: 1, [0, 0] + text)
        add("\(name)-open-capacity-negative", chacha: chacha, capacity: -1, mode: 1, [0, 0] + text)
        for (what, index) in [("nonce", 0), ("ciphertext", 13), ("tag", 30)] {
            add("\(name)-open-flipped-\(what)", chacha: chacha, capacity: 1024, mode: 1, [UInt8(index), 0x01] + text)
        }
        for count in [0, 1, 27, 28, 29] {
            add("\(name)-open-raw-\(count)", chacha: chacha, capacity: 1024, mode: 2, [UInt8](repeating: 0x41, count: count))
        }
    }
    // Text, for the decoder: each also seals as a plaintext.
    for (name, value) in [("canonical", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), ("one-pad", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                          ("two-pads", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="), ("three-pads", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==="),
                          ("noncanonical-bits", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=="), ("url-alphabet", "AAAA-_AA"), ("pad-inside", "AA=AAAAA"),
                          ("space", "AAAA AAA"), ("newline", "AAAA\nAAA"), ("not-a-multiple-of-four", "AAAAA"), ("only-pads", "===="), ("plus-slash", "++//")] {
        add("text-\(name)", chacha: false, capacity: 1024, mode: 0, Array(value.utf8))
    }
    add("text-high-bytes", chacha: false, capacity: 1024, mode: 0, [0xFF, 0x80, 0x41, 0x41])
    return seeds
}

let aeadFormatTarget = FuzzTarget(name: "aead_format", run: runAeadFormat, seeds: aeadFormatSeeds)

// MARK: - Wrapped keys (shared)

/// HKDFGUARD_WRAPPED_MAX_LEN.
private let WRAPPED_MAX_LEN = 133

/// Payloads of `knownDek` for `SERVICE`: `genuinePayload` first, then three
/// more wraps of the same DEK -- each its own session, all one DEK, so every
/// one opens what any other, or `aeadKeyFile`, sealed.
private let wrappedPayloads: [[UInt8]] = {
    setup()
    return [genuinePayload] + (1..<4).map { _ in
        let ret = wrap(.fuzz, dek: knownDek, call: .full)
        check(ret.rc == OK, "fuzz setup: hkdfguard_wrap_dek: \(statusName(ret.rc))")
        return ret.written
    }
}()

/// The payload argument as C sees it: nil is a NULL pointer, with length 0.
private func withPayload<T>(_ payload: [UInt8]?, _ body: (UnsafePointer<UInt8>?, Int32) -> T) -> T {
    guard let payload else { return body(nil, 0) }
    return (payload + [0]).withUnsafeBufferPointer { body($0.baseAddress, Int32(payload.count)) }
}

private func encryptWrapped(_ algorithm: Int32, payload: [UInt8]?, aad: [UInt8], plaintext: [UInt8], _ call: Call,
                            service: Service = .fuzz) -> Ret {
    service.withCString { s in
        withPayload(payload) { p, pLen in
            (aad + [0]).withUnsafeBufferPointer { a in
                (plaintext + [0]).withUnsafeBufferPointer { pt in
                    withBuffer(call) { out, outLen in
                        hkdfguard_encrypt_wrapped(servicePtr: s, payloadPtr: p, payloadLen: pLen, algorithm: algorithm,
                                                  aadPtr: a.baseAddress, aadLen: Int32(aad.count),
                                                  plaintextPtr: pt.baseAddress, plaintextLen: Int32(plaintext.count),
                                                  outPtr: out.map { UnsafeMutableRawPointer($0).assumingMemoryBound(to: CChar.self) },
                                                  outLen: outLen)
                    }
                }
            }
        }
    }
}

private func decryptWrapped(_ algorithm: Int32, payload: [UInt8]?, aad: [UInt8], aadNull: Bool = false, value: [UInt8], _ call: Call,
                            service: Service = .fuzz) -> Ret {
    service.withCString { s in
        withPayload(payload) { p, pLen in
            (aad + [0]).withUnsafeBufferPointer { a in
                (value + [0]).withUnsafeBufferPointer { v in
                    withBuffer(call) { out, outLen in
                        v.withMemoryRebound(to: CChar.self) { vc in
                            hkdfguard_decrypt_wrapped(servicePtr: s, payloadPtr: p, payloadLen: pLen, algorithm: algorithm,
                                                      aadPtr: aadNull ? nil : a.baseAddress, aadLen: Int32(aad.count),
                                                      valuePtr: vc.baseAddress, valueLen: Int32(value.count),
                                                      outPtr: out, outLen: outLen)
                        }
                    }
                }
            }
        }
    }
}

private func releaseWrapped(_ payload: [UInt8]?, service: Service = .fuzz) -> Int32 {
    service.withCString { s in
        withPayload(payload) { p, pLen in hkdfguard_wrapped_key_release(servicePtr: s, payloadPtr: p, payloadLen: pLen) }
    }
}

// MARK: - decrypt_wrapped

private enum PayloadArgument {
    /// One of `wrappedPayloads`.
    case genuine(Int)
    /// The first of them with one byte XORed (0: none), cut to `keep` bytes
    /// (255: not cut), then `extend` appended.
    case patched(at: UInt16, xor: UInt8, keep: UInt8, extend: [UInt8])
    case raw([UInt8])
    /// One byte over HKDFGUARD_WRAPPED_MAX_LEN.
    case tooLong
    case null

    static func decode(_ input: inout FuzzInput) -> PayloadArgument {
        switch input.choice(5) {
        case 0: return .genuine(input.choice(4))
        case 1: return .patched(at: input.u16(), xor: input.u8(), keep: input.u8(), extend: input.blob(max: 300))
        case 2: return .raw(input.blob(max: 300))
        case 3: return .tooLong
        default: return .null
        }
    }

    func encode(_ seed: Seed) {
        switch self {
        case .genuine(let index): seed.choice(0).choice(index)
        case .patched(let at, let xor, let keep, let extend): seed.choice(1).u16(at).u8(xor).u8(keep).blob(extend)
        case .raw(let bytes): seed.choice(2).blob(bytes)
        case .tooLong: seed.choice(3)
        case .null: seed.choice(4)
        }
    }

    var bytes: [UInt8]? {
        switch self {
        case .genuine(let index):
            return wrappedPayloads[index]
        case .patched(let at, let xor, let keep, let extend):
            var bytes = wrappedPayloads[0]
            bytes[Int(at) % bytes.count] ^= xor
            if keep != 255 { bytes = Array(bytes.prefix(Int(keep))) }
            return bytes + extend
        case .raw(let bytes):
            return bytes
        case .tooLong:
            return wrappedPayloads[0] + [0]
        case .null:
            return nil
        }
    }
}

/// hkdfguard_decrypt_wrapped (spec section 16.2.3): the input supplies the
/// payload -- genuine, edited, arbitrary, over-long or NULL -- with the
/// service, algorithm, AAD, value and output buffer. The answer is held to
/// the spec's order of checks and, for one of the harness's payloads under
/// SERVICE, to the CryptoKit oracle `decrypt` uses: OK only for a value
/// that really opens under `knownDek`, with exactly that plaintext.
private func runDecryptWrapped(_ data: [UInt8]) {
    _ = aeadSetupOnce
    _ = wrappedPayloads
    bound()
    var input = FuzzInput(data)
    let service = Service.decode(&input)
    let payloadArgument = PayloadArgument.decode(&input)
    let algorithmChoice = input.u8()
    let algorithm: Int32 = algorithmChoice < 120 ? ALG_AES : algorithmChoice < 240 ? ALG_CHACHA : Int32(input.i16())
    let aad = input.blob(max: 256)
    let aadNull = aad.isEmpty && input.bool()
    let call = Call.decode(&input)
    let mode: DecryptMode = input.bool()
        ? .sealed(plaintext: input.blob(max: 512), patchAt: input.u16(), xor: input.u8(), cut: input.u8())
        : .raw(value: input.rest())

    var value: [UInt8]
    switch mode {
    case .raw(let text):
        value = text
    case .sealed(let plaintext, let patchAt, let xor, let cut):
        let sealer = algorithm == ALG_CHACHA ? ALG_CHACHA : ALG_AES
        value = oracleSeal(sealer, dek: knownDek, aad: aad, plaintext: plaintext)
        if xor != 0, !value.isEmpty {
            value[Int(patchAt) % value.count] ^= xor
        }
        if cut != 0 {
            value.removeLast(min(Int(cut % 8), value.count))
        }
    }

    let payload = payloadArgument.bytes
    let ret = withNoPolicy { decryptWrapped(algorithm, payload: payload, aad: aad, aadNull: aadNull, value: value, call, service: service) }
    checkAeadContract(ret, call, "decrypt_wrapped")

    // The spec's order of checks (sections 4.4 and 16.2.3).
    let harnessPayload = payload.map { p in wrappedPayloads.contains(p) } ?? false
    var plaintext: [UInt8]?
    let expected: Set<Int32>
    if call.outLenNull || call.cap < 0 || (call.outNull && call.cap > 0) || (payload?.isEmpty ?? true) {
        expected = [INVALID_ARGUMENT]
    } else if algorithm != ALG_AES && algorithm != ALG_CHACHA {
        expected = [ALGORITHM_UNSUPPORTED]
    } else if !service.isValid {
        expected = [INVALID_SERVICE_NAME]
    } else if payload!.count > WRAPPED_MAX_LEN {
        expected = [PAYLOAD_MALFORMED]
    } else if let decoded = strictDecode(value), decoded.count >= OVERHEAD {
        if Int(call.cap) < decoded.count - OVERHEAD {
            expected = [BUFFER_TOO_SMALL]
        } else if service.isFuzz && harnessPayload {
            plaintext = oracleOpen(algorithm, dek: knownDek, aad: aad, decoded: decoded)
            expected = [plaintext == nil ? CIPHERTEXT_AUTH_FAILED : OK]
        } else {
            // A payload the harness never wrapped, or another service's:
            // refused as hkdfguard_unwrap_dek would refuse it.
            expected = [PAYLOAD_MALFORMED, PAYLOAD_UNSUPPORTED, PAYLOAD_AUTH_FAILED, KEK_FINGERPRINT_MISMATCH, KEK_NOT_FOUND]
        }
    } else {
        expected = [CIPHERTEXT_MALFORMED]
    }
    check(ret.rc != SESSION_LIMIT_REACHED, "decrypt_wrapped: the harness's four payloads reached the session limit")
    check(expected.contains(ret.rc), "decrypt_wrapped returned \(statusName(ret.rc)), the oracle says one of \(expected.map(statusName).sorted())")
    if ret.rc == OK {
        check(ret.written == plaintext, "decrypt_wrapped's plaintext is not CryptoKit's")
    }
}

private func decryptWrappedSeeds() -> [NamedSeed] {
    var seeds: [NamedSeed] = []
    func sealed(_ name: String, service: Service = .fuzz, _ payload: PayloadArgument, algorithm: UInt8 = 0,
                aad: [UInt8] = Array("orders/v1".utf8), cap: Int16 = 1024, _ plaintext: [UInt8],
                patchAt: UInt16 = 0, xor: UInt8 = 0, cut: UInt8 = 0) {
        seeds.append(NamedSeed(name) { seed in
            service.encode(seed)
            payload.encode(seed)
            seed.u8(algorithm)
            if algorithm >= 240 { seed.i16(3) }
            seed.blob(aad)
            if aad.isEmpty { seed.bool(false) }
            Call(cap: cap).encode(seed)
            seed.bool(true).blob(plaintext).u16(patchAt).u8(xor).u8(cut)
        })
    }
    let text = Array("Server=db.internal;Password=correct horse battery staple".utf8)
    for (name, alg) in [("aes", UInt8(0)), ("chacha", UInt8(200))] {
        for index in 0..<4 {
            sealed("\(name)-genuine-\(index)", .genuine(index), algorithm: alg, text)
        }
        sealed("\(name)-upper-service", service: .fuzzUpper, .genuine(1), algorithm: alg, text)
        sealed("\(name)-tag-flipped", .genuine(2), algorithm: alg, text, patchAt: UInt16(valueLength(text.count) - 3), xor: 1)
        sealed("\(name)-cap-short", .genuine(0), algorithm: alg, cap: Int16(text.count - 1), text)
    }
    sealed("other-service", service: .other, .genuine(0), text)
    sealed("invalid-service", service: .raw(Array("bad..name".utf8)), .genuine(0), text)
    sealed("null-service", service: .null, .genuine(0), text)
    sealed("unknown-algorithm", .genuine(0), algorithm: 250, text)
    sealed("empty-aad", .genuine(0), aad: [], text)
    sealed("too-long", .tooLong, text)
    sealed("null-payload", .null, text)
    sealed("empty-payload", .raw([]), text)
    sealed("one-byte-payload", .raw([1]), text)
    sealed("zero-payload", .raw([UInt8](repeating: 0, count: WRAPPED_MAX_LEN)), text)
    // Each region of the payload (fingerprint, suite, ephemeral key, salt,
    // nonce, created_at, ciphertext, tag) with one byte changed.
    for offset: UInt16 in [0, 31, 32, 33, 64, 65, 76, 77, 84, 85, 116, 117, 132] {
        sealed("patched-\(offset)", .patched(at: offset, xor: 0x01, keep: 255, extend: []), text)
    }
    for keep: UInt8 in [0, 1, 32, 33, 85, 132] {
        sealed("cut-\(keep)", .patched(at: 0, xor: 0, keep: keep, extend: []), text)
    }
    sealed("one-extra-byte", .patched(at: 0, xor: 0, keep: 255, extend: [0]), text)
    return seeds
}

let decryptWrappedTarget = FuzzTarget(name: "decrypt_wrapped", run: runDecryptWrapped, seeds: decryptWrappedSeeds)

// MARK: - wrapped_threads

private let maxWrappedThreads = 4
private let maxWrappedOps = 24

/// Values of `wrappedPlaintext` under `knownDek`, sealed here with CryptoKit:
/// [AES-256-GCM, ChaCha20-Poly1305].
private let wrappedPlaintext = Array("wrapped-threads".utf8)
private let wrappedValues: [[UInt8]] = [ALG_AES, ALG_CHACHA].map {
    oracleSeal($0, dek: knownDek, aad: [], plaintext: wrappedPlaintext)
}

private enum WrappedOp {
    /// Encrypt with one payload, decrypt with another, or (index 4) the key file.
    case roundTrip(from: Int, to: Int, chacha: Bool, plaintext: [UInt8])
    case decryptGenuine(with: Int, chacha: Bool)
    case release(Int)
    /// A payload with one byte changed: never OK.
    case corrupted(at: UInt16, xor: UInt8)
    /// `out` NULL with capacity 0: answered without opening a session.
    case sizeProbe(UInt16)

    static func decode(_ input: inout FuzzInput) -> WrappedOp {
        switch input.choice(5) {
        case 0: return .roundTrip(from: input.choice(4), to: input.choice(5), chacha: input.bool(), plaintext: input.blob(max: 512))
        case 1: return .decryptGenuine(with: input.choice(5), chacha: input.bool())
        case 2: return .release(input.choice(4))
        case 3: return .corrupted(at: input.u16(), xor: input.u8())
        default: return .sizeProbe(input.u16())
        }
    }

    func encode(_ seed: Seed) {
        switch self {
        case .roundTrip(let from, let to, let chacha, let plaintext): seed.choice(0).choice(from).choice(to).bool(chacha).blob(plaintext)
        case .decryptGenuine(let with, let chacha): seed.choice(1).choice(with).bool(chacha)
        case .release(let index): seed.choice(2).choice(index)
        case .corrupted(let at, let xor): seed.choice(3).u16(at).u8(xor)
        case .sizeProbe(let length): seed.choice(4).u16(length)
        }
    }
}

private let wrappedFull = Call(cap: Int16.max)

/// Decrypts with payload `index`, under SERVICE's other spelling, or
/// (index 4) with the key file holding the same DEK.
private func decryptWith(_ index: Int, chacha: Bool, value: [UInt8]) -> Ret {
    let algorithm = chacha ? ALG_CHACHA : ALG_AES
    if index == 4 {
        return decrypt(algorithm, aad: [], value: value, wrappedFull)
    }
    return decryptWrapped(algorithm, payload: wrappedPayloads[index], aad: [], value: value, wrappedFull, service: .fuzzUpper)
}

private func runWrappedOp(_ op: WrappedOp) {
    switch op {
    case .roundTrip(let from, let to, let chacha, let plaintext):
        let sealed = encryptWrapped(chacha ? ALG_CHACHA : ALG_AES, payload: wrappedPayloads[from], aad: [], plaintext: plaintext, wrappedFull)
        checkAeadContract(sealed, wrappedFull, "encrypt_wrapped")
        check(sealed.rc == OK, "encrypt_wrapped with payload \(from): \(statusName(sealed.rc))")
        let opened = decryptWith(to, chacha: chacha, value: sealed.written)
        checkAeadContract(opened, wrappedFull, "decrypt")
        check(opened.rc == OK, "decrypt of this thread's own value with \(to): \(statusName(opened.rc))")
        check(opened.written == plaintext, "another plaintext came back")
    case .decryptGenuine(let with, let chacha):
        let opened = decryptWith(with, chacha: chacha, value: wrappedValues[chacha ? 1 : 0])
        check(opened.rc == OK, "the genuine value with \(with): \(statusName(opened.rc))")
        check(opened.written == wrappedPlaintext, "the genuine value opened to another plaintext")
    case .release(let index):
        check(releaseWrapped(wrappedPayloads[index]) == OK, "hkdfguard_wrapped_key_release refused a genuine payload")
    case .corrupted(let at, let xor):
        var payload = wrappedPayloads[0]
        payload[Int(at) % payload.count] ^= max(xor, 1)
        let ret = encryptWrapped(ALG_AES, payload: payload, aad: [], plaintext: [0x78], wrappedFull)
        checkAeadContract(ret, wrappedFull, "encrypt_wrapped")
        let refusals: Set<Int32> = [PAYLOAD_MALFORMED, PAYLOAD_UNSUPPORTED, PAYLOAD_AUTH_FAILED, KEK_FINGERPRINT_MISMATCH]
        check(refusals.contains(ret.rc), "a corrupted payload: \(statusName(ret.rc))")
    case .sizeProbe(let length):
        let plaintext = [UInt8](repeating: 0, count: Int(length))
        let probe = Call(cap: 0, outNull: true)
        let ret = encryptWrapped(ALG_AES, payload: wrappedPayloads[1], aad: [], plaintext: plaintext, probe)
        check(ret.rc == BUFFER_TOO_SMALL, "a size probe: \(statusName(ret.rc))")
        check(ret.outLen == Int32(valueLength(plaintext.count) + 1), "a size probe asked for \(ret.outLen.map(String.init) ?? "nothing")")
    }
}

/// hkdfguard_encrypt_wrapped, hkdfguard_decrypt_wrapped and
/// hkdfguard_wrapped_key_release from up to four threads at once, over four
/// payloads of one DEK (four sessions) and its key file (a fifth): round
/// trips, cross-decryption, releases racing calls that use the session, and
/// corrupted payloads. A release ends a session under the calls using it,
/// and none of them may fail or see another key.
private func runWrappedThreads(_ data: [UInt8]) {
    _ = aeadSetupOnce
    _ = wrappedPayloads
    _ = wrappedValues
    bound()
    var input = FuzzInput(data)
    let threadCount = 1 + input.choice(maxWrappedThreads)
    let threads = (0..<threadCount).map { _ in
        (0..<input.choice(maxWrappedOps + 1)).map { _ in WrappedOp.decode(&input) }
    }
    DispatchQueue.concurrentPerform(iterations: threadCount) { index in
        withNoPolicy { threads[index].forEach(runWrappedOp) }
    }
}

private func wrappedThreadsSeeds() -> [NamedSeed] {
    var seeds: [NamedSeed] = []
    func add(_ name: String, _ threads: [[WrappedOp]]) {
        seeds.append(NamedSeed(name) { seed in
            seed.choice(threads.count - 1)
            for ops in threads {
                seed.choice(ops.count)
                for op in ops { op.encode(seed) }
            }
        })
    }
    let trips: (Int) -> [WrappedOp] = { from in
        (0..<10).map { .roundTrip(from: from, to: ($0 + from) % 5, chacha: $0 % 2 == 1, plaintext: [UInt8](repeating: UInt8($0), count: $0 * 5)) }
    }
    let releases: [WrappedOp] = (0..<12).map { .release($0 % 4) }
    add("round-trips", [trips(0), trips(1), trips(2), trips(3)])
    add("releases-racing-trips", [trips(0), releases, trips(0), releases])
    add("genuine-values", [(0..<10).map { .decryptGenuine(with: $0 % 5, chacha: $0 % 2 == 0) }, releases])
    add("corrupted", [(0..<12).map { .corrupted(at: UInt16($0 * 11), xor: 0x80) }, trips(1)])
    add("size-probes", [[.sizeProbe(0), .sizeProbe(1), .sizeProbe(2), .sizeProbe(3), .sizeProbe(1000)], trips(2)])
    add("one-thread", [trips(0) + releases + trips(3)])
    return seeds
}

let wrappedThreadsTarget = FuzzTarget(name: "wrapped_threads", run: runWrappedThreads, seeds: wrappedThreadsSeeds)
