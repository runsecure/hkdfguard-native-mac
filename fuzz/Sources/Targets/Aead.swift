//
//  Aead.swift -- fuzz targets `decrypt`, `encrypt_round_trip`, `aead_threads`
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
//                      replacements. No crash, no hang, and every answer one
//                      the state allows.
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
/// a long campaign must not reach the limit it is not testing.
private func bound() {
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

    static let count = 5

    static func decode(_ input: inout FuzzInput) -> ThreadOp {
        switch input.choice(8) {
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
        if let session = sessionCache().openSessions().first(where: { $0.path == Array(threadFilePath(file).utf8) }) {
            sessionCache().end(session)
        }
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
    return seeds
}

let aeadThreadsTarget = FuzzTarget(name: "aead_threads", run: runAeadThreads, seeds: aeadThreadsSeeds)
