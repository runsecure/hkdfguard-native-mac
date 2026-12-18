//
//  main.swift -- hkdfguard-bench (bench/build.sh)
//
//  hkdfguard_encrypt and hkdfguard_decrypt with the session already open,
//  at 64 B, 1 KiB and 64 KiB, against CryptoKit plus Foundation's base64
//  called directly; the cost of the first (opening) call; and 1 KiB
//  encryption on 1, 2, 4 and 8 threads. Spec section 11.6.
//

import CryptoKit
import Foundation

private let service = "com.hkdfguard.bench"

private func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("bench: \(message)\n".utf8))
    exit(1)
}

/// Runs `body` repeatedly for about `seconds`; nanoseconds per call.
private func measure(seconds: Double, _ body: () -> Void) -> Double {
    for _ in 0..<200 { body() } // warm up
    var iterations = 0
    let clock = ContinuousClock()
    let start = clock.now
    let budget = Duration.milliseconds(Int(seconds * 1000))
    while clock.now - start < budget {
        for _ in 0..<64 { body() }
        iterations += 64
    }
    let elapsed = clock.now - start
    let ns = Double(elapsed.components.seconds) * 1e9 + Double(elapsed.components.attoseconds) / 1e9
    return ns / Double(iterations)
}

/// File scope, so nonisolated: the thread-scaling run calls it from
/// `concurrentPerform` threads, where a main-actor function would trap.
private func encryptValue(_ path: String, _ algorithm: Int32, _ plaintext: [UInt8], _ out: inout [CChar]) -> Int32 {
    var outLen = Int32(out.count)
    return service.withCString { s in
        path.withCString { p in
            hkdfguard_encrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm, aadPtr: nil, aadLen: 0,
                              plaintextPtr: plaintext, plaintextLen: Int32(plaintext.count), outPtr: &out, outLen: &outLen)
        }
    }
}

@main
struct Bench {
    static func main() {
        var seconds = 1.0
        if let index = CommandLine.arguments.firstIndex(of: "--seconds"), index + 1 < CommandLine.arguments.count {
            seconds = Double(CommandLine.arguments[index + 1]) ?? seconds
        }
        // The refresher runs as in production; at the default interval it
        // does not fire during the run.

        // A software KEK, a DEK and its key file in a private folder.
        guard service.withCString({ hkdfguard_create_kek(servicePtr: $0) }) == 0 else { fail("create_kek") }
        let dek = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
        var payload = [UInt8](repeating: 0, count: 256)
        var payloadLen: Int32 = 256
        guard service.withCString({ s in hkdfguard_wrap_dek(servicePtr: s, dekPtr: dek, dekLen: 32, outPtr: &payload, outLen: &payloadLen) }) == 0 else {
            fail("wrap_dek")
        }
        let folder = NSHomeDirectory() + "/Library/Caches/hkdfguard-bench/p\(getpid())"
        try? FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        chmod(NSHomeDirectory() + "/Library/Caches/hkdfguard-bench", 0o700)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let path = folder + "/bench.key"
        guard FileManager.default.createFile(atPath: path, contents: Data(payload.prefix(Int(payloadLen))), attributes: [.posixPermissions: 0o600]) else {
            fail("write the key file")
        }

        func encrypt(_ algorithm: Int32, _ plaintext: [UInt8], _ out: inout [CChar]) -> Int32 {
            encryptValue(path, algorithm, plaintext, &out)
        }

        // The first call opens the session: key file, KEK, slab, mlock.
        let clock = ContinuousClock()
        var first = [CChar](repeating: 0, count: 64)
        let opened = clock.measure { if encrypt(1, [1], &first) != 0 { fail("first encrypt") } }
        print("first (opening) call, software ML-KEM-1024 KEK: \(opened)")
        print("")
        print("operation".padding(toLength: 28, withPad: " ", startingAt: 0) + " " + String(repeating: " ", count: 7) + "size"
              + "    hkdfguard" + "       direct" + "   ratio")

        let key = SymmetricKey(data: dek)
        let chachaInput: [UInt8] = [0, 0, 0, 1] + Array("hkdfguard-aead-v1".utf8) + [0x00, 0x02, 0, 0, 1, 0]
        let chachaKey = SymmetricKey(data: Data(HMAC<SHA256>.authenticationCode(for: chachaInput, using: key)))
        for (name, algorithm) in [("aesgcm256", Int32(1)), ("chachapoly", Int32(2))] {
            for size in [64, 1024, 64 * 1024] {
                let plaintext = (0..<size).map { UInt8(truncatingIfNeeded: $0) }
                var out = [CChar](repeating: 0, count: 4 * ((size + 30) / 3) + 1)
                let lib = measure(seconds: seconds) { if encrypt(algorithm, plaintext, &out) != 0 { fail("encrypt") } }
                let direct = measure(seconds: seconds) {
                    let combined: Data
                    if algorithm == 1 {
                        combined = (try? AES.GCM.seal(plaintext, using: key).combined) ?? Data()
                    } else {
                        combined = (try? ChaChaPoly.seal(plaintext, using: chachaKey).combined) ?? Data()
                    }
                    _ = combined.base64EncodedData()
                }
                print(String(format: "%@ %10d %10.0f ns %10.0f ns %6.2fx", "encrypt \(name)".padding(toLength: 28, withPad: " ", startingAt: 0) as NSString, size, lib, direct, lib / direct))

                guard encrypt(algorithm, plaintext, &out) == 0 else { fail("encrypt") }
                let value = Array(out.prefix(while: { $0 != 0 }))
                var plain = [UInt8](repeating: 0, count: size)
                let libDecrypt = measure(seconds: seconds) {
                    var plainLen = Int32(size)
                    let rc = service.withCString { s in
                        path.withCString { p in
                            hkdfguard_decrypt(servicePtr: s, keyFilePathPtr: p, algorithm: algorithm, aadPtr: nil, aadLen: 0,
                                              valuePtr: value, valueLen: Int32(value.count), outPtr: &plain, outLen: &plainLen)
                        }
                    }
                    if rc != 0 { fail("decrypt") }
                }
                let text = String(decoding: value.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                let directDecrypt = measure(seconds: seconds) {
                    guard let combined = Data(base64Encoded: text) else { return }
                    if algorithm == 1 {
                        _ = try? AES.GCM.open(AES.GCM.SealedBox(combined: combined), using: key)
                    } else {
                        _ = try? ChaChaPoly.open(ChaChaPoly.SealedBox(combined: combined), using: chachaKey)
                    }
                }
                print(String(format: "%@ %10d %10.0f ns %10.0f ns %6.2fx", "decrypt \(name)".padding(toLength: 28, withPad: " ", startingAt: 0) as NSString, size, libDecrypt, directDecrypt,
                             libDecrypt / directDecrypt))
            }
        }

        // Threads: 1 KiB AES-256-GCM encryptions, total throughput.
        print("")
        let plaintext = [UInt8](repeating: 7, count: 1024)
        for threads in [1, 2, 4, 8] {
            let perThread = 20_000
            let start = clock.now
            DispatchQueue.concurrentPerform(iterations: threads) { _ in
                var out = [CChar](repeating: 0, count: 4 * ((1024 + 30) / 3) + 1)
                for _ in 0..<perThread {
                    guard encryptValue(path, 1, plaintext, &out) == 0 else { fail("threaded encrypt") }
                }
            }
            let elapsed = clock.now - start
            let secondsTaken = Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
            print(String(format: "encrypt aesgcm256 1 KiB, %d thread(s): %9.0f calls/s", threads, Double(threads * perThread) / secondsTaken))
        }
    }
}
