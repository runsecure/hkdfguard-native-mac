//
//  Secret.swift -- fuzz target `wrap_secret`
//
//  hkdfguard_wrap_secret and hkdfguard_unwrap_secret: arbitrary secrets and
//  names, and payloads the harness wrapped with bytes changed, cut or
//  extended. (Linux's `wrap_secret_round_trip` and `unwrap_secret`.)
//
//  Beyond "no crash": a wrap succeeds exactly for a valid name and 1 to 256
//  bytes, and its payload, always 359 bytes, opens to the secret; nothing
//  else opens; hkdfguard_unwrap_dek refuses it; and a failed unwrap leaves
//  `out` zeroed to its declared capacity and untouched past it.
//

import Foundation

/// hkdfguard_unwrap_secret for `SERVICE`, with the checks every call must pass.
func unwrapSecret(_ payload: [UInt8], name: String, capacity: Int = 256) -> (status: Int32, secret: [UInt8]) {
    var out = [UInt8](repeating: 0xA5, count: 300)
    var length = Int32(capacity)
    let status = SERVICE.withCString { servicePtr in
        name.withCString { namePtr in
            (payload + [0]).withUnsafeBufferPointer {
                hkdfguard_unwrap_secret(servicePtr: servicePtr, secretNamePtr: namePtr, wrappedPtr: $0.baseAddress,
                                        wrappedLen: Int32(payload.count), outPtr: &out, outLen: &length)
            }
        }
    }
    check(out[capacity...].allSatisfy { $0 == 0xA5 }, "hkdfguard_unwrap_secret wrote past its capacity of \(capacity)")
    guard status == OK else {
        check(out[..<capacity].allSatisfy { $0 == 0 }, "a failed hkdfguard_unwrap_secret (\(status)) left bytes in the caller's buffer")
        return (status, [])
    }
    check((1...256).contains(length), "hkdfguard_unwrap_secret returned \(length) bytes")
    return (status, Array(out.prefix(Int(length))))
}

let wrapSecretTarget = FuzzTarget(name: "wrap_secret", run: { data in
    setup()
    var input = FuzzInput(data)
    let name = input.bool() ? "vault.password" : String(decoding: input.blob(max: 70), as: UTF8.self).replacingOccurrences(of: "\0", with: "")
    var secret = input.blob(max: 64)
    if input.bool(), let last = secret.last { // up to and past the longest
        secret += [UInt8](repeating: last, count: Int(input.u8()))
    }
    var out = [UInt8](repeating: 0, count: secretWrappedLength)
    var length = Int32(out.count)
    let status = SERVICE.withCString { servicePtr in
        name.withCString { namePtr in
            (secret + [0]).withUnsafeBufferPointer {
                hkdfguard_wrap_secret(servicePtr: servicePtr, secretNamePtr: namePtr, secretPtr: $0.baseAddress, secretLen: Int32(secret.count),
                                      outPtr: &out, outLen: &length)
            }
        }
    }
    let valid = isValidSecretName(name.utf8) && (1...256).contains(secret.count)
    check(status == (valid ? OK : INVALID_ARGUMENT), "hkdfguard_wrap_secret of \(secret.count) bytes as \(String(reflecting: name)) gave \(status)")
    guard valid else { return }
    check(length == 359, "a wrapped secret is \(length) bytes")
    let opened = unwrapSecret(out, name: name)
    check(opened.status == OK && opened.secret == secret, "a wrapped secret does not open to the secret")
    check(unwrapSecret(out, name: name, capacity: 255).status == BUFFER_TOO_SMALL, "a buffer of 255 bytes was not too small")
    check(unwrap(.fuzz, out, .full).rc != OK, "hkdfguard_unwrap_dek opened a wrapped secret")

    var changed = out
    for _ in 0..<input.choice(5) {
        changed[Int(input.u16()) % changed.count] ^= input.u8()
    }
    if input.bool() { changed = Array(changed.prefix(Int(input.u16()))) }
    changed += input.blob(max: 16)
    let other = input.bool() ? name : name + "x"
    let again = unwrapSecret(changed, name: isValidSecretName(other.utf8) ? other : "x" + name.dropFirst())
    if again.status == OK {
        check(changed == out && again.secret == secret, "a changed payload opened as a secret")
    }
}, seeds: {
    var seeds: [NamedSeed] = []
    seeds.append(NamedSeed("untouched") { $0.bool(true).blob([1, 2, 3]).bool(false).choice(0).bool(false).blob([]).bool(true) })
    seeds.append(NamedSeed("another-name") { $0.bool(true).blob([1, 2, 3]).bool(false).choice(0).bool(false).blob([]).bool(false) })
    seeds.append(NamedSeed("empty-secret") { $0.bool(true).blob([]).bool(false) })
    seeds.append(NamedSeed("longest-secret") { $0.bool(true).blob([UInt8](repeating: 0, count: 64)).bool(true).u8(192).choice(0).bool(false).blob([]).bool(true) })
    seeds.append(NamedSeed("too-long-secret") { $0.bool(true).blob([UInt8](repeating: 7, count: 64)).bool(true).u8(193) })
    for name in ["", "Vault", "a/b", "a", String(repeating: "a", count: 64), String(repeating: "a", count: 65)] {
        seeds.append(NamedSeed("name-\(name.utf8.count)-\(name.prefix(3).replacingOccurrences(of: "/", with: "_"))") { $0.bool(false).blob(Array(name.utf8)).blob([1]).bool(false).choice(0).bool(false).blob([]).bool(true) })
    }
    for (what, offset) in [("fingerprint", 0), ("suite", 32), ("salt", 33), ("nonce", 65), ("created-at", 77), ("ciphertext", 85), ("tag", 358)] {
        seeds.append(NamedSeed("flipped-\(what)") { $0.bool(true).blob([1, 2, 3]).bool(false).choice(1).u16(UInt16(offset)).u8(1).bool(false).blob([]).bool(true) })
    }
    seeds.append(NamedSeed("cut-to-a-dek-payload") { $0.bool(true).blob([1]).bool(false).choice(0).bool(true).u16(133).blob([]).bool(true) })
    seeds.append(NamedSeed("extended") { $0.bool(true).blob([1]).bool(false).choice(0).bool(false).blob([0]).bool(true) })
    return seeds
})
