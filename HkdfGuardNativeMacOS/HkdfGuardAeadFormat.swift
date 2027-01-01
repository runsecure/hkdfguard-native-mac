//
//  HkdfGuardAeadFormat.swift
//  HkdfGuardNativeMacOS
//
//  The sealed-value format of hkdfguard_encrypt and hkdfguard_decrypt
//  (docs/specs/aead-sessions-v1.md §3), the encryption budgets (§8) and the
//  sessions' clock (§5.8). Pure functions over key bytes the caller holds;
//  sessions live in HkdfGuardSessionCache.swift.
//

import Foundation
import CryptoKit
import Security

// MARK: - Algorithms and sizes

/// `hkdfguard_encrypt` / `hkdfguard_decrypt`'s `algorithm` (spec §3.2).
enum AeadAlgorithm: Int32, CaseIterable, Sendable {
    /// HKDFGUARD_AEAD_AES_256_GCM: keyed by the DEK itself, so its values are
    /// byte for byte the .NET, Go, Java, Node and Python ports'.
    case aesGcm256 = 1
    /// HKDFGUARD_AEAD_CHACHA20_POLY1305: keyed by `K_chacha`, derived from
    /// the DEK, so one key never drives two ciphers.
    case chachaPoly = 2

    /// The name in audit records and on the CLI.
    var name: String {
        switch self {
        case .aesGcm256: return "aesgcm256"
        case .chachaPoly: return "chachapoly"
        }
    }

    /// The algorithm's slot in a session's per-algorithm arrays.
    var index: Int {
        switch self {
        case .aesGcm256: return 0
        case .chachaPoly: return 1
        }
    }
}

let aeadNonceLength = 12
let aeadTagLength = 16
/// HKDFGUARD_AEAD_OVERHEAD: nonce(12) + tag(16).
let aeadOverhead = aeadNonceLength + aeadTagLength
/// HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN: the most whose value, with its NUL,
/// still fits an `int`.
let aeadMaxPlaintextLength = 1_610_612_705

/// HKDFGUARD_AEAD_VALUE_LEN(n): characters in the value of an n-byte
/// plaintext, without the NUL.
func aeadValueLength(_ plaintextLength: Int) -> Int {
    4 * ((plaintextLength + aeadOverhead + 2) / 3)
}

// MARK: - K_chacha (spec §3.2)

private let aeadLabel = Array("hkdfguard-aead-v1".utf8)

/// The 27-byte input of `K_chacha`'s HMAC: SP 800-108 counter mode, one
/// block, the wrapping suite's framing -- `[1]_32 || "hkdfguard-aead-v1" ||
/// 0x00 || 0x02 || [256]_32`, the integers big-endian, the context the
/// algorithm's value.
let chachaKDFInput: [UInt8] = [0, 0, 0, 1] + aeadLabel + [0x00, UInt8(AeadAlgorithm.chachaPoly.rawValue)] + [0, 0, 1, 0]

/// `K_chacha = HMAC-SHA-256(DEK, chachaKDFInput)`, written to `out` (32
/// bytes). CryptoKit's HMAC keeps its own copies -- the `SymmetricKey` made
/// from the DEK and the MAC it returns -- which can't be zeroed or placed:
/// a documented gap (README, "Encrypt and decrypt: reveal path").
func deriveChachaKey(dek: UnsafeRawBufferPointer, into out: UnsafeMutablePointer<UInt8>) -> Bool {
    guard dek.count == hkdfguardDekLength else { return false }
    let mac = HMAC<SHA256>.authenticationCode(for: chachaKDFInput, using: SymmetricKey(data: dek))
    return mac.withUnsafeBytes { raw in
        guard raw.count == 32, let source = raw.baseAddress else { return false }
        memcpy(out, source, 32)
        return true
    }
}

/// HMAC-SHA-256(`key`, `message`) of two 32-byte buffers, for DEK
/// commitments and budget indexes (not secret: the outputs are compared or
/// hashed, never used as keys).
func hmacSHA256(key: UnsafeRawBufferPointer, message: UnsafeRawBufferPointer) -> [UInt8] {
    Array(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
}

/// Compares two 32-byte buffers in constant time (spec §7.3), with the
/// system's own comparison (`timingsafe_bcmp`) rather than a loop the
/// optimizer is free to rewrite. Only the final yes/no branches, and that
/// answer is not secret.
func constantTimeEqual(_ a: UnsafeRawBufferPointer, _ b: UnsafeRawBufferPointer) -> Bool {
    guard a.count == b.count else { return false }
    guard let first = a.baseAddress, let second = b.baseAddress else { return a.isEmpty }
    return timingsafe_bcmp(first, second, a.count) == 0
}

// MARK: - Strict base64 (spec §3.4)

/// Decodes `text` as strict, padded, standard base64 -- exactly what .NET's
/// `Convert.ToBase64String` writes, and nothing else: no whitespace or line
/// ending, no NUL, no URL-safe `-` or `_`, no prefix, padding present and
/// only at the end, a length that is a multiple of 4, and zero unused bits
/// in the last character (canonical). Nil for anything else
/// (CIPHERTEXT_MALFORMED).
///
/// Foundation's `Data(base64Encoded:)` alone is not that strict: it is not
/// documented to refuse non-canonical trailing bits, so every rule is
/// checked here first, over every byte, and Foundation then only decodes
/// text already known to be canonical. The check visits every byte with the
/// same arithmetic whatever its value, but Foundation's decoder is not
/// constant time; the value is ciphertext, so this is hygiene only.
func strictBase64Decode(_ text: UnsafeRawBufferPointer) -> Data? {
    let count = text.count
    guard count > 0, count % 4 == 0 else { return nil }
    let padding = text[count - 1] == 0x3D ? (text[count - 2] == 0x3D ? 2 : 1) : 0
    var invalid: UInt8 = 0
    for i in 0..<(count - padding) {
        let c = text[i]
        // Wrapping subtraction folds each range test into one comparison;
        // the flags are combined with `|`, not `||`, so every byte takes
        // the same path whatever its value.
        let upper: UInt8 = (c &- 0x41) < 26 ? 1 : 0
        let lower: UInt8 = (c &- 0x61) < 26 ? 1 : 0
        let digit: UInt8 = (c &- 0x30) < 10 ? 1 : 0
        let plus: UInt8 = c == 0x2B ? 1 : 0
        let slash: UInt8 = c == 0x2F ? 1 : 0
        invalid |= 1 ^ (upper | lower | digit | plus | slash)
    }
    // The last data character's 6-bit value (known valid once `invalid` is
    // 0): only its unused low bits matter.
    let c = text[count - padding - 1]
    let lastValue: UInt8 = (c &- 0x41) < 26 ? c &- 0x41
        : (c &- 0x61) < 26 ? c &- 0x61 &+ 26
        : (c &- 0x30) < 10 ? c &- 0x30 &+ 52
        : c == 0x2B ? 62 : 63
    guard invalid == 0 else { return nil }
    // One `=`: the last data character carries 2 unused bits; two: 4.
    let unusedMask: UInt8 = padding == 1 ? 0x03 : padding == 2 ? 0x0F : 0
    guard lastValue & unusedMask == 0 else { return nil }
    return Data(base64Encoded: Data(text))
}

// MARK: - Seal and open (spec §3.5)

#if DEBUG || HKDFGUARD_FUZZING
/// The test-only nonce seam (spec §11.3): a test's own fixed nonce, for the
/// known-answer vectors. Task-local, so it reaches only the test that sets
/// it; compiled only into test and fuzz builds.
enum AeadNonceSeam {
    @TaskLocal static var fixed: [UInt8]?
}
#endif

/// 12 fresh bytes from the OS CSPRNG, as `randomBytes()` does.
private func freshNonce() -> [UInt8]? {
    #if DEBUG || HKDFGUARD_FUZZING
    if let fixed = AeadNonceSeam.fixed {
        return fixed.count == aeadNonceLength ? fixed : nil
    }
    #endif
    var nonce = [UInt8](repeating: 0, count: aeadNonceLength)
    let status = nonce.withUnsafeMutableBytes { raw -> OSStatus in
        guard let base = raw.baseAddress else { return errSecParam }
        return SecRandomCopyBytes(kSecRandomDefault, aeadNonceLength, base)
    }
    return status == errSecSuccess ? nonce : nil
}

/// Runs `body` with `buffer`, or, when it is empty with a nil base address
/// (a caller's `aad = NULL, aad_len = 0`), with an empty buffer that has one.
/// CryptoKit's ChaChaPoly.seal and .open trap on a nil-based empty AAD
/// (AES.GCM doesn't); a trap must never reach the C ABI.
func withNonNilBase<T>(_ buffer: UnsafeRawBufferPointer, _ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
    if buffer.baseAddress != nil {
        return try body(buffer)
    }
    var byte: UInt8 = 0
    return try withUnsafeBytes(of: &byte) { try body(UnsafeRawBufferPointer(start: $0.baseAddress, count: 0)) }
}

/// Seals `plaintext` under `key` (32 bytes) with a fresh nonce and writes
/// the value -- base64 of nonce || ciphertext || tag -- and a NUL to `out`,
/// which has room for `aeadValueLength(plaintext.count) + 1` bytes. Returns
/// the characters written without the NUL, or the status to fail with.
///
/// The key becomes a `SymmetricKey` for this call only; CryptoKit's copy of
/// it can't be zeroed (`HkdfGuardKEK.swift`), a documented gap. The
/// plaintext and AAD are read where the caller keeps them.
func aeadSeal(_ algorithm: AeadAlgorithm, key: UnsafeRawBufferPointer, aad: UnsafeRawBufferPointer,
              plaintext: UnsafeRawBufferPointer, into out: UnsafeMutablePointer<CChar>, capacity: Int) -> (status: HKDFGuardStatus, length: Int) {
    let valueLength = aeadValueLength(plaintext.count)
    guard key.count == hkdfguardDekLength, capacity > valueLength else {
        return (.unexpectedOutputLength, 0)
    }
    guard let nonceBytes = freshNonce() else {
        return (.encryptionFailed, 0)
    }
    let symmetricKey = SymmetricKey(data: key)
    let sealed: Data?
    do {
        sealed = try withNonNilBase(aad) { aad in
            try withNonNilBase(plaintext) { plaintext -> Data? in
                // The nonce is built from a raw buffer, not the array: CryptoKit's
                // `Nonce(data:)` over `[UInt8]` takes a generic path about six
                // times slower, and was most of this call's overhead (spec §11.6).
                try nonceBytes.withUnsafeBytes { nonce -> Data? in
                    switch algorithm {
                    case .aesGcm256:
                        return try AES.GCM.seal(plaintext, using: symmetricKey, nonce: try AES.GCM.Nonce(data: nonce), authenticating: aad).combined
                    case .chachaPoly:
                        return try ChaChaPoly.seal(plaintext, using: symmetricKey, nonce: try ChaChaPoly.Nonce(data: nonce), authenticating: aad).combined
                    }
                }
            }
        }
    } catch {
        return (.encryptionFailed, 0)
    }
    guard let combined = sealed else { return (.encryptionFailed, 0) }
    guard combined.count == plaintext.count + aeadOverhead else {
        return (.unexpectedOutputLength, 0)
    }
    // Standard alphabet, padded, no line breaks: .NET's Convert.ToBase64String.
    let text = combined.base64EncodedData()
    guard text.count == valueLength else {
        return (.unexpectedOutputLength, 0)
    }
    let copied = text.withUnsafeBytes { raw -> Bool in
        guard let source = raw.baseAddress else { return false }
        memcpy(out, source, valueLength)
        return true
    }
    guard copied else { return (.unexpectedOutputLength, 0) }
    out[valueLength] = 0
    return (.success, valueLength)
}

/// Opens `decoded` (nonce || ciphertext || tag, at least 28 bytes) under
/// `key` and writes the plaintext to `out` (room for `capacity` bytes, at
/// least `decoded.count - 28`). Returns the plaintext's length, or the
/// status: CIPHERTEXT_AUTH_FAILED for a tag that doesn't verify. CryptoKit
/// verifies the tag before releasing anything, and its plaintext `Data` is
/// copied out and wiped here, in the one binding it ever has (copy-on-write:
/// see `openPayload`).
func aeadOpen(_ algorithm: AeadAlgorithm, key: UnsafeRawBufferPointer, aad: UnsafeRawBufferPointer,
              decoded: Data, into out: UnsafeMutablePointer<UInt8>?, capacity: Int) -> (status: HKDFGuardStatus, length: Int) {
    let plaintextLength = decoded.count - aeadOverhead
    guard key.count == hkdfguardDekLength, plaintextLength >= 0, capacity >= plaintextLength else {
        return (.unexpectedOutputLength, 0)
    }
    let symmetricKey = SymmetricKey(data: key)
    var plaintext: Data
    do {
        plaintext = try withNonNilBase(aad) { aad in
            switch algorithm {
            case .aesGcm256:
                return try AES.GCM.open(try AES.GCM.SealedBox(combined: decoded), using: symmetricKey, authenticating: aad)
            case .chachaPoly:
                return try ChaChaPoly.open(try ChaChaPoly.SealedBox(combined: decoded), using: symmetricKey, authenticating: aad)
            }
        }
    } catch CryptoKitError.authenticationFailure {
        return (.ciphertextAuthFailed, 0)
    } catch {
        return (.encryptionFailed, 0)
    }
    defer { secureZero(&plaintext) }
    guard plaintext.count == plaintextLength else {
        return (.unexpectedOutputLength, 0)
    }
    if plaintextLength > 0 {
        guard let out, copyOut(plaintext, to: out, count: plaintextLength) else {
            return (.unexpectedOutputLength, 0)
        }
    }
    return (.success, plaintextLength)
}

// MARK: - Encryption budgets (spec §8)

/// One key's encryptions in this process: 2^31 at most, with a warning at
/// 2^28 -- .NET's `EncryptionBudget` numbers. Random 96-bit nonces; 2^32 is
/// NIST SP 800-38D's bound, and the margin is deliberate.
final class EncryptionBudget: @unchecked Sendable {
    // @unchecked: `own`, `warned` and `limitReported` are guarded by `lock`.
    private let lock = PThreadMutex()
    /// What earlier, dropped entries of this key's carry slot counted.
    private let base: UInt64
    /// What this entry has counted itself.
    private var own: UInt64 = 0
    private var warned: Bool
    private var limitReported: Bool

    init(_ carried: Carried = Carried()) {
        base = carried.count
        warned = carried.warned
        limitReported = carried.limitReported
    }

    /// What an entry starts from, and leaves behind when it is dropped.
    struct Carried {
        var count: UInt64 = 0
        var warned = false
        var limitReported = false
    }

    static let warnAt: UInt64 = 1 << 28
    static let limit: UInt64 = 1 << 31

    /// (warning threshold, limit), lowered by the test seam.
    static var limits: (warnAt: UInt64, limit: UInt64) {
        #if DEBUG || HKDFGUARD_FUZZING
        if let lowered = SessionTestSeams.budgetLimits {
            return lowered
        }
        #endif
        return (warnAt, limit)
    }

    enum Consumed: Equatable {
        case ok
        /// The first encryption at or past the warning threshold (event 1011).
        case warning(count: UInt64, limit: UInt64)
        /// At the limit: refused. `first` once (event 2010).
        case refused(first: Bool, limit: UInt64)
    }

    /// The encryptions this entry counted itself, without its base, and
    /// what has been reported.
    var counted: (own: UInt64, warned: Bool, limitReported: Bool) {
        lock.withLock { (own, warned, limitReported) }
    }

    /// Takes one unit, before encrypting. Not refunded if the encryption
    /// then fails.
    func consume() -> Consumed {
        let (warnAt, limit) = Self.limits
        return lock.withLock {
            let used = saturatingSum(base, own)
            guard used < limit else {
                defer { limitReported = true }
                return .refused(first: !limitReported, limit: limit)
            }
            own += 1
            guard used + 1 >= warnAt, !warned else {
                return .ok
            }
            warned = true
            return .warning(count: used + 1, limit: limit)
        }
    }
}

private func saturatingSum(_ a: UInt64, _ b: UInt64) -> UInt64 {
    let (sum, overflow) = a.addingReportingOverflow(b)
    return overflow ? .max : sum
}

/// Budgets by registry index, `HMAC-SHA-256(budget_key, key)`, so the index
/// is no stable fingerprint of the key; two path spellings of one key file
/// share one. An entry is taken at a session's first encryption with that
/// key and algorithm, and given back when the session ends: then, if no
/// other live session holds it and it has itself counted fewer than the
/// keep threshold (2^16), it is removed, so a process using one wrapped key
/// per object does not grow the registry for its whole life. An entry that
/// reached the threshold is kept (spec §8, §16.9).
///
/// A removed entry's count is not lost: it is added to its slot of a table
/// of fixed size, and the next entry made for that key starts from what the
/// slot holds. So a caller that opens and releases a session for every
/// value still reaches the warning and the limit. Keys that share a slot
/// share its count, which can only make a key's count too high, never too
/// low.
final class EncryptionBudgets: @unchecked Sendable {
    // @unchecked: `budgets` and `carried` are guarded by `lock`. Lock order: a session's
    // budget lock, then this one, then an EncryptionBudget's.
    private let lock = PThreadMutex()
    private struct Entry {
        let budget: EncryptionBudget
        var holders: Int
    }
    private var budgets: [[UInt8]: Entry] = [:]
    /// What removed entries counted, by `slot(of:)`.
    private var carried = [EncryptionBudget.Carried](repeating: .init(), count: carrySlots)

    static let carrySlots = 4096

    /// `index`'s slot: its first 12 bits. The index is keyed with a random
    /// key of this process's, so which keys share one can't be chosen.
    static func slot(of index: [UInt8]) -> Int {
        Int(index[0]) << 4 | Int(index[1]) >> 4
    }

    static let keepAt: UInt64 = 1 << 16

    /// The keep threshold, lowered by the test seam.
    static var keepThreshold: UInt64 {
        #if DEBUG || HKDFGUARD_FUZZING
        if let lowered = SessionTestSeams.budgetKeepThreshold {
            return lowered
        }
        #endif
        return keepAt
    }

    /// Takes `index`'s entry for one more session, creating it if need be.
    func acquire(_ index: [UInt8]) -> EncryptionBudget {
        lock.withLock {
            if var existing = budgets[index] {
                existing.holders += 1
                budgets[index] = existing
                return existing.budget
            }
            let budget = EncryptionBudget(carried[Self.slot(of: index)])
            budgets[index] = Entry(budget: budget, holders: 1)
            return budget
        }
    }

    /// Gives back one session's hold on `index`. Decided under `lock`, so no
    /// other session can be taking the same entry at that moment.
    func release(_ index: [UInt8]) {
        lock.withLock {
            guard var entry = budgets[index] else { return }
            entry.holders -= 1
            // Its own count, not the total with its base: past a full slot,
            // every later key's entry would otherwise be kept for good.
            let counted = entry.budget.counted
            guard entry.holders <= 0, counted.own < Self.keepThreshold else {
                budgets[index] = entry
                return
            }
            budgets.removeValue(forKey: index)
            let slot = Self.slot(of: index)
            carried[slot].count = saturatingSum(carried[slot].count, counted.own)
            carried[slot].warned = carried[slot].warned || counted.warned
            carried[slot].limitReported = carried[slot].limitReported || counted.limitReported
        }
    }

    #if DEBUG || HKDFGUARD_FUZZING
    func removeAllForTests() {
        lock.withLock { budgets.removeAll() }
        resetCarriedForTests()
    }

    func resetCarriedForTests() {
        lock.withLock { carried = [EncryptionBudget.Carried](repeating: .init(), count: Self.carrySlots) }
    }

    var countForTests: Int {
        lock.withLock { budgets.count }
    }
    #endif
}

// MARK: - The clock (spec §5.8)

let nanosecondsPerSecond: UInt64 = 1_000_000_000

private let continuousTimebase: (numer: UInt64, denom: UInt64) = {
    var info = mach_timebase_info_data_t()
    guard mach_timebase_info(&info) == KERN_SUCCESS, info.denom != 0 else {
        return (1, 1)
    }
    return (UInt64(info.numer), UInt64(info.denom))
}()

/// Nanoseconds on `mach_continuous_time()`, which keeps counting while the
/// Mac sleeps (unlike `mach_absolute_time()`), so a laptop that wakes after
/// an hour finds its sessions expired rather than fresh. Test builds can
/// replace it.
func sessionClockNow() -> UInt64 {
    #if DEBUG || HKDFGUARD_FUZZING
    if let frozen = SessionTestSeams.clock {
        return frozen
    }
    #endif
    let ticks = mach_continuous_time()
    let (numer, denom) = continuousTimebase
    // ticks × numer / denom without overflowing for any realistic uptime.
    return (ticks / denom) &* numer &+ (ticks % denom) &* numer / denom
}
