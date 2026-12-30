//
//  HkdfGuardSessionTestSeams.swift
//  HkdfGuardNativeMacOS
//
//  The encrypt and decrypt sessions' test seams (docs/specs/aead-sessions-v1.md
//  §11.3), compiled only into Debug builds (the unit tests, through
//  @testable import) and the fuzz build (HKDFGUARD_FUZZING). Release builds
//  -- the framework, libhkdfguard.dylib and the CLI that ship -- contain
//  none of this file: `HkdfGuardSessionTests` checks the Release dylib's
//  symbols for it.
//

// build-dist.sh builds what ships with HKDFGUARD_RELEASE_BUILD set. Every
// test seam in the library is behind DEBUG, HKDFGUARD_FUZZING or
// HKDFGUARD_BENCH, and xcodebuild takes build settings from the
// environment -- an OTHER_SWIFT_FLAGS of -DDEBUG would compile them into a
// Release dylib (security review B5, V5). So a release build that meets
// any of them stops here rather than ship them.
#if HKDFGUARD_RELEASE_BUILD && (DEBUG || HKDFGUARD_FUZZING || HKDFGUARD_BENCH)
#error("HKDFGUARD_RELEASE_BUILD with DEBUG, HKDFGUARD_FUZZING or HKDFGUARD_BENCH: a release build would ship the test seams")
#endif

#if DEBUG || HKDFGUARD_FUZZING

import Foundation
import os

/// The frozen wall clock (`wallClockNow`), in seconds since the epoch, for
/// the calls one test task makes; nil: the real one (spec §17.8's clock
/// seam). Task-local, so a test in one suite can't date the payloads, or
/// age the DEKs, of a test running beside it; refresh attempts, on threads
/// of their own, always read the real clock.
enum WallClockTestSeam {
    @TaskLocal static var frozen: UInt64?
}

/// True: the working directory reads as unreadable for the calls one test
/// task makes -- `stat(".")` and `getcwd` fail -- as when the directory a
/// process is in has been removed or its permissions changed.
enum WorkingDirectoryTestSeam {
    @TaskLocal static var unreadable = false
}

/// Runs in `hkdfguard_rewrap_dek` between the unwrap and the wrap, for the
/// calls one test task makes: what a KEK that changes in that moment does.
enum RewrapTestSeam {
    @TaskLocal static var beforeSeal: (@Sendable () -> Void)?
}

/// Runs inside hkdfguard_wrap_dek, hkdfguard_generate_and_wrap_dek and
/// hkdfguard_unwrap_dek once the work is done, before the audit record is
/// written: a test rewrites the caller's buffers here.
enum DekCallTestSeam {
    @TaskLocal static var beforeRecord: (@Sendable () -> Void)?
}

/// The folders key files may be in (`currentKeyFileRoots`), for tests and
/// the fuzz harnesses, whose key files live in scratch folders.
enum KeyFileRootsTestSeam {
    /// Exactly these roots, for the calls one test task makes, whatever the
    /// policy says: a test of the roots themselves. Refresh attempts, on
    /// threads of their own, never see it.
    @TaskLocal static var only: [String]?

    private static let extraValue = OSAllocatedUnfairLock<[String]>(initialState: [NSTemporaryDirectory()])

    /// Process-wide: folders allowed besides whatever the policy, or its
    /// absence, allows. This process's temporary folder unless a harness
    /// says otherwise, so the tests' scratch folders hold key files the
    /// library reads; release builds have no such thing.
    static var extra: [String] {
        get { extraValue.withLock { $0 } }
        set { extraValue.withLock { $0 = newValue } }
    }
}

/// Every seam is process-wide: the session tests that use them run
/// serialized, and nothing else in the test run opens a session.
enum SessionTestSeams {
    private static let lock = PThreadMutex()
    private static let changed = PThreadCondition()

    // nonisolated(unsafe): every one of these is read and written only under
    // `lock`, through the accessors below.
    nonisolated(unsafe) private static var clockValue: UInt64?
    nonisolated(unsafe) private static var budgetLimitValues: (warnAt: UInt64, limit: UInt64)?
    nonisolated(unsafe) private static var budgetKeepThresholdValue: UInt64?
    nonisolated(unsafe) private static var manualValue = false
    nonisolated(unsafe) private static var refresherStartFailsValue = false
    nonisolated(unsafe) private static var failWithValue: Int32 = 0
    nonisolated(unsafe) private static var hangValue = false
    nonisolated(unsafe) private static var holdOpensValue = false
    nonisolated(unsafe) private static var heldOpenCount = 0
    nonisolated(unsafe) private static var hungCount = 0
    nonisolated(unsafe) private static var runningCount = 0
    nonisolated(unsafe) private static var substituteDekValue = false
    nonisolated(unsafe) private static var lockFailsValue = false
    nonisolated(unsafe) private static var keyFileReadCount = 0
    nonisolated(unsafe) private static var revealCount = 0
    nonisolated(unsafe) private static var probe: [RevealProbeRecord]?
    nonisolated(unsafe) private static var keks: [String: KEK] = [:]
    nonisolated(unsafe) private static var policyValue: PolicyLoad?
    nonisolated(unsafe) private static var identityValue: SessionIdentity?
    nonisolated(unsafe) private static var mapFailsValue = false
    nonisolated(unsafe) private static var protectFailsValue = false
    nonisolated(unsafe) private static var slabRandomFailsValue = false
    nonisolated(unsafe) private static var rewrapPageValue: (address: UInt, count: Int)?

    // MARK: Clock

    /// The frozen test clock, in nanoseconds; nil: the real one.
    static var clock: UInt64? {
        get { lock.withLock { clockValue } }
        set { lock.withLock { clockValue = newValue } }
    }

    /// Moves the frozen clock forward (freezing it at the real time first).
    static func advance(seconds: UInt64) {
        lock.withLock {
            let now = clockValue ?? 1_000_000 * nanosecondsPerSecond
            clockValue = now + seconds * nanosecondsPerSecond
        }
    }


    // MARK: Policy

    /// The policy sessions see (opens and refresh attempts alike) in place
    /// of the machine's; nil: the machine's. Only `currentSessionPolicy`
    /// reads it, so nothing but sessions is affected.
    static var policy: PolicyLoad? {
        get { lock.withLock { policyValue } }
        set { lock.withLock { policyValue = newValue } }
    }

    // MARK: Caller identity

    /// The caller identity every call, and every refresh attempt's check,
    /// sees in place of the process's (spec §11.2 "Caller identity", for
    /// tests that can't change credentials); nil: the process's.
    static var identity: SessionIdentity? {
        get { lock.withLock { identityValue } }
        set { lock.withLock { identityValue = newValue } }
    }

    // MARK: Budget

    /// Lowered (warning, limit) for every budget; nil: 2^28 and 2^31.
    /// Setting it forgets the counts carried from removed entries: against a
    /// limit of a few encryptions, another test's keys that happened to
    /// share a slot would use it up.
    static var budgetLimits: (warnAt: UInt64, limit: UInt64)? {
        get { lock.withLock { budgetLimitValues } }
        set {
            lock.withLock { budgetLimitValues = newValue }
            sessionCache().budgets.resetCarriedForTests()
        }
    }

    /// Lowered keep threshold for registry entries (spec §8); nil: 2^16.
    static var budgetKeepThreshold: UInt64? {
        get { lock.withLock { budgetKeepThresholdValue } }
        set { lock.withLock { budgetKeepThresholdValue = newValue } }
    }

    // MARK: Refresher

    /// True: no scheduler thread runs; tests call `sessionRefreshTick()`.
    static var manual: Bool {
        get { lock.withLock { manualValue } }
        set { lock.withLock { manualValue = newValue } }
    }

    /// The scheduler's thread can't be created from now on.
    static var refresherStartFails: Bool {
        get { lock.withLock { refresherStartFailsValue } }
        set { lock.withLock { refresherStartFailsValue = newValue } }
    }

    /// Every refresh attempt from now on fails with this code (0: none).
    static var failWith: Int32 {
        get { lock.withLock { failWithValue } }
        set { lock.withLock { failWithValue = newValue } }
    }

    /// Every reveal from now on yields a different DEK (bit 0 of byte 0
    /// flipped).
    static var substituteDek: Bool {
        get { lock.withLock { substituteDekValue } }
        set { lock.withLock { substituteDekValue = newValue } }
    }

    /// The slab's `mlock` fails (ENOMEM) from now on, as with a zero memlock
    /// limit, without changing the process's limits.
    static var lockFails: Bool {
        get { lock.withLock { lockFailsValue } }
        set { lock.withLock { lockFailsValue = newValue } }
    }

    /// Mapping session key memory -- the slab, a wrapped-key chunk -- fails
    /// from now on, as when the address space is exhausted.
    static var mapFails: Bool {
        get { lock.withLock { mapFailsValue } }
        set { lock.withLock { mapFailsValue = newValue } }
    }

    /// Guarding session key memory, or keeping it from a forked child,
    /// fails from now on: mprotect or minherit refusing.
    static var protectFails: Bool {
        get { lock.withLock { protectFailsValue } }
        set { lock.withLock { protectFailsValue = newValue } }
    }

    /// The RNG fails to fill a new slab's process keys from now on.
    static var slabRandomFails: Bool {
        get { lock.withLock { slabRandomFailsValue } }
        set { lock.withLock { slabRandomFailsValue = newValue } }
    }

    /// Where the last re-wrap's protected page was: the reveal-path probe
    /// for `hkdfguard_rewrap_dek` (spec §17.8).
    static func noteRewrapPage(_ address: UInt, count: Int) {
        lock.withLock { rewrapPageValue = (address, count) }
    }

    static var rewrapPage: (address: UInt, count: Int)? {
        lock.withLock { rewrapPageValue }
    }

    /// Attempts started while this is on block until it is turned off;
    /// turning it off waits until every hung attempt has woken.
    static func setHang(_ on: Bool) {
        lock.withLock {
            hangValue = on
            changed.broadcast()
        }
        while !on && lock.withLock({ hungCount }) != 0 {
            usleep(1_000)
        }
    }

    static func maybeHang() {
        lock.withLock {
            guard hangValue else { return }
            hungCount += 1
            while hangValue {
                changed.wait(lock)
            }
            hungCount -= 1
        }
    }

    /// First opens started while this is on block, as the cache's opening
    /// entry, until it is turned off: what a call that finds the session
    /// still opening (release, a second caller) does is then observable.
    static func setHoldOpens(_ on: Bool) {
        lock.withLock {
            holdOpensValue = on
            changed.broadcast()
        }
    }

    /// How many opens are held now.
    static var heldOpens: Int { lock.withLock { heldOpenCount } }

    static func maybeHoldOpen() {
        lock.withLock {
            guard holdOpensValue else { return }
            heldOpenCount += 1
            while holdOpensValue {
                changed.wait(lock)
            }
            heldOpenCount -= 1
        }
    }

    static func attemptStarted() { lock.withLock { runningCount += 1 } }
    static func attemptFinished() { lock.withLock { runningCount -= 1 } }

    /// Waits until every attempt has finished or is hung; false after 30 s.
    static func settle() -> Bool {
        let deadline = Date().addingTimeInterval(30)
        while lock.withLock({ runningCount != hungCount }) {
            guard Date() < deadline else { return false }
            usleep(1_000)
        }
        return true
    }

    // MARK: Counters

    static func noteKeyFileRead() { lock.withLock { keyFileReadCount += 1 } }
    static func noteReveal() { lock.withLock { revealCount += 1 } }
    static var keyFileReads: Int { lock.withLock { keyFileReadCount } }
    static var reveals: Int { lock.withLock { revealCount } }

    // MARK: Reveal-path probe (spec §11.2)

    /// Starts recording every buffer a reveal held the DEK in; nil stops.
    static func setProbe(_ on: Bool) {
        lock.withLock { probe = on ? [] : nil }
    }

    static var probeRecords: [RevealProbeRecord] { lock.withLock { probe ?? [] } }

    static var probing: Bool { lock.withLock { probe != nil } }

    static func record(_ record: RevealProbeRecord) {
        lock.withLock { probe?.append(record) }
    }

    // MARK: Test KEKs (Debug only: the fuzz build has FuzzKEKStore)

    /// A user-scoped KEK `getKEK` returns for `service` in place of the
    /// keychain's, so the unhosted tests (no Secure Enclave, no keychain)
    /// can wrap and reveal through the public ABI. nil removes it -- the
    /// macOS equivalent of revoking the KEK (spec §11.2).
    static func plantKEK(_ kek: KEK?, service: String) {
        lock.withLock { keks[service] = kek }
    }

    static func plantedKEK(service: String) -> KEK? {
        lock.withLock { keks[service] }
    }
}

/// One buffer that held the DEK during a reveal.
struct RevealProbeRecord: Sendable {
    enum Kind: Sendable {
        /// The session's staging region: must lie inside the slab.
        case staging
        /// CryptoKit's `AES.GCM.open` result, wiped at once: a documented
        /// uncontrolled copy (spec §7.4).
        case cryptoKitPlaintext
    }
    var kind: Kind
    var address: UInt
    var count: Int
}

#endif
