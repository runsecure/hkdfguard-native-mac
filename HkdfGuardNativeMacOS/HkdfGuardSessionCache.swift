//
//  HkdfGuardSessionCache.swift
//  HkdfGuardNativeMacOS
//
//  Implicit sessions (docs/specs/aead-sessions-v1.md §5, §6): one per
//  (caller identity, normalized service, key file path), holding that key
//  file's DEK and K_chacha in a protected slot. The same design as hkdfguard-native-linux's
//  src/aead/cache.rs, which is the reference.
//
//  - Lookup: the caller's identity, read on every call (spec §5.1), the
//    service, and the path bytes exactly as passed. A hit reads no file and
//    reaches no provider (it does build one small key: Swift has no
//    allocation-free way to hash a C string into a Dictionary lookup). A
//    call never finds a session another identity opened.
//  - Open happens once per triple however many threads ask at once: the first
//    inserts an "opening" entry the others wait on, and all get its result.
//    A failed open caches nothing.
//  - Use: encrypt and decrypt take the session's key lock for reading, only
//    around the cipher call. A refresh install, a suspension or an end takes
//    it for writing.
//  - Lock order: a session's `schedule` lock before its `keys` lock, never
//    the reverse; the cache's entry lock is never held while either is taken.
//  - Fork: each cache belongs to one fork generation, counted by a
//    pthread_atfork child handler. A forked child swaps in a fresh cache and
//    abandons the old one without touching any lock or key it holds: the
//    old slab has no mapping in the child (VM_INHERIT_NONE), and the old
//    cache is leaked, never freed, so nothing ever wipes or unmaps it there.
//    A vfork child runs no atfork handler and is not treated as forked.
//

import Foundation
import os

// MARK: - Results

/// `last_result` for an attempt that outlived its deadline.
let sessionResultTimeout = Int32.min
/// `last_result` for a refresh that revealed another DEK.
let sessionResultDekMismatch = Int32.min + 1
/// `last_result` for a refresh attempt whose process credentials are no
/// longer the session's identity (spec §5.4): failed as KEK_ACCESS_DENIED.
let sessionResultIdentityChanged = Int32.min + 2

/// A code's name in event 2009's `last_result`.
func sessionResultName(_ code: Int32) -> String {
    switch code {
    case sessionResultTimeout: return "TIMEOUT"
    case sessionResultDekMismatch: return "DEK_MISMATCH"
    case sessionResultIdentityChanged: return "IDENTITY_CHANGED"
    default: return HKDFGuardStatus(rawValue: code)?.auditName ?? "UNKNOWN(\(code))"
    }
}

private let sessionLog = Logger(subsystem: "com.hkdfguard", category: "session")

// MARK: - The caller's identity (spec §5.1, ADR-0003 decision 9)

/// Who a session was opened for. Every check a reveal makes depends on it:
/// whose key file is trusted (the caller's own, or root's), whose keychain
/// is searched, and whether a machine KEK file can be read at all (root, or
/// a member of its runner group). So a session is never used by another
/// identity. Not secret.
///
/// The spec's macOS row names the effective uid and gid. The supplementary
/// groups are here as well, as on Linux, because runner-group access to a
/// machine KEK file is usually through one of them: without them, a process
/// that left the group would keep using the session it opened as a member.
struct SessionIdentity: Hashable, Sendable {
    let euid: uid_t
    let egid: gid_t
    /// Sorted, without duplicates.
    let groups: [gid_t]

    init(euid: uid_t, egid: gid_t, groups: [gid_t]) {
        self.euid = euid
        self.egid = egid
        self.groups = Array(Set(groups)).sorted()
    }

    /// The calling thread's: `geteuid`, `getegid` and `getgroups`. nil when
    /// the groups can't be read, which fails the call (INTERNAL_ERROR).
    static func current() -> SessionIdentity? {
        #if DEBUG || HKDFGUARD_FUZZING
        if let override = SessionTestSeams.identity {
            return override
        }
        #endif
        // The groups can change between the size query and the read, so
        // retry until a read fits.
        for _ in 0..<8 {
            let wanted = getgroups(0, nil)
            guard wanted >= 0 else { return nil }
            var groups = [gid_t](repeating: 0, count: max(Int(wanted), 1))
            let count = getgroups(Int32(groups.count), &groups)
            if count >= 0 {
                return SessionIdentity(euid: geteuid(), egid: getegid(), groups: Array(groups.prefix(Int(count))))
            }
            guard errno == EINVAL else { return nil }
        }
        return nil
    }
}

/// Whether the process's credentials are still `identity`: a refresh attempt
/// runs with them, so it may re-check the session only if they are (spec
/// §5.4). An identity that can't be read is not a match.
func processRunsAs(_ identity: SessionIdentity) -> Bool {
    SessionIdentity.current() == identity
}

// MARK: - Sessions

/// (caller identity, normalized service, path bytes exactly as passed):
/// neither string holds a NUL, so the triple is unambiguous.
struct SessionCacheKey: Hashable, Sendable {
    let identity: SessionIdentity
    let service: String
    let path: [UInt8]
}

enum SessionStatus: Sendable {
    case active
    case suspended
    case ended
}

final class Session: @unchecked Sendable {
    // @unchecked: the `let`s never change; every `var` is guarded by the lock
    // its section names, as Linux's RwLock/Mutex fields are.

    let key: SessionCacheKey
    /// Who opened it (spec §5.1): its only user, and whom refreshes check for.
    var identity: SessionIdentity { key.identity }
    var service: String { key.service }
    var path: [UInt8] { key.path }
    /// The path, NUL-terminated, for each read of the key file.
    let pathCString: [CChar]
    let slot: SessionSlot
    /// Recorded in event 1008; read by the tests.
    let memoryProtection: UInt32
    /// HMAC-SHA-256(process_key, DEK) (spec §5.6): not secret.
    private let commit: [UInt8]
    /// [AES-256-GCM's, ChaCha20-Poly1305's] (spec §8).
    private let budgets: [EncryptionBudget]

    // MARK: Key state, guarded by `keys`.
    let keys = PThreadRWLock()
    var status: SessionStatus = .active
    /// Which slot region is active (the other is staging).
    var active = 0
    /// Clock time the last successful reveal started.
    var lastReveal: UInt64
    var refreshNs: UInt64
    var maxFailures: UInt32

    // MARK: The refresher's state, guarded by `schedule`.
    let schedule = PThreadMutex()
    /// The key file's bytes and identity at open, for change detection.
    var payload: Data
    var fileID: KeyFileID
    var nextDue: UInt64
    var inFlight = false
    /// The attempt in flight was already counted as a failure (TIMEOUT): its
    /// result is discarded.
    var timedOut = false
    var deadline: UInt64 = 0
    var scheduleRefreshNs: UInt64
    var ended = false

    // MARK: Use, guarded by `usage`.
    private let usage = PThreadMutex()
    private var lastUsed: UInt64
    private var idleNs: UInt64

    // MARK: Failures, guarded by `failureLock` (a leaf: nothing is taken
    // while it is held).
    private let failureLock = PThreadMutex()
    private var failures: UInt32 = 0
    private var lastResult: Int32 = sessionResultTimeout

    // MARK: Event 2011's rate limit, guarded by `authLock` (a leaf).
    private let authLock = PThreadMutex()
    private var authPending: UInt64 = 0
    private var authLast: UInt64?

    fileprivate init(key: SessionCacheKey, slot: SessionSlot, memoryProtection: UInt32, commit: [UInt8],
                     budgets: [EncryptionBudget], payload: Data, fileID: KeyFileID, settings: SessionPolicy, start: UInt64) {
        self.key = key
        self.pathCString = key.path.map { CChar(bitPattern: $0) } + [0]
        self.slot = slot
        self.memoryProtection = memoryProtection
        self.commit = commit
        self.budgets = budgets
        let refresh = UInt64(settings.refreshSeconds) * nanosecondsPerSecond
        self.lastReveal = start
        self.refreshNs = refresh
        self.maxFailures = settings.maxRefreshFailures
        self.payload = payload
        self.fileID = fileID
        self.nextDue = start &+ refresh
        self.scheduleRefreshNs = refresh
        self.lastUsed = start
        self.idleNs = UInt64(settings.idleSeconds) * nanosecondsPerSecond
    }

    deinit {
        secureZero(&payload) // not secret, but wiped when the session ends (spec §5.2 step 7)
        // `slot` wipes its whole block and returns it to the slab as it goes.
    }

    // MARK: Use

    func isIdle(_ now: UInt64) -> Bool {
        usage.withLock { now > lastUsed && now - lastUsed > idleNs }
    }

    func idleDeadline() -> UInt64 {
        usage.withLock { lastUsed &+ idleNs &+ 1 }
    }

    func touch(_ now: UInt64) {
        usage.withLock { lastUsed = max(lastUsed, now) }
    }

    /// `isIdle` then, if not, `touch`, under one hold of `usage`: the hit
    /// path's check, taken by every encrypt and decrypt.
    func touchUnlessIdle(_ now: UInt64) -> Bool {
        usage.withLock {
            if now > lastUsed && now - lastUsed > idleNs {
                return false
            }
            lastUsed = max(lastUsed, now)
            return true
        }
    }

    func setIdle(seconds: UInt32) {
        usage.withLock { idleNs = UInt64(seconds) * nanosecondsPerSecond }
    }

    /// Hard expiry (spec §5.6): no successful reveal for R × (F + 1). The
    /// caller holds `keys`.
    func expiredLocked(_ now: UInt64) -> Bool {
        guard maxFailures > 0, now > lastReveal else { return false }
        let (window, overflow) = refreshNs.multipliedReportingOverflow(by: UInt64(maxFailures) + 1)
        return !overflow && now - lastReveal > window
    }

    /// The key `algorithm` uses in the active region. The caller holds `keys`.
    func activeKey(_ algorithm: AeadAlgorithm) -> UnsafeRawBufferPointer {
        switch algorithm {
        case .aesGcm256: return UnsafeRawBufferPointer(start: slot.dek(active), count: 32)
        case .chachaPoly: return UnsafeRawBufferPointer(start: slot.chacha(active), count: 32)
        }
    }

    func budget(_ algorithm: AeadAlgorithm) -> EncryptionBudget {
        budgets[algorithm.index]
    }

    func commitMatches(_ dek: UnsafeRawBufferPointer, processKey: UnsafeRawBufferPointer) -> Bool {
        let candidate = hmacSHA256(key: processKey, message: dek)
        return candidate.withUnsafeBytes { a in commit.withUnsafeBytes { b in constantTimeEqual(a, b) } }
    }

    var failureState: (failures: UInt32, lastResult: Int32) {
        failureLock.withLock { (failures, lastResult) }
    }

    /// Resets the failure count after a successful refresh; returns it.
    func resetFailures() -> UInt32 {
        failureLock.withLock {
            defer { failures = 0 }
            return failures
        }
    }

    // MARK: Suspension and ending

    /// A call found the session past its hard expiry: wipe and suspend
    /// (event 2009, reason=expired), unless that has been done already.
    func expire(_ op: AuditOp) {
        let now = sessionClockNow()
        keys.writeLock()
        guard status == .active, expiredLocked(now) else {
            keys.unlock()
            return
        }
        slot.wipe(active)
        status = .suspended
        keys.unlock()
        let (count, last) = failureState
        auditAsSession {
            auditSessionSuspended(op, service: service, keyFile: path, reason: .expired,
                                  failures: count, lastResult: sessionResultName(last))
        }
    }

    /// Runs `body`, whose audit records are written on this session's
    /// behalf, naming its identity (`session_euid`, `session_egid`; spec §10).
    func auditAsSession<T>(_ body: () -> T) -> T {
        withAuditSessionIdentity(euid: identity.euid, egid: identity.egid, body)
    }

    /// A refresh failed with `code` (spec §5.4 steps 3-4): counted, and at F
    /// in a row the session is suspended. The caller holds `schedule`.
    func recordFailureLocked(_ code: Int32) {
        let count = failureLock.withLock { () -> UInt32 in
            failures &+= 1
            lastResult = code
            return failures
        }
        keys.writeLock()
        guard maxFailures > 0, count >= maxFailures, status == .active else {
            keys.unlock()
            return
        }
        slot.wipe(active)
        status = .suspended
        keys.unlock()
        auditAsSession {
            auditSessionSuspended(.sessionRefresh, service: service, keyFile: path, reason: .refreshFailures,
                                  failures: count, lastResult: sessionResultName(code))
        }
    }

    /// Ends a session already removed from the cache: waits for calls using
    /// it, then wipes its active keys. Its slot is wiped whole and freed when
    /// the last reference (a refresh attempt's, perhaps) goes.
    fileprivate func endRemoved() {
        schedule.withLock { ended = true }
        keys.writeLock()
        if status != .ended {
            slot.wipe(active)
            status = .ended
        }
        keys.unlock()
    }

    /// A decrypt on this session failed authentication: event 2011 for the
    /// first, then at most once a minute with the count since the last.
    func noteAuthFailure(_ algorithm: AeadAlgorithm) {
        let now = sessionClockNow()
        let report = authLock.withLock { () -> UInt64? in
            authPending += 1
            if let last = authLast, now >= last, now - last < 60 * nanosecondsPerSecond {
                return nil
            }
            defer { authPending = 0 }
            authLast = now
            return authPending
        }
        if let failures = report {
            auditDecryptAuthFailures(service: service, keyFile: path, algorithm: algorithm.name, failures: failures)
        }
    }
}

// MARK: - The cache

private enum SessionEntry {
    case opening(SessionOpening)
    case open(Session)
}

/// The result of one open, which every caller waiting for it gets.
///
/// `wait` has no time limit, as the spec has it (§5.2, "Concurrent first
/// use"): if the open blocks -- in legacy keychain mode, on a keychain
/// prompt nobody has answered -- every thread making the first call for the
/// same triple blocks with it. Deliberate, and documented (README, "Encrypt
/// and decrypt"; hkdfguard.h): the opening thread is stuck in that call
/// whatever the others do, and a waiter that gave up could only fail.
private final class SessionOpening: @unchecked Sendable {
    // @unchecked: `result` is guarded by `lock`.
    private let lock = PThreadMutex()
    private let done = PThreadCondition()
    private var result: (status: Int32, session: Session?)?

    func finish(_ status: Int32, _ session: Session?) {
        lock.withLock {
            result = (status, session)
            done.broadcast()
        }
    }

    func wait() -> (status: Int32, session: Session?) {
        lock.withLock {
            while true {
                if let result {
                    return result
                }
                done.wait(lock)
            }
        }
    }
}

final class SessionCache: @unchecked Sendable {
    // @unchecked: `entries` is guarded by `entriesLock`, `slabValue` by
    // `slabLock`; the rest never change.

    let generation: UInt64
    private let entriesLock = PThreadMutex()
    private var entries: [SessionCacheKey: SessionEntry] = [:]
    private let slabLock = PThreadMutex()
    private var slabValue: SessionSlab?
    let budgets = EncryptionBudgets()
    let refresher = SessionRefresher()

    fileprivate init(generation: UInt64) {
        self.generation = generation
    }

    /// This process's slab, mapped on first use.
    func slab() -> (status: HKDFGuardStatus, slab: SessionSlab?) {
        slabLock.withLock {
            if let slabValue {
                return (.success, slabValue)
            }
            let (status, made) = SessionSlab.make()
            slabValue = made
            return (status, made)
        }
    }

    /// The slab, if it has been mapped (for the tests and the commitment
    /// check).
    var existingSlab: SessionSlab? {
        slabLock.withLock { slabValue }
    }

    /// The open sessions, for the refresher.
    func openSessions() -> [Session] {
        entriesLock.withLock {
            entries.values.compactMap {
                if case .open(let session) = $0 { return session }
                return nil
            }
        }
    }

    /// Ends `session` (idle, or its key file changed): out of the cache, keys
    /// wiped. The next call for its pair opens a new session.
    func end(_ session: Session) {
        entriesLock.withLock {
            if case .open(let current) = entries[session.key], current === session {
                entries.removeValue(forKey: session.key)
            }
        }
        session.endRemoved()
    }

    /// The session for `key`, opened on this thread if there is none (spec
    /// §5.2). Returns an active, suspended or (rarely, just ended) session;
    /// the caller checks its state under its key lock.
    func findOrOpen(_ op: AuditOp, _ key: SessionCacheKey) -> (status: Int32, session: Session?) {
        while true {
            let now = sessionClockNow()
            let found = entriesLock.withLock { entries[key] }
            switch found {
            case .open(let session):
                guard session.touchUnlessIdle(now) else {
                    end(session) // spec §5.5: never used past its idle timeout
                    continue
                }
                return (HKDFGuardStatus.success.rawValue, session)
            case .opening(let opening):
                let result = opening.wait()
                result.session?.touch(sessionClockNow())
                return result
            case nil:
                if let result = open(op, key, start: now) {
                    return result
                }
            }
        }
    }

    /// Opens the session for `key`. nil: another thread got there first;
    /// look again.
    private func open(_ op: AuditOp, _ key: SessionCacheKey, start: UInt64) -> (status: Int32, session: Session?)? {
        // One policy read for the whole open, the KEK lookup included.
        withPolicySnapshot { () -> (status: Int32, session: Session?)? in
            guard let settings = currentSessionPolicy() else {
                sessionLog.error("\(op.rawValue, privacy: .public) can't open a session for service \"\(key.service, privacy: .public)\": the hkdfguard policy is invalid")
                auditOperationFailed(op, service: key.service, code: HKDFGuardStatus.policyInvalid.rawValue)
                return (HKDFGuardStatus.policyInvalid.rawValue, nil)
            }

            // Claim the pair, ending idle sessions first so they hold no place.
            let opening = SessionOpening()
            let claim = entriesLock.withLock { () -> (claimed: Bool, full: Bool, evicted: [Session]) in
                guard entries[key] == nil else {
                    return (false, false, [])
                }
                var evicted: [Session] = []
                for (entryKey, entry) in entries {
                    if case .open(let session) = entry, session.isIdle(start) {
                        entries.removeValue(forKey: entryKey)
                        evicted.append(session)
                    }
                }
                guard entries.count < Int(settings.maxSessions) else {
                    return (false, true, evicted)
                }
                entries[key] = .opening(opening)
                return (true, false, evicted)
            }
            for session in claim.evicted {
                session.endRemoved()
            }
            if claim.full {
                return (HKDFGuardStatus.sessionLimitReached.rawValue, nil)
            }
            guard claim.claimed else {
                return nil
            }

            let (status, session) = revealNew(op, key, settings: settings, start: start)
            entriesLock.withLock {
                if let session {
                    entries[key] = .open(session)
                } else {
                    entries.removeValue(forKey: key)
                }
            }
            opening.finish(status, session)
            if session != nil {
                refresher.kick(self)
            }
            return (status, session)
        }
    }

    /// Spec §5.2 steps 3-8 for a new session.
    private func revealNew(_ op: AuditOp, _ key: SessionCacheKey, settings: SessionPolicy, start: UInt64) -> (status: Int32, session: Session?) {
        let pathCString = key.path.map { CChar(bitPattern: $0) } + [0]
        let (readStatus, maybePayload, fileID) = readSessionKeyFile(op, path: pathCString, pathBytes: key.path)
        guard var payload = maybePayload else {
            return (readStatus, nil)
        }
        defer { secureZero(&payload) }

        let (slabStatus, maybeSlab) = slab()
        guard let slab = maybeSlab else {
            auditOperationFailed(op, service: key.service, code: slabStatus.rawValue)
            return (slabStatus.rawValue, nil)
        }
        if !slab.isLocked, let reason = slab.lockIntoRAM() {
            if settings.requireLockedMemory {
                sessionLog.error("refusing to open a session for service \"\(key.service, privacy: .public)\": its keys could not be locked into RAM (mlock: \(reason, privacy: .public)); set SessionRequireLockedMemory false to allow it")
                auditOperationFailed(op, service: key.service, code: HKDFGuardStatus.memoryProtectionFailed.rawValue)
                return (HKDFGuardStatus.memoryProtectionFailed.rawValue, nil)
            }
            auditSessionMemoryUnlocked(op, service: key.service, keyFile: key.path, reason: reason)
        }
        guard let slot = slab.allocate() else {
            return (HKDFGuardStatus.sessionLimitReached.rawValue, nil)
        }

        let revealStatus = revealIntoSlot(slot, region: 0, service: key.service, payload: payload)
        guard revealStatus == HKDFGuardStatus.success.rawValue else {
            sessionLog.error("\(op.rawValue, privacy: .public) could not reveal the DEK for service \"\(key.service, privacy: .public)\": \(sessionResultName(revealStatus), privacy: .public)")
            auditOperationFailed(op, service: key.service, code: revealStatus)
            return (revealStatus, nil) // `slot` wipes itself and goes back to the slab
        }
        let dek = UnsafeRawBufferPointer(start: slot.dek(0), count: 32)
        let chacha = UnsafeRawBufferPointer(start: slot.chacha(0), count: 32)
        let commit = hmacSHA256(key: slab.processKey, message: dek)
        let budgets = [
            self.budgets.budget(for: hmacSHA256(key: slab.budgetKey, message: dek)),
            self.budgets.budget(for: hmacSHA256(key: slab.budgetKey, message: chacha)),
        ]
        let memoryProtection = slab.protectionBits

        auditSessionOpened(AuditSessionOpened(
            op: op, service: key.service, keyFile: key.path, payload: payload,
            refreshSeconds: settings.refreshSeconds, maxRefreshFailures: settings.maxRefreshFailures,
            idleSeconds: settings.idleSeconds, memoryProtection: memoryProtection))
        let session = Session(key: key, slot: slot, memoryProtection: memoryProtection, commit: commit, budgets: budgets,
                              payload: Data(payload), fileID: fileID, settings: settings, start: start)
        return (HKDFGuardStatus.success.rawValue, session)
    }

    #if DEBUG || HKDFGUARD_FUZZING
    /// Ends every session and forgets every budget: a clean cache for the
    /// next test. The slab is kept, so locked memory isn't mapped again.
    func resetForTests() {
        let all = entriesLock.withLock { () -> [SessionEntry] in
            defer { entries.removeAll() }
            return Array(entries.values)
        }
        for entry in all {
            if case .open(let session) = entry {
                session.endRemoved()
            }
        }
        budgets.removeAllForTests()
    }

    /// Forgets the slab, after `resetForTests`, so the next open maps (and
    /// tries to lock) a new one. Slots still held keep the old one alive.
    func dropSlabForTests() {
        slabLock.withLock { slabValue = nil }
    }

    /// The session for a pair, if open, without touching it: the calling
    /// thread's identity's, as a call would look it up.
    func peekForTests(service: String, path: String) -> Session? {
        guard let identity = SessionIdentity.current() else { return nil }
        return entriesLock.withLock {
            if case .open(let session) = entries[SessionCacheKey(identity: identity, service: service, path: Array(path.utf8))] {
                return session
            }
            return nil
        }
    }

    var countForTests: Int {
        entriesLock.withLock { entries.count }
    }
    #endif
}

// MARK: - Reading the key file, and the protected reveal

/// Reads a session's key file with every check `hkdfguard_open_file` makes,
/// audited under `op` (spec §10: 2006 for a plaintext key, 2003 for one that
/// could have been replaced or is malformed).
func readSessionKeyFile(_ op: AuditOp, path: [CChar], pathBytes: [UInt8]) -> (status: Int32, payload: Data?, fileID: KeyFileID) {
    #if DEBUG || HKDFGUARD_FUZZING
    SessionTestSeams.noteKeyFileRead()
    #endif
    let (status, payload, fileID) = path.withUnsafeBufferPointer { buffer -> (HKDFGuardStatus, Data?, KeyFileID) in
        guard let base = buffer.baseAddress, buffer.count == pathBytes.count + 1 else {
            return (.unexpectedOutputLength, nil, KeyFileID(device: 0, inode: 0))
        }
        return readKeyFileForSession(path: base, length: pathBytes.count)
    }
    guard status == .success else {
        sessionLog.error("\(op.rawValue, privacy: .public) refused key file \(auditQuote(pathBytes), privacy: .public): \(status.auditName, privacy: .public)")
        auditSessionKeyFileRefused(op, path: pathBytes, code: status.rawValue)
        return (status.rawValue, nil, fileID)
    }
    return (status.rawValue, payload, fileID)
}

/// The protected reveal (spec §7.4) into region `region` of `slot`: the
/// DEK is decrypted by `revealDek` -- `hkdfguard_unwrap_dek`'s own checks
/// and unwrap -- straight into the region, then `K_chacha` derived beside
/// it. On failure the region is wiped. The caller is the one reveal running
/// for the slot; the region is not the active one once a session exists.
///
/// The copies CryptoKit makes and owns -- the shared secrets and the
/// wrapping key as `SymmetricKey`, `AES.GCM.open`'s plaintext `Data` (wiped
/// at once), the HMAC's key and output -- are the documented uncontrolled
/// copies (README, "Encrypt and decrypt: reveal path").
func revealIntoSlot(_ slot: SessionSlot, region: Int, service: String, payload: Data) -> Int32 {
    let dek = slot.dek(region)
    #if DEBUG || HKDFGUARD_FUZZING
    SessionTestSeams.noteReveal()
    let probing = SessionTestSeams.probing
    if probing {
        SessionTestSeams.record(RevealProbeRecord(kind: .staging, address: UInt(bitPattern: dek), count: 32))
        SessionTestSeams.record(RevealProbeRecord(kind: .staging, address: UInt(bitPattern: slot.chacha(region)), count: 32))
    }
    let observe: ((UnsafeRawPointer, Int) -> Void)? = probing ? { address, count in
        SessionTestSeams.record(RevealProbeRecord(kind: .cryptoKitPlaintext, address: UInt(bitPattern: address), count: count))
    } : nil
    #else
    let observe: ((UnsafeRawPointer, Int) -> Void)? = nil
    #endif
    let status = revealDek(service: service, payload: payload, into: dek, observe: observe)
    guard status == HKDFGuardStatus.success.rawValue else {
        slot.wipe(region)
        return status
    }
    #if DEBUG || HKDFGUARD_FUZZING
    if SessionTestSeams.substituteDek {
        dek[0] ^= 0x01
    }
    #endif
    guard deriveChachaKey(dek: UnsafeRawBufferPointer(start: dek, count: 32), into: slot.chacha(region)) else {
        slot.wipe(region)
        return HKDFGuardStatus.unexpectedOutputLength.rawValue
    }
    return HKDFGuardStatus.success.rawValue
}

// MARK: - This process's cache, and fork

// The cache in use and the fork generation it must belong to. Guarded by
// `sessionCacheLock`, which the atfork prepare handler takes, so the state
// is whole at fork(), and which the child's handler reinitializes (the
// thread that took it is the forking thread, but a lock word copied into a
// new process is best simply reset there).
// nonisolated(unsafe): the pointer is set once and never changes; the lock
// it points to is the synchronization.
nonisolated(unsafe) private let sessionCacheLock: UnsafeMutablePointer<os_unfair_lock> = {
    let lock = UnsafeMutablePointer<os_unfair_lock>.allocate(capacity: 1)
    lock.initialize(to: os_unfair_lock())
    return lock
}()
// nonisolated(unsafe): read and written only under `sessionCacheLock`, or by
// the atfork child handler, which runs alone in the new process.
nonisolated(unsafe) private var sessionCacheCurrent: SessionCache?
nonisolated(unsafe) private var sessionForkGeneration: UInt64 = 0

/// Registered once, before the first cache exists. If registration fails
/// (ENOMEM), the pid check in `sessionCache()` detects a fork instead.
private let sessionAtforkRegistered: Bool = {
    _ = sessionCacheLock // made before any handler can run
    return pthread_atfork(
        { os_unfair_lock_lock(sessionCacheLock) },
        { os_unfair_lock_unlock(sessionCacheLock) },
        {
            sessionForkGeneration &+= 1
            sessionCacheLock.initialize(to: os_unfair_lock())
        }) == 0
}()
nonisolated(unsafe) private var sessionCachePid: pid_t = 0

/// This process's session cache: a new, empty one in a forked child, which
/// never uses -- or touches -- the parent's.
func sessionCache() -> SessionCache {
    let registered = sessionAtforkRegistered
    os_unfair_lock_lock(sessionCacheLock)
    defer { os_unfair_lock_unlock(sessionCacheLock) }
    // getpid() is a system call: asked only when no atfork handler would
    // have told us of a fork.
    if let current = sessionCacheCurrent, current.generation == sessionForkGeneration,
       registered || sessionCachePid == getpid() {
        return current
    }
    let pid = getpid()
    if let inherited = sessionCacheCurrent {
        // The parent's, in a forked child: leaked on purpose, so no deinit
        // ever wipes or unmaps a slab this process has no mapping for, or
        // takes a lock a parent thread held at the fork.
        _ = Unmanaged.passRetained(inherited)
    }
    let fresh = SessionCache(generation: sessionForkGeneration)
    sessionCacheCurrent = fresh
    sessionCachePid = pid
    return fresh
}
