//
//  HkdfGuardSessionRefresh.swift
//  HkdfGuardNativeMacOS
//
//  The refresher (docs/specs/aead-sessions-v1.md §5.4, §5.5, §5.9): one
//  scheduler thread per process, `hkdfguard-refresh`, started by the first
//  session. It never reaches the keychain, the Secure Enclave or a file
//  itself: each due session gets a short-lived attempt thread, at most one
//  in flight per session, so one slow keychain or filesystem call stalls
//  only its own session.
//
//  The scheduler also ends idle sessions. Correctness never depends on it
//  running on time: every call checks hard expiry and idleness itself.
//
//  Threads, not GCD. The spec's macOS row (§5.9) names a DispatchSourceTimer
//  per session with attempts on a global queue; but libdispatch refuses to
//  run in a child forked from a multithreaded process (it traps on first
//  use), and a forked child must be able to open and refresh sessions of its
//  own (§6.3). So this follows Linux's design (src/aead/refresh.rs) with
//  pthreads, which work in a forked child.
//

import Foundation
import os

private let refreshLog = Logger(subsystem: "com.hkdfguard", category: "session")

/// The longest the scheduler sleeps between looks at the clock: its
/// condition variable times out on a clock that stops while the Mac sleeps,
/// and the schedule runs on one that doesn't.
private let refresherMaxWaitNs: UInt64 = 5 * nanosecondsPerSecond

final class SessionRefresher: @unchecked Sendable {
    // @unchecked: `started`, `kicked` and `retryAt` are guarded by `lock`.
    private let lock = PThreadMutex()
    private let wake = PThreadCondition()
    private var started = false
    private var kicked = false
    /// After a failed start, when `ensureStarted` may next try; nil: the
    /// last start didn't fail.
    private var retryAt: UInt64?

    /// Starts the scheduler if it isn't running (a forked child's cache
    /// starts its own), and wakes it to look at a new session.
    func kick(_ cache: SessionCache) {
        lock.withLock {
            kicked = true
            startLocked(cache)
            wake.broadcast()
        }
    }

    /// Tries again to start a scheduler that could not be started when a
    /// session was opened, at most once a second. Every call that reuses a
    /// session makes this one: a process that keeps using the sessions it
    /// has may never open another, and without the scheduler nothing
    /// re-reads the policy or the key file for them before they expire.
    func ensureStarted(_ cache: SessionCache) {
        lock.withLock {
            if let retryAt, sessionClockNow() >= retryAt {
                startLocked(cache)
            }
        }
    }

    /// The caller holds `lock`.
    private func startLocked(_ cache: SessionCache) {
        guard !started, !refresherIsManual() else { return }
        started = spawnRefresher { [self] in run(cache) }
        if started {
            retryAt = nil
        } else {
            // Sessions still work and still expire (hard expiry).
            retryAt = sessionClockNow() &+ nanosecondsPerSecond
            refreshLog.error("could not start the session refresher thread")
        }
    }

    /// Whether the scheduler is running, for the tests.
    var isStarted: Bool {
        lock.withLock { started }
    }

    private func run(_ cache: SessionCache) {
        while true {
            let next = sessionRefreshTick(cache)
            let stop = lock.withLock { () -> Bool in
                if refresherIsManual() {
                    started = false // a test took over the ticking
                    return true
                }
                if kicked {
                    kicked = false
                    return false
                }
                let now = sessionClockNow()
                let wait = min(max(next > now ? next - now : 0, 1_000_000), refresherMaxWaitNs)
                wake.wait(lock, nanoseconds: wait)
                kicked = false
                return false
            }
            if stop {
                return
            }
        }
    }
}

private func spawnRefresher(_ body: @escaping @Sendable () -> Void) -> Bool {
    #if DEBUG || HKDFGUARD_FUZZING
    if SessionTestSeams.refresherStartFails {
        return false
    }
    #endif
    return spawnDetachedThread(name: "hkdfguard-refresh", body)
}

private func refresherIsManual() -> Bool {
    #if DEBUG || HKDFGUARD_FUZZING
    return SessionTestSeams.manual
    #else
    return false
    #endif
}

/// One pass over every session of `cache`: end the idle ones, start or time
/// out the due ones. Returns the clock time it next needs to run.
@discardableResult
func sessionRefreshTick(_ cache: SessionCache = sessionCache()) -> UInt64 {
    let now = sessionClockNow()
    var wake = UInt64.max
    for session in cache.openSessions() {
        if session.isIdle(now) {
            cache.end(session)
            continue
        }
        wake = min(wake, session.idleDeadline())
        session.schedule.lock()
        defer { session.schedule.unlock() }
        if session.ended {
            continue
        }
        if now >= session.nextDue {
            if session.inFlight {
                // Still running at its next due time: a failure, again at
                // each due time it stays running, and never a second one.
                session.timedOut = true
                session.recordFailureLocked(sessionResultTimeout)
                session.nextDue = max(session.nextDue &+ session.scheduleRefreshNs, now &+ 1)
            } else {
                session.inFlight = true
                session.timedOut = false
                session.deadline = now &+ session.scheduleRefreshNs
                session.nextDue = session.deadline
                attemptStarted()
                let spawned = spawnDetachedThread(name: "hkdfguard-refresh-attempt") {
                    refreshAttempt(cache, session, start: now)
                }
                if !spawned {
                    attemptFinished()
                    session.inFlight = false
                    session.recordFailureLocked(HKDFGuardStatus.unexpectedOutputLength.rawValue)
                }
            }
        }
        wake = min(wake, session.nextDue)
    }
    return wake
}

private enum RefreshOutcome {
    case revealed
    case changed
    /// Revealed, but past `PayloadMaxAgeSeconds` (or future-dated) under the
    /// policy just read: the session ends (spec §17.4).
    case expired
    case failed(Int32)
}

/// One refresh attempt (spec §5.4 step 2), on its own thread. Every record
/// it writes names the session's identity.
private func refreshAttempt(_ cache: SessionCache, _ session: Session, start: UInt64) {
    session.auditAsSession { refreshAttemptAsSession(cache, session, start: start) }
    attemptFinished()
}

private func refreshAttemptAsSession(_ cache: SessionCache, _ session: Session, start: UInt64) {
    #if DEBUG || HKDFGUARD_FUZZING
    SessionTestSeams.maybeHang()
    #endif
    // The attempt runs with the process's credentials, so it re-checks the
    // session only while they are the session's own (spec §5.1, §5.4):
    // otherwise it fails before reading the file or reaching the KEK, and a
    // process that changed credentials stops using the sessions it opened
    // before within R x (F + 1).
    guard processRunsAs(session.identity) else {
        refreshLog.error("session refresh for service \"\(session.service, privacy: .public)\" skipped: the process no longer runs as the identity that opened the session (euid \(session.identity.euid, privacy: .public), egid \(session.identity.egid, privacy: .public))")
        auditOperationFailed(.sessionRefresh, service: session.service, code: HKDFGuardStatus.keychainAccessDenied.rawValue)
        finishAttempt(cache, session, start: start, settings: nil, outcome: .failed(sessionResultIdentityChanged))
        return
    }
    let (settings, outcome) = withPolicySnapshot { () -> (SessionPolicy?, RefreshOutcome) in
        guard let settings = currentSessionPolicy() else {
            refreshLog.error("session refresh for service \"\(session.service, privacy: .public)\" can't use the policy: it is invalid")
            auditOperationFailed(.sessionRefresh, service: session.service, code: HKDFGuardStatus.policyInvalid.rawValue)
            return (nil, .failed(HKDFGuardStatus.policyInvalid.rawValue))
        }
        return (settings, revealAgain(session, settings: settings))
    }
    finishAttempt(cache, session, start: start, settings: settings, outcome: outcome)
}

private func revealAgain(_ session: Session, settings: SessionPolicy) -> RefreshOutcome {
    #if DEBUG || HKDFGUARD_FUZZING
    let forced = SessionTestSeams.failWith
    if forced != 0 {
        auditOperationFailed(.sessionRefresh, service: session.service, code: forced)
        return .failed(forced)
    }
    #endif
    // A key file is read again, and a changed one ends the session. A
    // wrapped-key session has no file: its stored payload is revealed again
    // (spec §16.5), and its key never changes.
    var payload = session.schedule.withLock { session.payload }
    defer { secureZero(&payload) }
    if case .keyFile(let path) = session.key.source, let pathCString = session.pathCString {
        let (status, maybePayload, fileID) = readSessionKeyFile(.sessionRefresh, path: pathCString, pathBytes: path)
        guard let read = maybePayload else {
            return .failed(status)
        }
        let changed = session.schedule.withLock { session.payload != read || session.fileID != fileID }
        if changed {
            return .changed // another DEK, or another file at the path
        }
    }
    // Stable while this attempt runs: only its own install changes it.
    session.keys.readLock()
    let staging = 1 - session.active
    session.keys.unlock()
    var expired = false
    let revealStatus = revealIntoSlot(session.slot, region: staging, service: session.service, payload: payload) { createdAt in
        // Past PayloadMaxAgeSeconds under the policy just read: the session
        // ends instead of counting a failure (spec §17.4).
        if let refusal = dekAgeRefusal(settings.ages, createdAt: createdAt, encrypt: false) {
            expired = true
            return refuseDekByAge(DekAgeRefused(op: .sessionRefresh, service: session.service, source: session.auditSource,
                                                payload: payload, dekCreatedAt: createdAt, sessionEnded: true), settings.ages, refusal)
        }
        return HKDFGuardStatus.success.rawValue
    }
    if expired {
        return .expired
    }
    guard revealStatus == HKDFGuardStatus.success.rawValue else {
        refreshLog.error("session refresh for service \"\(session.service, privacy: .public)\" failed: \(sessionResultName(revealStatus), privacy: .public)")
        auditOperationFailed(.sessionRefresh, service: session.service, code: revealStatus)
        return .failed(revealStatus)
    }
    return .revealed
}

/// Spec §5.4 step 3: what an attempt's result does.
private func finishAttempt(_ cache: SessionCache, _ session: Session, start: UInt64, settings: SessionPolicy?, outcome: RefreshOutcome) {
    session.schedule.lock()
    var scheduleHeld = true
    defer {
        if scheduleHeld { session.schedule.unlock() }
    }
    session.inFlight = false
    session.keys.readLock()
    let staging = 1 - session.active
    session.keys.unlock()
    // The policy this attempt read governs the session from now on, whatever
    // the attempt's outcome: its age limits too, so a tightened limit
    // reaches a session whose provider is failing, a fail-open one included
    // (spec §17.4). An attempt that could not read the policy changes none.
    var expired = false
    if case .expired = outcome {
        expired = true
    }
    if let settings {
        session.scheduleRefreshNs = UInt64(settings.refreshSeconds) * nanosecondsPerSecond
        session.setIdle(seconds: settings.idleSeconds)
        session.keys.writeLock()
        session.refreshNs = session.scheduleRefreshNs
        session.maxFailures = settings.maxRefreshFailures
        session.ages = settings.ages
        session.keys.unlock()
        // Past PayloadMaxAgeSeconds under the policy just read, whether or
        // not the provider answered: the session ends (spec §17.4). A
        // revealed DEK was checked in revealAgain; this catches the rest.
        if !expired, let refusal = dekAgeRefusal(settings.ages, createdAt: session.dekCreatedAt, encrypt: false) {
            _ = refuseDekByAge(DekAgeRefused(op: .sessionRefresh, service: session.service, source: session.auditSource,
                                             payload: session.payload, dekCreatedAt: session.dekCreatedAt, sessionEnded: true),
                               settings.ages, refusal)
            expired = true
        }
    }
    // An expired DEK ends the session however late the attempt finished:
    // ending is never unsafe, and its keys must not be used again.
    if expired {
        session.slot.wipe(staging)
        session.schedule.unlock()
        scheduleHeld = false
        cache.end(session)
        return
    }
    let late = session.timedOut || sessionClockNow() > session.deadline
    if session.ended || late {
        session.slot.wipe(staging)
        if !session.ended && !session.timedOut {
            session.recordFailureLocked(sessionResultTimeout) // finished past its deadline before a tick counted it
        }
        return
    }
    switch outcome {
    case .changed, .expired: // (expired returned above)
        session.slot.wipe(staging)
        session.schedule.unlock()
        scheduleHeld = false
        cache.end(session)
    case .failed(let code):
        session.slot.wipe(staging)
        session.recordFailureLocked(code)
    case .revealed:
        session.keys.writeLock()
        let fresh = UnsafeRawBufferPointer(start: session.slot.dek(staging), count: 32)
        let current = UnsafeRawBufferPointer(start: session.slot.dek(session.active), count: 32)
        let same: Bool
        switch session.status {
        case .active:
            same = constantTimeEqual(fresh, current)
        case .suspended:
            same = cache.existingSlab.map { session.commitMatches(fresh, processKey: $0.processKey) } ?? false
        case .ended:
            same = false
        }
        guard same else {
            session.slot.wipe(staging)
            session.keys.unlock()
            auditSessionDekMismatch(service: session.service, source: session.auditSource)
            session.recordFailureLocked(sessionResultDekMismatch)
            return
        }
        let old = session.active
        session.active = staging
        session.slot.wipe(old)
        session.lastReveal = start
        let resumed = session.status == .suspended
        session.status = .active
        session.keys.unlock()
        let failures = session.resetFailures()
        if resumed {
            auditSessionResumed(service: session.service, source: session.auditSource, failures: failures)
        }
    }
}

private func attemptStarted() {
    #if DEBUG || HKDFGUARD_FUZZING
    SessionTestSeams.attemptStarted()
    #endif
}

private func attemptFinished() {
    #if DEBUG || HKDFGUARD_FUZZING
    SessionTestSeams.attemptFinished()
    #endif
}
