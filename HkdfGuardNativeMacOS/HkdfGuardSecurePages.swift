//
//  HkdfGuardSecurePages.swift
//  HkdfGuardNativeMacOS
//
//  The protected slab the encrypt and decrypt sessions keep their keys in
//  (docs/specs/aead-sessions-v1.md §7).
//

import Foundation
import os
import Security

// MARK: - Memory protection bits (event 1008's `memory_protection`)

/// The `HKDFGUARD_MEMPROT_*`-style bits of spec §7.2, as event 1008 reports
/// them. macOS sets locked, no-fork and guard pages. It never sets no-dump:
/// there is no per-page exclusion from core dumps here (Linux's
/// MADV_DONTDUMP); they are off for the whole process only if the host
/// calls `hkdfguard_harden_process` (RLIMIT_CORE = 0). Nor isolated: macOS
/// has no API that hides user pages from the kernel (no memfd_secret, no
/// VBS enclave), and the Secure Enclave can't hold symmetric keys for bulk
/// AEAD.
enum SessionMemoryProtection {
    static let locked: UInt32 = 0x01
    static let noDump: UInt32 = 0x02 // never on macOS
    static let noFork: UInt32 = 0x04
    static let isolated: UInt32 = 0x08 // never on macOS
    static let guardPages: UInt32 = 0x10
}

// MARK: - The slab

/// One anonymous mapping, cut into 128-byte blocks, that holds every
/// session's keys in this process:
///
/// - mapped private and anonymous, never moved or reallocated;
/// - `mlock`ed (when the policy requires it and that fails, no session opens:
///   MEMORY_PROTECTION_FAILED);
/// - `minherit(VM_INHERIT_NONE)`: a forked child has no mapping here at all,
///   so it can neither read nor reuse a key (spec §6.3) -- and must never
///   touch these addresses, which the session cache sees to;
/// - a `PROT_NONE` guard page on each side, so a stray read or write off
///   either end faults instead of reaching a key;
/// - every byte wiped with `memset_s` before `munlock` and `munmap`.
///
/// Block 0 is the header: the process's commitment key and budget-registry
/// key (spec §5.6, §8), 32 random bytes each. Every other block is one
/// session's slot: two key regions (one active, one staging, spec §7.4),
/// each the DEK followed by `K_chacha`.
///
/// 127 slots, twice the `SessionMaxSessions` ceiling of 64 (rounded down to
/// fill a 16 KiB page with the header): a session that has ended keeps its
/// slot until a refresh attempt still running for it returns, since that
/// attempt writes into the slot's staging region.
///
/// Wrapped-key sessions (spec §16.8) have slots of their own in chunks
/// (`makeChunk`, `WrappedSlotChunks`): one page each, with every block a
/// slot and no header, the same protections, mapped and locked one at a
/// time as sessions open.
final class SessionSlab: @unchecked Sendable {
    // @unchecked: the mapping's address and size never change after init;
    // `locked` and the free list are guarded by `lock`; the bytes themselves
    // are guarded by the sessions that own each slot (see SessionKeys).

    static let blockSize = 128
    static let regionSize = 64
    static let slotCount = 127

    /// The whole mapping, guard pages included.
    private let mapping: UnsafeMutableRawPointer
    private let mappingLength: Int
    /// The usable pages between the guard pages.
    let base: UnsafeMutableRawPointer
    let length: Int

    private let lock = PThreadMutex()
    private var lockedState = false // guarded by `lock`
    private var free: [Int] // guarded by `lock`; slot indices 1...slotCount (a chunk's: 0..<its block count)

    /// Maps a slab and fills its header, or returns the status to fail the
    /// open with: MEMORY_PROTECTION_FAILED if the pages can't be mapped,
    /// guarded or kept from a child; CRYPTO_ERROR if the RNG fails.
    static func make() -> (status: HKDFGuardStatus, slab: SessionSlab?) {
        guard let slab = map(bytes: blockSize * (slotCount + 1), slots: Array((1...slotCount).reversed())) else {
            return (.memoryProtectionFailed, nil)
        }
        // The header's two process keys, straight from the RNG into the slab.
        var filled = SecRandomCopyBytes(kSecRandomDefault, 64, slab.base) == errSecSuccess
        #if DEBUG || HKDFGUARD_FUZZING
        filled = filled && !SessionTestSeams.slabRandomFails
        #endif
        guard filled else {
            return (.encryptionFailed, nil) // the slab is wiped and unmapped as it goes
        }
        return (.success, slab)
    }

    /// The slots one wrapped-key chunk holds: a page of them.
    static var chunkSlotCount: Int { max(Int(getpagesize()), blockSize) / blockSize }

    /// Maps one wrapped-key chunk: a page of slots, no header. nil when it
    /// can't be mapped, guarded or kept from a child.
    static func makeChunk() -> SessionSlab? {
        map(bytes: blockSize * chunkSlotCount, slots: Array((0..<chunkSlotCount).reversed()))
    }

    private static func map(bytes needed: Int, slots: [Int]) -> SessionSlab? {
        let page = Int(getpagesize())
        guard page > 0 else {
            return nil
        }
        let usable = (needed + page - 1) / page * page
        let total = usable + 2 * page
        // In a child forked without exec, libsystem_trace sets its state up
        // again on the first os_log call, at an address it expects to find
        // free. A slab mapped there first makes that call fault on the guard
        // page (found by the fork test, and reproduced outside the tests). One
        // log-level check before mapping lets it finish first; in a process
        // that has logged already it costs nothing.
        _ = OSLog(subsystem: "com.hkdfguard", category: "session").isEnabled(type: .error)
        let raw = mmap(nil, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
        #if DEBUG || HKDFGUARD_FUZZING
        let mapped = SessionTestSeams.mapFails ? MAP_FAILED : raw
        #else
        let mapped = raw
        #endif
        guard let mapped, mapped != MAP_FAILED, let raw else {
            if let raw, raw != MAP_FAILED { munmap(raw, total) }
            machineLog.error("hkdfguard: could not map session key memory (mmap: \(String(cString: strerror(errno)), privacy: .public))")
            return nil
        }
        let guardsSet = mprotect(raw, page, PROT_NONE) == 0
            && mprotect(raw + page + usable, page, PROT_NONE) == 0
        // A forked child gets no mapping here (spec §6.3: MUST).
        var notInherited = minherit(raw, total, Int32(VM_INHERIT_NONE)) == 0
        #if DEBUG || HKDFGUARD_FUZZING
        notInherited = notInherited && !SessionTestSeams.protectFails
        #endif
        guard guardsSet, notInherited else {
            machineLog.error("hkdfguard: could not protect session key memory (\(guardsSet ? "minherit" : "mprotect", privacy: .public): \(String(cString: strerror(errno)), privacy: .public))")
            munmap(raw, total)
            return nil
        }
        return SessionSlab(mapping: raw, mappingLength: total, base: raw + page, length: usable, slots: slots)
    }

    private init(mapping: UnsafeMutableRawPointer, mappingLength: Int, base: UnsafeMutableRawPointer, length: Int, slots: [Int]) {
        self.mapping = mapping
        self.mappingLength = mappingLength
        self.base = base
        self.length = length
        self.free = slots
    }

    /// Never runs for a slab a forked child inherited: VM_INHERIT_NONE left
    /// it nothing there, and the child never touches these addresses (the
    /// session cache that owns this slab is abandoned there, never freed).
    deinit {
        _ = memset_s(base, length, 0, length)
        if lockedState {
            munlock(base, length)
        }
        munmap(mapping, mappingLength)
    }

    /// The process's commitment key (spec §5.6).
    var processKey: UnsafeRawBufferPointer { UnsafeRawBufferPointer(start: base, count: 32) }
    /// The process's budget-registry key (spec §8).
    var budgetKey: UnsafeRawBufferPointer { UnsafeRawBufferPointer(start: base + 32, count: 32) }

    /// Whether the slab is locked in RAM.
    var isLocked: Bool {
        lock.withLock { lockedState }
    }

    /// Locks the slab into RAM if it isn't yet; nil on success, else the
    /// errno's name. The library never raises RLIMIT_MEMLOCK itself (spec
    /// §7.2): that is the host's call.
    func lockIntoRAM() -> String? {
        lock.withLock {
            guard !lockedState else { return nil }
            #if DEBUG || HKDFGUARD_FUZZING
            if SessionTestSeams.lockFails {
                return "ENOMEM"
            }
            #endif
            guard mlock(base, length) == 0 else {
                return errnoName(errno)
            }
            lockedState = true
            return nil
        }
    }

    /// What this slab gives every slot, as event 1008's bits.
    var protectionBits: UInt32 {
        (isLocked ? SessionMemoryProtection.locked : 0) | SessionMemoryProtection.noFork | SessionMemoryProtection.guardPages
    }

    /// A free slot, or nil when all are in use.
    func allocate() -> SessionSlot? {
        lock.withLock {
            guard let index = free.popLast() else { return nil }
            return SessionSlot(slab: self, index: index)
        }
    }

    fileprivate func release(_ index: Int) {
        let block = base + index * Self.blockSize
        _ = memset_s(block, Self.blockSize, 0, Self.blockSize)
        lock.withLock { free.append(index) }
    }

    /// Whether `address ..< address + count` lies wholly inside the slab: the
    /// reveal-path probe's test (spec §11.2).
    func contains(_ address: UnsafeRawPointer, count: Int) -> Bool {
        let start = UInt(bitPattern: base)
        let a = UInt(bitPattern: address)
        return a >= start && count >= 0 && a + UInt(count) <= start + UInt(length)
    }
}

/// Wrapped-key sessions' slots (spec §16.8): chunks, each a page-sized
/// `SessionSlab`, mapped as sessions need them, never moved and never
/// unmapped while their cache lives (a forked child abandons them with it),
/// up to twice the `SessionMaxWrappedSessions` ceiling of 256 -- for the
/// reason the key-file slab has twice its ceiling. A process that never
/// opens a wrapped-key session maps none.
final class WrappedSlotChunks: @unchecked Sendable {
    // @unchecked: `chunks` is guarded by `lock`.
    private let lock = PThreadMutex()
    private var chunks: [SessionSlab] = []

    /// Twice the ceiling, in whole chunks.
    static var maxChunks: Int {
        let slots = 2 * Int(SessionPolicy.wrappedSessionsRange.upperBound)
        return (slots + SessionSlab.chunkSlotCount - 1) / SessionSlab.chunkSlotCount
    }

    /// A free slot and the chunk it is in, whose lock state the caller
    /// checks: a freed slot in a mapped chunk first, else one in a new
    /// chunk. SESSION_LIMIT_REACHED when every chunk is mapped and full;
    /// MEMORY_PROTECTION_FAILED when a new one can't be mapped.
    func allocate() -> (status: HKDFGuardStatus, slot: SessionSlot?, chunk: SessionSlab?) {
        lock.withLock {
            for chunk in chunks {
                if let slot = chunk.allocate() {
                    return (.success, slot, chunk)
                }
            }
            guard chunks.count < Self.maxChunks else {
                return (.sessionLimitReached, nil, nil)
            }
            guard let chunk = SessionSlab.makeChunk() else {
                return (.memoryProtectionFailed, nil, nil)
            }
            chunks.append(chunk)
            return (.success, chunk.allocate(), chunk)
        }
    }

    /// How many chunks are mapped.
    var mapped: Int {
        lock.withLock { chunks.count }
    }

    /// Whether `address ..< address + count` lies wholly inside one chunk.
    func contains(_ address: UnsafeRawPointer, count: Int) -> Bool {
        lock.withLock { chunks.contains { $0.contains(address, count: count) } }
    }
}

/// One session's slot in the slab: two key regions, each the DEK (the
/// AES-256-GCM key) then `K_chacha`. Wiped and returned to the slab when the
/// last reference goes: the session's, or a refresh attempt's still running
/// after it ended.
final class SessionSlot: @unchecked Sendable {
    // @unchecked: `slab` and `index` never change; the bytes are guarded by
    // the owning session's key lock (active region) or by being the one
    // reveal running for the slot (staging region).
    let slab: SessionSlab
    let index: Int

    fileprivate init(slab: SessionSlab, index: Int) {
        self.slab = slab
        self.index = index
    }

    deinit {
        slab.release(index)
    }

    /// Region `region` (0 or 1): 32 bytes of DEK then 32 of `K_chacha`.
    func region(_ region: Int) -> UnsafeMutableRawPointer {
        slab.base + index * SessionSlab.blockSize + (region & 1) * SessionSlab.regionSize
    }

    func dek(_ region: Int) -> UnsafeMutablePointer<UInt8> {
        self.region(region).assumingMemoryBound(to: UInt8.self)
    }

    func chacha(_ region: Int) -> UnsafeMutablePointer<UInt8> {
        (self.region(region) + 32).assumingMemoryBound(to: UInt8.self)
    }

    func wipe(_ region: Int) {
        _ = memset_s(self.region(region), SessionSlab.regionSize, 0, SessionSlab.regionSize)
    }
}

/// The symbolic name of an errno, for audit records.
func errnoName(_ code: Int32) -> String {
    switch code {
    case ENOMEM: return "ENOMEM"
    case EPERM: return "EPERM"
    case EAGAIN: return "EAGAIN"
    case EINVAL: return "EINVAL"
    default: return "ERRNO_\(code)"
    }
}

// MARK: - Locks that are safe to hold across a blocking call

/// A pthread mutex on the heap: unlike `os_unfair_lock` it may be waited on
/// by a condition (`PThreadCondition`), and unlike `OSAllocatedUnfairLock`
/// its closure needn't be `@Sendable`.
final class PThreadMutex: @unchecked Sendable {
    // @unchecked: the pointer never changes; pthread serializes access.
    fileprivate let mutex: UnsafeMutablePointer<pthread_mutex_t>

    init() {
        mutex = .allocate(capacity: 1)
        mutex.initialize(to: pthread_mutex_t())
        // First fit, not Darwin's default fair share: under contention a
        // fair-share mutex hands itself to the next waiter in turn, so
        // threads calling encrypt together convoy behind each other (spec
        // §11.6: the calls should scale with threads).
        var attributes = pthread_mutexattr_t()
        pthread_mutexattr_init(&attributes)
        pthread_mutexattr_setpolicy_np(&attributes, PTHREAD_MUTEX_POLICY_FIRSTFIT_NP)
        pthread_mutex_init(mutex, &attributes)
        pthread_mutexattr_destroy(&attributes)
    }

    deinit {
        pthread_mutex_destroy(mutex)
        mutex.deinitialize(count: 1)
        mutex.deallocate()
    }

    func lock() { pthread_mutex_lock(mutex) }
    func unlock() { pthread_mutex_unlock(mutex) }

    func withLock<T>(_ body: () throws -> T) rethrows -> T {
        pthread_mutex_lock(mutex)
        defer { pthread_mutex_unlock(mutex) }
        return try body()
    }
}

/// A condition variable used with a `PThreadMutex`.
final class PThreadCondition: @unchecked Sendable {
    // @unchecked: the pointer never changes; pthread serializes access.
    private let cond: UnsafeMutablePointer<pthread_cond_t>

    init() {
        cond = .allocate(capacity: 1)
        cond.initialize(to: pthread_cond_t())
        pthread_cond_init(cond, nil)
    }

    deinit {
        pthread_cond_destroy(cond)
        cond.deinitialize(count: 1)
        cond.deallocate()
    }

    /// Waits, with `mutex` held, until signalled or `nanoseconds` pass.
    func wait(_ mutex: PThreadMutex, nanoseconds: UInt64) {
        let capped = min(nanoseconds, 3_600 * 1_000_000_000)
        var relative = timespec(tv_sec: Int(capped / 1_000_000_000), tv_nsec: Int(capped % 1_000_000_000))
        _ = pthread_cond_timedwait_relative_np(cond, mutex.mutex, &relative)
    }

    func wait(_ mutex: PThreadMutex) {
        _ = pthread_cond_wait(cond, mutex.mutex)
    }

    func broadcast() { pthread_cond_broadcast(cond) }
}

/// A reader-writer lock: encrypt and decrypt read a session's keys
/// concurrently; installing refreshed keys, suspending and ending take it
/// exclusively (spec §6.2).
final class PThreadRWLock: @unchecked Sendable {
    // @unchecked: the pointer never changes; pthread serializes access.
    private let rwlock: UnsafeMutablePointer<pthread_rwlock_t>

    init() {
        rwlock = .allocate(capacity: 1)
        rwlock.initialize(to: pthread_rwlock_t())
        pthread_rwlock_init(rwlock, nil)
    }

    deinit {
        pthread_rwlock_destroy(rwlock)
        rwlock.deinitialize(count: 1)
        rwlock.deallocate()
    }

    func readLock() { pthread_rwlock_rdlock(rwlock) }
    func writeLock() { pthread_rwlock_wrlock(rwlock) }
    func unlock() { pthread_rwlock_unlock(rwlock) }
}

// MARK: - Threads

private final class ThreadStart: Sendable {
    let name: String
    let body: @Sendable () -> Void

    init(name: String, body: @escaping @Sendable () -> Void) {
        self.name = name
        self.body = body
    }
}

/// Runs `body` on a new detached pthread named `name`; false if none could
/// be made. A pthread, not GCD: libdispatch refuses to run at all in a child
/// forked from a multithreaded process, and a forked child must be able to
/// open and refresh sessions of its own (spec §6.3).
func spawnDetachedThread(name: String, _ body: @escaping @Sendable () -> Void) -> Bool {
    let start = Unmanaged.passRetained(ThreadStart(name: name, body: body))
    var attributes = pthread_attr_t()
    pthread_attr_init(&attributes)
    defer { pthread_attr_destroy(&attributes) }
    pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED)
    var thread: pthread_t?
    let rc = pthread_create(&thread, &attributes, { raw in
        let start = Unmanaged<ThreadStart>.fromOpaque(raw).takeRetainedValue()
        pthread_setname_np(start.name)
        start.body()
        return nil
    }, start.toOpaque())
    guard rc == 0 else {
        start.release()
        return false
    }
    return true
}
