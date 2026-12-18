//
//  HkdfGuardDeliveryTestSeams.swift
//  HkdfGuardNativeMacOS
//
//  Envelope delivery's test seams (docs/specs/dek-delivery-v1.md §12),
//  compiled only into Debug builds (the unit tests, through @testable
//  import) and the fuzz build (HKDFGUARD_FUZZING). Release builds -- the
//  framework, libhkdfguard.dylib and the CLI that ship -- contain none of
//  this file: a test checks the Release dylib's symbols for it.
//

#if DEBUG || HKDFGUARD_FUZZING

import Foundation

/// Task-local, as `MachineScopeTestOverrides` is: a test's seams apply to
/// its own calls only, never to a suite running alongside it.
enum DeliveryTestSeams {
    /// The clock delivery reads, in Unix seconds; nil: the real one.
    @TaskLocal static var now: UInt64?
    /// Where delivery keys are stored, in place of the keychain.
    @TaskLocal static var store: MemoryDeliveryKeyStore?
    /// `true`: delivery keys are software keys (their stored "blob" is the
    /// key's seed), so no Secure Enclave is needed.
    @TaskLocal static var softwareKeys = false
    /// What makes and loads delivery keys' private halves, in place of the
    /// Secure Enclave and of `softwareKeys`: a test's own, to fail on demand.
    @TaskLocal static var provider: (any DeliveryKeyProvider)?
    /// The user whose home folder the state folder is looked up in, when
    /// `stateFolder` is nil; a user ID nobody has makes it unfindable.
    @TaskLocal static var user: uid_t?
    /// `true`: the page for a delivered DEK can't be locked into RAM.
    @TaskLocal static var dekPageCannotBeLocked = false
    /// The folder the lock and the replay state live in, in place of the
    /// user's Library folder.
    @TaskLocal static var stateFolder: String?
    /// Counts what a test must prove did not happen (spec §12.3).
    @TaskLocal static var counters: DeliveryCounters?
    /// Told where the DEK was held, while it is still there.
    @TaskLocal static var observeDek: (@Sendable (UnsafeRawPointer, Int) -> Void)?
}

/// How often a delivery reached the delivery key's private half and the KEK.
final class DeliveryCounters: @unchecked Sendable {
    // @unchecked: guarded by `lock`.
    private let lock = PThreadMutex()
    private var decapsulationCount = 0
    private var kekUseCount = 0
    private var privateKeyLoadCount = 0

    func noteDecapsulation() { lock.withLock { decapsulationCount += 1 } }
    func noteKekUse() { lock.withLock { kekUseCount += 1 } }
    func notePrivateKeyLoad() { lock.withLock { privateKeyLoadCount += 1 } }

    var decapsulations: Int { lock.withLock { decapsulationCount } }
    var kekUses: Int { lock.withLock { kekUseCount } }
    var privateKeyLoads: Int { lock.withLock { privateKeyLoadCount } }
}

#endif
