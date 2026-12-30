//
//  HkdfGuardDeliveryFaultTests.swift
//  HkdfGuardNativeMacOSTests
//
//  Envelope delivery when something it depends on fails: the keychain, the
//  state folder, the lock, the Secure Enclave, locked memory. And the
//  command-line tool's entry points on their successful paths.
//
//  These need no Secure Enclave and no keychain: the service's KEK is a
//  software ML-KEM KEK planted through SessionTestSeams.plantKEK, its
//  delivery keys are software keys in a store in memory, and the failures
//  are injected (the store's faults, a test's own key provider, the file
//  system). Software ML-KEM needs macOS 26.
//

import Testing
import Foundation
import CryptoKit
import Security
@testable import HkdfGuardNativeMacOS

/// Counts calls: "the third lookup fails".
final class CallCounter: @unchecked Sendable {
    // @unchecked: guarded by `lock`.
    private let lock = NSLock()
    private var count = 0

    func next() -> Int {
        lock.withLock {
            count += 1
            return count
        }
    }
}

/// A delivery key whose private half will not decapsulate.
@available(macOS 26.0, *)
struct RefusingDeliveryKey: KEMPrivateKey {
    let publicKey: MLKEM1024.PublicKey

    static func generate() throws -> RefusingDeliveryKey {
        RefusingDeliveryKey(publicKey: try MLKEM1024.PrivateKey().publicKey)
    }

    func decapsulate(_ encapsulated: Data) throws -> SymmetricKey {
        throw CryptoKitError.authenticationFailure
    }
}

/// A KEK's P-256 half that refuses every key agreement.
struct RefusingAgreementKey: KeyAgreementKey {
    let publicKey = P256.KeyAgreement.PrivateKey().publicKey

    func sharedSecretFromKeyAgreement(with publicKeyShare: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        throw CryptoKitError.authenticationFailure
    }
}

/// Software delivery keys, with one thing wrong.
@available(macOS 26.0, *)
struct FaultyKeyProvider: DeliveryKeyProvider {
    enum Fault {
        case cannotGenerate
        case oversizedBlob
        case enclaveRefuses
        case refusesToDecapsulate
    }
    let fault: Fault

    func generate() -> (blob: [UInt8], encapsulationKey: [UInt8])? {
        let made = SoftwareDeliveryKeyProvider().generate()
        switch fault {
        case .cannotGenerate:
            return nil
        case .oversizedBlob:
            return made.map { ([UInt8](repeating: 1, count: storedDeliveryKeyMaxLength), $0.encapsulationKey) }
        case .enclaveRefuses, .refusesToDecapsulate:
            return made
        }
    }

    func load(blob: [UInt8]) -> DeliveryKeyLoad {
        let loaded = SoftwareDeliveryKeyProvider().load(blob: blob)
        switch (fault, loaded) {
        case (.enclaveRefuses, _):
            return .enclaveRefused
        case (.refusesToDecapsulate, .key(let key)):
            let publicKey = try? MLKEM1024.PublicKey(rawRepresentation: Data(key.encapsulationKey))
            return publicKey.map { .key(LoadedDeliveryKey(key: RefusingDeliveryKey(publicKey: $0), encapsulationKey: key.encapsulationKey)) } ?? .corrupt
        default:
            return loaded
        }
    }
}

@Suite
struct HkdfGuardDeliveryFaultTests {
    init() { HkdfGuardAuditTests.startCapturing() }

    static let dek = HkdfGuardDeliveryCheckTests.dek
    static let now = HkdfGuardDeliveryCheckTests.now

    @available(macOS 26.0, *)
    static func softwareKEK(classical: any KeyAgreementKey = P256.KeyAgreement.PrivateKey()) throws -> KEK {
        let key = try MLKEM1024.PrivateKey()
        let encapsulated = try key.publicKey.encapsulate().encapsulated
        return .mlkem1024(KEMKEK(key: key, publicKey: key.publicKey.rawRepresentation, encapsulated: encapsulated, classical: classical))
    }

    /// A service with a planted KEK, a signer pinned for it, and no delivery key yet.
    @available(macOS 26.0, *)
    static func provisioned() throws -> (fixture: DeliveryFixture, signer: MLDSA87.PrivateKey, policy: PolicyLoad) {
        let fixture = try DeliveryFixture()
        SessionTestSeams.plantKEK(try softwareKEK(), service: fixture.service)
        let signer = try MLDSA87.PrivateKey()
        return (fixture, signer, fixture.policy(pinned: [Array(SHA256.hash(data: signer.publicKey.rawRepresentation))]))
    }

    /// The same, with a delivery key and a sealer for it.
    @available(macOS 26.0, *)
    static func world() throws -> (fixture: DeliveryFixture, sealer: TestSealer, policy: PolicyLoad) {
        let (fixture, signer, policy) = try provisioned()
        let key = try MLKEM1024.PrivateKey()
        try fixture.install(key)
        return (fixture, TestSealer(signer: signer, recipient: key.publicKey), policy)
    }

    @available(macOS 26.0, *)
    static func cleanUp(_ fixture: DeliveryFixture) {
        SessionTestSeams.plantKEK(nil, service: fixture.service)
        // A test may have left a folder it made unwritable.
        if let paths = FileManager.default.enumerator(atPath: fixture.root.path)?.allObjects as? [String] {
            for path in [""] + paths {
                chmod(fixture.root.appendingPathComponent(path).path, 0o700)
            }
        }
        fixture.cleanUp()
    }

    static func status<T>(_ result: Result<T, DeliveryFailure>) -> HKDFGuardStatus {
        switch result {
        case .success: return .success
        case .failure(let failure): return failure.status
        }
    }

    static func unwrap(_ payload: [UInt8], service: String) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: 32)
        var outLength = Int32(out.count)
        let status = service.withCString {
            hkdfguard_unwrap_dek(servicePtr: $0, wrappedPtr: payload, wrappedLen: Int32(payload.count), outPtr: &out, outLen: &outLength)
        }
        return status == 0 ? Array(out.prefix(Int(outLength))) : nil
    }

    // MARK: The clock and the home folder

    @available(macOS 26.0, *)
    @Test func aDeliveryOnAMacWhoseClockIsNotSetWrapsNothing() throws {
        // The new payload's dek_created_at is this Mac's clock (spec
        // aead-sessions-v1 §17.1), never the envelope's created_at: a clock
        // before 2026 can't date it.
        let (fixture, sealer, policy) = try Self.world()
        defer { Self.cleanUp(fixture) }
        let envelope = try sealer.seal(service: fixture.service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        let unset = WallClockTestSeam.$frozen.withValue(1_000) { fixture.deliver(envelope, now: Self.now, policy: policy) }
        #expect(unset == .unexpectedOutputLength)
        #expect(fixture.deliver(envelope, now: Self.now, policy: policy) == .success, "nothing was recorded as delivered")
    }

    @Test func theClockIsTheSystemsWhenNoTestSetsOne() {
        let before = UInt64(Date().timeIntervalSince1970)
        let now = deliveryNow()
        #expect(now >= before && now <= before + 5)
        #expect(DeliveryTestSeams.$now.withValue(42) { deliveryNow() } == 42)
    }

    @Test func theStateFolderIsInTheHomeFolderTheDirectoryRecords() throws {
        let home = try #require(homeFolder(of: geteuid()))
        #expect(home == String(cString: getpwuid(geteuid()).pointee.pw_dir))
        #expect(deliveryStateFolderPath() == home + "/Library/Application Support/HkdfGuard/delivery")
        // Never from the environment.
        #expect(home == NSHomeDirectoryForUser(NSUserName()))

        // A user the directory does not know has no state folder: delivery
        // fails with FILE_IO, and removing a service has nothing to remove.
        let nobody: uid_t = 2_147_000_000 + uid_t.random(in: 0..<1_000)
        #expect(homeFolder(of: nobody) == nil)
        let store = MemoryDeliveryKeyStore()
        DeliveryTestSeams.$user.withValue(nobody) {
            DeliveryTestSeams.$store.withValue(store) {
                MachineScopeTestOverrides.$policy.withValue(PolicyLoad.none) {
                    #expect(deliveryStateFolderPath() == nil)
                    switch openDeliveryStateFolder() {
                    case .success: Issue.record("a state folder was opened for a user with no home folder")
                    case .failure(let failure):
                        #expect(failure.status == .fileIO)
                        #expect(failure.detail.contains("home folder"), "\(failure.detail)")
                    }
                    #expect(deliveryRemoveService(service: "delivery.test.nobody") == nil)
                }
            }
        }
    }

    // MARK: The state folder, the lock and the state file

    /// Each way the folder can be unusable, through a delivery: the status,
    /// and the one audit record.
    @available(macOS 26.0, *)
    @Test func aStateFolderThatCannotBeUsedRefusesTheDeliveryBeforeAnyKeyIsRead() throws {
        let signer = try MLDSA87.PrivateKey()
        let recipient = try MLKEM1024.PrivateKey().publicKey
        let sealer = TestSealer(signer: signer, recipient: recipient)
        let files = FileManager.default

        struct Case {
            let name: String
            let status: HKDFGuardStatus
            let detail: String
            let prepare: (DeliveryFixture) throws -> Void
        }
        func support(_ fixture: DeliveryFixture) -> URL { fixture.root.appendingPathComponent("support") }
        func makeFolder(_ fixture: DeliveryFixture) throws {
            try files.createDirectory(atPath: fixture.stateFolder, withIntermediateDirectories: true)
            chmod(fixture.stateFolder, 0o700)
        }
        let cases: [Case] = [
            Case(name: "no Application Support folder", status: .fileIO, detail: "can't be opened") {
                try files.removeItem(at: support($0))
            },
            Case(name: "Application Support is read-only", status: .fileIO, detail: "can't be opened or made") {
                chmod(support($0).path, 0o500)
            },
            Case(name: "a file where the HkdfGuard folder belongs", status: .fileIO, detail: "can't be opened or made") {
                try Data([1]).write(to: support($0).appendingPathComponent("HkdfGuard"))
            },
            Case(name: "the HkdfGuard folder is read-only", status: .fileIO, detail: "delivery can't be opened or made") {
                let folder = support($0).appendingPathComponent("HkdfGuard")
                try files.createDirectory(at: folder, withIntermediateDirectories: false)
                chmod(folder.path, 0o500)
            },
            Case(name: "the delivery folder is open to others", status: .fileInsecure, detail: "is not this user's alone") {
                try makeFolder($0)
                chmod($0.stateFolder, 0o755)
            },
            Case(name: "the lock is a symbolic link", status: .fileIO, detail: ".lock can't be opened") {
                try makeFolder($0)
                try Data().write(to: $0.root.appendingPathComponent("elsewhere"))
                try files.createSymbolicLink(atPath: $0.stateFolder + "/.lock", withDestinationPath: $0.root.path + "/elsewhere")
            },
            Case(name: "the lock is a folder", status: .fileInsecure, detail: ".lock is not a regular file") {
                try makeFolder($0)
                try files.createDirectory(atPath: $0.stateFolder + "/.lock", withIntermediateDirectories: false)
            },
        ]
        for item in cases {
            let fixture = try DeliveryFixture()
            defer { Self.cleanUp(fixture) }
            try item.prepare(fixture)
            let envelope = try sealer.seal(service: fixture.service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
            fixture.run(now: Self.now, policy: PolicyLoad.none) {
                switch deliveryWrapEnvelope(service: fixture.service, envelopeBytes: envelope) {
                case .success:
                    Issue.record("\(item.name): the envelope was opened")
                case .failure(let failure):
                    #expect(failure.status == item.status, "\(item.name): \(failure.detail)")
                    #expect(failure.detail.contains(item.detail), "\(item.name): \(failure.detail)")
                }
            }
            #expect(fixture.counters.privateKeyLoads == 0 && fixture.counters.kekUses == 0, "\(item.name)")
            let record = HkdfGuardDeliveryCheckTests.record(fixture.service)
            #expect(record.contains(" op=wrap_envelope "), "\(item.name): \(record)")
            if item.status == .fileIO {
                #expect(record.hasPrefix("[error] "), "\(item.name): \(record)")
                #expect(record.contains("the delivery lock or replay state could not be read or written"), "\(item.name): \(record)")
            } else {
                #expect(record.hasPrefix("[warning] "), "\(item.name): \(record)")
            }
        }
    }

    @available(macOS 26.0, *)
    @Test func aStateFileThatCannotBeWrittenOrRemovedIsReportedAndTheOldOneKept() throws {
        let fixture = try DeliveryFixture()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        let id = [UInt8](repeating: 7, count: 16)
        let first = ReplayState(floor: 10, entries: [.init(createdAt: 10, envelopeID: id)])
        let second = ReplayState(floor: 20, entries: [.init(createdAt: 20, envelopeID: id)])
        try fixture.run(now: Self.now, policy: PolicyLoad.none) {
            let folder = try openDeliveryStateFolder().get()
            #expect(folder.writeState(first, service: service) == nil)

            // A state the format cannot hold is never written.
            #expect(folder.writeState(ReplayState(floor: 0, entries: []), service: service)?.status == .unexpectedOutputLength)
            let tooMany = (0...replayStateMaxEntries).map { ReplayState.Entry(createdAt: 30, envelopeID: [UInt8](repeating: UInt8($0 & 0xFF), count: 16)) }
            #expect(folder.writeState(ReplayState(floor: 30, entries: tooMany), service: service)?.status == .unexpectedOutputLength)
            #expect(try folder.readState(service: service).get() == first)

            // The folder stops accepting new files: nothing is written.
            chmod(fixture.stateFolder, 0o500)
            let refused = folder.writeState(second, service: service)
            #expect(refused?.status == .fileIO)
            #expect(refused?.detail.contains("can't be written") == true, "\(refused?.detail ?? "")")
            chmod(fixture.stateFolder, 0o700)
            #expect(try folder.readState(service: service).get() == first)

            // A folder where the state belongs: the rename fails, the
            // temporary file is removed, and the state cannot be removed either.
            let other = service + ".other"
            try FileManager.default.createDirectory(atPath: "\(fixture.stateFolder)/\(other).state/inside", withIntermediateDirectories: true)
            #expect(folder.writeState(second, service: other)?.status == .fileIO)
            #expect(try FileManager.default.contentsOfDirectory(atPath: fixture.stateFolder).filter { $0.hasSuffix(".tmp") }.isEmpty)
            let stuck = folder.removeState(service: other)
            #expect(stuck?.status == .fileIO)
            #expect(stuck?.detail.contains("can't be removed") == true, "\(stuck?.detail ?? "")")
            switch folder.readState(service: other) {
            case .success: Issue.record("a folder was read as a replay state")
            case .failure(let failure): #expect(failure.status == .fileInsecure, "\(failure.detail)")
            }
        }
        // Through the operation that removes a service: the first failure is its answer.
        try FileManager.default.createDirectory(atPath: "\(fixture.stateFolder)/\(service).state.d", withIntermediateDirectories: false)
        let stuckService = service + ".other"
        fixture.run(now: Self.now, policy: PolicyLoad.none) {
            #expect(deliveryRemoveService(service: stuckService)?.status == .fileIO)
            chmod(fixture.stateFolder, 0o755)
            #expect(deliveryRemoveService(service: service)?.status == .fileInsecure)
            chmod(fixture.stateFolder, 0o700)
            #expect(deliveryRemoveService(service: service) == nil)
        }
        #expect(!FileManager.default.fileExists(atPath: fixture.statePath))
    }

    @Test func writingEveryByteFailsOnADescriptorThatCannotBeWrittenTo() throws {
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("hkdfguard-write-\(UUID().uuidString)").path
        defer { unlink(path) }
        let writable = open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        #expect(writable >= 0)
        let bytes = [UInt8](repeating: 0x5A, count: 100_000)
        #expect(writeAll(fd: writable, bytes))
        #expect(writeAll(fd: writable, []))
        close(writable)
        #expect(try Data(contentsOf: URL(fileURLWithPath: path)) == Data(bytes))
        let readOnly = open(path, O_RDONLY)
        defer { close(readOnly) }
        #expect(!writeAll(fd: readOnly, [1, 2, 3]))
    }

    // MARK: The keychain

    @Test func theKeychainsAnswersBecomeNotFoundAccessDeniedOrFailed() {
        let store = KeychainDeliveryKeyStore(mode: .legacy)
        let service = "delivery.test.keychain-answers"
        func answer(_ status: OSStatus) -> DeliveryKeyLookup {
            store.load(service: service, slot: .current) { query, _ in
                // The search for duplicates finds one item; the read gets `status`.
                (query as NSDictionary)[kSecMatchLimit as String] as? String == kSecMatchLimitAll as String ? errSecItemNotFound : status
            }
        }
        func name(_ lookup: DeliveryKeyLookup) -> String {
            switch lookup {
            case .found: return "found"
            case .notFound: return "notFound"
            case .accessDenied: return "accessDenied"
            case .failed: return "failed"
            }
        }
        #expect(name(answer(errSecItemNotFound)) == "notFound")
        for denied in [errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled, errSecMissingEntitlement] {
            #expect(name(answer(denied)) == "accessDenied", "\(denied)")
        }
        #expect(name(answer(errSecParam)) == "failed")
        #expect(name(answer(errSecIO)) == "failed")
        // "Success" with nothing handed over is a failure, never an empty key.
        #expect(name(answer(errSecSuccess)) == "failed")

        // Two keychains in the search list each holding the item: refused, not chosen from.
        let reads = CallCounter()
        let several = store.load(service: service, slot: .previous) { query, result in
            _ = reads.next()
            result?.pointee = [Data([1]), Data([2])] as CFArray
            return errSecSuccess
        }
        #expect(name(several) == "failed")
        #expect(reads.next() == 2, "the item was read after the duplicate was found")

        // The data protection keychain has one item per service: no search for duplicates.
        let searches = CallCounter()
        let protected = KeychainDeliveryKeyStore(mode: .dataProtection(accessGroup: "group.test")).load(service: service, slot: .current) { _, _ in
            _ = searches.next()
            return errSecItemNotFound
        }
        #expect(name(protected) == "notFound")
        #expect(searches.next() == 2)
    }

    /// Security review L4: the legacy-mode search for a second item fails
    /// closed. Whatever it cannot answer -- a locked keychain in the search
    /// list, an ACL, any error -- refuses, and the first-match read that
    /// would follow is never made.
    @Test func aSearchForASecondItemThatCannotBeAnsweredRefusesTheLookup() {
        let service = "delivery.test.duplicate-search"
        func isSearch(_ query: CFDictionary) -> Bool {
            (query as NSDictionary)[kSecMatchLimit as String] as? String == kSecMatchLimitAll as String
        }
        // The search answers `search`; a read would find an item.
        func answers(_ search: OSStatus, result: CFTypeRef? = nil) -> (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
            { query, out in
                if isSearch(query) { out?.pointee = result; return search }
                out?.pointee = Data([7, 7, 7]) as CFData
                return errSecSuccess
            }
        }
        func delivery(_ copyMatching: (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus) -> String {
            switch KeychainDeliveryKeyStore(mode: .legacy).load(service: service, slot: .current, copyMatching: copyMatching) {
            case .found: return "found"
            case .notFound: return "notFound"
            case .accessDenied: return "accessDenied"
            case .failed: return "failed"
            }
        }
        func kek(_ copyMatching: (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus) -> String {
            switch loadKEKDataRepresentation(service: service, mode: .legacy, copyMatching: copyMatching) {
            case .found: return "found"
            case .notFound: return "notFound"
            case .accessDenied: return "accessDenied"
            case .failed(let status): return status == errSecDuplicateItem ? "duplicate" : "failed"
            }
        }
        // At most one item: the read goes ahead.
        #expect(delivery(answers(errSecItemNotFound)) == "found")
        #expect(kek(answers(errSecItemNotFound)) == "found")
        #expect(delivery(answers(errSecSuccess, result: [Data([1])] as CFArray)) == "found")
        #expect(kek(answers(errSecSuccess, result: [Data([1])] as CFArray)) == "found")
        // Two: refused.
        #expect(delivery(answers(errSecSuccess, result: [Data([1]), Data([2])] as CFArray)) == "failed")
        #expect(kek(answers(errSecSuccess, result: [Data([1]), Data([2])] as CFArray)) == "duplicate")
        // Could not be searched: refused, as the read would be.
        for denied in [errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled, errSecMissingEntitlement] {
            #expect(delivery(answers(denied)) == "accessDenied", "\(denied)")
            #expect(kek(answers(denied)) == "accessDenied", "\(denied)")
        }
        for other in [errSecParam, errSecIO, errSecNoSuchKeychain, errSecInternalError] {
            #expect(delivery(answers(other)) == "failed", "\(other)")
            #expect(kek(answers(other)) == "failed", "\(other)")
        }
        // "Success" with no list is not a count of one.
        #expect(delivery(answers(errSecSuccess)) == "failed")
        #expect(kek(answers(errSecSuccess)) == "failed")
        // And a refused search never reaches the read.
        let reads = CallCounter()
        _ = loadKEKDataRepresentation(service: service, mode: .legacy) { query, _ in
            if !isSearch(query) { _ = reads.next() }
            return errSecInteractionNotAllowed
        }
        #expect(reads.next() == 1, "the item was read after the search was refused")
    }

    /// Every keychain failure of `delivery-key create`, and what a key that
    /// cannot be made or stored correctly leaves behind: nothing.
    @available(macOS 26.0, *)
    @Test func creatingADeliveryKeyFailsWithTheKeychainsOrTheEnclavesReason() throws {
        let (fixture, _, policy) = try Self.provisioned()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        let store = fixture.store
        func create() -> HKDFGuardStatus {
            defer {
                store.setFaults()
                _ = store.remove(service: service, slot: .current)
            }
            return fixture.run(now: Self.now, policy: policy) { Self.status(deliveryKeyCreate(service: service)) }
        }

        store.setFaults(lookup: { _ in .accessDenied })
        #expect(create() == .keychainAccessDenied)
        store.setFaults(lookup: { _ in .failed })
        #expect(create() == .keychainReadFailed)
        store.setFaults(lookup: { _ in .found([1, 2, 3]) })
        #expect(create() == .fileMalformed)

        store.setFaults(write: { _, _ in .accessDenied })
        #expect(create() == .keychainAccessDenied)
        store.setFaults(write: { _, _ in .failed })
        #expect(create() == .keychainWriteFailed)
        // "Already there", and then not there to read.
        store.setFaults(write: { _, _ in .duplicate })
        #expect(create() == .keychainReadFailed)

        // Stored, and then: unreadable, gone, or another key.
        for (answer, expected) in [
            (DeliveryKeyLookup.failed, HKDFGuardStatus.keychainReadFailed),
            (.notFound, .kekVerificationFailed),
        ] {
            let lookups = CallCounter()
            store.setFaults(lookup: { _ in lookups.next() == 2 ? answer : nil })
            #expect(create() == expected)
        }
        let other = try #require(encodeStoredDeliveryKey(StoredDeliveryKey(
            createdAt: 1, encapsulationKey: [UInt8](try MLKEM1024.PrivateKey().publicKey.rawRepresentation), blob: [9])))
        let lookups = CallCounter()
        store.setFaults(lookup: { _ in lookups.next() == 2 ? .found(other) : nil })
        #expect(create() == .kekVerificationFailed)

        // A creator not holding this user's lock got there first: the add is
        // refused as a duplicate, and its key, there by now, is the answer.
        let raced = CallCounter()
        store.setFaults(
            lookup: { _ in raced.next() == 2 ? .found(other) : nil },
            write: { _, _ in .duplicate })
        let theirs = fixture.run(now: Self.now, policy: policy) { deliveryKeyCreate(service: service) }
        store.setFaults()
        #expect(try theirs.get().created == false)
        #expect(try theirs.get().encapsulationKey == decodeStoredDeliveryKey(other)?.encapsulationKey)

        // The enclave cannot make the key, or makes one that cannot be stored.
        for (fault, expected) in [
            (FaultyKeyProvider.Fault.cannotGenerate, HKDFGuardStatus.keyGenerationFailed),
            (.oversizedBlob, .unexpectedOutputLength),
        ] {
            let status = DeliveryTestSeams.$provider.withValue(FaultyKeyProvider(fault: fault)) { create() }
            #expect(status == expected)
            #expect(store.load(service: service, slot: .current).isNotFound)
        }
    }

    @available(macOS 26.0, *)
    @Test func rotatingADeliveryKeyFailsWithTheKeychainsReasonAndKeepsAKeyThatWorks() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        let store = fixture.store
        let original = [UInt8](sealer.recipient.rawRepresentation)
        func rotate() -> HKDFGuardStatus {
            defer { store.setFaults() }
            return fixture.run(now: Self.now, policy: policy) { Self.status(deliveryKeyRotate(service: service)) }
        }
        func current() -> [UInt8]? {
            fixture.run(now: Self.now, policy: policy) { try? deliveryKeyShow(service: service, previous: false).get() }
        }

        store.setFaults(lookup: { $0 == .current ? .failed : nil })
        #expect(rotate() == .keychainReadFailed)
        store.setFaults(lookup: { $0 == .previous ? .accessDenied : nil })
        #expect(rotate() == .keychainAccessDenied)

        // Step 1 cannot be stored: nothing has changed.
        store.setFaults(write: { operation, _ in operation == .add ? .accessDenied : nil })
        #expect(rotate() == .keychainAccessDenied)
        store.setFaults(write: { operation, _ in operation == .add ? .failed : nil })
        #expect(rotate() == .keychainWriteFailed)
        #expect(store.load(service: service, slot: .previous).isNotFound)
        #expect(current() == original)

        // Step 2 cannot be made or stored: the old key is still the current one.
        #expect(DeliveryTestSeams.$provider.withValue(FaultyKeyProvider(fault: .cannotGenerate)) { rotate() } == .keyGenerationFailed)
        store.setFaults(write: { operation, _ in operation == .replace ? .accessDenied : nil })
        #expect(rotate() == .keychainAccessDenied)
        store.setFaults(write: { operation, _ in operation == .replace ? .failed : nil })
        #expect(rotate() == .keychainWriteFailed)
        #expect(current() == original)

        // Stored, and then unreadable: reported, and the new key is in place.
        let lookups = CallCounter()
        store.setFaults(lookup: { _ in lookups.next() == 3 ? .failed : nil })
        #expect(rotate() == .keychainReadFailed)
        #expect(current() != original)
        #expect(fixture.run(now: Self.now, policy: policy) { try? deliveryKeyShow(service: service, previous: true).get() } == original)

        // A service with no delivery key has nothing to rotate.
        let (empty, _, emptyPolicy) = try Self.provisioned()
        defer { Self.cleanUp(empty) }
        let nothing = empty.run(now: Self.now, policy: emptyPolicy) { deliveryKeyRotate(service: empty.service) }
        #expect(Self.status(nothing) == .deliveryKeyNotFound)
    }

    @available(macOS 26.0, *)
    @Test func retiringShowingAndRemovingFailWithTheKeychainsReason() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        let store = fixture.store
        let previousKey = try MLKEM1024.PrivateKey()
        try fixture.install(previousKey, slot: .previous)
        let previousID = Array(SHA256.hash(data: previousKey.publicKey.rawRepresentation))
        func retire(_ fingerprint: [UInt8]) -> HKDFGuardStatus {
            defer { store.setFaults() }
            return fixture.run(now: Self.now, policy: policy) { deliveryKeyRetire(service: service, fingerprint: fingerprint)?.status ?? .success }
        }

        store.setFaults(lookup: { $0 == .current ? .accessDenied : nil })
        #expect(retire(previousID) == .keychainAccessDenied)
        store.setFaults(lookup: { $0 == .previous ? .failed : nil })
        #expect(retire(previousID) == .keychainReadFailed)
        // A fingerprint that is neither key's: nothing is removed, and the answer names the key there is.
        let stranger = [UInt8](repeating: 0xEE, count: 32)
        fixture.run(now: Self.now, policy: policy) {
            let failure = deliveryKeyRetire(service: service, fingerprint: stranger)
            #expect(failure?.status == .deliveryKeyNotFound)
            #expect(failure?.detail.contains(auditHex(previousID)) == true, "\(failure?.detail ?? "")")
        }
        store.setFaults(write: { _, _ in .accessDenied })
        #expect(retire(previousID) == .keychainAccessDenied)
        store.setFaults(write: { _, _ in .failed })
        #expect(retire(previousID) == .keychainWriteFailed)
        #expect(!store.load(service: service, slot: .previous).isNotFound)

        // show, and the lookup a delivery starts with.
        store.setFaults(lookup: { _ in .failed })
        fixture.run(now: Self.now, policy: policy) {
            #expect(Self.status(deliveryKeyShow(service: service, previous: false)) == .keychainReadFailed)
        }
        let envelope = try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        #expect(fixture.deliver(envelope, now: Self.now, policy: policy) == .keychainReadFailed)
        #expect(fixture.counters.privateKeyLoads == 0)

        // Removing the service: both slots are tried, and the first failure is the answer.
        let removals = CallCounter()
        store.setFaults(write: { _, _ in removals.next() == 1 ? .accessDenied : .failed })
        fixture.run(now: Self.now, policy: policy) {
            #expect(deliveryRemoveService(service: service)?.status == .keychainAccessDenied)
        }
        #expect(removals.next() == 3)
        store.setFaults(write: { _, _ in .failed })
        fixture.run(now: Self.now, policy: policy) {
            let failure = deliveryRemoveService(service: service)
            #expect(failure?.status == .keychainWriteFailed)
            #expect(failure?.detail.contains(DeliveryKeySlot.current.account) == true, "\(failure?.detail ?? "")")
            #expect(service.withCString { hkdfguardDeliveryRemoveService($0) } == HKDFGuardStatus.keychainWriteFailed.rawValue)
        }
        store.setFaults()
        #expect(retire(previousID) == .success)
    }

    // MARK: The enclave, locked memory and the KEK at steps 8 and 9

    @available(macOS 26.0, *)
    @Test func withAKekAnEnvelopeIsWrappedAndWhatFailsAfterTheChecksIsReported() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        func envelope() throws -> [UInt8] {
            try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        }

        // The enclave will not load keys in this session; then loads one that will not decapsulate.
        let refused = try DeliveryTestSeams.$provider.withValue(FaultyKeyProvider(fault: .enclaveRefuses)) {
            fixture.deliver(try envelope(), now: Self.now, policy: policy)
        }
        #expect(refused == .keychainAccessDenied)
        #expect(fixture.counters.decapsulations == 0)
        let undecapsulated = try DeliveryTestSeams.$provider.withValue(FaultyKeyProvider(fault: .refusesToDecapsulate)) {
            fixture.deliver(try envelope(), now: Self.now, policy: policy)
        }
        #expect(undecapsulated == .encryptionFailed)
        #expect(fixture.counters.kekUses == 0)

        // The DEK's page cannot be locked into RAM: the DEK is never decrypted.
        let unlocked = try DeliveryTestSeams.$dekPageCannotBeLocked.withValue(true) { () throws -> HKDFGuardStatus in
            #expect(DeliveryDekPage.make() == nil)
            return fixture.deliver(try envelope(), now: Self.now, policy: policy)
        }
        #expect(unlocked == .memoryProtectionFailed)
        #expect(fixture.observed.values.isEmpty)
        #expect(fixture.counters.decapsulations == 1, "only the delivery whose key refused got as far as decapsulating")

        // The KEK refuses the wrap.
        SessionTestSeams.plantKEK(try Self.softwareKEK(classical: RefusingAgreementKey()), service: service)
        #expect(fixture.deliver(try envelope(), now: Self.now, policy: policy) == .encryptionFailed)
        #expect(!FileManager.default.fileExists(atPath: fixture.statePath), "a delivery that failed was recorded")

        // And with a KEK that works, the payload opens to the DEK.
        SessionTestSeams.plantKEK(try Self.softwareKEK(), service: service)
        let sealed = try envelope()
        try fixture.run(now: Self.now, policy: policy) {
            let pending = try deliveryWrapEnvelope(service: service, envelopeBytes: sealed).get()
            #expect(Self.unwrap([UInt8](pending.payload), service: service) == Self.dek)
            #expect(deliveryCommit(pending) == nil)
        }
        #expect(fixture.deliver(sealed, now: Self.now, policy: policy) == .envelopeReplayed)
    }

    /// The state recorded is the one step 7 checked would fit: a clock that
    /// steps back between the check and the commit changes nothing. Computed
    /// again with that clock, the floor would not have risen past the 255
    /// entries here, and the envelope could not have been recorded.
    @available(macOS 26.0, *)
    @Test func aClockThatStepsBackBeforeTheCommitStillLeavesTheEnvelopeRecorded() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        let accepted = Self.now - 10
        try fixture.writeState(ReplayState(floor: accepted, entries: (0..<replayStateMaxEntries).map {
            .init(createdAt: accepted, envelopeID: [UInt8](repeating: UInt8($0), count: 16))
        }))
        let sealed = try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        try fixture.run(now: Self.now, policy: policy) {
            let pending = try deliveryWrapEnvelope(service: service, envelopeBytes: sealed).get()
            DeliveryTestSeams.$now.withValue(accepted - 10) {
                #expect(deliveryCommit(pending) == nil)
            }
        }
        try fixture.run(now: Self.now, policy: policy) {
            let state = try openDeliveryStateFolder().get().readState(service: service).get()
            #expect(state.floor == Self.now)
            #expect(state.entries.map(\.createdAt) == [Self.now])
        }
        #expect(fixture.deliver(sealed, now: Self.now, policy: policy) == .envelopeReplayed)
    }

    /// Removing a service holds the delivery lock while it removes the keys,
    /// not only the state (spec §5.4). When the lock can't be had, that is
    /// reported, and the keys are removed all the same.
    @available(macOS 26.0, *)
    @Test func removingAServiceHoldsTheDeliveryLockWhileItRemovesTheKeys() throws {
        let (fixture, _, policy) = try Self.world()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        try fixture.writeState(ReplayState(floor: 5, entries: [.init(createdAt: 5, envelopeID: [UInt8](repeating: 1, count: 16))]))
        let (removals, unlocked) = (CallCounter(), CallCounter())
        fixture.store.setFaults(write: { _, _ in
            _ = removals.next()
            if case .success = openDeliveryStateFolder(timeout: 0) { _ = unlocked.next() }
            return nil
        })
        fixture.run(now: Self.now, policy: policy) {
            #expect(deliveryRemoveService(service: service) == nil)
        }
        #expect(removals.next() == DeliveryKeySlot.allCases.count + 1)
        #expect(unlocked.next() == 1, "a delivery key was removed without the delivery lock")
        #expect(fixture.store.load(service: service, slot: .current).isNotFound)
        #expect(!FileManager.default.fileExists(atPath: fixture.statePath))

        // A folder that can't be trusted: no lock, and the key goes anyway.
        fixture.store.setFaults()
        try fixture.install(try MLKEM1024.PrivateKey())
        chmod(fixture.stateFolder, 0o755)
        fixture.run(now: Self.now, policy: policy) {
            #expect(deliveryRemoveService(service: service)?.status == .fileInsecure)
        }
        chmod(fixture.stateFolder, 0o700)
        #expect(fixture.store.load(service: service, slot: .current).isNotFound)
    }

    /// RequirePostQuantum refuses a P-256 KEK at step 9, as it does for a
    /// plaintext DEK. A P-256 KEK is always a Secure Enclave key.
    @available(macOS 26.0, *)
    @Test(.enabled(if: HkdfGuardDeliveryEnclaveTests.enabled, HkdfGuardDeliveryEnclaveTests.needsEnclave))
    func aP256KekIsRefusedWhenThePolicyRequiresPostQuantum() throws {
        let (fixture, sealer, policy) = try Self.world()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        SessionTestSeams.plantKEK(.p256(try SecureEnclave.P256.KeyAgreement.PrivateKey()), service: service)
        guard case .loaded(var strict) = policy else {
            Issue.record("the fixture's policy is not a loaded one")
            return
        }
        strict.suites.requirePostQuantum = true
        let envelope = try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
        fixture.run(now: Self.now, policy: .loaded(strict)) {
            switch deliveryWrapEnvelope(service: service, envelopeBytes: envelope) {
            case .success: Issue.record("an envelope's DEK was wrapped under a P-256 KEK the policy refuses")
            case .failure(let failure):
                #expect(failure.status == .keychainAccessDenied)
                #expect(failure.detail.contains("RequirePostQuantum"), "\(failure.detail)")
            }
        }
        // Without the requirement the same KEK wraps.
        #expect(fixture.deliver(envelope, now: Self.now, policy: policy) == .success)
    }

    @available(macOS 26.0, *)
    @Test(.enabled(if: HkdfGuardDeliveryEnclaveTests.enabled, HkdfGuardDeliveryEnclaveTests.needsEnclave))
    func theSecureEnclaveMakesNoKeyWithoutAnAccessControlAndCallsJunkCorrupt() {
        let enclave = SecureEnclaveDeliveryKeyProvider()
        #expect(enclave.generate(accessControl: nil) == nil)
        if case .corrupt = enclave.load(blob: [1, 2, 3]) {} else {
            Issue.record("three bytes were loaded as a Secure Enclave key, or blamed on the enclave")
        }
    }

    // MARK: The entry points, when they succeed

    @available(macOS 26.0, *)
    @Test func theEntryPointsCarryADeliveryKeysLifeAndADelivery() throws {
        let (fixture, signer, policy) = try Self.provisioned()
        defer { Self.cleanUp(fixture) }
        let service = fixture.service
        var key = [UInt8](repeating: 0, count: mlkem1024PublicKeyLength)
        var second = [UInt8](repeating: 0, count: mlkem1024PublicKeyLength)
        var previousID = [UInt8](repeating: 0, count: 32)
        var created: Int32 = -1
        var payload = [UInt8](repeating: 0, count: 256)
        var payloadLength: Int32 = -1
        var handle: Int64 = -1
        let capacity = Int32(mlkem1024PublicKeyLength)
        let detail = HkdfGuardDeliveryCheckTests.detail

        try fixture.run(now: Self.now, policy: policy) {
            // Plaintext is allowed where the policy does not require an envelope.
            #expect(service.withCString { hkdfguardDeliveryPlaintextAllowed($0) } == 0)

            // create: what it is given, then a key, then the same key.
            #expect(service.withCString { hkdfguardDeliveryKeyCreate($0, &key, capacity - 1, &created) } == HKDFGuardStatus.invalidInputLength.rawValue)
            #expect(service.withCString { hkdfguardDeliveryKeyCreate($0, &key, capacity, nil) } == HKDFGuardStatus.invalidInputLength.rawValue)
            #expect(hkdfguardDeliveryKeyCreate(nil, &key, capacity, &created) == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
            #expect("\(service).unprovisioned".withCString { hkdfguardDeliveryKeyCreate($0, &key, capacity, &created) } == HKDFGuardStatus.kekNotFound.rawValue)
            #expect(created == 0)
            #expect(service.withCString { hkdfguardDeliveryKeyCreate($0, &key, capacity, &created) } == 0)
            #expect(created == 1)
            #expect(key != [UInt8](repeating: 0, count: key.count))
            #expect(detail().isEmpty, "a success left a failure's sentence behind")
            var empty = [UInt8](repeating: 0xAA, count: 4)
            #expect(hkdfguardDeliveryDetail(&empty, 4) == 0 && empty == [0xAA, 0xAA, 0xAA, 0xAA])
            #expect(service.withCString { hkdfguardDeliveryKeyCreate($0, &second, capacity, &created) } == 0)
            #expect(created == 0 && second == key)
            #expect(service.withCString { hkdfguardDeliveryKeyShow($0, 0, &second, capacity) } == 0)
            #expect(second == key)

            // A delivery: wrapped, the key file "written", committed, and then a replay.
            let sealer = TestSealer(signer: signer, recipient: try MLKEM1024.PublicKey(rawRepresentation: Data(key)))
            let envelope = try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now, expiresAt: Self.now + 60)
            func wrap(_ bytes: [UInt8]) -> Int32 {
                service.withCString {
                    hkdfguardDeliveryWrapEnvelope($0, bytes, Int32(bytes.count), &payload, Int32(payload.count), &payloadLength, &handle)
                }
            }
            #expect(wrap(envelope) == 0)
            #expect(handle > 0 && payloadLength == 133)
            #expect(Self.unwrap(Array(payload.prefix(133)), service: service) == Self.dek)
            // Given up: nothing is recorded, and the same envelope can be delivered.
            #expect(hkdfguardDeliveryAbandon(handle) == 0)
            #expect(hkdfguardDeliveryCommit(handle) != 0)
            #expect(!FileManager.default.fileExists(atPath: fixture.statePath))
            #expect(wrap(envelope) == 0)
            let committed = handle
            #expect(hkdfguardDeliveryCommit(committed) == 0)
            #expect(FileManager.default.fileExists(atPath: fixture.statePath))
            #expect(hkdfguardDeliveryCommit(committed) != 0, "a delivery was committed twice")
            #expect(wrap(envelope) == HKDFGuardStatus.envelopeReplayed.rawValue)
            #expect(handle == 0 && payloadLength == 0)

            // A commit that cannot record the envelope says so.
            let later = try sealer.seal(service: service, dek: Self.dek, createdAt: Self.now + 1, expiresAt: Self.now + 60)
            #expect(wrap(later) == 0)
            chmod(fixture.stateFolder, 0o500)
            #expect(hkdfguardDeliveryCommit(handle) == HKDFGuardStatus.fileIO.rawValue)
            chmod(fixture.stateFolder, 0o700)
            #expect(detail().contains("can't be written"), "\(detail())")
            #expect(HkdfGuardDeliveryCheckTests.record(service).hasPrefix("[error] "), "\(HkdfGuardDeliveryCheckTests.record(service))")
            let unrecorded = HkdfGuardDeliveryCheckTests.record(service)
            #expect(unrecorded.contains("event=2005 ") && unrecorded.contains(" envelope_id=") && unrecorded.contains(" signer=")
                    && unrecorded.contains(" payload_sha256="), "the DEK is out: the record says which: \(unrecorded)")
            // It was not recorded, so it is not a replay. An ACL the state
            // file inherits from the folder is taken off, so the state can be
            // read again.
            let chmodTool = Process()
            chmodTool.executableURL = URL(fileURLWithPath: "/bin/chmod")
            chmodTool.arguments = ["+a", "everyone allow read,file_inherit", fixture.stateFolder]
            try chmodTool.run()
            chmodTool.waitUntilExit()
            try #require(chmodTool.terminationStatus == 0)
            #expect(wrap(later) == 0)
            #expect(hkdfguardDeliveryCommit(handle) == 0)
            #expect(wrap(later) == HKDFGuardStatus.envelopeReplayed.rawValue, "the state is still readable: \(detail())")

            // rotate: what it is given, then a new key and the old one's ID.
            #expect(service.withCString { hkdfguardDeliveryKeyRotate($0, &second, capacity, &previousID, 31) } == HKDFGuardStatus.invalidInputLength.rawValue)
            #expect(service.withCString { hkdfguardDeliveryKeyRotate($0, nil, capacity, &previousID, 32) } == HKDFGuardStatus.invalidInputLength.rawValue)
            #expect("no name".withCString { hkdfguardDeliveryKeyRotate($0, &second, capacity, &previousID, 32) } == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
            #expect(service.withCString { hkdfguardDeliveryKeyRotate($0, &second, capacity, &previousID, 32) } == 0)
            #expect(second != key && previousID == Array(SHA256.hash(data: key)))
            #expect(service.withCString { hkdfguardDeliveryKeyShow($0, 1, &second, capacity) } == 0)
            #expect(second == key)
            // A second rotation is refused, with a sentence that says what to do.
            #expect(service.withCString { hkdfguardDeliveryKeyRotate($0, &second, capacity, &previousID, 32) } == HKDFGuardStatus.invalidInputLength.rawValue)
            #expect(detail().contains("delivery-key retire"), "\(detail())")

            // retire: a name that is none, a key the service does not have, then the previous key.
            #expect("no name".withCString { hkdfguardDeliveryKeyRetire($0, previousID, 32) } == HKDFGuardStatus.invalidServiceIdentifier.rawValue)
            let stranger = [UInt8](repeating: 0xEE, count: 32)
            #expect(service.withCString { hkdfguardDeliveryKeyRetire($0, stranger, 32) } == HKDFGuardStatus.deliveryKeyNotFound.rawValue)
            #expect(service.withCString { hkdfguardDeliveryKeyRetire($0, previousID, 32) } == 0)
            #expect(service.withCString { hkdfguardDeliveryKeyShow($0, 1, &second, capacity) } == HKDFGuardStatus.deliveryKeyNotFound.rawValue)

            // The service goes: its key and its state with it.
            #expect(service.withCString { hkdfguardDeliveryRemoveService($0) } == 0)
            #expect(service.withCString { hkdfguardDeliveryKeyShow($0, 0, &second, capacity) } == HKDFGuardStatus.deliveryKeyNotFound.rawValue)
            #expect(!FileManager.default.fileExists(atPath: fixture.statePath))
        }

        // Where the policy requires an envelope, plaintext is refused, with the reason.
        fixture.run(now: Self.now, policy: fixture.policy(pinned: [], requireSigned: .everyService)) {
            #expect(service.withCString { hkdfguardDeliveryPlaintextAllowed($0) } == HKDFGuardStatus.signedDeliveryRequired.rawValue)
            #expect(detail().contains("DeliveryRequireSigned"), "\(detail())")
        }
    }

    // MARK: Formats

    @Test func anEnvelopeIsNotBuiltFromAPartOfTheWrongSize() {
        func build(service: String = "svc", envelopeID: Int = 16, nonce: Int = 12) -> [UInt8]? {
            encodeDeliveryEnvelope(
                service: service, deliveryKeyID: [UInt8](repeating: 1, count: 32),
                signerPublicKey: [UInt8](repeating: 2, count: deliverySignerPublicKeyLength),
                envelopeID: [UInt8](repeating: 3, count: envelopeID), createdAt: 1, expiresAt: 2,
                kemCiphertext: [UInt8](repeating: 4, count: mlkem1024CiphertextLength),
                nonce: [UInt8](repeating: 5, count: nonce), encryptedDek: [UInt8](repeating: 6, count: 48),
                signature: [UInt8](repeating: 7, count: deliverySignatureLength))
        }
        #expect(build()?.count == deliveryEnvelopeFixedLength + 3)
        #expect(build(service: "") == nil)
        #expect(build(service: String(repeating: "a", count: 129)) == nil)
        #expect(build(envelopeID: 15) == nil)
        #expect(build(nonce: 13) == nil)
    }
}
