//
//  HkdfGuardDeliveryStore.swift
//  HkdfGuardNativeMacOS
//
//  Signed, ML-KEM-encrypted DEK delivery (docs/specs/dek-delivery-v1.md §5,
//  §7.2): where a user-scoped service's delivery key and replay state are
//  kept, the lock that serializes their use, the Secure Enclave key behind a
//  delivery key, and the protected page a delivered DEK is held in.
//

import Foundation
import CryptoKit
import Security

// MARK: - Delivery key items

/// A service has at most two delivery keys: the current one, and after a
/// rotation the one it replaced, until that is retired.
enum DeliveryKeySlot: CaseIterable {
    case current
    case previous

    /// The keychain account of the slot's item. It lives beside the KEK's
    /// (`kek-v1`): same keychain, same service.
    var account: String {
        switch self {
        case .current: return "delivery-key-v1"
        case .previous: return "delivery-key-prev-v1"
        }
    }
}

enum DeliveryKeyLookup {
    case found([UInt8])
    case notFound
    /// The keychain would not hand the item over: KEK_ACCESS_DENIED.
    case accessDenied
    /// MAC_KEYCHAIN_READ_FAILED, more than one keychain holding it included.
    case failed
}

enum DeliveryKeyWrite: Equatable {
    case done
    /// An add found an item already there.
    case duplicate
    case accessDenied
    case failed
}

/// Where delivery keys are stored: the keychain, or for the tests and the
/// fuzz build a table in memory.
protocol DeliveryKeyStore {
    func load(service: String, slot: DeliveryKeySlot) -> DeliveryKeyLookup
    /// Stores a slot's item, never replacing one.
    func add(service: String, slot: DeliveryKeySlot, bytes: [UInt8]) -> DeliveryKeyWrite
    /// Replaces the value of a slot's item, which must exist.
    func replace(service: String, slot: DeliveryKeySlot, bytes: [UInt8]) -> DeliveryKeyWrite
    /// Removes a slot's item. `done` when it is gone, whether or not it was there.
    func remove(service: String, slot: DeliveryKeySlot) -> DeliveryKeyWrite
}

/// Delivery keys as keychain items in the keychain the KEK is in.
struct KeychainDeliveryKeyStore: DeliveryKeyStore {
    let mode: KeychainMode

    private func attributes(_ service: String, _ slot: DeliveryKeySlot) -> [String: Any] {
        keychainItemAttributes(service: service, mode: mode, account: slot.account)
    }

    private func write(_ status: OSStatus) -> DeliveryKeyWrite {
        switch status {
        case errSecSuccess: return .done
        case errSecDuplicateItem: return .duplicate
        case errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled, errSecMissingEntitlement: return .accessDenied
        default: return .failed
        }
    }

    func load(service: String, slot: DeliveryKeySlot) -> DeliveryKeyLookup {
        load(service: service, slot: slot, copyMatching: SecItemCopyMatching)
    }

    /// `copyMatching` is `SecItemCopyMatching` everywhere but in a test of
    /// what its failures are turned into.
    func load(
        service: String, slot: DeliveryKeySlot,
        copyMatching: (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus
    ) -> DeliveryKeyLookup {
        // As for a KEK: in legacy mode the search list spans more than one
        // keychain, and more than one item is refused instead of chosen
        // from; a search that could not be answered refuses too (L4).
        if case .legacy = mode {
            switch searchForDuplicateKeychainItems(attributes(service, slot), copyMatching: copyMatching) {
            case .atMostOne:
                break
            case .several(let count):
                machineLog.error("\(service, privacy: .public): \(count) keychains in the search list hold a delivery key item (\(slot.account, privacy: .public)) for this service; refusing to choose one")
                return .failed
            case .accessDenied:
                machineLog.error("\(service, privacy: .public): a keychain in the search list could not be searched for a second delivery key item (\(slot.account, privacy: .public)); refusing rather than taking the first match")
                return .accessDenied
            case .failed(let status):
                machineLog.error("\(service, privacy: .public): searching the keychains for a second delivery key item (\(slot.account, privacy: .public)) failed (OSStatus \(status, privacy: .public)); refusing rather than taking the first match")
                return .failed
            }
        }
        var query = attributes(service, slot)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        switch copyMatching(query as CFDictionary, &item) {
        case errSecSuccess:
            guard var data = takeKeychainSecret(item) else { return .failed }
            defer { secureZero(&data) }
            return .found([UInt8](data))
        case errSecItemNotFound:
            return .notFound
        case errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled, errSecMissingEntitlement:
            return .accessDenied
        default:
            return .failed
        }
    }

    func add(service: String, slot: DeliveryKeySlot, bytes: [UInt8]) -> DeliveryKeyWrite {
        var item = attributes(service, slot)
        item[kSecValueData as String] = Data(bytes)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return write(SecItemAdd(item as CFDictionary, nil))
    }

    func replace(service: String, slot: DeliveryKeySlot, bytes: [UInt8]) -> DeliveryKeyWrite {
        let change: [String: Any] = [kSecValueData as String: Data(bytes)]
        return write(SecItemUpdate(attributes(service, slot) as CFDictionary, change as CFDictionary))
    }

    func remove(service: String, slot: DeliveryKeySlot) -> DeliveryKeyWrite {
        let status = SecItemDelete(attributes(service, slot) as CFDictionary)
        return status == errSecItemNotFound ? .done : write(status)
    }
}

#if DEBUG || HKDFGUARD_FUZZING || HKDFGUARD_BENCH
/// Delivery keys in memory: the tests' store, and the only one the fuzz and
/// benchmark builds have (they never touch a keychain).
final class MemoryDeliveryKeyStore: DeliveryKeyStore, @unchecked Sendable {
    // @unchecked: `items` is guarded by `lock`.
    private let lock = PThreadMutex()
    private var items: [String: [UInt8]] = [:]
    private var lookupFault: (@Sendable (DeliveryKeySlot) -> DeliveryKeyLookup?)?
    private var writeFault: (@Sendable (Write, DeliveryKeySlot) -> DeliveryKeyWrite?)?

    enum Write: Sendable {
        case add, replace, remove
    }

    /// What a test makes the keychain's failures look like: each closure is
    /// asked before the operation, and what it answers (when not nil) is
    /// returned in place of doing it. No arguments: no more faults.
    func setFaults(
        lookup: (@Sendable (DeliveryKeySlot) -> DeliveryKeyLookup?)? = nil,
        write: (@Sendable (Write, DeliveryKeySlot) -> DeliveryKeyWrite?)? = nil
    ) {
        lock.withLock {
            lookupFault = lookup
            writeFault = write
        }
    }

    private func key(_ service: String, _ slot: DeliveryKeySlot) -> String { "\(slot.account)/\(service)" }

    func load(service: String, slot: DeliveryKeySlot) -> DeliveryKeyLookup {
        lock.withLock { lookupFault?(slot) ?? items[key(service, slot)].map { .found($0) } ?? .notFound }
    }

    func add(service: String, slot: DeliveryKeySlot, bytes: [UInt8]) -> DeliveryKeyWrite {
        lock.withLock {
            if let fault = writeFault?(.add, slot) { return fault }
            guard items[key(service, slot)] == nil else { return .duplicate }
            items[key(service, slot)] = bytes
            return .done
        }
    }

    func replace(service: String, slot: DeliveryKeySlot, bytes: [UInt8]) -> DeliveryKeyWrite {
        lock.withLock {
            if let fault = writeFault?(.replace, slot) { return fault }
            guard items[key(service, slot)] != nil else { return .failed }
            items[key(service, slot)] = bytes
            return .done
        }
    }

    func remove(service: String, slot: DeliveryKeySlot) -> DeliveryKeyWrite {
        lock.withLock {
            if let fault = writeFault?(.remove, slot) { return fault }
            items[key(service, slot)] = nil
            return .done
        }
    }
}
#endif

#if HKDFGUARD_FUZZING || HKDFGUARD_BENCH
private let buildWideDeliveryKeyStore = MemoryDeliveryKeyStore()
#endif

/// The store in effect.
func currentDeliveryKeyStore() -> any DeliveryKeyStore {
    #if HKDFGUARD_FUZZING
    return DeliveryTestSeams.store ?? buildWideDeliveryKeyStore
    #elseif HKDFGUARD_BENCH
    return buildWideDeliveryKeyStore
    #elseif DEBUG
    return DeliveryTestSeams.store ?? KeychainDeliveryKeyStore(mode: hkdfguardKeychainMode)
    #else
    return KeychainDeliveryKeyStore(mode: hkdfguardKeychainMode)
    #endif
}

// MARK: - The key behind a delivery key

/// A delivery key's private half, loaded: something that decapsulates, and
/// the encapsulation key it answers to.
struct LoadedDeliveryKey {
    let key: any KEMPrivateKey
    let encapsulationKey: [UInt8]
}

enum DeliveryKeyLoad {
    case key(LoadedDeliveryKey)
    /// The blob is not a key this Mac's Secure Enclave will load, though the
    /// enclave works: FILE_MALFORMED.
    case corrupt
    /// The enclave would not load even a key made just now, so this blob's
    /// failure says nothing about the blob: KEK_ACCESS_DENIED.
    case enclaveRefused
}

/// Makes and loads delivery keys' private halves: the Secure Enclave, or for
/// the tests and the fuzz build software keys whose "blob" is their seed.
protocol DeliveryKeyProvider: Sendable {
    /// A new key, checked to decapsulate what is encapsulated to it; nil if
    /// it can't be made.
    func generate() -> (blob: [UInt8], encapsulationKey: [UInt8])?
    func load(blob: [UInt8]) -> DeliveryKeyLoad
}

@available(macOS 26.0, *)
struct SecureEnclaveDeliveryKeyProvider: DeliveryKeyProvider {
    func generate() -> (blob: [UInt8], encapsulationKey: [UInt8])? {
        generate(accessControl: makeAccessControl())
    }

    /// `accessControl` is nil when the access control could not be made.
    func generate(accessControl: SecAccessControl?) -> (blob: [UInt8], encapsulationKey: [UInt8])? {
        // As `newMLKEM1024KEK` does: a key that does not give back a secret
        // just encapsulated to it is never stored.
        guard SecureEnclave.isAvailable,
              let accessControl,
              let key = try? SecureEnclave.MLKEM1024.PrivateKey(accessControl: accessControl),
              let encapsulation = try? key.publicKey.encapsulate(),
              encapsulation.encapsulated.count == mlkem1024CiphertextLength,
              (try? key.decapsulate(encapsulation.encapsulated)) == encapsulation.sharedSecret,
              case let encapsulationKey = [UInt8](key.publicKey.rawRepresentation),
              encapsulationKey.count == mlkem1024PublicKeyLength else {
            return nil
        }
        var blob = key.dataRepresentation
        defer { secureZero(&blob) }
        return ([UInt8](blob), encapsulationKey)
    }

    func load(blob: [UInt8]) -> DeliveryKeyLoad {
        var data = Data(blob)
        defer { secureZero(&data) }
        if let key = try? SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: data) {
            return .key(LoadedDeliveryKey(key: key, encapsulationKey: [UInt8](key.publicKey.rawRepresentation)))
        }
        return secureEnclaveIsUsableNow() ? .corrupt : .enclaveRefused
    }
}

#if DEBUG || HKDFGUARD_FUZZING || HKDFGUARD_BENCH
/// Software delivery keys: the "blob" is the key's 64-byte FIPS 203 seed.
/// Never in a build that ships.
@available(macOS 26.0, *)
struct SoftwareDeliveryKeyProvider: DeliveryKeyProvider {
    func generate() -> (blob: [UInt8], encapsulationKey: [UInt8])? {
        guard let key = try? MLKEM1024.PrivateKey() else { return nil }
        return ([UInt8](key.seedRepresentation), [UInt8](key.publicKey.rawRepresentation))
    }

    /// A FIPS 203 seed is d || z, 64 bytes; any 64 bytes are one.
    static let seedLength = 64

    func load(blob: [UInt8]) -> DeliveryKeyLoad {
        // The length first: macOS 26's CryptoKit traps on a seed of another
        // length (a `try!` inside it) where macOS 27's throws.
        guard blob.count == Self.seedLength,
              let key = try? MLKEM1024.PrivateKey(seedRepresentation: Data(blob), publicKey: nil) else {
            return .corrupt
        }
        return .key(LoadedDeliveryKey(key: key, encapsulationKey: [UInt8](key.publicKey.rawRepresentation)))
    }
}
#endif

/// The provider in effect.
@available(macOS 26.0, *)
func currentDeliveryKeyProvider() -> any DeliveryKeyProvider {
    #if HKDFGUARD_FUZZING || HKDFGUARD_BENCH
    return SoftwareDeliveryKeyProvider()
    #elseif DEBUG
    if let provider = DeliveryTestSeams.provider {
        return provider
    }
    return DeliveryTestSeams.softwareKeys ? SoftwareDeliveryKeyProvider() : SecureEnclaveDeliveryKeyProvider()
    #else
    return SecureEnclaveDeliveryKeyProvider()
    #endif
}

/// What envelope delivery needs of macOS 26: delivery keys, and ML-DSA-87
/// verification. Handed out by `deliveryAlgorithms`, so that no operation
/// has an availability check of its own.
struct DeliveryAlgorithms {
    let keys: any DeliveryKeyProvider
    /// Step 5 of spec §7.1: pure ML-DSA-87 with an empty context, over `M`.
    let signatureIsValid: (DeliveryEnvelope) -> Bool
}

/// Nil where this Mac cannot open envelopes (`deliverySupportedHere`).
func deliveryAlgorithms() -> DeliveryAlgorithms? {
    guard deliverySupportedHere(), #available(macOS 26.0, *) else {
        return nil
    }
    return DeliveryAlgorithms(keys: currentDeliveryKeyProvider(), signatureIsValid: envelopeSignatureIsValid)
}

@available(macOS 26.0, *)
private func envelopeSignatureIsValid(_ envelope: DeliveryEnvelope) -> Bool {
    let signer = try? MLDSA87.PublicKey(rawRepresentation: Data(envelope.signerPublicKey))
    return signer?.isValidSignature(Data(envelope.signature), for: Data(envelope.signedMessage)) ?? false
}

// MARK: - The state folder, its lock and the replay state

/// How long an operation waits for the delivery lock (spec §5.4).
let deliveryLockTimeoutSeconds: Double = 30

/// A failure of the state folder, its lock or a state file: the status to
/// report and a sentence for the command line.
struct DeliveryStoreFailure: Error {
    let status: HKDFGuardStatus
    let detail: String
}

private func errnoText(_ code: Int32) -> String {
    String(cString: strerror(code))
}

/// `<home>/Library/Application Support/HkdfGuard/delivery` for the effective
/// user, the home folder taken from the directory and never from `$HOME`.
func deliveryStateFolderPath() -> String? {
    #if DEBUG || HKDFGUARD_FUZZING
    if let forced = DeliveryTestSeams.stateFolder {
        return forced
    }
    #endif
    #if DEBUG || HKDFGUARD_FUZZING
    let user = DeliveryTestSeams.user ?? geteuid()
    #else
    let user = geteuid()
    #endif
    return homeFolder(of: user).map { $0 + "/Library/Application Support/HkdfGuard/delivery" }
}

/// The home folder the directory records for `user`: an absolute path, or
/// nil when the directory has no such user or no usable folder for them.
func homeFolder(of user: uid_t) -> String? {
    var entry = passwd()
    var result: UnsafeMutablePointer<passwd>?
    var buffer = [CChar](repeating: 0, count: 16 * 1024)
    guard getpwuid_r(user, &entry, &buffer, buffer.count, &result) == 0, result != nil,
          let home = entry.pw_dir, case let path = String(cString: home),
          path.hasPrefix("/"), path.count > 1 else {
        return nil
    }
    return path
}

/// The delivery folder, opened and checked, with the delivery lock held.
/// Closing it releases the lock; so does the process ending.
final class DeliveryStateFolder: @unchecked Sendable {
    // @unchecked: two descriptors, fixed at init and closed at deinit.
    let path: String
    let fd: Int32
    private let lockFd: Int32

    fileprivate init(path: String, fd: Int32, lockFd: Int32) {
        self.path = path
        self.fd = fd
        self.lockFd = lockFd
    }

    deinit {
        _ = flock(lockFd, LOCK_UN)
        close(lockFd)
        close(fd)
    }

    /// The state file of a service's DEKs, or of its secret `secret`
    /// (docs/specs/secret-delivery-v1.md §5): each has its own, so a delivery
    /// of one never bars another's. '@' is in no service name and no secret
    /// name, so no two of them share a file.
    static func stateName(_ service: String, secret: String?) -> String {
        secret.map { "\(service)@\($0).state" } ?? "\(service).state"
    }

    /// The replay state of the service's DEKs, or of its secret `secret`;
    /// `.empty` when it has none.
    func readState(service: String, secret: String? = nil) -> Result<ReplayState, DeliveryStoreFailure> {
        let name = Self.stateName(service, secret: secret)
        let stateFd = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard stateFd >= 0 else {
            let code = errno
            if code == ENOENT {
                return .success(.empty)
            }
            // ELOOP: a symbolic link where the state should be.
            return .failure(DeliveryStoreFailure(
                status: code == ELOOP ? .fileInsecure : .fileIO,
                detail: "the replay state \(path)/\(name) can't be opened (\(errnoText(code)))"))
        }
        defer { close(stateFd) }
        var info = stat()
        guard fstat(stateFd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1,
              info.st_mode & (S_IRWXG | S_IRWXO) == 0, !aclGrantsAnything(fd: stateFd) else {
            return .failure(DeliveryStoreFailure(
                status: .fileInsecure,
                detail: "the replay state \(path)/\(name) is not a regular file of this user's alone (mode 0600, one link, no ACL)"))
        }
        let limit = replayStateHeaderLength + replayStateEntryLength * replayStateMaxEntries
        guard info.st_size <= off_t(limit), let data = readAll(fd: stateFd, limit: limit),
              let state = decodeReplayState([UInt8](data)) else {
            return .failure(DeliveryStoreFailure(
                status: .fileMalformed,
                detail: "the replay state \(path)/\(name) is not a well-formed replay state"))
        }
        return .success(state)
    }

    /// Replaces the service's replay state: a temporary file in the same
    /// folder, flushed to storage, renamed over it, and the folder flushed.
    func writeState(_ state: ReplayState, service: String, secret: String? = nil) -> DeliveryStoreFailure? {
        guard let bytes = encodeReplayState(state) else {
            return DeliveryStoreFailure(status: .unexpectedOutputLength, detail: "the replay state could not be encoded")
        }
        let name = Self.stateName(service, secret: secret)
        let temporary = ".\(name).\(getpid()).tmp"
        _ = unlinkat(fd, temporary, 0) // a leftover of this very process ID, from a run that died
        let tempFd = openat(fd, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard tempFd >= 0 else {
            return DeliveryStoreFailure(status: .fileIO, detail: "the replay state can't be written in \(path) (\(errnoText(errno)))")
        }
        var written = false
        defer {
            close(tempFd)
            if !written { _ = unlinkat(fd, temporary, 0) }
        }
        // A folder with an inheritable access control entry passes it to the
        // new file, whatever its mode, and `readState` refuses a state with
        // one: every later delivery would fail until the state was deleted,
        // and replay protection with it. So it is taken off here.
        guard removeACL(fd: tempFd) else {
            return DeliveryStoreFailure(status: .fileIO, detail: "the replay state can't be written in \(path): it inherited an access control list from the folder that could not be removed (chmod -N removes the folder's)")
        }
        // The mode is set on the descriptor, whatever the umask; the file is
        // flushed to storage and renamed over the old state, and the folder
        // is flushed. Until the rename, a failure leaves the old state.
        guard fchmod(tempFd, 0o600) == 0, writeAll(fd: tempFd, bytes),
              fcntl(tempFd, F_FULLFSYNC) == 0 || fsync(tempFd) == 0,
              renameat(fd, temporary, fd, name) == 0,
              fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0 else {
            return DeliveryStoreFailure(status: .fileIO, detail: "the replay state can't be written in \(path) (\(errnoText(errno)))")
        }
        written = true
        return nil
    }

    /// Removes the service's replay state: its DEKs' and each of its
    /// secrets'. nil when all of it is gone, whether or not it was there; the
    /// first failure otherwise, the rest still attempted.
    func removeState(service: String) -> DeliveryStoreFailure? {
        var first: DeliveryStoreFailure?
        var names = [Self.stateName(service, secret: nil)]
        if let secrets = secretStateNames(service: service) {
            names += secrets
        } else {
            first = DeliveryStoreFailure(status: .fileIO, detail: "\(path) can't be listed (\(errnoText(errno))), so the replay state of the service's secrets, if any, was left in it")
        }
        for name in names where unlinkat(fd, name, 0) != 0 && errno != ENOENT {
            first = first ?? DeliveryStoreFailure(status: .fileIO, detail: "the replay state \(path)/\(name) can't be removed (\(errnoText(errno)))")
        }
        return first
    }

    /// The names in the folder that are the replay state of one of exactly
    /// this service's secrets; nil, with `errno` set, when it can't be listed.
    private func secretStateNames(service: String) -> [String]? {
        // A descriptor of its own: closedir closes it, and reading moves it.
        let listFd = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard listFd >= 0 else { return nil }
        guard let directory = fdopendir(listFd) else {
            let code = errno
            close(listFd)
            errno = code
            return nil
        }
        defer {
            let code = errno
            closedir(directory)
            errno = code
        }
        var names: [String] = []
        while true {
            errno = 0
            guard let entry = readdir(directory) else {
                return errno == 0 ? names : nil
            }
            let name = withUnsafeBytes(of: entry.pointee.d_name) { raw in
                String(decoding: raw.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
            }
            let (start, end) = ("\(service)@", ".state")
            if name.hasPrefix(start), name.hasSuffix(end),
               isValidSecretName(name.utf8.dropFirst(start.utf8.count).dropLast(end.utf8.count)) {
                names.append(name)
            }
        }
    }
}

/// Removes the access control list of the file open as `fd`, if it has one:
/// true once it grants nothing, which the re-read decides whatever the write
/// said.
private func removeACL(fd: Int32) -> Bool {
    guard aclGrantsAnything(fd: fd) else { return true }
    if let empty = acl_init(0) {
        defer { acl_free(UnsafeMutableRawPointer(empty)) }
        _ = acl_set_fd(fd, empty)
    }
    return !aclGrantsAnything(fd: fd)
}

/// Writes all of `bytes` to `fd`; false, with `errno` set, when it can't.
func writeAll(fd: Int32, _ bytes: [UInt8]) -> Bool {
    var offset = 0
    while offset < bytes.count {
        let count = bytes[offset...].withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
        if count < 0 && errno == EINTR { continue }
        guard count > 0 else {
            return false
        }
        offset += count
    }
    return true
}

/// Opens `name` in `parent` as a folder, making it (mode 0700) if it is not
/// there. Never follows a link.
private func openFolderCreatingIt(parent: Int32, name: String) -> Int32? {
    let created = mkdirat(parent, name, 0o700) == 0
    guard created || errno == EEXIST else {
        return nil
    }
    let fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else {
        return nil
    }
    if created {
        // Whatever the umask took away. The result is not looked at: the
        // caller checks the owner and the mode of the folder it ends up with.
        _ = fchmod(fd, 0o700)
    }
    return fd
}

/// Opens the effective user's delivery folder, making it if need be, checks
/// that nobody else controls it, and takes the delivery lock, waiting at most
/// `timeout` seconds for it.
func openDeliveryStateFolder(timeout: Double = deliveryLockTimeoutSeconds) -> Result<DeliveryStateFolder, DeliveryStoreFailure> {
    guard let path = deliveryStateFolderPath() else {
        return .failure(DeliveryStoreFailure(status: .fileIO, detail: "this user's home folder could not be found in the directory"))
    }
    let url = URL(fileURLWithPath: path)
    let supportName = url.deletingLastPathComponent().lastPathComponent // HkdfGuard
    let base = url.deletingLastPathComponent().deletingLastPathComponent().path // …/Application Support
    let baseFd = open(base, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard baseFd >= 0 else {
        return .failure(DeliveryStoreFailure(status: .fileIO, detail: "\(base) can't be opened (\(errnoText(errno)))"))
    }
    defer { close(baseFd) }
    guard let supportFd = openFolderCreatingIt(parent: baseFd, name: supportName) else {
        return .failure(DeliveryStoreFailure(status: .fileIO, detail: "\(base)/\(supportName) can't be opened or made (\(errnoText(errno)))"))
    }
    defer { close(supportFd) }
    guard let folderFd = openFolderCreatingIt(parent: supportFd, name: url.lastPathComponent) else {
        return .failure(DeliveryStoreFailure(status: .fileIO, detail: "\(path) can't be opened or made (\(errnoText(errno)))"))
    }
    var handedOver = false
    defer { if !handedOver { close(folderFd) } }

    var info = stat()
    guard fstat(folderFd, &info) == 0, info.st_uid == geteuid(), info.st_mode & (S_IRWXG | S_IRWXO) == 0,
          keyFileFoldersAreTrusted(folderFd: folderFd) else {
        return .failure(DeliveryStoreFailure(
            status: .fileInsecure,
            detail: "\(path), or a folder above it, is not this user's alone (it must be owned by this user with mode 0700, and no folder above it writable by anyone but its owner or root)"))
    }

    let lockPath = "\(path)/.lock"
    let lockFd = openat(folderFd, ".lock", O_RDONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
    guard lockFd >= 0 else {
        return .failure(DeliveryStoreFailure(status: .fileIO, detail: "the delivery lock \(lockPath) can't be opened (\(errnoText(errno)))"))
    }
    var lockInfo = stat()
    guard fstat(lockFd, &lockInfo) == 0, lockInfo.st_mode & S_IFMT == S_IFREG, lockInfo.st_uid == geteuid() else {
        close(lockFd)
        return .failure(DeliveryStoreFailure(status: .fileInsecure, detail: "the delivery lock \(lockPath) is not a regular file of this user's"))
    }
    let clock = ContinuousClock()
    let deadline = clock.now + .milliseconds(Int64(timeout * 1_000))
    while flock(lockFd, LOCK_EX | LOCK_NB) != 0 {
        // Held by someone else (EWOULDBLOCK) or interrupted: wait and try
        // again, until the deadline. Anything else will not get better.
        let code = errno
        guard code == EWOULDBLOCK || code == EINTR, clock.now < deadline else {
            close(lockFd)
            return .failure(DeliveryStoreFailure(
                status: .fileIO,
                detail: "the delivery lock \(lockPath) could not be taken within \(Int(timeout)) seconds (\(errnoText(code))); if another hkdfguard command holds it, try again when it has finished"))
        }
        usleep(20_000)
    }
    handedOver = true
    return .success(DeliveryStateFolder(path: path, fd: folderFd, lockFd: lockFd))
}

// MARK: - The page a delivered DEK is held in (spec §7.2)

/// One anonymous mapping for one delivery's DEK or secret, with the session
/// slab's protections: locked into RAM, absent from a forked child, a guard
/// page on each side, and wiped before it is unlocked and unmapped. Locking is
/// required here whatever `SessionRequireLockedMemory` says: this page lives
/// for one call.
final class DeliveryDekPage {
    private let mapping: UnsafeMutableRawPointer
    private let mappingLength: Int
    let base: UnsafeMutableRawPointer
    let length: Int

    /// Nil when the page can't be mapped, guarded, kept from a child or --
    /// with `requireLocked`, as delivery always has it -- locked:
    /// MEMORY_PROTECTION_FAILED. Without it (a re-wrap whose policy has
    /// SessionRequireLockedMemory false) a page `mlock` refuses is used
    /// unlocked, as a session's would be.
    static func make(requireLocked: Bool = true) -> DeliveryDekPage? {
        let page = Int(getpagesize())
        let total = 3 * page
        #if DEBUG || HKDFGUARD_FUZZING
        let lockable = !DeliveryTestSeams.dekPageCannotBeLocked
        #else
        let lockable = true
        #endif
        let mapped = mmap(nil, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
        guard let raw = mapped, raw != MAP_FAILED,
              mprotect(raw, page, PROT_NONE) == 0,
              mprotect(raw + 2 * page, page, PROT_NONE) == 0,
              minherit(raw, total, Int32(VM_INHERIT_NONE)) == 0,
              (lockable && mlock(raw + page, page) == 0) || !requireLocked else {
            if let mapped, mapped != MAP_FAILED { munmap(mapped, total) }
            return nil
        }
        return DeliveryDekPage(mapping: raw, mappingLength: total, base: raw + page, length: page)
    }

    private init(mapping: UnsafeMutableRawPointer, mappingLength: Int, base: UnsafeMutableRawPointer, length: Int) {
        self.mapping = mapping
        self.mappingLength = mappingLength
        self.base = base
        self.length = length
    }

    /// The DEK's 32 bytes.
    var dek: UnsafeMutableRawBufferPointer {
        UnsafeMutableRawBufferPointer(start: base, count: hkdfguardDekLength)
    }

    /// Room for what a delivery of `kind` carries: the DEK, or a secret's
    /// padded block.
    func content(_ kind: PayloadKind) -> UnsafeMutableRawBufferPointer {
        UnsafeMutableRawBufferPointer(start: base, count: kind.plaintextLength)
    }

    func wipe() {
        _ = memset_s(base, length, 0, length)
    }

    deinit {
        wipe()
        munlock(base, length)
        munmap(mapping, mappingLength)
    }
}
