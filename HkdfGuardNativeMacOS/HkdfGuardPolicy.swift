//
//  HkdfGuardPolicy.swift
//  HkdfGuardNativeMacOS
//
//  The production policy: where it is read from, how it is validated, the
//  production-mode marker, and which scope a service's KEK has.
//

import Foundation
import os

// MARK: - Machine scope (production mode)
//
// With no policy -- development mode -- every KEK is user-scoped, as above.
// A production policy can name services whose KEK is machine-scoped
// instead: created by root in the system context (a LaunchDaemon, never a
// login session), kept as a root-owned file its service's runner group may
// read, and usable only by LaunchDaemons. The Secure Enclave binds a key to
// the context it was created in: one created from Terminal -- `sudo`
// included -- is unusable by daemons, and one created by a daemon is
// unusable from any login session. So a machine KEK serves services that
// run as LaunchDaemons, survives logouts, password resets and reboots
// (AfterFirstUnlock), and can't be used from Terminal or over SSH.

let machineLog = Logger(subsystem: "com.hkdfguard", category: "machine")

/// The device-level managed preferences macOS writes for an MDM
/// configuration profile with the `com.hkdfguard` preference domain.
let managedPolicyFilePath = "/Library/Managed Preferences/com.hkdfguard.plist"
/// The policy on a Mac without MDM. Ignored when a managed one exists.
let localPolicyFilePath = "/Library/Application Support/HkdfGuard/policy.plist"
/// Written by the library the first time a root process sees a valid
/// policy, and never removed by it: the record that this Mac has been in
/// production mode. See `applyProductionMarker`. Beside the local policy
/// and the machine KEKs, not in `/Library/Managed Preferences`: macOS owns
/// that folder and empties it of a domain when its profile is removed --
/// the very event the marker has to outlive.
let productionMarkerFilePath = "/Library/Application Support/HkdfGuard/production-mode"
/// One file per machine-scoped service: `<service>.kek`.
let machineKeyFolderPath = "/Library/Application Support/HkdfGuard/keks"
private let machinePolicyMaxSize = 64 * 1024

/// A machine-scoped service's settings.
struct MachineServiceSettings: Equatable {
    /// The group whose members -- the service accounts its LaunchDaemons
    /// run as -- may read its KEK file. nil: root only.
    var runnerGroup: String?
}

struct MachinePolicy: Equatable {
    var source: String
    /// Who may provision and retire machine KEKs (the CLI checks it).
    var securityAdminGroup: String?
    /// Who may wrap DEKs under them (the CLI checks it).
    var deploymentAdminGroup: String?
    /// Normalized (lowercase) service name -> its settings.
    var machineServices: [String: MachineServiceSettings]
    var suites = SuitePolicy()
    var sessions = SessionPolicy()
    var delivery = DeliveryPolicy()
    /// `KeyFileRoots`: the folders a key file may be in, at any depth --
    /// the only ones the library reads one from (`FILE_OUTSIDE_ROOTS`) and
    /// the command-line tool writes one to, as Linux's `key_files.roots`.
    /// nil: not set, and `defaultKeyFileRoots` apply. Listing roots replaces
    /// the defaults; to keep them, list them too.
    var keyFileRoots: [String]? = nil
}

/// The most folders `KeyFileRoots` may name, as on Linux.
let keyFileRootsMaxCount = 64

/// Where key files may be when the policy doesn't say (`KeyFileRoots`
/// unset), or there is no policy: beside the policy and the machine KEKs,
/// in a folder of its own. The installer package creates it, root:wheel
/// 0755; make a folder per service inside it.
let defaultKeyFileRoots = ["/Library/Application Support/HkdfGuard/keys"]

/// In development mode (no policy) a key file may also be in this folder of
/// the effective user's home, at any depth: `~/.hkdfguard`.
let developmentKeyFileFolderName = ".hkdfguard"

/// The effective user's home folder from the user database -- not `$HOME`,
/// which whoever started the process chose. nil if there is none.
func effectiveUserHomeFolder() -> String? {
    var entry = passwd()
    var result: UnsafeMutablePointer<passwd>?
    var buffer = [CChar](repeating: 0, count: 16_384)
    guard getpwuid_r(geteuid(), &entry, &buffer, buffer.count, &result) == 0,
          result != nil, let dir = entry.pw_dir else {
        return nil
    }
    let home = String(cString: dir)
    guard home.hasPrefix("/"), home != "/" else {
        return nil
    }
    return home
}

/// The folders a key file may be in, at any depth, under `load`: the
/// policy's `KeyFileRoots`, else `defaultKeyFileRoots`, and in development
/// mode `~/.hkdfguard` as well. nil: the policy is invalid, so nothing is
/// allowed (POLICY_INVALID).
func keyFileRoots(under load: PolicyLoad) -> [String]? {
    var roots: [String]
    switch load {
    case .invalid:
        return nil
    case .none:
        roots = defaultKeyFileRoots
        if let home = effectiveUserHomeFolder() {
            roots.append((home.hasSuffix("/") ? String(home.dropLast()) : home) + "/" + developmentKeyFileFolderName)
        }
    case .loaded(let policy):
        roots = policy.keyFileRoots ?? defaultKeyFileRoots
    }
    return roots
}

/// The folders a key file may be in now (see `keyFileRoots(under:)`), as
/// every key-file read asks -- a session's refreshes included, on threads
/// of their own -- or nil when the policy is invalid.
func currentKeyFileRoots() -> [String]? {
    #if DEBUG || HKDFGUARD_FUZZING
    if let only = KeyFileRootsTestSeam.only {
        return only
    }
    let load = SessionTestSeams.policy ?? currentMachinePolicy()
    return keyFileRoots(under: load).map { $0 + KeyFileRootsTestSeam.extra }
    #else
    return keyFileRoots(under: currentMachinePolicy())
    #endif
}

/// Validates `KeyFileRoots`: a non-empty array of at most 64 absolute
/// folder paths, each without "." or ".." components, not "/" itself, at
/// most PATH_MAX bytes, none twice. Trailing slashes are dropped. Whether a
/// folder exists is the tool's question when it writes, not the policy's.
func parseKeyFileRoots(_ raw: Any?) throws -> [String]? {
    guard let raw else {
        return nil
    }
    guard let paths = raw as? [Any], !paths.isEmpty, paths.count <= keyFileRootsMaxCount else {
        throw PolicyError(reason: "KeyFileRoots must be an array of 1 to \(keyFileRootsMaxCount) folder paths")
    }
    var roots: [String] = []
    for entry in paths {
        guard let path = entry as? String else {
            throw PolicyError(reason: "KeyFileRoots must hold strings (folder paths)")
        }
        let parts = path.utf8.split(separator: UInt8(ascii: "/")).map { String(decoding: $0, as: UTF8.self) }
        guard path.hasPrefix("/"), path.utf8.count < Int(PATH_MAX), !path.utf8.contains(0) else {
            throw PolicyError(reason: "KeyFileRoots: \"\(path)\" is not an absolute folder path")
        }
        guard !parts.isEmpty else {
            throw PolicyError(reason: "KeyFileRoots: \"/\" would allow a key file anywhere; name the folders key files belong in")
        }
        guard !parts.contains("."), !parts.contains("..") else {
            throw PolicyError(reason: "KeyFileRoots: \"\(path)\" contains \".\" or \"..\"; give the folder's path without them")
        }
        let normalized = "/" + parts.joined(separator: "/")
        guard !roots.contains(normalized) else {
            throw PolicyError(reason: "KeyFileRoots names \"\(normalized)\" twice")
        }
        roots.append(normalized)
    }
    return roots
}

/// The `Delivery*` settings (docs/specs/dek-delivery-v1.md §6,
/// docs/specs/secret-delivery-v1.md §6): who may sign a DEK envelope or a
/// sealed secret for a service, how old one may be, and for which services the
/// command-line tool refuses a plaintext DEK or a plaintext secret. The same
/// settings, defaults and ranges as Linux's `[delivery]` table. Only
/// user-scoped services appear here: a machine-scoped one named in either
/// setting makes the policy invalid.
struct DeliveryPolicy: Equatable {
    /// T, `DeliveryMaxEnvelopeLifetimeSeconds`: the age, since its
    /// `created_at`, from which an envelope or sealed secret is refused
    /// whatever its own expiry, 60-86400.
    var maxEnvelopeLifetimeSeconds: UInt32 = 3_600
    /// S, `DeliveryClockSkewSeconds`: how far in the future `created_at`
    /// may be, 0-3600.
    var clockSkewSeconds: UInt32 = 300
    /// `DeliveryRequireSigned`.
    var requireSigned: RequireSigned = .nobody
    /// `DeliveryRequireSignedSecrets`: as `requireSigned`, for `protect`.
    var requireSignedSecrets: RequireSigned = .nobody
    /// `DeliveryPinnedSigners`: normalized service name -> the SHA-256
    /// fingerprints (32 bytes each) of the ML-DSA-87 keys that may sign its
    /// envelopes.
    var pinnedSigners: [String: [Data]] = [:]

    enum RequireSigned: Equatable {
        case nobody
        case everyService
        case services(Set<String>)

        func covers(_ service: String) -> Bool {
            switch self {
            case .nobody: return false
            case .everyService: return true
            case .services(let names): return names.contains(service)
            }
        }
    }

    static let lifetimeRange: ClosedRange<UInt32> = 60...86_400
    static let skewRange: ClosedRange<UInt32> = 0...3_600
    static let maxSignersPerService = 16

    /// Whether the command-line tool must refuse a plaintext DEK, or a
    /// plaintext secret, for `service` (normalized).
    func requiresSigned(_ service: String, _ kind: DeliveryKind = .dek) -> Bool {
        (kind == .dek ? requireSigned : requireSignedSecrets).covers(service)
    }
}

/// The delivery policy in effect; nil when the policy is invalid. With no
/// policy at all nothing is pinned, so plaintext delivery works and every
/// envelope is refused.
func currentDeliveryPolicy() -> DeliveryPolicy? {
    switch currentMachinePolicy() {
    case .none:
        return DeliveryPolicy()
    case .invalid:
        return nil
    case .loaded(let policy):
        return policy.delivery
    }
}

/// Whether this Mac can open DEK envelopes and sealed secrets: macOS 26 or
/// later, where CryptoKit has ML-KEM-1024, ML-DSA-87 and Secure Enclave ML-KEM
/// keys. `MachineScopeTestOverrides.withoutMLKEM` makes a newer Mac answer as
/// an older one does.
func deliverySupportedHere() -> Bool {
    guard !actsWithoutMLKEM(), #available(macOS 26.0, *) else {
        return false
    }
    return true
}

/// How `hkdfguard_encrypt` and `hkdfguard_decrypt` keep a key file's DEK
/// (spec §9): the same settings, defaults and ranges as Linux's
/// `[session]` table and the Windows registry values. Read when a session
/// opens and by every refresh attempt, so a change applies to an open
/// session at its next refresh. Linux and Windows have one more, isolated
/// memory (`use_secretmem`, `SessionUseVbsEnclave`); macOS has no way to
/// provide it, so there is no such key here, and setting one is an unknown
/// setting like any other.
struct SessionPolicy: Equatable {
    /// R, `SessionRefreshSeconds`: seconds between refreshes, 1-300.
    var refreshSeconds: UInt32 = 60
    /// F, `SessionMaxRefreshFailures`: consecutive refresh failures before
    /// the keys are wiped, 0-100; 0 is fail-open and needs `allowFailOpen`.
    var maxRefreshFailures: UInt32 = 3
    /// `SessionAllowFailOpen`.
    var allowFailOpen = false
    /// I, `SessionIdleSeconds`: seconds unused before a session is wiped,
    /// 1-86400.
    var idleSeconds: UInt32 = 900
    /// `SessionMaxSessions`: most key files with a session per process,
    /// 1-64 (the protected slab is sized for 64).
    var maxSessions: UInt32 = 8
    /// `SessionRequireLockedMemory`: refuse to open a session whose keys
    /// can't be locked into RAM.
    var requireLockedMemory = true
    /// `SessionMaxWrappedSessions`: most wrapped-key sessions per process
    /// (spec §16.7), counted apart from `maxSessions`, 1-256.
    var maxWrappedSessions: UInt32 = 16
    /// The `Payload*` age limits (spec §17.3). Not session settings, but
    /// read wherever they are -- every session open and refresh -- and by
    /// unwrap and re-wrap.
    var ages = DekAgeLimits()

    static let refreshRange: ClosedRange<UInt32> = 1...300
    static let failuresRange: ClosedRange<UInt32> = 0...100
    static let idleRange: ClosedRange<UInt32> = 1...86_400
    static let sessionsRange: ClosedRange<UInt32> = 1...64
    static let wrappedSessionsRange: ClosedRange<UInt32> = 1...256
}

/// How old a DEK may be (docs/specs/aead-sessions-v1.md §17.3, ADR-0005
/// decision 11): Linux's `[payloads]` table. Both absent by default (no
/// limit). They apply to DEK payloads only -- key files, wrapped-key
/// sessions, unwrap and re-wrap.
struct DekAgeLimits: Equatable, Sendable {
    /// `PayloadEncryptMaxAgeSeconds`: a DEK older than this can't encrypt
    /// (KEY_ROTATION_REQUIRED); it still decrypts.
    var encryptMaxAge: UInt64?
    /// `PayloadMaxAgeSeconds`: a DEK older than this can't be used at all
    /// (PAYLOAD_EXPIRED).
    var maxAge: UInt64?

    /// 60 seconds to ten years.
    static let range: ClosedRange<UInt32> = 60...315_360_000

    /// Whether either limit is set. With neither, `dek_created_at` is
    /// recorded and reported, never checked.
    var any: Bool { encryptMaxAge != nil || maxAge != nil }
}

/// The session policy in effect; nil when the policy is invalid, in which
/// case no session opens and every refresh fails (POLICY_INVALID).
func currentSessionPolicy() -> SessionPolicy? {
    #if DEBUG || HKDFGUARD_FUZZING
    // Process-wide, unlike MachineScopeTestOverrides: refresh attempts run on
    // threads of their own, which see no task-local value.
    let load = SessionTestSeams.policy ?? currentMachinePolicy()
    #else
    let load = currentMachinePolicy()
    #endif
    switch load {
    case .none:
        return SessionPolicy()
    case .invalid:
        return nil
    case .loaded(let policy):
        return policy.sessions
    }
}

/// The session settings a call outside any session reads --
/// `hkdfguard_unwrap_dek`'s and `hkdfguard_rewrap_dek`'s age limits, and
/// re-wrapping's memory rule -- from the machine policy (within the call's
/// snapshot), or nil when it is invalid. Unlike `currentSessionPolicy`, not
/// the sessions' own process-wide test seam: tests override it per task,
/// through `MachineScopeTestOverrides.policy`.
func currentPayloadPolicy() -> SessionPolicy? {
    switch currentMachinePolicy() {
    case .none:
        return SessionPolicy()
    case .invalid:
        return nil
    case .loaded(let policy):
        return policy.sessions
    }
}

/// What the policy says about KEK suites, for every service, user-scoped
/// or machine-scoped. With no policy, or no setting: provisioning creates
/// ML-KEM-1024 KEKs, and P-256 KEKs and payloads are still accepted.
struct SuitePolicy: Equatable {
    /// `KekSuite`: what provisioning creates. "P-256" is the opt-in to a
    /// classical KEK; where the enclave can't make the suite asked for,
    /// provisioning fails rather than falling back.
    var provisionSuite: KEKSuite = .mlkem1024StoredCiphertext
    /// `RequirePostQuantum`: P-256 KEKs can't wrap or be provisioned, and
    /// suite 0x01 payloads can't be unwrapped. Their fingerprint and
    /// existence can still be read, so they can be found and retired.
    var requirePostQuantum = false

    func permits(_ suite: KEKSuite) -> Bool {
        !requirePostQuantum || suite != .p256HashedPoint
    }
}

extension KEKSuite {
    /// The suite's name in the policy (`KekSuite`) and in `status`.
    var policyName: String {
        switch self {
        case .p256HashedPoint: return "P-256"
        case .mlkem1024StoredCiphertext: return "ML-KEM-1024"
        }
    }
}

/// The suite policy in effect; nil when the policy is invalid, in which
/// case every call fails closed.
func currentSuitePolicy() -> SuitePolicy? {
    switch currentMachinePolicy() {
    case .none:
        return SuitePolicy()
    case .invalid:
        return nil
    case .loaded(let policy):
        return policy.suites
    }
}

enum PolicyLoad: Equatable {
    case none                  // development mode
    case loaded(MachinePolicy) // production mode
    case invalid(String)       // every call fails closed with POLICY_INVALID
}

/// Test-only overrides of where the policy and the machine KEKs come
/// from, and of whether this Mac has ML-KEM. `nil` and `false` (the
/// defaults) use the real ones. Task-local, so a test's override applies to its own calls only,
/// never to a suite running alongside it; internal, so only `@testable
/// import` can reach them -- and compiled out of Release builds.
#if DEBUG || HKDFGUARD_FUZZING
enum MachineScopeTestOverrides {
    @TaskLocal static var policy: PolicyLoad?
    @TaskLocal static var keyFolder: String?
    /// `true` acts as a macOS before 26 does: the Secure Enclave neither
    /// creates nor loads ML-KEM keys. Lets a macOS 26 Mac test that path.
    @TaskLocal static var withoutMLKEM = false
}
#endif

/// Whether a test is making this Mac act as one before macOS 26. Always
/// false in Release builds.
func actsWithoutMLKEM() -> Bool {
    #if DEBUG || HKDFGUARD_FUZZING
    return MachineScopeTestOverrides.withoutMLKEM
    #else
    return false
    #endif
}

private struct PolicyError: Error {
    let reason: String
}

/// A local or directory group name: ASCII letters, digits, `_`, `-`, `.`.
func validGroupName(_ name: String) -> Bool {
    let bytes = Array(name.utf8)
    guard !bytes.isEmpty, bytes.count <= 255, bytes.first != UInt8(ascii: "-") else {
        return false
    }
    return bytes.allSatisfy(isValidGroupNameByte)
}

/// A `switch` for the same reason as `isValidServiceByte`'s.
private func isValidGroupNameByte(_ byte: UInt8) -> Bool {
    switch byte {
    case 0x30...0x39, 0x41...0x5A, 0x61...0x7A,
         UInt8(ascii: "_"), UInt8(ascii: "-"), UInt8(ascii: "."):
        return true
    default:
        return false
    }
}

/// Validates and parses a policy's settings. Strict: an unknown setting or
/// a wrong type makes the whole policy invalid, never ignored -- a
/// misspelt `MachineServices` would otherwise leave a production service
/// quietly user-scoped.
func parseMachinePolicy(_ values: [String: Any], source: String) -> PolicyLoad {
    func group(_ value: Any?, _ setting: String) throws -> String? {
        guard let value else {
            return nil
        }
        guard let name = value as? String, validGroupName(name) else {
            throw PolicyError(reason: "\(setting) must be a group name")
        }
        return name
    }
    do {
        let known: Set<String> = [
            "MachineServices", "SecurityAdminGroup", "DeploymentAdminGroup", "KekSuite", "RequirePostQuantum",
            "SessionRefreshSeconds", "SessionMaxRefreshFailures", "SessionAllowFailOpen", "SessionIdleSeconds",
            "SessionMaxSessions", "SessionRequireLockedMemory", "SessionMaxWrappedSessions",
            "PayloadEncryptMaxAgeSeconds", "PayloadMaxAgeSeconds",
            "DeliveryMaxEnvelopeLifetimeSeconds", "DeliveryClockSkewSeconds", "DeliveryRequireSigned",
            "DeliveryRequireSignedSecrets", "DeliveryPinnedSigners", "KeyFileRoots",
        ]
        if let unknown = Set(values.keys).subtracting(known).sorted().first {
            throw PolicyError(reason: "unknown setting \"\(unknown)\"")
        }
        var services: [String: MachineServiceSettings] = [:]
        if let raw = values["MachineServices"] {
            guard let table = raw as? [String: Any] else {
                throw PolicyError(reason: "MachineServices must be a dictionary keyed by service name")
            }
            for name in table.keys.sorted() {
                guard validServiceName(service: name) else {
                    throw PolicyError(reason: "MachineServices: \"\(name)\" is not a valid service name")
                }
                let service = String(decoding: name.utf8.map { (0x41...0x5A).contains($0) ? $0 + 0x20 : $0 }, as: UTF8.self)
                guard let settings = table[name] as? [String: Any] else {
                    throw PolicyError(reason: "MachineServices.\(name) must be a dictionary")
                }
                if let unknown = Set(settings.keys).subtracting(["RunnerGroup"]).sorted().first {
                    throw PolicyError(reason: "MachineServices.\(name): unknown setting \"\(unknown)\"")
                }
                guard services[service] == nil else {
                    throw PolicyError(reason: "MachineServices names \"\(service)\" twice (service names are case-insensitive)")
                }
                services[service] = MachineServiceSettings(
                    runnerGroup: try group(settings["RunnerGroup"], "MachineServices.\(name).RunnerGroup"))
            }
        }
        var suites = SuitePolicy()
        if let raw = values["KekSuite"] {
            guard let name = raw as? String,
                  let suite = [KEKSuite.mlkem1024StoredCiphertext, .p256HashedPoint].first(where: { $0.policyName == name }) else {
                throw PolicyError(reason: "KekSuite must be \"ML-KEM-1024\" or \"P-256\"")
            }
            suites.provisionSuite = suite
        }
        if let raw = values["RequirePostQuantum"] {
            // A real boolean only: NSNumber would also pass 0 and 1 as Bool.
            guard CFGetTypeID(raw as CFTypeRef) == CFBooleanGetTypeID(), let flag = raw as? Bool else {
                throw PolicyError(reason: "RequirePostQuantum must be a boolean")
            }
            suites.requirePostQuantum = flag
        }
        guard suites.permits(suites.provisionSuite) else {
            throw PolicyError(reason: "KekSuite P-256 contradicts RequirePostQuantum")
        }
        return .loaded(MachinePolicy(
            source: source,
            securityAdminGroup: try group(values["SecurityAdminGroup"], "SecurityAdminGroup"),
            deploymentAdminGroup: try group(values["DeploymentAdminGroup"], "DeploymentAdminGroup"),
            machineServices: services,
            suites: suites,
            sessions: try parseSessionPolicy(values),
            delivery: try parseDeliveryPolicy(values, machineServices: Set(services.keys)),
            keyFileRoots: try parseKeyFileRoots(values["KeyFileRoots"])))
    } catch let error as PolicyError {
        return .invalid("\(source): \(error.reason)")
    } catch {
        return .invalid("\(source): \(error)")
    }
}

/// The `Session*` settings of a policy, defaulted where absent. Strict, as
/// the rest of the policy is: a wrong type (a string, a real, a boolean for
/// an integer or an integer for a boolean), a value out of range, or
/// fail-open (`SessionMaxRefreshFailures` 0) without `SessionAllowFailOpen`
/// makes the whole policy invalid -- fail closed, on every platform (spec
/// §9).
private func parseSessionPolicy(_ values: [String: Any]) throws -> SessionPolicy {
    func integer(_ key: String, _ range: ClosedRange<UInt32>) throws -> UInt32? {
        guard let raw = values[key] else {
            return nil
        }
        // A plist <integer> only: NSNumber would also pass a <real> or a
        // <true/> as an integer.
        let object = raw as CFTypeRef
        guard CFGetTypeID(object) == CFNumberGetTypeID(), let number = raw as? NSNumber,
              !CFNumberIsFloatType(number as CFNumber) else {
            throw PolicyError(reason: "\(key) must be an integer")
        }
        let value = number.int64Value
        guard value >= Int64(range.lowerBound), value <= Int64(range.upperBound) else {
            throw PolicyError(reason: "\(key) must be between \(range.lowerBound) and \(range.upperBound)")
        }
        return UInt32(value)
    }
    func boolean(_ key: String) throws -> Bool? {
        guard let raw = values[key] else {
            return nil
        }
        guard CFGetTypeID(raw as CFTypeRef) == CFBooleanGetTypeID(), let flag = raw as? Bool else {
            throw PolicyError(reason: "\(key) must be a boolean")
        }
        return flag
    }
    var sessions = SessionPolicy()
    if let r = try integer("SessionRefreshSeconds", SessionPolicy.refreshRange) { sessions.refreshSeconds = r }
    if let f = try integer("SessionMaxRefreshFailures", SessionPolicy.failuresRange) { sessions.maxRefreshFailures = f }
    if let allow = try boolean("SessionAllowFailOpen") { sessions.allowFailOpen = allow }
    if let i = try integer("SessionIdleSeconds", SessionPolicy.idleRange) { sessions.idleSeconds = i }
    if let m = try integer("SessionMaxSessions", SessionPolicy.sessionsRange) { sessions.maxSessions = m }
    if let lock = try boolean("SessionRequireLockedMemory") { sessions.requireLockedMemory = lock }
    if let w = try integer("SessionMaxWrappedSessions", SessionPolicy.wrappedSessionsRange) { sessions.maxWrappedSessions = w }
    guard sessions.maxRefreshFailures > 0 || sessions.allowFailOpen else {
        throw PolicyError(reason: "SessionMaxRefreshFailures 0 (fail-open: keys are kept however many refreshes fail) needs SessionAllowFailOpen true")
    }
    sessions.ages.encryptMaxAge = try integer("PayloadEncryptMaxAgeSeconds", DekAgeLimits.range).map(UInt64.init)
    sessions.ages.maxAge = try integer("PayloadMaxAgeSeconds", DekAgeLimits.range).map(UInt64.init)
    if let encrypt = sessions.ages.encryptMaxAge, let max = sessions.ages.maxAge, encrypt > max {
        throw PolicyError(reason: "PayloadEncryptMaxAgeSeconds (\(encrypt)) can't be greater than PayloadMaxAgeSeconds (\(max)): a DEK would expire before it had to be rotated")
    }
    return sessions
}

/// A plist `<integer>` in `range`, or nil when `key` is absent. A plist
/// <integer> only: NSNumber would also pass a <real> or a <true/>.
private func policyInteger(_ values: [String: Any], _ key: String, _ range: ClosedRange<UInt32>) throws -> UInt32? {
    guard let raw = values[key] else {
        return nil
    }
    let object = raw as CFTypeRef
    guard CFGetTypeID(object) == CFNumberGetTypeID(), let number = raw as? NSNumber,
          !CFNumberIsFloatType(number as CFNumber) else {
        throw PolicyError(reason: "\(key) must be an integer")
    }
    let value = number.int64Value
    guard value >= Int64(range.lowerBound), value <= Int64(range.upperBound) else {
        throw PolicyError(reason: "\(key) must be between \(range.lowerBound) and \(range.upperBound)")
    }
    return UInt32(value)
}

/// A service name as the policy spells it, normalized as `MachineServices`
/// names are; nil when it is not a valid service name.
private func normalizedPolicyService(_ name: String) -> String? {
    guard validServiceName(service: name) else {
        return nil
    }
    return String(decoding: name.utf8.map { (0x41...0x5A).contains($0) ? $0 + 0x20 : $0 }, as: UTF8.self)
}

/// 64 hex characters, either case, as 32 bytes; nil for anything else.
func parseFingerprintHex(_ text: String) -> Data? {
    let digits = Array(text.utf8)
    guard digits.count == hkdfguardFingerprintLength * 2 else {
        return nil
    }
    func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: return c - 0x30
        case 0x41...0x46: return c - 0x41 + 10
        case 0x61...0x66: return c - 0x61 + 10
        default: return nil
        }
    }
    var bytes = Data(capacity: hkdfguardFingerprintLength)
    for index in stride(from: 0, to: digits.count, by: 2) {
        guard let high = nibble(digits[index]), let low = nibble(digits[index + 1]) else {
            return nil
        }
        bytes.append(high << 4 | low)
    }
    return bytes
}

/// The `Delivery*` settings of a policy, defaulted where absent
/// (docs/specs/dek-delivery-v1.md §6). Strict, as the rest of the policy is:
/// each rule broken makes the whole policy invalid, with a reason naming the
/// setting and the service. `machineServices` are the normalized names of
/// the policy's machine-scoped services, which can't receive an envelope.
private func parseDeliveryPolicy(_ values: [String: Any], machineServices: Set<String>) throws -> DeliveryPolicy {
    var delivery = DeliveryPolicy()
    if let t = try policyInteger(values, "DeliveryMaxEnvelopeLifetimeSeconds", DeliveryPolicy.lifetimeRange) {
        delivery.maxEnvelopeLifetimeSeconds = t
    }
    if let s = try policyInteger(values, "DeliveryClockSkewSeconds", DeliveryPolicy.skewRange) {
        delivery.clockSkewSeconds = s
    }

    if let raw = values["DeliveryPinnedSigners"] {
        guard let table = raw as? [String: Any] else {
            throw PolicyError(reason: "DeliveryPinnedSigners must be a dictionary keyed by service name")
        }
        for name in table.keys.sorted() {
            guard let service = normalizedPolicyService(name) else {
                throw PolicyError(reason: "DeliveryPinnedSigners: \"\(name)\" is not a valid service name")
            }
            guard delivery.pinnedSigners[service] == nil else {
                throw PolicyError(reason: "DeliveryPinnedSigners names \"\(service)\" twice (service names are case-insensitive)")
            }
            guard !machineServices.contains(service) else {
                throw PolicyError(reason: "DeliveryPinnedSigners names \"\(service)\", a machine-scoped service (MachineServices): envelope delivery is for user-scoped services only")
            }
            guard let list = table[name] as? [Any], let texts = list as? [String] else {
                throw PolicyError(reason: "DeliveryPinnedSigners.\(name) must be an array of signer fingerprints")
            }
            guard !texts.isEmpty, texts.count <= DeliveryPolicy.maxSignersPerService else {
                throw PolicyError(reason: "DeliveryPinnedSigners.\(name) must hold 1 to \(DeliveryPolicy.maxSignersPerService) signer fingerprints, not \(texts.count)")
            }
            var signers: [Data] = []
            for text in texts {
                guard let fingerprint = parseFingerprintHex(text) else {
                    throw PolicyError(reason: "DeliveryPinnedSigners.\(name): a signer fingerprint must be 64 hex characters")
                }
                guard !signers.contains(fingerprint) else {
                    throw PolicyError(reason: "DeliveryPinnedSigners.\(name) lists the same signer fingerprint twice")
                }
                signers.append(fingerprint)
            }
            delivery.pinnedSigners[service] = signers
        }
    }

    delivery.requireSigned = try parseRequireSigned(
        values, "DeliveryRequireSigned", receives: "DEK", pinned: delivery.pinnedSigners, machineServices: machineServices)
    delivery.requireSignedSecrets = try parseRequireSigned(
        values, "DeliveryRequireSignedSecrets", receives: "secret", pinned: delivery.pinnedSigners, machineServices: machineServices)
    return delivery
}

/// `DeliveryRequireSigned` or `DeliveryRequireSignedSecrets`: a boolean for
/// every service, or an array of service names. A service it covers must be
/// able to receive what it asks for: with a signer pinned, user-scoped, and
/// on a macOS that opens envelopes. `receives` is what it could not receive.
private func parseRequireSigned(
    _ values: [String: Any], _ setting: String, receives content: String, pinned: [String: [Data]], machineServices: Set<String>
) throws -> DeliveryPolicy.RequireSigned {
    guard let raw = values[setting] else {
        return .nobody
    }
    var required = DeliveryPolicy.RequireSigned.nobody
    if CFGetTypeID(raw as CFTypeRef) == CFBooleanGetTypeID(), let flag = raw as? Bool {
        if flag {
            guard !pinned.isEmpty else {
                throw PolicyError(reason: "\(setting) true needs DeliveryPinnedSigners: with no signer pinned, no service could receive a \(content) at all")
            }
            guard machineServices.isEmpty else {
                throw PolicyError(reason: "\(setting) true would cover the machine-scoped services (MachineServices), which can't receive an envelope: list the user-scoped services by name instead")
            }
            required = .everyService
        }
    } else if let list = raw as? [Any], let names = list as? [String] {
        var services = Set<String>()
        for name in names {
            guard let service = normalizedPolicyService(name) else {
                throw PolicyError(reason: "\(setting): \"\(name)\" is not a valid service name")
            }
            guard services.insert(service).inserted else {
                throw PolicyError(reason: "\(setting) names \"\(service)\" twice (service names are case-insensitive)")
            }
            guard !machineServices.contains(service) else {
                throw PolicyError(reason: "\(setting) names \"\(service)\", a machine-scoped service (MachineServices): envelope delivery is for user-scoped services only")
            }
            guard pinned[service] != nil else {
                throw PolicyError(reason: "\(setting) names \"\(service)\", which has no entry in DeliveryPinnedSigners: it could receive no \(content) at all")
            }
        }
        if !services.isEmpty {
            required = .services(services)
        }
    } else {
        throw PolicyError(reason: "\(setting) must be a boolean or an array of service names")
    }
    guard required == .nobody || deliverySupportedHere() else {
        throw PolicyError(reason: "\(setting) is set, but this macOS cannot open DEK envelopes: that needs macOS 26 or later")
    }
    return required
}

/// Reads all of `fd`, refusing more than `limit` bytes. nil on a read
/// error or an oversized file.
func readAll(fd: Int32, limit: Int) -> Data? {
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 4096)
    defer { secureZero(&buffer) }
    while data.count <= limit {
        let count = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        if count < 0 {
            if errno == EINTR {
                continue
            }
            return nil
        }
        if count == 0 {
            return data
        }
        data.append(contentsOf: buffer[0..<count])
    }
    return nil
}

/// The policy at `path`, read as a file rather than through CFPreferences
/// so that every setting in it is seen and validated. nil when there is
/// no such file. It, and every folder above it, must be root's and
/// writable by root alone.
func loadPolicyFile(atPath path: String) -> PolicyLoad? {
    let url = URL(fileURLWithPath: path)
    let folderFd = open(url.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard folderFd >= 0 else {
        let code = errno
        return code == ENOENT ? nil : .invalid("\(path): its folder can't be opened (\(String(cString: strerror(code))))")
    }
    defer { close(folderFd) }
    let fd = openat(folderFd, url.lastPathComponent, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else {
        let code = errno
        return code == ENOENT ? nil : .invalid("\(path) can't be opened (\(String(cString: strerror(code))))")
    }
    defer { close(fd) }
    guard keyFileFoldersAreTrusted(folderFd: folderFd, rootOnly: true) else {
        return .invalid("\(path): a folder above it is not root's, or others can write it")
    }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
        return .invalid("\(path) is not a regular file")
    }
    guard info.st_uid == 0, info.st_mode & (S_IWGRP | S_IWOTH) == 0,
          !onUntrustedVolume(fd, rootOnly: true),
          !aclGrantsOthersAChange(fd: fd, isFolder: false, rootOnly: true) else {
        return .invalid("\(path) must be owned by root and writable by root alone")
    }
    guard info.st_size <= off_t(machinePolicyMaxSize), let data = readAll(fd: fd, limit: machinePolicyMaxSize) else {
        return .invalid("\(path) is larger than \(machinePolicyMaxSize) bytes, or can't be read")
    }
    guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
          let values = plist as? [String: Any] else {
        return .invalid("\(path) is not a property list dictionary")
    }
    return parseMachinePolicy(values, source: path)
}

/// The policy in effect: the managed one if MDM delivered it, else the
/// local file, else none (development mode). Read on every call, so a
/// changed profile takes effect without restarting anything -- but once
/// per call: inside `withPolicySnapshot` every read gives the same answer.
func currentMachinePolicy() -> PolicyLoad {
    if let snapshot = PolicySnapshot.current {
        return snapshot
    }
    #if DEBUG || HKDFGUARD_FUZZING
    if let forced = MachineScopeTestOverrides.policy {
        return forced
    }
    #endif
    let load = loadPolicyFile(atPath: managedPolicyFilePath) ?? loadPolicyFile(atPath: localPolicyFilePath) ?? .none
    return applyProductionMarker(load, markerPath: productionMarkerFilePath, asRoot: geteuid() == 0)
}

/// Keeps a Mac that has been in production mode from sliding back to
/// development mode because its policy went away -- a removed profile, a
/// deleted `policy.plist`. Without this, "no policy" would mean what it
/// means on a developer's Mac: `RequirePostQuantum` off, and a service that
/// was machine-scoped provisioned again as a user-scoped KEK, by anyone.
///
/// - A valid policy, read by root: the marker is written if it isn't there
///   (root's own tools and daemons arm it; nobody else can).
/// - No policy, and the marker exists: the policy is reported invalid, so
///   every call fails closed (`POLICY_INVALID`) until the policy is back or
///   root deletes the marker to return to development mode on purpose.
///
/// A tripwire for a lost policy, not a defence against root: whoever can
/// delete a root-owned policy file can delete the marker with it. Nor does
/// it notice a policy replaced by a weaker one.
func applyProductionMarker(_ load: PolicyLoad, markerPath: String, asRoot: Bool,
                           requireTrustedFolder: Bool = true) -> PolicyLoad {
    switch load {
    case .invalid:
        return load
    case .loaded:
        if asRoot {
            recordProductionMode(markerPath: markerPath, requireTrustedFolder: requireTrustedFolder)
        } else {
            noteProductionModeUnrecorded(markerPath: markerPath)
        }
        return load
    case .none:
        guard productionMarkerExists(markerPath) else {
            return .none
        }
        return .invalid("this Mac has been in production mode (\(markerPath)) but no policy is installed now: "
            + "restore the com.hkdfguard profile or \(localPolicyFilePath). "
            + "To return to development mode on purpose, delete the marker as root")
    }
}

/// Anything at all at `path` counts, whatever its type or owner; only "no
/// such file" (or no such folder) means the marker is absent, so an error
/// reading it fails closed.
private func productionMarkerExists(_ path: String) -> Bool {
    var info = stat()
    if lstat(path, &info) == 0 {
        return true
    }
    return errno != ENOENT && errno != ENOTDIR
}

private let productionMarkerFailureLogged = OSAllocatedUnfairLock(initialState: false)
private let productionMarkerMissingLogged = OSAllocatedUnfairLock(initialState: false)

/// A policy is in effect, this process isn't root, and no root process has
/// recorded production mode yet: nothing this process can fix (only root
/// can write the marker), so it is logged, once per process. A Mac whose
/// policy holds only suite settings is never read by root in normal use,
/// and would otherwise stay unarmed without anyone being told.
private func noteProductionModeUnrecorded(markerPath: String) {
    guard !productionMarkerExists(markerPath) else {
        return
    }
    let first = productionMarkerMissingLogged.withLock { logged -> Bool in
        defer { logged = true }
        return !logged
    }
    if first {
        machineLog.error("a hkdfguard policy is in effect but production mode is not recorded yet (\(markerPath, privacy: .public) is missing, and only root can write it): if the policy were removed now, this Mac would return to development mode. Run `sudo hkdfguard status --service-name <any service>` once to record it")
    }
}

/// Creates the marker if it is missing. Best effort: a failure is logged
/// (once per process) and changes nothing else -- the policy just read is
/// still in effect.
private func recordProductionMode(markerPath: String, requireTrustedFolder: Bool) {
    guard !productionMarkerExists(markerPath) else {
        return
    }
    func failed(_ what: String, _ code: Int32) {
        let first = productionMarkerFailureLogged.withLock { logged -> Bool in
            defer { logged = true }
            return !logged
        }
        if first {
            machineLog.error("could not record production mode in \(markerPath, privacy: .public): \(what, privacy: .public) (\(String(cString: strerror(code)), privacy: .public)); a removed policy would return this Mac to development mode")
        }
    }
    let url = URL(fileURLWithPath: markerPath)
    let folder = url.deletingLastPathComponent().path
    // The policy may be MDM's alone, on a Mac where nothing has made
    // hkdfguard's own folder yet.
    let created = mkdir(folder, 0o755) == 0
    if !created, errno != EEXIST {
        return failed("its folder can't be created", errno)
    }
    let folderFd = open(folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard folderFd >= 0 else {
        return failed("its folder can't be opened", errno)
    }
    defer { close(folderFd) }
    // mkdir applies this process's umask: a daemon running with 077 would
    // make the folder 0700, and the runner groups' daemons could never
    // reach the machine KEKs inside it. Set on the descriptor just opened,
    // as the KEK folder is (`openMachineKeyFolderCreatingIt`).
    if created {
        guard (geteuid() != 0 || fchown(folderFd, 0, 0) == 0), fchmod(folderFd, 0o755) == 0 else {
            return failed("its folder's owner and mode can't be set", errno)
        }
    }
    guard !requireTrustedFolder || keyFileFoldersAreTrusted(folderFd: folderFd, rootOnly: true) else {
        return failed("its folder, or one above it, is not root's or others can write it", EPERM)
    }
    let fd = openat(folderFd, url.lastPathComponent, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o644)
    guard fd >= 0 else {
        // Another process got there first: the marker exists, which is all
        // that was wanted.
        return errno == EEXIST ? () : failed("it can't be created", errno)
    }
    defer { close(fd) }
    let text = Array("""
        hkdfguard: this Mac has been in production mode (a com.hkdfguard policy was in effect).
        While this file exists, a missing policy makes every hkdfguard call fail with
        POLICY_INVALID (-9) instead of falling back to development mode.
        To return to development mode on purpose, delete this file as root.

        """.utf8)
    _ = text.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    _ = fchmod(fd, 0o644)
    _ = fsync(fd)
    machineLog.notice("production mode recorded in \(markerPath, privacy: .public): from now on a missing policy fails closed instead of returning this Mac to development mode")
}

private enum PolicySnapshot {
    @TaskLocal static var current: PolicyLoad?
}

/// Runs `body` with the policy read once, now: everything `body` asks of
/// it (the service's scope, its runner group, the suites permitted) comes
/// from that one read, so a profile replaced mid-call can't leave a call
/// acting on half of each. Nested uses keep the outermost read.
func withPolicySnapshot<T>(_ body: () -> T) -> T {
    guard PolicySnapshot.current == nil else {
        return body()
    }
    return PolicySnapshot.$current.withValue(currentMachinePolicy(), operation: body)
}

/// Where a service's KEK lives.
enum KEKScope: Equatable {
    case user
    case machine(MachineServiceSettings)
    /// The policy can't be used: every call fails closed, whatever the
    /// service, until it is fixed -- as on Linux.
    case policyInvalid
}

func kekScope(service: String) -> KEKScope {
    switch currentMachinePolicy() {
    case .none:
        return .user
    case .invalid(let reason):
        machineLog.error("hkdfguard policy invalid, every call fails closed until it is fixed: \(reason, privacy: .public)")
        return .policyInvalid
    case .loaded(let policy):
        return policy.machineServices[service].map { .machine($0) } ?? .user
    }
}
