//
//  HkdfGuardDelivery.swift
//  HkdfGuardNativeMacOS
//
//  Signed, ML-KEM-encrypted DEK delivery (docs/specs/dek-delivery-v1.md):
//  a service's delivery keys, opening an envelope and wrapping its DEK, and
//  the Swift-only entry points the command-line tool reaches them through.
//
//  None of this is part of the C ABI. hkdfguard.h declares no function for
//  it, and the entry points at the end of this file are exported under names
//  a C identifier cannot spell. Only user-scoped services have delivery keys.
//

import Foundation
import CryptoKit
import Security
import os

// MARK: - Outcomes

/// Why a delivery operation failed: the status (a reason code of spec §10,
/// or an existing code that already describes it) and a sentence for the
/// command line.
struct DeliveryFailure: Error, Equatable {
    let status: HKDFGuardStatus
    let detail: String

    init(_ status: HKDFGuardStatus, _ detail: String) {
        self.status = status
        self.detail = detail
    }

    init(_ failure: DeliveryStoreFailure) {
        self.init(failure.status, failure.detail)
    }
}

/// The delivery clock, in Unix seconds (CLOCK_REALTIME).
func deliveryNow() -> UInt64 {
    #if DEBUG || HKDFGUARD_FUZZING
    if let forced = DeliveryTestSeams.now {
        return forced
    }
    #endif
    var now = timespec()
    guard clock_gettime(CLOCK_REALTIME, &now) == 0, now.tv_sec > 0 else {
        return 0 // no usable clock: every envelope then reads as not yet valid
    }
    return UInt64(now.tv_sec)
}

private func hexText<Bytes: Sequence>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
    auditHex(bytes)
}

/// Step 0 for every delivery operation: the policy is valid, the service is
/// user-scoped, and this Mac can open envelopes. The caller holds a policy
/// snapshot.
private func deliveryPreflight(service: String) -> Result<DeliveryPolicy, DeliveryFailure> {
    switch kekScope(service: service) {
    case .policyInvalid:
        return .failure(DeliveryFailure(.policyInvalid, "the hkdfguard policy can't be used"))
    case .machine:
        return .failure(DeliveryFailure(
            .deliveryUnsupported,
            "service \"\(service)\" is machine-scoped (the policy's MachineServices lists it), and envelope delivery is for user-scoped services only; deliver its DEK with --dek-stdin or --dek-file"))
    case .user:
        break
    }
    guard let policy = currentDeliveryPolicy() else {
        return .failure(DeliveryFailure(.policyInvalid, "the hkdfguard policy can't be used"))
    }
    guard deliverySupportedHere() else {
        return .failure(DeliveryFailure(
            .deliveryUnsupported,
            "this macOS cannot open DEK envelopes: ML-KEM and ML-DSA need macOS 26 or later"))
    }
    return .success(policy)
}

/// A slot's stored delivery key; nil when the slot is empty.
private func loadStoredDeliveryKey(
    _ store: any DeliveryKeyStore, service: String, slot: DeliveryKeySlot
) -> Result<StoredDeliveryKey?, DeliveryFailure> {
    switch store.load(service: service, slot: slot) {
    case .notFound:
        return .success(nil)
    case .accessDenied:
        return .failure(DeliveryFailure(
            .keychainAccessDenied,
            "the keychain would not hand over the service's delivery key (locked, no UI session, or an access prompt declined)"))
    case .failed:
        return .failure(DeliveryFailure(.keychainReadFailed, "reading the service's delivery key from the keychain failed"))
    case .found(var bytes):
        defer { secureZero(&bytes) }
        guard let key = decodeStoredDeliveryKey(bytes) else {
            return .failure(DeliveryFailure(
                .fileMalformed,
                "the service's \(slot == .current ? "current" : "previous") delivery key item (keychain account \(slot.account)) is not a well-formed delivery key; it was left untouched"))
        }
        return .success(key)
    }
}

// MARK: - Delivery keys (spec §5.5)

/// What `delivery-key create` and `rotate` answer with.
struct DeliveryKeyResult: Equatable {
    /// The current encapsulation key, 1568 bytes.
    var encapsulationKey: [UInt8]
    /// `create`: whether the key was made by this call.
    var created = false
    /// `rotate`: the ID of the key that is now the previous one.
    var previousKeyID: [UInt8] = []
}

/// Generates a delivery key and encodes it for storage.
@available(macOS 26.0, *)
private func generateStoredDeliveryKey() -> Result<(key: StoredDeliveryKey, bytes: [UInt8]), DeliveryFailure> {
    guard let generated = currentDeliveryKeyProvider().generate() else {
        return .failure(DeliveryFailure(
            .keyGenerationFailed,
            "the Secure Enclave could not make an ML-KEM-1024 delivery key, or the key it made did not decapsulate its own ciphertext"))
    }
    let key = StoredDeliveryKey(createdAt: deliveryNow(), encapsulationKey: generated.encapsulationKey, blob: generated.blob)
    guard let bytes = encodeStoredDeliveryKey(key) else {
        return .failure(DeliveryFailure(.unexpectedOutputLength, "the new delivery key could not be encoded"))
    }
    return .success((key, bytes))
}

/// Reads a slot back after writing it and checks it holds `expected`.
private func verifyStoredDeliveryKey(
    _ store: any DeliveryKeyStore, service: String, slot: DeliveryKeySlot, expected: StoredDeliveryKey
) -> DeliveryFailure? {
    switch loadStoredDeliveryKey(store, service: service, slot: slot) {
    case .failure(let failure):
        return failure
    case .success(let stored):
        guard var stored else {
            return DeliveryFailure(.kekVerificationFailed, "the delivery key was stored but could not be read back")
        }
        defer { stored.zeroBlob() }
        guard stored.encapsulationKey == expected.encapsulationKey, stored.blob == expected.blob else {
            return DeliveryFailure(.kekVerificationFailed, "the delivery key read back is not the one stored")
        }
        return nil
    }
}

/// The service's KEK must exist before it can have a delivery key.
private func requireKEK(service: String) -> Result<KEK, DeliveryFailure> {
    let (status, maybeKEK) = getKEK(service: service)
    guard let kek = maybeKEK else {
        let code = HKDFGuardStatus(rawValue: status) ?? .unexpectedOutputLength
        return .failure(DeliveryFailure(
            code,
            code == .kekNotFound
                ? "no KEK exists for service \"\(service)\"; a service needs its KEK before it can have a delivery key"
                : "the KEK for service \"\(service)\" could not be used"))
    }
    return .success(kek)
}

/// Creates the service's delivery key, or returns the one it has.
func deliveryKeyCreate(service: String) -> Result<DeliveryKeyResult, DeliveryFailure> {
    gatedSetup { withPolicySnapshot { () -> Result<DeliveryKeyResult, DeliveryFailure> in
        if case .failure(let failure) = deliveryPreflight(service: service) {
            return .failure(failure)
        }
        guard #available(macOS 26.0, *) else {
            return .failure(DeliveryFailure(.deliveryUnsupported, "this macOS cannot open DEK envelopes"))
        }
        let kek: KEK
        switch requireKEK(service: service) {
        case .failure(let failure): return .failure(failure)
        case .success(let found): kek = found
        }
        let folder: DeliveryStateFolder
        switch openDeliveryStateFolder() {
        case .failure(let failure): return .failure(DeliveryFailure(failure))
        case .success(let opened): folder = opened
        }
        // Held until this closure returns: the lock serializes every delivery
        // operation of this user.
        defer { withExtendedLifetime(folder) {} }

        let store = currentDeliveryKeyStore()
        func existing() -> Result<DeliveryKeyResult, DeliveryFailure>? {
            switch loadStoredDeliveryKey(store, service: service, slot: .current) {
            case .failure(let failure):
                return .failure(failure)
            case .success(let stored):
                guard var stored else { return nil }
                defer { stored.zeroBlob() }
                return .success(DeliveryKeyResult(encapsulationKey: stored.encapsulationKey))
            }
        }
        if let found = existing() {
            return found
        }

        var generated: (key: StoredDeliveryKey, bytes: [UInt8])
        switch generateStoredDeliveryKey() {
        case .failure(let failure): return .failure(failure)
        case .success(let made): generated = made
        }
        defer {
            generated.key.zeroBlob()
            secureZero(&generated.bytes)
        }
        switch store.add(service: service, slot: .current, bytes: generated.bytes) {
        case .done:
            break
        case .duplicate:
            // Another creator got there between the lookup and the add (one
            // not holding this user's lock): its key is the service's.
            return existing() ?? .failure(DeliveryFailure(.keychainReadFailed, "a delivery key appeared for this service and could not be read"))
        case .accessDenied:
            return .failure(DeliveryFailure(.keychainAccessDenied, "the keychain refused to store the delivery key"))
        case .failed:
            return .failure(DeliveryFailure(.keychainWriteFailed, "storing the delivery key in the keychain failed"))
        }
        if let failure = verifyStoredDeliveryKey(store, service: service, slot: .current, expected: generated.key) {
            return .failure(failure)
        }
        auditDeliveryKeyCreated(service: service, deliveryKeyID: generated.key.keyID, kekFingerprint: kek.fingerprint, mode: hkdfguardKeychainMode)
        return .success(DeliveryKeyResult(encapsulationKey: generated.key.encapsulationKey, created: true))
    } }
}

/// Makes the service's current delivery key its previous one and stores a
/// new current key. Refused while a previous key exists. Each step leaves
/// the service with a key that opens envelopes, and running it again after a
/// crash completes it.
func deliveryKeyRotate(service: String) -> Result<DeliveryKeyResult, DeliveryFailure> {
    gatedSetup { withPolicySnapshot { () -> Result<DeliveryKeyResult, DeliveryFailure> in
        if case .failure(let failure) = deliveryPreflight(service: service) {
            return .failure(failure)
        }
        guard #available(macOS 26.0, *) else {
            return .failure(DeliveryFailure(.deliveryUnsupported, "this macOS cannot open DEK envelopes"))
        }
        if case .failure(let failure) = requireKEK(service: service) {
            return .failure(failure)
        }
        let folder: DeliveryStateFolder
        switch openDeliveryStateFolder() {
        case .failure(let failure): return .failure(DeliveryFailure(failure))
        case .success(let opened): folder = opened
        }
        defer { withExtendedLifetime(folder) {} }

        let store = currentDeliveryKeyStore()
        var current: StoredDeliveryKey
        switch loadStoredDeliveryKey(store, service: service, slot: .current) {
        case .failure(let failure):
            return .failure(failure)
        case .success(let stored):
            guard let stored else {
                return .failure(DeliveryFailure(
                    .deliveryKeyNotFound,
                    "this service has no delivery key to rotate; create one first (delivery-key create)"))
            }
            current = stored
        }
        defer { current.zeroBlob() }
        let currentID = current.keyID

        // Step 1: the current key also becomes the previous one.
        switch loadStoredDeliveryKey(store, service: service, slot: .previous) {
        case .failure(let failure):
            return .failure(failure)
        case .success(let stored):
            if var previous = stored {
                defer { previous.zeroBlob() }
                guard previous.keyID == currentID else {
                    let id = hexText(previous.keyID)
                    return .failure(DeliveryFailure(
                        .invalidInputLength,
                        "this service still has a previous delivery key (\(id)), and a service keeps at most two. Retire it first: delivery-key retire --service-name \(service) --fingerprint \(id)"))
                }
                // An interrupted rotation: its first step is done.
            } else {
                guard var bytes = encodeStoredDeliveryKey(current) else {
                    return .failure(DeliveryFailure(.unexpectedOutputLength, "the current delivery key could not be encoded"))
                }
                defer { secureZero(&bytes) }
                switch store.add(service: service, slot: .previous, bytes: bytes) {
                case .done:
                    break
                case .accessDenied:
                    return .failure(DeliveryFailure(.keychainAccessDenied, "the keychain refused to store the previous delivery key"))
                case .duplicate, .failed:
                    return .failure(DeliveryFailure(.keychainWriteFailed, "storing the previous delivery key in the keychain failed"))
                }
            }
        }

        // Step 2: a new current key replaces the old one, which the previous
        // slot now holds.
        var generated: (key: StoredDeliveryKey, bytes: [UInt8])
        switch generateStoredDeliveryKey() {
        case .failure(let failure): return .failure(failure)
        case .success(let made): generated = made
        }
        defer {
            generated.key.zeroBlob()
            secureZero(&generated.bytes)
        }
        switch store.replace(service: service, slot: .current, bytes: generated.bytes) {
        case .done:
            break
        case .accessDenied:
            return .failure(DeliveryFailure(.keychainAccessDenied, "the keychain refused to store the new delivery key"))
        case .duplicate, .failed:
            return .failure(DeliveryFailure(.keychainWriteFailed, "storing the new delivery key in the keychain failed; the service still has its old one"))
        }
        if let failure = verifyStoredDeliveryKey(store, service: service, slot: .current, expected: generated.key) {
            return .failure(failure)
        }
        auditDeliveryKeyChanged(.deliveryKeyRotate, service: service, deliveryKeyID: generated.key.keyID,
                                previous: currentID, mode: hkdfguardKeychainMode)
        return .success(DeliveryKeyResult(encapsulationKey: generated.key.encapsulationKey, created: true, previousKeyID: currentID))
    } }
}

/// Removes the service's previous delivery key, when its ID is `fingerprint`.
/// Refuses anything else, the current key above all.
func deliveryKeyRetire(service: String, fingerprint: [UInt8]) -> DeliveryFailure? {
    gatedSetup { withPolicySnapshot { () -> DeliveryFailure? in
        if case .failure(let failure) = deliveryPreflight(service: service) {
            return failure
        }
        if case .failure(let failure) = requireKEK(service: service) {
            return failure
        }
        let folder: DeliveryStateFolder
        switch openDeliveryStateFolder() {
        case .failure(let failure): return DeliveryFailure(failure)
        case .success(let opened): folder = opened
        }
        defer { withExtendedLifetime(folder) {} }

        let store = currentDeliveryKeyStore()
        switch loadStoredDeliveryKey(store, service: service, slot: .current) {
        case .failure(let failure):
            return failure
        case .success(let stored):
            if var current = stored {
                defer { current.zeroBlob() }
                guard current.keyID != fingerprint else {
                    return DeliveryFailure(
                        .invalidInputLength,
                        "\(hexText(fingerprint)) is this service's current delivery key, which retire never removes; rotate first, then retire the key the rotation kept")
                }
            }
        }
        switch loadStoredDeliveryKey(store, service: service, slot: .previous) {
        case .failure(let failure):
            return failure
        case .success(let stored):
            guard var previous = stored else {
                return DeliveryFailure(.deliveryKeyNotFound, "this service has no previous delivery key to retire")
            }
            defer { previous.zeroBlob() }
            guard previous.keyID == fingerprint else {
                return DeliveryFailure(
                    .deliveryKeyNotFound,
                    "this service's previous delivery key is \(hexText(previous.keyID)), not \(hexText(fingerprint)); nothing was removed")
            }
        }
        switch store.remove(service: service, slot: .previous) {
        case .done:
            break
        case .accessDenied:
            return DeliveryFailure(.keychainAccessDenied, "the keychain refused to remove the previous delivery key")
        case .duplicate, .failed:
            return DeliveryFailure(.keychainWriteFailed, "removing the previous delivery key from the keychain failed")
        }
        auditDeliveryKeyChanged(.deliveryKeyRetire, service: service, deliveryKeyID: fingerprint, previous: nil, mode: hkdfguardKeychainMode)
        return nil
    } }
}

/// The encapsulation key the service already has: the current one, or the
/// one a rotation kept. Reads the policy and the one item; takes no lock,
/// uses no Secure Enclave, and writes no audit record.
func deliveryKeyShow(service: String, previous: Bool) -> Result<[UInt8], DeliveryFailure> {
    withPolicySnapshot { () -> Result<[UInt8], DeliveryFailure> in
        if case .failure(let failure) = deliveryPreflight(service: service) {
            return .failure(failure)
        }
        switch loadStoredDeliveryKey(currentDeliveryKeyStore(), service: service, slot: previous ? .previous : .current) {
        case .failure(let failure):
            return .failure(failure)
        case .success(let stored):
            guard var stored else {
                return .failure(DeliveryFailure(
                    .deliveryKeyNotFound,
                    previous ? "this service has no previous delivery key" : "this service has no delivery key; create one with delivery-key create"))
            }
            defer { stored.zeroBlob() }
            return .success(stored.encapsulationKey)
        }
    }
}

/// Removes everything delivery keeps for a service: both delivery keys and
/// the replay state. For `hkdfguard retire`, after the KEK is gone. The
/// first failure is returned, and the rest is still attempted.
func deliveryRemoveService(service: String) -> DeliveryFailure? {
    var first: DeliveryFailure?
    let store = currentDeliveryKeyStore()
    for slot in DeliveryKeySlot.allCases {
        switch store.remove(service: service, slot: slot) {
        case .done:
            break
        case .accessDenied:
            first = first ?? DeliveryFailure(.keychainAccessDenied, "the keychain refused to remove the service's delivery key (keychain account \(slot.account))")
        case .duplicate, .failed:
            first = first ?? DeliveryFailure(.keychainWriteFailed, "removing the service's delivery key (keychain account \(slot.account)) from the keychain failed")
        }
    }
    // The state folder is only opened, and so made, when it is already
    // there: a user who never received an envelope has none.
    guard let path = deliveryStateFolderPath() else {
        return first
    }
    var info = stat()
    guard lstat(path, &info) == 0 else {
        return first
    }
    switch openDeliveryStateFolder() {
    case .failure(let failure):
        first = first ?? DeliveryFailure(failure)
    case .success(let folder):
        if let failure = folder.removeState(service: service) {
            first = first ?? DeliveryFailure(failure)
        }
    }
    return first
}

/// Whether the command-line tool may wrap a plaintext DEK for `service`.
/// When the policy's `DeliveryRequireSigned` covers it, the refusal is
/// audited (event 2013) and returned. The C functions never ask.
func deliveryPlaintextRefusal(service: String) -> DeliveryFailure? {
    withPolicySnapshot { () -> DeliveryFailure? in
        guard let policy = currentDeliveryPolicy() else {
            return DeliveryFailure(.policyInvalid, "the hkdfguard policy can't be used")
        }
        guard policy.requiresSigned(service) else {
            return nil
        }
        auditPlaintextDeliveryRefused(service: service)
        return DeliveryFailure(
            .signedDeliveryRequired,
            "the policy's DeliveryRequireSigned covers service \"\(service)\": its DEK must arrive in a signed envelope (--dek-envelope-stdin or --dek-envelope-file). The DEK was not read")
    }
}

// MARK: - Opening an envelope (spec §7.1)

/// An envelope whose DEK has been wrapped and whose key file is not written
/// yet. It holds the delivery lock: committing it records the envelope, and
/// letting it go records nothing.
final class PendingDelivery: @unchecked Sendable {
    // @unchecked: immutable once made; the folder it holds is only ever released.
    let service: String
    let envelope: DeliveryEnvelope
    /// The wrapped payload: public bytes.
    let payload: Data
    fileprivate let folder: DeliveryStateFolder
    fileprivate let state: ReplayState

    fileprivate init(service: String, envelope: DeliveryEnvelope, payload: Data, folder: DeliveryStateFolder, state: ReplayState) {
        self.service = service
        self.envelope = envelope
        self.payload = payload
        self.folder = folder
        self.state = state
    }
}

/// Whether `status` is one of the envelope reasons event 2012 reports.
private func isEnvelopeReason(_ status: HKDFGuardStatus) -> Bool {
    (HKDFGuardStatus.envelopeAuthFailed.rawValue...HKDFGuardStatus.deliveryUnsupported.rawValue).contains(status.rawValue)
}

/// Steps 0 to 9 of spec §7.1: checks the envelope, decrypts its DEK with the
/// service's delivery key, and wraps the DEK under the service's KEK. One
/// audit record is written for a refusal. `service` is normalized.
func deliveryWrapEnvelope(service: String, envelopeBytes: [UInt8]) -> Result<PendingDelivery, DeliveryFailure> {
    withPolicySnapshot { () -> Result<PendingDelivery, DeliveryFailure> in
        var parsed: DeliveryEnvelope?
        let result = wrapEnvelopeUnderPolicy(service: service, envelopeBytes: envelopeBytes, parsed: &parsed)
        if case .failure(let failure) = result {
            if isEnvelopeReason(failure.status) {
                auditEnvelopeRefused(service: service, reason: failure.status, envelope: parsed)
            } else {
                auditOperationFailed(.wrapEnvelope, service: service, code: failure.status.rawValue)
            }
        }
        return result
    }
}

private func wrapEnvelopeUnderPolicy(
    service: String, envelopeBytes: [UInt8], parsed: inout DeliveryEnvelope?
) -> Result<PendingDelivery, DeliveryFailure> {
    // Step 0.
    let policy: DeliveryPolicy
    switch deliveryPreflight(service: service) {
    case .failure(let failure): return .failure(failure)
    case .success(let loaded): policy = loaded
    }
    guard #available(macOS 26.0, *) else {
        return .failure(DeliveryFailure(.deliveryUnsupported, "this macOS cannot open DEK envelopes"))
    }

    // Step 1: structure.
    let envelope: DeliveryEnvelope
    switch parseDeliveryEnvelope(envelopeBytes) {
    case .malformed(let why):
        return .failure(DeliveryFailure(.envelopeMalformed, "the input is not a DEK envelope: \(why)"))
    case .envelope(let value):
        envelope = value
    }
    parsed = envelope

    // Step 2: service.
    guard envelope.service == service else {
        return .failure(DeliveryFailure(
            .envelopeWrongService,
            "the envelope was sealed for service \"\(envelope.service)\", not \"\(service)\""))
    }

    // Step 3: the lock, then the delivery key. Only the public halves are
    // read here: no Secure Enclave key is loaded before step 8.
    let folder: DeliveryStateFolder
    switch openDeliveryStateFolder() {
    case .failure(let failure): return .failure(DeliveryFailure(failure))
    case .success(let opened): folder = opened
    }
    let store = currentDeliveryKeyStore()
    var candidates: [StoredDeliveryKey] = []
    defer {
        for index in candidates.indices { candidates[index].zeroBlob() }
    }
    for slot in DeliveryKeySlot.allCases {
        switch loadStoredDeliveryKey(store, service: service, slot: slot) {
        case .failure(let failure): return .failure(failure)
        case .success(let stored): if let stored { candidates.append(stored) }
        }
    }
    guard !candidates.isEmpty else {
        return .failure(DeliveryFailure(
            .deliveryKeyNotFound,
            "service \"\(service)\" has no delivery key on this Mac; create one with delivery-key create, and seal the envelope to it"))
    }
    guard var deliveryKey = candidates.first(where: { $0.keyID == envelope.deliveryKeyID }) else {
        return .failure(DeliveryFailure(
            .envelopeWrongDeliveryKey,
            "the envelope was sealed to delivery key \(hexText(envelope.deliveryKeyID)), which is neither this service's current delivery key nor its previous one"))
    }
    defer { deliveryKey.zeroBlob() }

    // Step 4: the signer is pinned for this service.
    let signer = Data(envelope.signerFingerprint)
    guard let pinned = policy.pinnedSigners[service], pinned.contains(signer) else {
        return .failure(DeliveryFailure(
            .envelopeSignerUntrusted,
            "the envelope's signer (\(hexText(envelope.signerFingerprint))) is not pinned for service \"\(service)\" in the policy's DeliveryPinnedSigners"))
    }

    // Step 5: the signature, pure ML-DSA-87 with an empty context, over M.
    guard let signerKey = try? MLDSA87.PublicKey(rawRepresentation: Data(envelope.signerPublicKey)),
          signerKey.isValidSignature(Data(envelope.signature), for: Data(envelope.signedMessage)) else {
        return .failure(DeliveryFailure(.envelopeSignatureInvalid, "the envelope's signature does not verify"))
    }

    // Step 6: time.
    let now = deliveryNow()
    let skew = UInt64(policy.clockSkewSeconds)
    let lifetime = UInt64(policy.maxEnvelopeLifetimeSeconds)
    guard envelope.createdAt <= now &+ skew else {
        return .failure(DeliveryFailure(
            .envelopeExpired,
            "the envelope is not yet valid: it was created at \(envelope.createdAt), more than \(skew) seconds (DeliveryClockSkewSeconds) after this Mac's clock (\(now))"))
    }
    guard now < envelope.expiresAt else {
        return .failure(DeliveryFailure(
            .envelopeExpired,
            "the envelope has expired: it expired at \(envelope.expiresAt), and this Mac's clock is \(now)"))
    }
    guard envelope.expiresAt - envelope.createdAt <= lifetime else {
        return .failure(DeliveryFailure(
            .envelopeExpired,
            "the envelope's lifetime is \(envelope.expiresAt - envelope.createdAt) seconds, longer than the policy allows (DeliveryMaxEnvelopeLifetimeSeconds \(lifetime))"))
    }

    // Step 7: replay.
    let state: ReplayState
    switch folder.readState(service: service) {
    case .failure(let failure): return .failure(DeliveryFailure(failure))
    case .success(let read): state = read
    }
    guard state.floor <= now &+ skew else {
        return .failure(DeliveryFailure(
            .fileMalformed,
            "the service's replay state in \(folder.path) says an envelope created at \(state.floor) was accepted, which is ahead of this Mac's clock (\(now)): check the clock and, if it is right, delete \(service).state there"))
    }
    if case .replayed(let why) = state.verdict(createdAt: envelope.createdAt, envelopeID: envelope.envelopeID, now: now) {
        return .failure(DeliveryFailure(.envelopeReplayed, "the envelope was refused as a replay: \(why)"))
    }

    // Step 8: decrypt. From here on the Secure Enclave is used.
    #if DEBUG || HKDFGUARD_FUZZING
    DeliveryTestSeams.counters?.notePrivateKeyLoad()
    #endif
    let loaded: LoadedDeliveryKey
    switch currentDeliveryKeyProvider().load(blob: deliveryKey.blob) {
    case .key(let key):
        loaded = key
    case .corrupt:
        return .failure(DeliveryFailure(
            .fileMalformed,
            "the service's delivery key is not one this Mac's Secure Enclave will load; it was left untouched"))
    case .enclaveRefused:
        return .failure(DeliveryFailure(
            .keychainAccessDenied,
            "the Secure Enclave will not load keys in this session (the login keychain or the device is locked)"))
    }
    guard loaded.encapsulationKey == deliveryKey.encapsulationKey else {
        return .failure(DeliveryFailure(
            .fileMalformed,
            "the service's delivery key item names one encapsulation key and holds the private half of another; it was left untouched"))
    }
    guard let page = DeliveryDekPage.make() else {
        return .failure(DeliveryFailure(.memoryProtectionFailed, "the memory that holds the DEK could not be mapped or locked into RAM"))
    }
    defer { page.wipe() }
    if let failure = decryptEnvelopeDek(envelope, key: loaded, into: page) {
        return .failure(failure)
    }
    #if DEBUG || HKDFGUARD_FUZZING
    DeliveryTestSeams.observeDek?(UnsafeRawPointer(page.base), hkdfguardDekLength)
    #endif

    // Step 9: wrap, with the code and the policy checks hkdfguard_wrap_dek uses.
    #if DEBUG || HKDFGUARD_FUZZING
    DeliveryTestSeams.counters?.noteKekUse()
    #endif
    let (getStatus, maybeKEK) = getKEK(service: service)
    guard let kek = maybeKEK else {
        let code = HKDFGuardStatus(rawValue: getStatus) ?? .unexpectedOutputLength
        return .failure(DeliveryFailure(
            code,
            code == .kekNotFound
                ? "no KEK exists for service \"\(service)\"; run provision first"
                : "the KEK for service \"\(service)\" could not be used"))
    }
    guard let suites = currentSuitePolicy() else {
        return .failure(DeliveryFailure(.policyInvalid, "the hkdfguard policy can't be used"))
    }
    if let refusal = suiteRefusal(kek, suites, service: service) {
        return .failure(DeliveryFailure(
            HKDFGuardStatus(rawValue: refusal) ?? .keychainAccessDenied,
            "the policy's RequirePostQuantum refuses this service's P-256 KEK"))
    }
    let (sealStatus, maybePayload) = sealDek(UnsafeRawBufferPointer(page.dek), kek: kek, service: service)
    page.wipe()
    guard let payload = maybePayload else {
        return .failure(DeliveryFailure(
            HKDFGuardStatus(rawValue: sealStatus) ?? .unexpectedOutputLength,
            "wrapping the DEK under the service's KEK failed"))
    }
    return .success(PendingDelivery(service: service, envelope: envelope, payload: payload, folder: folder, state: state))
}

/// Step 8's cryptography: decapsulates the envelope's ciphertext, derives
/// `K` from the shared secret, and decrypts the DEK into `page`.
///
/// The shared secret, `K` and the cipher's key schedule are CryptoKit's, and
/// are released when this returns; CryptoKit offers no way to wipe them. Its
/// copy of the DEK -- `AES.GCM.open`'s result -- is wiped here, in the one
/// variable it is ever bound to.
private func decryptEnvelopeDek(_ envelope: DeliveryEnvelope, key: LoadedDeliveryKey, into page: DeliveryDekPage) -> DeliveryFailure? {
    #if DEBUG || HKDFGUARD_FUZZING
    DeliveryTestSeams.counters?.noteDecapsulation()
    #endif
    let sharedSecret: SymmetricKey
    do {
        sharedSecret = try key.key.decapsulate(Data(envelope.kemCiphertext))
    } catch {
        return DeliveryFailure(.encryptionFailed, "the Secure Enclave refused to decapsulate with the service's delivery key")
    }
    let derived = SymmetricKey(data: HMAC<SHA256>.authenticationCode(for: envelope.kdfInput, using: sharedSecret))
    let ciphertext = envelope.encryptedDek.prefix(hkdfguardDekLength)
    let tag = envelope.encryptedDek.suffix(deliveryEncryptedDekLength - hkdfguardDekLength)
    guard let nonce = try? AES.GCM.Nonce(data: envelope.nonce),
          let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag) else {
        return DeliveryFailure(.unexpectedOutputLength, "the envelope's fixed-length fields did not form a sealed box")
    }
    // ML-KEM rejects implicitly: a damaged ciphertext gives another secret,
    // so it shows up here, as a tag that does not verify.
    var plaintext: Data
    do {
        plaintext = try AES.GCM.open(box, using: derived, authenticating: envelope.associatedData)
    } catch {
        return DeliveryFailure(
            .envelopeAuthFailed,
            "the envelope's DEK failed authentication after decapsulation: the envelope was damaged, or was not sealed to this delivery key")
    }
    defer { secureZero(&plaintext) } // in place: `plaintext` is the only reference to these bytes
    guard plaintext.count == hkdfguardDekLength else {
        return DeliveryFailure(.unexpectedOutputLength, "the envelope did not hold a 32-byte DEK")
    }
    plaintext.withUnsafeBytes { raw in
        if let source = raw.baseAddress {
            page.dek.copyMemory(from: UnsafeRawBufferPointer(start: source, count: hkdfguardDekLength))
        }
    }
    return nil
}

/// Step 11: the key file is written, so the envelope is recorded -- from now
/// on it is refused as a replay -- and event 1015 is written. The lock is
/// released when `pending` goes.
func deliveryCommit(_ pending: PendingDelivery) -> DeliveryFailure? {
    let envelope = pending.envelope
    let recorded = pending.state.recording(createdAt: envelope.createdAt, envelopeID: envelope.envelopeID, now: deliveryNow())
    guard recorded.entries.count <= replayStateMaxEntries else {
        return DeliveryFailure(.envelopeReplayed, "the replay state has no room to record this envelope")
    }
    if let failure = pending.folder.writeState(recorded, service: pending.service) {
        auditOperationFailed(.wrapEnvelope, service: pending.service, code: failure.status.rawValue)
        return DeliveryFailure(failure)
    }
    auditEnvelopeWrapped(service: pending.service, envelope: envelope, payload: pending.payload)
    return nil
}

// MARK: - Swift-only entry points (spec §9.1)
//
// What the command-line tool calls. Swift functions with the Swift calling
// convention, exported under names that are not C identifiers
// (`hkdfguard.delivery.<name>`): hkdfguard.h declares none of them, and the
// dylib's `_hkdfguard_*` symbols stay exactly the header's functions. Their
// parameters are plain values, so the tool binds them by name
// (`@_silgen_name`) without importing this module.
//
// This is not a security boundary against code that sets out to call them:
// what protects each operation is what it checks itself.

/// The last failure's sentence, for the tool to print after a status.
private let deliveryLastDetail = OSAllocatedUnfairLock<String>(initialState: "")

/// Deliveries between `wrap_envelope` and `commit` or `abandon`.
private let pendingDeliveries = OSAllocatedUnfairLock<(next: Int64, open: [Int64: PendingDelivery])>(initialState: (1, [:]))

private func deliveryReport(_ failure: DeliveryFailure) -> Int32 {
    deliveryLastDetail.withLock { $0 = failure.detail }
    return failure.status.rawValue
}

private func deliverySucceeded() -> Int32 {
    deliveryLastDetail.withLock { $0 = "" }
    return HKDFGuardStatus.success.rawValue
}

private func deliveryService(_ servicePtr: UnsafePointer<CChar>?) -> String? {
    servicePtr.flatMap { normalizedService(from: $0) }
}

private let invalidServiceFailure = DeliveryFailure(.invalidServiceIdentifier, "the service name is not a valid service name")

/// 0 when the tool may wrap a plaintext DEK for `service`;
/// SIGNED_DELIVERY_REQUIRED (event 2013 written) when the policy forbids it.
@_silgen_name("hkdfguard.delivery.plaintext_allowed")
public func hkdfguardDeliveryPlaintextAllowed(_ servicePtr: UnsafePointer<CChar>?) -> Int32 {
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    if let failure = deliveryPlaintextRefusal(service: service) {
        return deliveryReport(failure)
    }
    return deliverySucceeded()
}

/// Creates `service`'s delivery key, or finds the one it has. Writes its
/// 1568-byte encapsulation key to `outKey`, and to `outCreated` 1 when this
/// call made the key, 0 when it was already there.
@_silgen_name("hkdfguard.delivery.key_create")
public func hkdfguardDeliveryKeyCreate(
    _ servicePtr: UnsafePointer<CChar>?, _ outKey: UnsafeMutablePointer<UInt8>?, _ keyCapacity: Int32,
    _ outCreated: UnsafeMutablePointer<Int32>?
) -> Int32 {
    outCreated?.pointee = 0
    guard let outKey, let outCreated, Int(keyCapacity) >= mlkem1024PublicKeyLength else {
        return deliveryReport(DeliveryFailure(.invalidInputLength, "no room for the encapsulation key"))
    }
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    switch deliveryKeyCreate(service: service) {
    case .failure(let failure):
        auditOperationFailed(.deliveryKeyCreate, service: service, code: failure.status.rawValue)
        return deliveryReport(failure)
    case .success(let result):
        guard copyOut(result.encapsulationKey, to: outKey, count: mlkem1024PublicKeyLength) else {
            return deliveryReport(DeliveryFailure(.unexpectedOutputLength, "the encapsulation key has an unexpected length"))
        }
        outCreated.pointee = result.created ? 1 : 0
        return deliverySucceeded()
    }
}

/// Rotates `service`'s delivery key. Writes the new 1568-byte encapsulation
/// key to `outKey` and the 32-byte ID of the key that is now the previous
/// one to `outPreviousID`.
@_silgen_name("hkdfguard.delivery.key_rotate")
public func hkdfguardDeliveryKeyRotate(
    _ servicePtr: UnsafePointer<CChar>?, _ outKey: UnsafeMutablePointer<UInt8>?, _ keyCapacity: Int32,
    _ outPreviousID: UnsafeMutablePointer<UInt8>?, _ idCapacity: Int32
) -> Int32 {
    guard let outKey, let outPreviousID, Int(keyCapacity) >= mlkem1024PublicKeyLength,
          Int(idCapacity) >= deliveryKeyIDLength else {
        return deliveryReport(DeliveryFailure(.invalidInputLength, "no room for the encapsulation key and the previous key's ID"))
    }
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    switch deliveryKeyRotate(service: service) {
    case .failure(let failure):
        auditOperationFailed(.deliveryKeyRotate, service: service, code: failure.status.rawValue)
        return deliveryReport(failure)
    case .success(let result):
        guard copyOut(result.encapsulationKey, to: outKey, count: mlkem1024PublicKeyLength),
              copyOut(result.previousKeyID, to: outPreviousID, count: deliveryKeyIDLength) else {
            return deliveryReport(DeliveryFailure(.unexpectedOutputLength, "the rotation's results have an unexpected length"))
        }
        return deliverySucceeded()
    }
}

/// Retires `service`'s previous delivery key, when its ID is the 32 bytes at
/// `fingerprint`.
@_silgen_name("hkdfguard.delivery.key_retire")
public func hkdfguardDeliveryKeyRetire(
    _ servicePtr: UnsafePointer<CChar>?, _ fingerprint: UnsafePointer<UInt8>?, _ fingerprintLength: Int32
) -> Int32 {
    guard let fingerprint, Int(fingerprintLength) == deliveryKeyIDLength else {
        return deliveryReport(DeliveryFailure(.invalidInputLength, "a delivery key's fingerprint is 32 bytes"))
    }
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    let id = Array(UnsafeBufferPointer(start: fingerprint, count: deliveryKeyIDLength))
    if let failure = deliveryKeyRetire(service: service, fingerprint: id) {
        auditOperationFailed(.deliveryKeyRetire, service: service, code: failure.status.rawValue)
        return deliveryReport(failure)
    }
    return deliverySucceeded()
}

/// Writes the 1568-byte encapsulation key `service` already has to `outKey`:
/// the current one, or with `previous` non-zero the one a rotation kept.
@_silgen_name("hkdfguard.delivery.key_show")
public func hkdfguardDeliveryKeyShow(
    _ servicePtr: UnsafePointer<CChar>?, _ previous: Int32, _ outKey: UnsafeMutablePointer<UInt8>?, _ keyCapacity: Int32
) -> Int32 {
    guard let outKey, Int(keyCapacity) >= mlkem1024PublicKeyLength else {
        return deliveryReport(DeliveryFailure(.invalidInputLength, "no room for the encapsulation key"))
    }
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    switch deliveryKeyShow(service: service, previous: previous != 0) {
    case .failure(let failure):
        return deliveryReport(failure)
    case .success(let key):
        guard copyOut(key, to: outKey, count: mlkem1024PublicKeyLength) else {
            return deliveryReport(DeliveryFailure(.unexpectedOutputLength, "the encapsulation key has an unexpected length"))
        }
        return deliverySucceeded()
    }
}

/// Removes `service`'s delivery keys and replay state: for `hkdfguard
/// retire`, once the KEK is gone.
@_silgen_name("hkdfguard.delivery.remove_service")
public func hkdfguardDeliveryRemoveService(_ servicePtr: UnsafePointer<CChar>?) -> Int32 {
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    if let failure = deliveryRemoveService(service: service) {
        return deliveryReport(failure)
    }
    return deliverySucceeded()
}

/// Steps 0 to 9 of spec §7.1 for the `envelopeLength` bytes at `envelope`.
/// On success the 125-byte wrapped payload is written to `outPayload`, its
/// length to `outPayloadLength`, and to `outHandle` a handle that holds the
/// delivery lock: give it to `commit` once the key file is written, or to
/// `abandon` if it is not. The plaintext DEK never leaves this library.
@_silgen_name("hkdfguard.delivery.wrap_envelope")
public func hkdfguardDeliveryWrapEnvelope(
    _ servicePtr: UnsafePointer<CChar>?, _ envelope: UnsafePointer<UInt8>?, _ envelopeLength: Int32,
    _ outPayload: UnsafeMutablePointer<UInt8>?, _ payloadCapacity: Int32,
    _ outPayloadLength: UnsafeMutablePointer<Int32>?, _ outHandle: UnsafeMutablePointer<Int64>?
) -> Int32 {
    outHandle?.pointee = 0
    outPayloadLength?.pointee = 0
    guard let outPayload, let outPayloadLength, let outHandle, Int(payloadCapacity) >= hkdfguardWrappedLength,
          envelopeLength >= 0 else {
        return deliveryReport(DeliveryFailure(.invalidInputLength, "no room for the wrapped payload"))
    }
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    // Copied once, bounded: nothing longer than an envelope is read, and what
    // is checked is what gets opened whatever the caller does to its buffer.
    let bounded = min(Int(envelopeLength), deliveryEnvelopeMaxLength + 1)
    let bytes = envelope.map { Array(UnsafeBufferPointer(start: $0, count: bounded)) } ?? []
    switch deliveryWrapEnvelope(service: service, envelopeBytes: bytes) {
    case .failure(let failure):
        return deliveryReport(failure)
    case .success(let pending):
        guard copyOut(pending.payload, to: outPayload, count: hkdfguardWrappedLength) else {
            return deliveryReport(DeliveryFailure(.unexpectedOutputLength, "the wrapped payload has an unexpected length"))
        }
        outPayloadLength.pointee = Int32(hkdfguardWrappedLength)
        outHandle.pointee = pendingDeliveries.withLock { table -> Int64 in
            let handle = table.next
            table.next += 1
            table.open[handle] = pending
            return handle
        }
        return deliverySucceeded()
    }
}

/// Step 11 of spec §7.1: the key file is written. Records the envelope,
/// writes event 1015, and releases the delivery lock.
@_silgen_name("hkdfguard.delivery.commit")
public func hkdfguardDeliveryCommit(_ handle: Int64) -> Int32 {
    guard let pending = pendingDeliveries.withLock({ $0.open.removeValue(forKey: handle) }) else {
        return deliveryReport(DeliveryFailure(.invalidInputLength, "no delivery is pending under that handle"))
    }
    if let failure = deliveryCommit(pending) {
        return deliveryReport(failure)
    }
    return deliverySucceeded()
}

/// Gives a pending delivery up: nothing is recorded, the envelope may be
/// delivered again, and the delivery lock is released.
@_silgen_name("hkdfguard.delivery.abandon")
public func hkdfguardDeliveryAbandon(_ handle: Int64) -> Int32 {
    _ = pendingDeliveries.withLock { $0.open.removeValue(forKey: handle) }
    return HKDFGuardStatus.success.rawValue
}

/// Copies the last failure's sentence (UTF-8, not NUL-terminated) to `out`,
/// at most `capacity` bytes, and returns how many were written.
@_silgen_name("hkdfguard.delivery.detail")
public func hkdfguardDeliveryDetail(_ out: UnsafeMutablePointer<UInt8>?, _ capacity: Int32) -> Int32 {
    guard let out, capacity > 0 else {
        return 0
    }
    let text = Array(deliveryLastDetail.withLock { $0 }.utf8.prefix(Int(capacity)))
    guard !text.isEmpty, copyOut(text, to: out, count: text.count) else {
        return 0
    }
    return Int32(text.count)
}
