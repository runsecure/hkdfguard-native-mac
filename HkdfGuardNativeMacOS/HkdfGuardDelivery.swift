//
//  HkdfGuardDelivery.swift
//  HkdfGuardNativeMacOS
//
//  Signed, ML-KEM-encrypted delivery of DEKs (docs/specs/dek-delivery-v1.md)
//  and secrets (docs/specs/secret-delivery-v1.md): a service's delivery keys,
//  opening an envelope or a sealed secret and wrapping what it holds, and the
//  Swift-only entry points the command-line tool reaches them through. A Mac
//  receives both, and seals neither.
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
    // With no usable clock (-1) this is 0, and every envelope reads as not
    // yet valid.
    return UInt64(max(0, time(nil)))
}

private func hexText<Bytes: Sequence>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
    auditHex(bytes)
}

/// Step 0 for every delivery operation: the policy is valid, the service is
/// user-scoped, and this Mac can open envelopes. The caller holds a policy
/// snapshot.
private func deliveryPreflight(service: String, _ kind: DeliveryKind = .dek) -> Result<(policy: DeliveryPolicy, algorithms: DeliveryAlgorithms), DeliveryFailure> {
    // `kekScope` logs why an invalid policy is invalid; the policy read just
    // after it is the same snapshot, and is nil for exactly that policy.
    if case .machine = kekScope(service: service) {
        return .failure(DeliveryFailure(
            .deliveryUnsupported,
            "service \"\(service)\" is machine-scoped (the policy's MachineServices lists it), and envelope delivery is for user-scoped services only; deliver its \(kind == .dek ? "DEK with --dek-stdin or --dek-file" : "secret with --secret-stdin or --secret-file")"))
    }
    guard let policy = currentDeliveryPolicy() else {
        return .failure(DeliveryFailure(.policyInvalid, "the hkdfguard policy can't be used"))
    }
    guard let algorithms = deliveryAlgorithms() else {
        return .failure(DeliveryFailure(
            .deliveryUnsupported,
            "this macOS cannot open \(kind == .dek ? "DEK envelopes" : "sealed secrets"): ML-KEM and ML-DSA need macOS 26 or later"))
    }
    return .success((policy, algorithms))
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
private func generateStoredDeliveryKey(
    _ keys: any DeliveryKeyProvider
) -> Result<(key: StoredDeliveryKey, bytes: [UInt8]), DeliveryFailure> {
    guard let generated = keys.generate() else {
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
        let algorithms: DeliveryAlgorithms
        switch deliveryPreflight(service: service) {
        case .failure(let failure): return .failure(failure)
        case .success(let ready): algorithms = ready.algorithms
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
        switch generateStoredDeliveryKey(algorithms.keys) {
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
        let algorithms: DeliveryAlgorithms
        switch deliveryPreflight(service: service) {
        case .failure(let failure): return .failure(failure)
        case .success(let ready): algorithms = ready.algorithms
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
                // A key that was decoded encodes; were it not to, nothing
                // is stored and the rotation stops here.
                var bytes = encodeStoredDeliveryKey(current) ?? []
                defer { secureZero(&bytes) }
                switch bytes.isEmpty ? .failed : store.add(service: service, slot: .previous, bytes: bytes) {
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
        switch generateStoredDeliveryKey(algorithms.keys) {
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

/// Removes everything delivery keeps for a service: both delivery keys and the
/// replay state of its DEKs and of each of its secrets. For `hkdfguard
/// retire`, after the KEK is gone. The first failure is returned, and the rest
/// is still attempted.
///
/// The delivery lock is held for all of it (spec §5.4), so a delivery in
/// flight is recorded or abandoned first, and what it recorded goes too. If
/// the lock can't be had, that is the failure returned, and the keys are
/// removed all the same: with the KEK gone they open nothing, and there is no
/// KEK left for a second `retire` to come back for them with.
func deliveryRemoveService(service: String) -> DeliveryFailure? {
    var first: DeliveryFailure?
    var folder: DeliveryStateFolder?
    // The state folder is only opened, and so made, when it is already there:
    // making a delivery key makes it, so without it there is no delivery to
    // wait for and no state to remove.
    var info = stat()
    if let path = deliveryStateFolderPath(), lstat(path, &info) == 0 {
        switch openDeliveryStateFolder() {
        case .failure(let failure): first = DeliveryFailure(failure)
        case .success(let opened): folder = opened
        }
    }
    defer { withExtendedLifetime(folder) {} }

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
    if let failure = folder?.removeState(service: service) {
        first = first ?? DeliveryFailure(failure)
    }
    return first
}

/// Whether the command-line tool may wrap a plaintext DEK for `service`, or
/// with `secretName` a plaintext secret. When the policy's
/// `DeliveryRequireSigned`, or `DeliveryRequireSignedSecrets`, covers it, the
/// refusal is audited (event 2013) and returned. The C functions never ask.
func deliveryPlaintextRefusal(service: String, secretName: String? = nil) -> DeliveryFailure? {
    withPolicySnapshot { () -> DeliveryFailure? in
        guard let policy = currentDeliveryPolicy() else {
            return DeliveryFailure(.policyInvalid, "the hkdfguard policy can't be used")
        }
        guard policy.requiresSigned(service, secretName == nil ? .dek : .secret) else {
            return nil
        }
        auditPlaintextDeliveryRefused(service: service, secretName: secretName)
        return DeliveryFailure(
            .signedDeliveryRequired,
            secretName == nil
                ? "the policy's DeliveryRequireSigned covers service \"\(service)\": its DEK must arrive in a signed envelope (--dek-envelope-stdin or --dek-envelope-file). The DEK was not read"
                : "the policy's DeliveryRequireSignedSecrets covers service \"\(service)\": its secrets must arrive sealed and signed (--secret-envelope-stdin or --secret-envelope-file). The secret was not read")
    }
}

// MARK: - Opening an envelope (spec §7.1)

/// An envelope whose DEK, or a sealed secret whose secret, has been wrapped
/// and whose key file is not written yet. It holds the delivery lock:
/// committing it records the envelope, and letting it go records nothing.
final class PendingDelivery: @unchecked Sendable {
    // @unchecked: immutable once made; the folder it holds is only ever released.
    let service: String
    let envelope: DeliveryEnvelope
    /// The wrapped payload: public bytes.
    let payload: Data
    fileprivate let folder: DeliveryStateFolder
    /// The replay state that records this envelope: the one step 7 checked
    /// would fit, computed with the clock as it was read then. Committing
    /// writes exactly this and reads no clock again, so a clock that steps
    /// back meanwhile can't make a delivered envelope impossible to record.
    fileprivate let nextState: ReplayState

    fileprivate init(service: String, envelope: DeliveryEnvelope, payload: Data, folder: DeliveryStateFolder, nextState: ReplayState) {
        self.service = service
        self.envelope = envelope
        self.payload = payload
        self.folder = folder
        self.nextState = nextState
    }
}

/// Whether `status` is one of the envelope reasons event 2012 reports.
private func isEnvelopeReason(_ status: HKDFGuardStatus) -> Bool {
    status == .envelopeWrongSecret
        || (HKDFGuardStatus.envelopeAuthFailed.rawValue...HKDFGuardStatus.deliveryUnsupported.rawValue).contains(status.rawValue)
}

/// Steps 0 to 9 of spec §7.1: checks the envelope, decrypts its DEK with the
/// service's delivery key, and wraps the DEK under the service's KEK. One
/// audit record is written for a refusal. `service` is normalized.
///
/// With `secretName`, a valid one, the bytes are a sealed secret for it and
/// the steps those of docs/specs/secret-delivery-v1.md §7.1: the same, with
/// the name checked beside the service and a replay state of its own.
func deliveryWrapEnvelope(service: String, secretName: String? = nil, envelopeBytes: [UInt8]) -> Result<PendingDelivery, DeliveryFailure> {
    withPolicySnapshot { () -> Result<PendingDelivery, DeliveryFailure> in
        var parsed: DeliveryEnvelope?
        let result = wrapEnvelopeUnderPolicy(service: service, secretName: secretName, envelopeBytes: envelopeBytes, parsed: &parsed)
        if case .failure(let failure) = result {
            if isEnvelopeReason(failure.status) {
                auditEnvelopeRefused(service: service, secretName: secretName, reason: failure.status, envelope: parsed)
            } else {
                auditOperationFailed(secretName == nil ? .wrapEnvelope : .protectEnvelope, service: service, code: failure.status.rawValue)
            }
        }
        return result
    }
}

private func wrapEnvelopeUnderPolicy(
    service: String, secretName: String?, envelopeBytes: [UInt8], parsed: inout DeliveryEnvelope?
) -> Result<PendingDelivery, DeliveryFailure> {
    let kind: DeliveryKind = secretName == nil ? .dek : .secret
    let (noun, content) = (kind.noun, kind.content)
    // Step 0.
    let policy: DeliveryPolicy
    let algorithms: DeliveryAlgorithms
    switch deliveryPreflight(service: service, kind) {
    case .failure(let failure): return .failure(failure)
    case .success(let ready): (policy, algorithms) = ready
    }

    // Step 1: structure.
    let envelope: DeliveryEnvelope
    switch parseDelivery(envelopeBytes, as: kind) {
    case .malformed(let why):
        return .failure(DeliveryFailure(.envelopeMalformed, "the input is not a \(kind == .dek ? "DEK envelope" : noun): \(why)"))
    case .envelope(let value):
        envelope = value
    }
    parsed = envelope

    // Step 2: service, and secret name. Both are public, and not signed for
    // until step 5: a mismatch is named early because it is the likely mistake.
    guard envelope.service == service else {
        return .failure(DeliveryFailure(
            .envelopeWrongService,
            "the \(noun) was sealed for service \"\(envelope.service)\", not \"\(service)\""))
    }

    if let secretName, let sealedUnder = envelope.secretName, sealedUnder != secretName {
        return .failure(DeliveryFailure(
            .envelopeWrongSecret,
            "the sealed secret was sealed under the name \"\(sealedUnder)\", not \"\(secretName)\""))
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
            "service \"\(service)\" has no delivery key on this Mac; create one with delivery-key create, and seal the \(noun) to it"))
    }
    guard var deliveryKey = candidates.first(where: { $0.keyID == envelope.deliveryKeyID }) else {
        return .failure(DeliveryFailure(
            .envelopeWrongDeliveryKey,
            "the \(noun) was sealed to delivery key \(hexText(envelope.deliveryKeyID)), which is neither this service's current delivery key nor its previous one"))
    }
    defer { deliveryKey.zeroBlob() }

    // Step 4: the signer is pinned for this service.
    let signer = Data(envelope.signerFingerprint)
    guard let pinned = policy.pinnedSigners[service], pinned.contains(signer) else {
        return .failure(DeliveryFailure(
            .envelopeSignerUntrusted,
            "the \(noun)'s signer (\(hexText(envelope.signerFingerprint))) is not pinned for service \"\(service)\" in the policy's DeliveryPinnedSigners"))
    }

    // Step 5: the signature, pure ML-DSA-87 with an empty context, over M.
    guard algorithms.signatureIsValid(envelope) else {
        return .failure(DeliveryFailure(.envelopeSignatureInvalid, "the \(noun)'s signature does not verify"))
    }

    // Step 6: time.
    let now = deliveryNow()
    let skew = UInt64(policy.clockSkewSeconds)
    if let problem = deliveryTimeProblem(
        noun, createdAt: envelope.createdAt, expiresAt: envelope.expiresAt,
        now: now, skew: skew, maxAge: UInt64(policy.maxEnvelopeLifetimeSeconds)) {
        return .failure(DeliveryFailure(.envelopeExpired, problem))
    }

    // Step 7: replay, in the DEKs' state or this secret's own.
    let whose = secretName.map { "this service's secret \"\($0)\"" } ?? "this service"
    let state: ReplayState
    switch folder.readState(service: service, secret: secretName) {
    case .failure(let failure): return .failure(DeliveryFailure(failure))
    case .success(let read): state = read
    }
    // Neither the floor nor any entry may be further ahead than an envelope
    // could have been when it was accepted. One entry dated years ahead
    // would otherwise refuse every later envelope until that date, as older
    // than the latest accepted.
    let latest = state.entries.reduce(state.floor) { max($0, $1.createdAt) }
    guard latest <= saturatingTime(now, plus: skew) else {
        return .failure(DeliveryFailure(
            .fileMalformed,
            "\(whose)'s replay state in \(folder.path) says one created at \(latest) was accepted, which is ahead of this Mac's clock (\(now)): check the clock and, if it is right, delete \(DeliveryStateFolder.stateName(service, secret: secretName)) there"))
    }
    if case .replayed(let why) = state.verdict(createdAt: envelope.createdAt, envelopeID: envelope.envelopeID, now: now, whose: whose) {
        return .failure(DeliveryFailure(.envelopeReplayed, "the \(noun) was refused as a replay: \(why)"))
    }
    let nextState = state.recording(createdAt: envelope.createdAt, envelopeID: envelope.envelopeID, now: now)

    // Step 8: decrypt. From here on the Secure Enclave is used.
    #if DEBUG || HKDFGUARD_FUZZING
    DeliveryTestSeams.counters?.notePrivateKeyLoad()
    #endif
    let loaded: LoadedDeliveryKey
    switch algorithms.keys.load(blob: deliveryKey.blob) {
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
        return .failure(DeliveryFailure(.memoryProtectionFailed, "the memory that holds the \(content) could not be mapped or locked into RAM"))
    }
    defer { page.wipe() }
    let payloadKind = secretName.map { PayloadKind.secret(name: $0) } ?? .dek
    let plaintext = page.content(payloadKind)
    if let failure = decryptEnvelopeContent(envelope, key: loaded, into: plaintext) {
        return .failure(failure)
    }
    #if DEBUG || HKDFGUARD_FUZZING
    DeliveryTestSeams.observeDek?(UnsafeRawPointer(page.base), plaintext.count)
    #endif
    // Signed by a pinned signer, so whatever sealed a bad block is not a
    // version of the tool: refused without saying what was in it.
    guard kind == .dek || secretInBlock(UnsafeRawBufferPointer(plaintext)) != nil else {
        return .failure(DeliveryFailure(
            .envelopeMalformed,
            "what the sealed secret holds is not a padded secret, so whatever sealed it is not a version of the hkdfguard tool"))
    }

    // Step 9: wrap, with the code and the policy checks hkdfguard_wrap_dek
    // and hkdfguard_wrap_secret use. The secret's block is encrypted from the
    // page it was decrypted into, and copied nowhere.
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
    // The policy is the snapshot step 0 read, so it has suite settings.
    guard let suites = currentSuitePolicy(), suiteRefusal(kek, suites, service: service) == nil else {
        return .failure(DeliveryFailure(.keychainAccessDenied, "the policy's RequirePostQuantum refuses this service's P-256 KEK"))
    }
    // A first wrap (spec aead-sessions-v1 §17.1): the DEK's age starts now.
    // The envelope's created_at is the sender's claim, and is not used.
    guard let createdAt = firstWrapTime() else {
        return .failure(DeliveryFailure(.unexpectedOutputLength, "this Mac's clock is not set (it reads before 2026-01-01), so the \(content)'s creation time would be wrong"))
    }
    let (sealStatus, maybePayload) = sealDek(UnsafeRawBufferPointer(plaintext), kind: payloadKind, kek: kek, service: service, createdAt: createdAt)
    page.wipe()
    guard let payload = maybePayload else {
        return .failure(DeliveryFailure(
            HKDFGuardStatus(rawValue: sealStatus) ?? .unexpectedOutputLength,
            "wrapping the \(content) under the service's KEK failed"))
    }
    return .success(PendingDelivery(service: service, envelope: envelope, payload: payload, folder: folder, nextState: nextState))
}

/// Step 8's cryptography: decapsulates the envelope's ciphertext, derives
/// `K` from the shared secret, and decrypts the DEK, or the secret's padded
/// block, into `page`, which is exactly as long.
///
/// The shared secret, `K` and the cipher's key schedule are CryptoKit's, and
/// are released when this returns; CryptoKit offers no way to wipe them. Its
/// copy of the plaintext -- `AES.GCM.open`'s result -- is wiped here, in the one
/// variable it is ever bound to.
private func decryptEnvelopeContent(_ envelope: DeliveryEnvelope, key: LoadedDeliveryKey, into page: UnsafeMutableRawBufferPointer) -> DeliveryFailure? {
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
    let ciphertext = envelope.encryptedContent.prefix(page.count)
    let tag = envelope.encryptedContent.dropFirst(page.count)
    // ML-KEM rejects implicitly: a damaged ciphertext gives another secret,
    // so it shows up here, as a tag that does not verify.
    var plaintext: Data
    do {
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: envelope.nonce), ciphertext: ciphertext, tag: tag)
        plaintext = try AES.GCM.open(box, using: derived, authenticating: envelope.associatedData)
    } catch {
        return DeliveryFailure(
            .envelopeAuthFailed,
            "the \(envelope.kind.noun)'s \(envelope.kind.content) failed authentication after decapsulation: it was damaged, or was not sealed to this delivery key")
    }
    defer { secureZero(&plaintext) } // in place: `plaintext` is the only reference to these bytes
    // As long as the ciphertext, which the parser made the content's length.
    guard plaintext.count == page.count else {
        return DeliveryFailure(.unexpectedOutputLength, "what was decrypted has an unexpected length")
    }
    page.copyBytes(from: plaintext)
    return nil
}

/// Step 11: the key file is written, so the envelope is recorded -- from now
/// on it is refused as a replay -- and event 1015, or 1017 for a sealed
/// secret, is written. The lock is released when `pending` goes.
func deliveryCommit(_ pending: PendingDelivery) -> DeliveryFailure? {
    let envelope = pending.envelope
    // Step 7 refused the envelope if this state would not fit.
    if let failure = pending.folder.writeState(pending.nextState, service: pending.service, secret: envelope.secretName) {
        auditDeliveryNotRecorded(service: pending.service, envelope: envelope, payload: pending.payload, code: failure.status.rawValue)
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

/// An entry point's answer once its results are copied out. They are
/// fixed-length values the formats have already checked, so `copied` is
/// false only if one of those checks is ever lost.
private func deliveryCopied(_ copied: Bool) -> Int32 {
    copied ? deliverySucceeded() : deliveryReport(DeliveryFailure(.unexpectedOutputLength, "a result has an unexpected length"))
}

private func deliveryService(_ servicePtr: UnsafePointer<CChar>?) -> String? {
    servicePtr.flatMap { normalizedService(from: $0) }
}

private let invalidServiceFailure = DeliveryFailure(.invalidServiceIdentifier, "the service name is not a valid service name")
private let invalidSecretNameFailure = DeliveryFailure(.invalidInputLength, "the secret name is not a valid secret name")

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

/// The same for `protect` and a plaintext secret named `secretName`, by the
/// policy's `DeliveryRequireSignedSecrets`.
@_silgen_name("hkdfguard.delivery.plaintext_secret_allowed")
public func hkdfguardDeliveryPlaintextSecretAllowed(_ servicePtr: UnsafePointer<CChar>?, _ secretNamePtr: UnsafePointer<CChar>?) -> Int32 {
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    guard let name = secretName(from: secretNamePtr) else {
        return deliveryReport(invalidSecretNameFailure)
    }
    if let failure = deliveryPlaintextRefusal(service: service, secretName: name) {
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
        outCreated.pointee = result.created ? 1 : 0
        return deliveryCopied(copyOut(result.encapsulationKey, to: outKey, count: mlkem1024PublicKeyLength))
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
        return deliveryCopied(
            copyOut(result.encapsulationKey, to: outKey, count: mlkem1024PublicKeyLength)
                && copyOut(result.previousKeyID, to: outPreviousID, count: deliveryKeyIDLength))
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
        return deliveryCopied(copyOut(key, to: outKey, count: mlkem1024PublicKeyLength))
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
/// On success the 133-byte wrapped payload is written to `outPayload`, its
/// length to `outPayloadLength`, and to `outHandle` a handle that holds the
/// delivery lock: give it to `commit` once the key file is written, or to
/// `abandon` if it is not. The plaintext DEK never leaves this library.
@_silgen_name("hkdfguard.delivery.wrap_envelope")
public func hkdfguardDeliveryWrapEnvelope(
    _ servicePtr: UnsafePointer<CChar>?, _ envelope: UnsafePointer<UInt8>?, _ envelopeLength: Int32,
    _ outPayload: UnsafeMutablePointer<UInt8>?, _ payloadCapacity: Int32,
    _ outPayloadLength: UnsafeMutablePointer<Int32>?, _ outHandle: UnsafeMutablePointer<Int64>?
) -> Int32 {
    wrapDelivery(servicePtr, .dek, envelope, envelopeLength, outPayload, payloadCapacity, outPayloadLength, outHandle)
}

/// The same for the `sealedLength` bytes at `sealed`, a secret sealed for
/// `service` under `secretName` (docs/specs/secret-delivery-v1.md §7.1): the
/// wrapped payload is 359 bytes, and the plaintext secret never leaves this
/// library.
@_silgen_name("hkdfguard.delivery.wrap_sealed_secret")
public func hkdfguardDeliveryWrapSealedSecret(
    _ servicePtr: UnsafePointer<CChar>?, _ secretNamePtr: UnsafePointer<CChar>?,
    _ sealed: UnsafePointer<UInt8>?, _ sealedLength: Int32,
    _ outPayload: UnsafeMutablePointer<UInt8>?, _ payloadCapacity: Int32,
    _ outPayloadLength: UnsafeMutablePointer<Int32>?, _ outHandle: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let name = secretName(from: secretNamePtr) else {
        outHandle?.pointee = 0
        outPayloadLength?.pointee = 0
        return deliveryReport(invalidSecretNameFailure)
    }
    return wrapDelivery(servicePtr, .secret(name: name), sealed, sealedLength, outPayload, payloadCapacity, outPayloadLength, outHandle)
}

private func wrapDelivery(
    _ servicePtr: UnsafePointer<CChar>?, _ kind: PayloadKind, _ envelope: UnsafePointer<UInt8>?, _ envelopeLength: Int32,
    _ outPayload: UnsafeMutablePointer<UInt8>?, _ payloadCapacity: Int32,
    _ outPayloadLength: UnsafeMutablePointer<Int32>?, _ outHandle: UnsafeMutablePointer<Int64>?
) -> Int32 {
    outHandle?.pointee = 0
    outPayloadLength?.pointee = 0
    guard let outPayload, let outPayloadLength, let outHandle, Int(payloadCapacity) >= kind.wrappedLength,
          envelopeLength >= 0 else {
        return deliveryReport(DeliveryFailure(.invalidInputLength, "no room for the wrapped payload"))
    }
    guard let service = deliveryService(servicePtr) else {
        return deliveryReport(invalidServiceFailure)
    }
    // Copied once, bounded: nothing longer than an envelope is read, and what
    // is checked is what gets opened whatever the caller does to its buffer.
    let secretName: String?
    let maxLength: Int
    switch kind {
    case .dek: (secretName, maxLength) = (nil, deliveryEnvelopeMaxLength)
    case .secret(let name): (secretName, maxLength) = (name, sealedSecretMaxLength)
    }
    let bounded = min(Int(envelopeLength), maxLength + 1)
    let bytes = envelope.map { Array(UnsafeBufferPointer(start: $0, count: bounded)) } ?? []
    switch deliveryWrapEnvelope(service: service, secretName: secretName, envelopeBytes: bytes) {
    case .failure(let failure):
        return deliveryReport(failure)
    case .success(let pending):
        // No handle without the payload: the delivery is then let go.
        let copied = copyOut(pending.payload, to: outPayload, count: kind.wrappedLength)
        if copied {
            outPayloadLength.pointee = Int32(kind.wrappedLength)
            outHandle.pointee = pendingDeliveries.withLock { table -> Int64 in
                let handle = table.next
                table.next += 1
                table.open[handle] = pending
                return handle
            }
        }
        return deliveryCopied(copied)
    }
}

/// Step 11 of spec §7.1: the key file is written. Records the envelope,
/// writes event 1015 or 1017, and releases the delivery lock.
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
