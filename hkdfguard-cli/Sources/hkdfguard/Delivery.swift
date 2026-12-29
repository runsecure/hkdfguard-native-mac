// Signed, ML-KEM-encrypted DEK delivery (docs/specs/dek-delivery-v1.md): the
// command-line side.
//
//   wrap --dek-envelope-stdin | --dek-envelope-file <path>
//       takes the DEK from an envelope a pipeline sealed to this Mac's
//       delivery key and signed with a key the policy pins, in place of a
//       plaintext DEK.
//   protect --secret-envelope-stdin | --secret-envelope-file <path>
//       the same for a secret sealed under a secret name
//       (docs/specs/secret-delivery-v1.md).
//   delivery-key create | rotate | retire | show
//       manages a service's delivery key: an ML-KEM-1024 key in the Secure
//       Enclave, whose public half the pipeline seals to.
//   delivery-signer fingerprint
//       prints a signer's fingerprint, or the policy entry that pins it.
//
// A Mac opens envelopes and sealed secrets and does not make them: pipelines
// seal with the Linux tool. Envelope delivery is for user-scoped services.
//
// The envelope is checked, opened and its DEK wrapped inside the library:
// this tool hands it the envelope and receives the wrapped payload, and the
// plaintext DEK is never in this process's own code. The library functions
// below are Swift-only entry points, not part of its C ABI: hkdfguard.h
// declares none of them, and their symbols (`hkdfguard.delivery.<name>`) are
// not names a C identifier can spell. They are bound by name, as the C
// functions are, so this tool still imports nothing from the library.

import CryptoKit // delivery-signer fingerprint: SHA-256 of a public key
import Darwin
import Foundation

// MARK: - The library's Swift-only entry points

@_silgen_name("hkdfguard.delivery.plaintext_allowed")
func hkdfguardDeliveryPlaintextAllowed(_ service: UnsafePointer<CChar>?) -> Int32

@_silgen_name("hkdfguard.delivery.plaintext_secret_allowed")
func hkdfguardDeliveryPlaintextSecretAllowed(_ service: UnsafePointer<CChar>?, _ secretName: UnsafePointer<CChar>?) -> Int32

@_silgen_name("hkdfguard.delivery.key_create")
func hkdfguardDeliveryKeyCreate(
    _ service: UnsafePointer<CChar>?, _ outKey: UnsafeMutablePointer<UInt8>?, _ keyCapacity: Int32,
    _ outCreated: UnsafeMutablePointer<Int32>?
) -> Int32

@_silgen_name("hkdfguard.delivery.key_rotate")
func hkdfguardDeliveryKeyRotate(
    _ service: UnsafePointer<CChar>?, _ outKey: UnsafeMutablePointer<UInt8>?, _ keyCapacity: Int32,
    _ outPreviousID: UnsafeMutablePointer<UInt8>?, _ idCapacity: Int32
) -> Int32

@_silgen_name("hkdfguard.delivery.key_retire")
func hkdfguardDeliveryKeyRetire(
    _ service: UnsafePointer<CChar>?, _ fingerprint: UnsafePointer<UInt8>?, _ fingerprintLength: Int32
) -> Int32

@_silgen_name("hkdfguard.delivery.key_show")
func hkdfguardDeliveryKeyShow(
    _ service: UnsafePointer<CChar>?, _ previous: Int32, _ outKey: UnsafeMutablePointer<UInt8>?, _ keyCapacity: Int32
) -> Int32

@_silgen_name("hkdfguard.delivery.remove_service")
func hkdfguardDeliveryRemoveService(_ service: UnsafePointer<CChar>?) -> Int32

@_silgen_name("hkdfguard.delivery.wrap_envelope")
func hkdfguardDeliveryWrapEnvelope(
    _ service: UnsafePointer<CChar>?, _ envelope: UnsafePointer<UInt8>?, _ envelopeLength: Int32,
    _ outPayload: UnsafeMutablePointer<UInt8>?, _ payloadCapacity: Int32,
    _ outPayloadLength: UnsafeMutablePointer<Int32>?, _ outHandle: UnsafeMutablePointer<Int64>?
) -> Int32

@_silgen_name("hkdfguard.delivery.wrap_sealed_secret")
func hkdfguardDeliveryWrapSealedSecret(
    _ service: UnsafePointer<CChar>?, _ secretName: UnsafePointer<CChar>?,
    _ sealed: UnsafePointer<UInt8>?, _ sealedLength: Int32,
    _ outPayload: UnsafeMutablePointer<UInt8>?, _ payloadCapacity: Int32,
    _ outPayloadLength: UnsafeMutablePointer<Int32>?, _ outHandle: UnsafeMutablePointer<Int64>?
) -> Int32

@_silgen_name("hkdfguard.delivery.commit")
func hkdfguardDeliveryCommit(_ handle: Int64) -> Int32

@_silgen_name("hkdfguard.delivery.abandon")
func hkdfguardDeliveryAbandon(_ handle: Int64) -> Int32

@_silgen_name("hkdfguard.delivery.detail")
func hkdfguardDeliveryDetail(_ out: UnsafeMutablePointer<UInt8>?, _ capacity: Int32) -> Int32

// MARK: - Sizes (docs/specs/dek-delivery-v1.md section 4.1)

let encapsulationKeyLength = 1568    // ML-KEM-1024
let signerPublicKeyLength = 2592     // ML-DSA-87
// One byte more than the longest envelope (8919 + a 128-byte service name),
// so an over-long input is seen to be one without reading the rest of it.
let maxEnvelopeReadLength = 9048
// The same for a sealed secret (9146 + a 128-byte service name + a 64-byte
// secret name).
let maxSealedSecretReadLength = 9339

// The DER SubjectPublicKeyInfo prefix for id-ml-dsa-87; the key follows it.
let mldsa87SubjectPublicKeyInfoPrefix: [UInt8] = [
    0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0A, 0x21, 0x00,
]

// MARK: - Failures

// The sentence the library left for its last failure.
func deliveryDetail() -> String {
    var buffer = [UInt8](repeating: 0, count: 1024)
    let count = buffer.withUnsafeMutableBufferPointer { hkdfguardDeliveryDetail($0.baseAddress, Int32($0.count)) }
    return String(decoding: buffer.prefix(Int(max(0, count))), as: UTF8.self)
}

// A delivery failure, as an error: the library's sentence, then the reason
// code by name and number (section 10), which is what a script matches on.
func deliveryError(_ code: Int32) -> CLIError {
    let detail = deliveryDetail()
    let name = statusNames[code] ?? "status"
    return CLIError("\(detail.isEmpty ? describeStatus(code) : detail) (\(name), \(code))")
}

// MARK: - Arguments

enum DeliveryKeyOutput {
    case file(String) // --public-key-out <path>: the raw 1568-byte key
    case stdout       // --stdout: the key as one line of base64
}

enum DeliveryKeyAction {
    case create(publicKeyOut: String)
    case rotate(publicKeyOut: String)
    case retire(fingerprint: [UInt8])
    case show(output: DeliveryKeyOutput, previous: Bool)
}

struct DeliveryKeyArgs {
    var serviceName: String
    var action: DeliveryKeyAction
}

struct DeliverySignerArgs {
    var publicKeyPath: String
    /// With a service name the policy entry is printed, not the bare fingerprint.
    var serviceName: String?
}

let deliveryKeyActions = "`create`, `rotate`, `retire` or `show`"

func parseDeliveryKey(_ arguments: [String]) throws -> Command {
    var rest = arguments
    guard let action = rest.first else {
        throw CLIError("delivery-key: missing action: expected \(deliveryKeyActions)")
    }
    rest.removeFirst()
    if action == "--help" || action == "-h" {
        return .help
    }
    guard ["create", "rotate", "retire", "show"].contains(action) else {
        throw CLIError("delivery-key: unknown action \"\(action)\": expected \(deliveryKeyActions)")
    }

    var serviceName: String?
    var publicKeyOut: String?
    var fingerprint: [UInt8]?
    var toStdout = false
    var previous = false

    var iterator = rest.makeIterator()
    while let arg = iterator.next() {
        switch arg {
        case "--help", "-h":
            return .help
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", parseServiceName(arg, &iterator))
        case "--public-key-out", "--fingerprint", "-fp", "--stdout", "--previous":
            switch (arg, action) {
            case ("--public-key-out", "create"), ("--public-key-out", "rotate"), ("--public-key-out", "show"):
                try setOnce(&publicKeyOut, "--public-key-out", flagValue(arg, "--public-key-out", &iterator))
            case ("--fingerprint", "retire"), ("-fp", "retire"):
                let value = try flagValue(arg, "--fingerprint", &iterator)
                try setOnce(&fingerprint, "--fingerprint", parseFingerprintHex(value))
            case ("--stdout", "show"):
                try setOnce(&toStdout, "--stdout")
            case ("--previous", "show"):
                try setOnce(&previous, "--previous")
            default:
                throw CLIError("\(arg) is not valid for `delivery-key \(action)`")
            }
        default:
            throw CLIError("unrecognized argument for `delivery-key \(action)`: \(arg)")
        }
    }

    guard let serviceName else {
        throw CLIError("delivery-key \(action): missing required --service-name|-sn")
    }
    switch action {
    case "create", "rotate":
        guard let publicKeyOut else {
            throw CLIError("delivery-key \(action): missing required --public-key-out <path> (where to write the public key the pipeline seals to)")
        }
        return .deliveryKey(DeliveryKeyArgs(
            serviceName: serviceName,
            action: action == "create" ? .create(publicKeyOut: publicKeyOut) : .rotate(publicKeyOut: publicKeyOut)))
    case "retire":
        guard let fingerprint else {
            throw CLIError("delivery-key retire: missing required --fingerprint|-fp (the previous delivery key's 64-hex-character fingerprint, as printed by rotate)")
        }
        return .deliveryKey(DeliveryKeyArgs(serviceName: serviceName, action: .retire(fingerprint: fingerprint)))
    default: // show
        switch (publicKeyOut, toStdout) {
        case (let path?, false):
            return .deliveryKey(DeliveryKeyArgs(serviceName: serviceName, action: .show(output: .file(path), previous: previous)))
        case (nil, true):
            return .deliveryKey(DeliveryKeyArgs(serviceName: serviceName, action: .show(output: .stdout, previous: previous)))
        default:
            throw CLIError("delivery-key show: give exactly one of --public-key-out <path> or --stdout")
        }
    }
}

func parseDeliverySigner(_ arguments: [String]) throws -> Command {
    var rest = arguments
    guard let action = rest.first else {
        throw CLIError("delivery-signer: missing action: expected `fingerprint`")
    }
    rest.removeFirst()
    if action == "--help" || action == "-h" {
        return .help
    }
    guard action == "fingerprint" else {
        throw CLIError("delivery-signer: unknown action \"\(action)\": expected `fingerprint`")
    }
    var publicKeyPath: String?
    var serviceName: String?
    var iterator = rest.makeIterator()
    while let arg = iterator.next() {
        switch arg {
        case "--help", "-h":
            return .help
        case "--public-key":
            try setOnce(&publicKeyPath, "--public-key", flagValue(arg, "--public-key", &iterator))
        case "--service-name", "-sn":
            try setOnce(&serviceName, "--service-name", parseServiceName(arg, &iterator))
        default:
            throw CLIError("unrecognized argument for `delivery-signer fingerprint`: \(arg)")
        }
    }
    guard let publicKeyPath else {
        throw CLIError("delivery-signer fingerprint: missing required --public-key <path>")
    }
    return .deliverySigner(DeliverySignerArgs(publicKeyPath: publicKeyPath, serviceName: serviceName))
}

// MARK: - Reading public input

// Reads at most `limit` bytes from `fd`, stopping at end of input.
func readBounded(fd: Int32, limit: Int, flag: String, what: String) throws -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: limit)
    var total = 0
    while total < limit {
        let n = bytes.withUnsafeMutableBytes { read(fd, $0.baseAddress! + total, limit - total) }
        if n < 0 && errno == EINTR { continue }
        guard n >= 0 else {
            throw CLIError("\(flag): failed to read \(what): \(String(cString: strerror(errno)))")
        }
        if n == 0 { break }
        total += n
    }
    return Array(bytes.prefix(total))
}

// Opens a file of public bytes -- an envelope, a signer's public key -- for
// reading: a regular file, never a symbolic link, and never a FIFO or device
// that could hang the read. Its owner, mode and folders are not checked:
// what it holds is not secret, and an envelope's signature is what
// authenticates it.
func openPublicInputFile(_ path: String, flag: String) throws -> Int32 {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else {
        let code = errno
        throw CLIError(code == ELOOP
            ? "\(flag): \(path) is a symbolic link; give the file itself"
            : "\(flag): failed to open \(path): \(String(cString: strerror(code)))")
    }
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else {
        close(fd)
        throw CLIError("\(flag): \(path) is not a regular file")
    }
    return fd
}

// The envelope or sealed secret, as raw bytes: not base64, and no trailing
// newline stripped. The library decides whether it is one.
func readEnvelope(_ source: EnvelopeSource, _ item: WrapItem) throws -> [UInt8] {
    let flag = source.flag(item)
    let limit = item.isSecret ? maxSealedSecretReadLength : maxEnvelopeReadLength
    switch source {
    case .stdin:
        guard isatty(STDIN_FILENO) != 1 else {
            throw CLIError("\(flag): refusing to read \(item.isSecret ? "a sealed secret" : "an envelope") from an interactive terminal: it is binary; pipe it in, or use \(item.flagPrefix)-envelope-file <path>")
        }
        return try readBounded(fd: STDIN_FILENO, limit: limit, flag: flag, what: "standard input")
    case .file(let path):
        let fd = try openPublicInputFile(path, flag: flag)
        defer { close(fd) }
        return try readBounded(fd: fd, limit: limit, flag: flag, what: path)
    }
}

// MARK: - wrap

// Refuses a plaintext DEK for a service the policy's DeliveryRequireSigned
// covers, or a plaintext secret for one its DeliveryRequireSignedSecrets
// does -- before it is read, and before the key file's path is looked
// at. The library decides, and audits the refusal (event 2013).
func refusePlaintextIfSignedDeliveryIsRequired(service: String, item: WrapItem) throws {
    let rc = service.withCString { servicePtr in
        item.secretName?.withCString { hkdfguardDeliveryPlaintextSecretAllowed(servicePtr, $0) }
            ?? hkdfguardDeliveryPlaintextAllowed(servicePtr)
    }
    guard rc == HKDFGuardStatus.success.rawValue else {
        throw deliveryError(rc)
    }
}

// Has the library check the envelope or sealed secret, open it and wrap what
// it holds (steps 0 to 9 of section 7.1). Returns the wrapped payload and the handle of the pending
// delivery, which holds the delivery lock until it is committed or abandoned.
func wrapEnvelope(service: String, item: WrapItem, envelope: [UInt8]) throws -> (payload: [UInt8], handle: Int64) {
    var payload = [UInt8](repeating: 0, count: item.payloadLength)
    var payloadLength: Int32 = 0
    var handle: Int64 = 0
    let rc = service.withCString { servicePtr in
        envelope.withUnsafeBufferPointer { envelopeBytes in
            payload.withUnsafeMutableBufferPointer { out in
                guard let secretName = item.secretName else {
                    return hkdfguardDeliveryWrapEnvelope(
                        servicePtr, envelopeBytes.baseAddress, Int32(envelopeBytes.count),
                        out.baseAddress, Int32(out.count), &payloadLength, &handle)
                }
                return secretName.withCString {
                    hkdfguardDeliveryWrapSealedSecret(
                        servicePtr, $0, envelopeBytes.baseAddress, Int32(envelopeBytes.count),
                        out.baseAddress, Int32(out.count), &payloadLength, &handle)
                }
            }
        }
    }
    guard rc == HKDFGuardStatus.success.rawValue else {
        if rc == HKDFGuardStatus.kekNotFound.rawValue {
            throw CLIError("no KEK exists for service \"\(service)\"; run `\(programName) provision --service-name \(service)` first")
        }
        throw deliveryError(rc)
    }
    return (Array(payload.prefix(Int(payloadLength))), handle)
}

// MARK: - retire

// After a user-scoped KEK is retired: the service's delivery keys and replay
// state go with it. A failure is reported and does not undo the retirement.
func removeDeliveryKeysAfterRetire(service: String) throws {
    let rc = service.withCString { hkdfguardDeliveryRemoveService($0) }
    guard rc == HKDFGuardStatus.success.rawValue else {
        throw CLIError("the KEK was retired, but the service's delivery keys or replay state could not all be removed: \(deliveryError(rc))")
    }
}

// MARK: - delivery-key

// Checked before a key is made, so a path that cannot be written costs
// nothing: the name must be free. The folder is reached as `wrap` reaches
// its key file's (openRealFolder): no symbolic link above it but macOS's own
// root-owned ones (security review C4).
func requireFreeOutputPath(_ path: String, flag: String) throws {
    let folder = try openRealFolder(path, what: flag)
    defer { folder.close() }
    var st = stat()
    if fstatat(folder.fd, folder.leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 {
        throw CLIError("\(flag): \(path) already exists; a public key file is never replaced")
    }
    guard errno == ENOENT else {
        throw CLIError("\(flag): cannot examine \(path): \(String(cString: strerror(errno)))")
    }
}

// Writes a public key file: mode 0644, never replacing a file. Created and,
// if not written in full, removed within the checked folder (openat,
// unlinkIfStillSame), so a folder swapped for a link meanwhile redirects
// neither.
func writePublicKeyFile(_ path: String, bytes: [UInt8], flag: String) throws {
    let folder = try openRealFolder(path, what: flag)
    defer { folder.close() }
    // O_EXCL: a file that appeared since requireFreeOutputPath looked is
    // never replaced ("File exists").
    let fd = openat(folder.fd, folder.leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o644)
    guard fd >= 0 else {
        throw CLIError("\(flag): failed to create \(path): \(String(cString: strerror(errno)))")
    }
    // A file that was not written in full is removed: no partial key is
    // left. Only while the name is still this file: one someone put there
    // since is left alone.
    var written = false
    defer {
        if !written { _ = unlinkIfStillSame(folder, fd: fd) }
        close(fd)
    }
    // 0644 whatever the umask. On a file this process has just created this
    // does not fail; were it to, the file would keep the stricter mode the
    // umask gave it, which is no less safe for a public key.
    _ = fchmod(fd, 0o644)
    try bytes.withUnsafeBufferPointer { try writeAll(fd: fd, bytes: $0, context: path) }
    written = true
}

func deliveryKeyFingerprint(_ encapsulationKey: [UInt8]) -> String {
    hexString(Array(SHA256.hash(data: encapsulationKey)))
}

func runDeliveryKey(_ args: DeliveryKeyArgs) throws {
    try validateServiceCharset(args.serviceName)
    let service = args.serviceName.lowercased()
    var key = [UInt8](repeating: 0, count: encapsulationKeyLength)

    switch args.action {
    case .create(let out):
        try requireFreeOutputPath(out, flag: "--public-key-out")
        var created: Int32 = 0
        let rc = service.withCString { servicePtr in
            key.withUnsafeMutableBufferPointer { hkdfguardDeliveryKeyCreate(servicePtr, $0.baseAddress, Int32($0.count), &created) }
        }
        guard rc == HKDFGuardStatus.success.rawValue else { throw deliveryError(rc) }
        let fingerprint = deliveryKeyFingerprint(key)
        writeStderr(created == 1
            ? "delivery key created for service \"\(service)\" (keychain: \(keychainModeName()))\n"
            : "service \"\(service)\" already has a delivery key; nothing was created (keychain: \(keychainModeName())). Confirm the fingerprint below is the one you recorded: in legacy keychain mode another process of this user could have created it\n")
        do {
            try writePublicKeyFile(out, bytes: key, flag: "--public-key-out")
        } catch {
            throw CLIError("\(error); the delivery key exists (fingerprint \(fingerprint)): write its public key with `\(programName) delivery-key show --service-name \(service) --public-key-out <path>`")
        }
        writeStderr("public key written to \(out) (\(key.count) bytes); pin the fingerprint in the pipeline: seal-dek --to-fingerprint\n")
        print(fingerprint)

    case .rotate(let out):
        try requireFreeOutputPath(out, flag: "--public-key-out")
        var previousID = [UInt8](repeating: 0, count: fingerprintLength)
        let rc = service.withCString { servicePtr in
            key.withUnsafeMutableBufferPointer { keyOut in
                previousID.withUnsafeMutableBufferPointer { idOut in
                    hkdfguardDeliveryKeyRotate(servicePtr, keyOut.baseAddress, Int32(keyOut.count), idOut.baseAddress, Int32(idOut.count))
                }
            }
        }
        guard rc == HKDFGuardStatus.success.rawValue else { throw deliveryError(rc) }
        let fingerprint = deliveryKeyFingerprint(key)
        let previous = hexString(previousID)
        writeStderr("delivery key rotated for service \"\(service)\" (keychain: \(keychainModeName()))\n")
        writeStderr("previous key: \(previous) -- envelopes sealed to it are still accepted. Once the pipeline seals to the new key, remove it: \(programName) delivery-key retire --service-name \(service) --fingerprint \(previous)\n")
        do {
            try writePublicKeyFile(out, bytes: key, flag: "--public-key-out")
        } catch {
            throw CLIError("\(error); the new delivery key exists (fingerprint \(fingerprint)): write its public key with `\(programName) delivery-key show --service-name \(service) --public-key-out <path>`")
        }
        writeStderr("public key written to \(out) (\(key.count) bytes)\n")
        print(fingerprint)

    case .retire(let fingerprint):
        let rc = service.withCString { servicePtr in
            fingerprint.withUnsafeBufferPointer { hkdfguardDeliveryKeyRetire(servicePtr, $0.baseAddress, Int32($0.count)) }
        }
        guard rc == HKDFGuardStatus.success.rawValue else { throw deliveryError(rc) }
        print("retired previous delivery key \(hexString(fingerprint)) for service \"\(service)\"; envelopes sealed to it are no longer accepted")

    case .show(let output, let previous):
        if case .file(let out) = output {
            try requireFreeOutputPath(out, flag: "--public-key-out")
        }
        let rc = service.withCString { servicePtr in
            key.withUnsafeMutableBufferPointer { hkdfguardDeliveryKeyShow(servicePtr, previous ? 1 : 0, $0.baseAddress, Int32($0.count)) }
        }
        guard rc == HKDFGuardStatus.success.rawValue else { throw deliveryError(rc) }
        let fingerprint = deliveryKeyFingerprint(key)
        switch output {
        case .file(let out):
            try writePublicKeyFile(out, bytes: key, flag: "--public-key-out")
            print(fingerprint)
        case .stdout:
            print(Data(key).base64EncodedString())
            writeStderr("\(fingerprint)\n")
        }
    }
}

// MARK: - delivery-signer fingerprint

// The raw ML-DSA-87 public key in `bytes`: that key itself, or the key inside
// its DER SubjectPublicKeyInfo. The two are told apart by length.
func rawSignerPublicKey(_ bytes: [UInt8], path: String) throws -> [UInt8] {
    if bytes.count == signerPublicKeyLength {
        return bytes
    }
    let prefix = mldsa87SubjectPublicKeyInfoPrefix
    guard bytes.count == prefix.count + signerPublicKeyLength, Array(bytes.prefix(prefix.count)) == prefix else {
        throw CLIError("--public-key: \(path) is not an ML-DSA-87 public key: expected \(signerPublicKeyLength) raw bytes, or its \(prefix.count + signerPublicKeyLength)-byte DER SubjectPublicKeyInfo, and it is \(bytes.count) bytes")
    }
    return Array(bytes.dropFirst(prefix.count))
}

// Needs no policy, keychain or Secure Enclave, and reads none of them: it
// works on any Mac, whatever state its policy is in.
func runDeliverySigner(_ args: DeliverySignerArgs) throws {
    if let serviceName = args.serviceName {
        try validateServiceCharset(serviceName)
    }
    let fd = try openPublicInputFile(args.publicKeyPath, flag: "--public-key")
    defer { close(fd) }
    // One byte more than the longest form, so a longer file is seen to be one.
    let limit = mldsa87SubjectPublicKeyInfoPrefix.count + signerPublicKeyLength + 1
    let bytes = try readBounded(fd: fd, limit: limit, flag: "--public-key", what: args.publicKeyPath)
    let key = try rawSignerPublicKey(bytes, path: args.publicKeyPath)
    let fingerprint = hexString(Array(SHA256.hash(data: key)))
    guard let serviceName = args.serviceName else {
        print(fingerprint)
        return
    }
    // The entry to put inside the policy's DeliveryPinnedSigners dictionary.
    print("<key>\(serviceName.lowercased())</key>")
    print("<array><string>\(fingerprint)</string></array>")
}
