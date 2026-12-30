//
//  HkdfGuardCommandLineToolTests.swift
//  HkdfGuardNativeMacOSTests
//

import Testing
import Foundation
import CryptoKit
@testable import HkdfGuardNativeMacOS

/// Exercises the actual `hkdfguard` command-line tool
/// (`../hkdfguard-cli`) as a real, separate process — not the
/// `hkdfguard_wrap_dek` C ABI function it calls internally, which every
/// other test in this suite already covers directly. This is the one
/// place that answers "does the tool a real caller runs actually work,
/// end to end": argument parsing, file I/O (permissions, `--force`
/// overwrite/secure-delete), exit codes, and — the scenario this file
/// exists for — that a DEK wrapped by that separate process can be
/// recovered by *application code* (the library, called directly here the
/// same way a consuming app would) via `hkdfguard_unwrap_dek`.
///
/// That last point works correctly (byte-for-byte, proven below) but is
/// NOT free of ceremony: the CLI tool and this test host are
/// two differently-signed binaries, and the Secure Enclave key the CLI
/// creates is persisted as an ordinary keychain item with no shared
/// `kSecAttrAccessGroup` (see the comment in
/// HkdfGuardNativeMacOS.entitlements on why not). Its default ACL
/// therefore trusts exactly the creating binary's code signature, or
/// falls back to an interactive macOS keychain-access prompt for anyone
/// else, as the system log (`log show`) shows:
///
///   securityd: displaying keychain prompt for .../xctest(59175);
///   ACL: ThresholdAclSubject(1 of 2)
///     [CodeSignatureAclSubject[path: .../hkdfguard]]
///     [KeychainPromptAclSubject(desc: com.hkdfguard.tests.cli.roundtrip.1)]
///
/// The first time this test host (as a new, not-yet-approved requesting
/// identity) reads a keychain item the CLI created, that prompt appears
/// and blocks until a human clicks it, indefinitely in an unattended run.
/// Once approved, that identity stays trusted: later CLI→app round trips
/// complete in seconds. See `interactiveKeychainAccessEnabled` below for
/// how the affected tests are gated because of this.
///
/// This is not just a test-environment quirk: it's the same prompt a real
/// differently-signed consuming application would hit in production
/// unwrapping a DEK the CLI provisioned, absent a shared keychain-access-
/// group entitlement between them.
///
/// Separately: the *first* CLI subprocess launch after a freshly built
/// binary takes several seconds longer than later launches —
/// Gatekeeper's first-launch check, most likely — independent of the
/// keychain-prompt issue above. `toolsBuilt`
/// below deliberately builds the tool once, up front, outside of any
/// individual test's timing, so that one-time cost doesn't land on
/// whichever test happens to run first.
///
/// `.serialized` for the same Secure Enclave/SEP concurrency reason as
/// `HkdfGuardNativeMacOSWrapUnwrapTests`. Every test that actually
/// exercises the CLI's wrap path is additionally gated on
/// `SecureEnclave.isAvailable` — see `secureEnclaveAvailableComment` below
/// — so this suite degrades gracefully to just its pure argument-handling
/// tests (`cliRejects*`, `cliPrintsUsageOnHelp`) on a CI/VM runner with no
/// real Secure Enclave, rather than failing outright.
@Suite(.serialized)
struct HkdfGuardCommandLineToolTests {

    // MARK: - Opt-in gate for tests that cross the CLI -> application-code
    // keychain boundary

    /// Set `HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS=1` in the test host's
    /// environment to opt into the tests below gated on this. In Xcode,
    /// enable the (pre-defined, disabled) variable in the scheme's Test
    /// action. From the command line, `xcodebuild` forwards only variables
    /// prefixed `TEST_RUNNER_` to the test process, prefix stripped:
    /// `TEST_RUNNER_HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS=1 xcodebuild test ...`.
    /// A bare `HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS=1 xcodebuild test`
    /// is silently dropped and the tests stay skipped. They're excluded
    /// from the default run — rather than left enabled and just slow —
    /// because the *first* time they run against a keychain/machine that
    /// hasn't already approved this test host's identity, macOS shows a
    /// real interactive keychain-access prompt (see the suite's doc
    /// comment above) that nothing here can dismiss automatically. Be
    /// present to click "Allow" once when running these; after that
    /// approval, reruns are fast.
    private static let interactiveKeychainAccessEnabled =
        ProcessInfo.processInfo.environment["HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS"] != nil

    private static let interactiveKeychainAccessComment: Comment =
        "requires a one-time interactive keychain approval; set HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS=1 to opt in — see this suite's doc comment"

    /// The cross-process round trips below read, in *this* process, a KEK
    /// the bare SwiftPM-built CLI created. That CLI is a plain Mach-O with
    /// no entitlements, so it always runs in legacy keychain mode; the read
    /// can only succeed if this host runs in legacy mode too (the two
    /// keychains are disjoint). Hosted in the entitled HkdfGuardNativeMacOSTestHost app
    /// these are skipped, and the data-protection equivalent -- provisioned
    /// by the *bundled* CLI, no prompt involved -- runs instead (see the end
    /// of this file).
    private static let legacyCrossProcessRoundTripEnabled =
        interactiveKeychainAccessEnabled && hkdfguardKeychainMode == .legacy

    /// Every test below that actually runs the CLI's wrap path needs a
    /// real Secure Enclave — on a CI/VM runner (`SecureEnclave.isAvailable
    /// == false`), the CLI itself would fail with `enclaveUnavailable` before
    /// any of what these tests are checking even comes into play. Folded
    /// into `interactiveKeychainAccessEnabled` below for the four tests
    /// that need both gates; used alone for the one default-running test
    /// that wraps but doesn't cross the interactive-keychain boundary.
    private static let secureEnclaveAvailableComment: Comment =
        "requires a real Secure Enclave — not available on CI/VM runners; run on real Mac hardware before committing/requesting a build"

    /// The tests that have the CLI provision a KEK also need macOS 26: the
    /// CLI provisions the default suite, ML-KEM, and fails before macOS 26
    /// rather than falling back. Its policy comes only from the root-owned
    /// policy files, so a test can't opt it into P-256 the way the
    /// in-process suite does.
    private static let cliCanProvision: Bool = {
        guard #available(macOS 26.0, *) else { return false }
        return SecureEnclave.isAvailable
    }()

    private static let cliCanProvisionComment: Comment =
        "requires a real Secure Enclave and macOS 26 (the CLI provisions ML-KEM by default; before macOS 26 that needs a KekSuite P-256 policy file) — run on real Mac hardware before committing/requesting a build"

    private static let interactiveKeychainAndSecureEnclaveComment: Comment =
        "requires a real Secure Enclave and a one-time interactive keychain approval; set HKDFGUARD_RUN_INTERACTIVE_KEYCHAIN_TESTS=1 on real Mac hardware to opt in — see this suite's doc comment"

    // MARK: - Locating and building the tool this suite exercises

    private static let dekLength = 32

    // This file lives at <repo>/HkdfGuardNativeMacOSTests/…, so
    // its own path is a stable way to find the repo root regardless of
    // where/how the test bundle itself is run from — the same technique
    // hkdfguard-cli/Package.swift uses to locate the dylib it
    // links against.
    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // HkdfGuardNativeMacOSTests/
        .deletingLastPathComponent() // repo root

    private static let dylibPath = repoRoot
        .appendingPathComponent("build/Release/libhkdfguard.dylib")
        .path

    private static let cliPackageDir = repoRoot
        .appendingPathComponent("hkdfguard-cli")

    private static let cliExecutablePath = repoRoot
        .appendingPathComponent("hkdfguard-cli/.build/release/hkdfguard")
        .path

    private struct ToolBuildError: Error, CustomStringConvertible {
        let description: String
    }

    /// Starts reading `handle` to EOF on a background queue immediately and
    /// returns a closure that blocks until that read completes and hands
    /// back the bytes. Used by `run` below so both of a child's output
    /// pipes are drained *while* it runs — see the comment there.
    private static func drainInBackground(_ handle: FileHandle) -> () -> Data {
        let done = DispatchGroup()
        var data = Data()
        done.enter()
        DispatchQueue.global(qos: .utility).async {
            data = handle.readDataToEndOfFile()
            done.leave()
        }
        return {
            done.wait()
            return data
        }
    }

    /// Runs `arguments` to completion and returns its exit code plus
    /// captured stdout/stderr.
    ///
    /// Both pipes are drained concurrently, from the moment the child
    /// starts, and `waitUntilExit` is only called after that draining is
    /// under way. Reading a pipe only *after* the child exits deadlocks as
    /// soon as the child writes more than the pipe's buffer (64KB on
    /// macOS): the child blocks in `write(2)` waiting for a reader, the
    /// parent blocks in `waitUntilExit` waiting for the child. The CLI
    /// itself writes a line or two, but this same helper also launches
    /// `xcodebuild` and `swift build` (via `buildDylib`/
    /// `buildCLI`), whose logs are far larger than 64KB: read late, the
    /// nested Release-dylib build would block in `write` on a full pipe
    /// with this test host parked in `waitUntilExit`, and the CLI tests
    /// would appear to hang.
    ///
    /// `stdin`, when given, is written to the child's standard input and
    /// then closed; otherwise the child's stdin is /dev/null, so no child
    /// can ever block waiting on this test host's inherited stdin.
    @discardableResult
    private static func run(_ executableURL: URL, _ arguments: [String], currentDirectory: URL? = nil, stdin: Data? = nil) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let result = try runData(executableURL, arguments, currentDirectory: currentDirectory, stdin: stdin)
        let stdout = String(data: result.stdout, encoding: .utf8) ?? ""
        let stderr = String(data: result.stderr, encoding: .utf8) ?? ""
        return (result.exitCode, stdout, stderr)
    }

    /// `run`, with stdout and stderr as the exact bytes the child wrote.
    private static func runData(_ executableURL: URL, _ arguments: [String], currentDirectory: URL? = nil, stdin: Data? = nil) throws -> (exitCode: Int32, stdout: Data, stderr: Data) {
        let process = Process()
        process.executableURL = executableURL
        process.arguments = arguments
        if let currentDirectory {
            process.currentDirectoryURL = currentDirectory
        }

        // Process() inherits the parent's environment by default — here,
        // the xctest host's. Xcode points that host's DYLD_LIBRARY_PATH/
        // DYLD_FRAMEWORK_PATH at its own DerivedData Products directory so
        // the test bundle can find HkdfGuardNativeMacOS.framework;
        // dyld's DYLD_LIBRARY_PATH override resolves @rpath/<leaf-name>
        // against *any* matching filename found there first, ahead of a
        // launched executable's own embedded rpath. A stale, same-named
        // dylib in that DerivedData directory would be silently loaded by
        // the CLI subprocess launched below instead of the current one at
        // build/Release, so the test would exercise the wrong library.
        // Stripping DYLD_* here removes that whole class of environment
        // leakage regardless of what DerivedData happens to contain.
        var environment = ProcessInfo.processInfo.environment
        for key in environment.keys where key.hasPrefix("DYLD_") {
            environment.removeValue(forKey: key)
        }
        process.environment = environment
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        let stdinPipe: Pipe?
        if stdin != nil {
            stdinPipe = Pipe()
            process.standardInput = stdinPipe
        } else {
            stdinPipe = nil
            process.standardInput = FileHandle.nullDevice
        }

        try process.run()
        let stdoutBytes = drainInBackground(stdoutPipe.fileHandleForReading)
        let stderrBytes = drainInBackground(stderrPipe.fileHandleForReading)
        if let stdinPipe, let stdin {
            // Small payloads only (a base64 DEK), well under the pipe buffer,
            // so this write can't block; close signals EOF to the child.
            stdinPipe.fileHandleForWriting.write(stdin)
            try? stdinPipe.fileHandleForWriting.close()
        }
        process.waitUntilExit()
        return (process.terminationStatus, stdoutBytes(), stderrBytes())
    }

    /// Builds the Release dylib and the CLI once per test run. Always
    /// invoked, not skipped when binaries already exist: both builds are
    /// incremental, and skipping them would let the suite silently test a
    /// stale CLI that doesn't match its source.
    private static let toolsBuilt: Result<Void, Error> = Result {
        try buildDylib()
        try buildCLI()
    }

    private static func buildDylib() throws {
        let result = try run(
            URL(fileURLWithPath: "/usr/bin/xcodebuild"),
            [
                "-project", repoRoot.appendingPathComponent("HkdfGuardNativeMacOS.xcodeproj").path,
                "-target", "HkdfGuardNativeMacOSDylib",
                "-configuration", "Release",
                "build"
            ],
            currentDirectory: repoRoot
        )
        guard result.exitCode == 0, FileManager.default.fileExists(atPath: dylibPath) else {
            throw ToolBuildError(description: "failed to build HkdfGuardNativeMacOSDylib (exit \(result.exitCode)):\n\(result.stdout)\n\(result.stderr)")
        }
    }

    /// Builds the `hkdfguard` executable via SwiftPM. Must run
    /// after `buildDylib()` — the tool links against the dylib's fixed path
    /// at build time (see its own Package.swift) as well as at run time via
    /// `-rpath`.
    private static func buildCLI() throws {
        let result = try run(
            URL(fileURLWithPath: "/usr/bin/env"),
            ["swift", "build", "-c", "release"],
            currentDirectory: cliPackageDir
        )
        guard result.exitCode == 0, FileManager.default.fileExists(atPath: cliExecutablePath) else {
            throw ToolBuildError(description: "failed to build hkdfguard (exit \(result.exitCode)):\n\(result.stdout)\n\(result.stderr)")
        }
    }

    /// Runs the built `hkdfguard` executable with
    /// `arguments`, building it first if needed.
    private static func runCLI(_ arguments: [String], stdin: Data? = nil) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        try toolsBuilt.get()
        return try run(URL(fileURLWithPath: cliExecutablePath), arguments, stdin: stdin)
    }

    /// Runs the CLI's `provision` command for `service` and asserts it
    /// succeeded. Since `wrap` never creates a KEK, every test that expects
    /// a wrap to succeed calls this first -- exactly as a real operator must.
    private static func provision(service: String, sourceLocation: SourceLocation = #_sourceLocation) throws {
        let result = try runCLI(["provision", "--service-name", service])
        #expect(result.exitCode == 0, "provision failed: \(result.stderr)", sourceLocation: sourceLocation)
    }

    // MARK: - Helpers shared with the round-trip/tamper tests

    private static func randomDEK() -> [UInt8] {
        (0..<dekLength).map { _ in UInt8.random(in: .min ... .max) }
    }

    /// `dek` as the CLI's `--dek-stdin` input: base64 plus the trailing
    /// newline `echo`/a piped tool would send. The CLI deliberately has no
    /// way to take a DEK as an argument, so this is how every test that
    /// supplies its own DEK feeds it in.
    private static func base64Stdin(_ dek: [UInt8]) -> Data {
        Data((Data(dek).base64EncodedString() + "\n").utf8)
    }

    /// Deletes the keychain item for `service`, via the `security` CLI
    /// rather than a direct `SecItemDelete` call. This isn't stylistic:
    /// every KEK this suite needs to clean up was created by the separate,
    /// differently-signed `hkdfguard` process, and a plain
    /// `SecItemDelete` from *this* process (the test host) against such an
    /// item fails outright, returning errSecInvalidOwnerEdit (-25244, "Invalid attempt
    /// to change the owner of this item"), silently, no interactive prompt
    /// at all (unlike the *read* path — see the suite's doc comment).
    /// `/usr/bin/security`, an Apple-signed platform binary, has broader
    /// keychain trust than an arbitrary third-party process and reliably
    /// succeeds where `SecItemDelete` here does not.
    private static func deleteKEK(service: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        // Lowercased to match what the library actually stored (it
        // normalizes `service` before any keychain use).
        process.arguments = ["delete-generic-password", "-s", service.lowercased(), "-a", hkdfguardKeychainAccount]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try? process.run()
        process.waitUntilExit()
    }

    /// Whether a keychain item exists for `service`. Via the `security` CLI
    /// for the same cross-process reason as `deleteKEK` above; this is an
    /// attribute lookup only (no `-w`/`-g`, so the item's data is never
    /// read and no ACL prompt can be triggered).
    private static func kekItemExists(service: String) -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        process.arguments = ["find-generic-password", "-s", service.lowercased(), "-a", hkdfguardKeychainAccount]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try? process.run()
        process.waitUntilExit()
        return process.terminationStatus == 0
    }

    /// The "application code" side of every test below: calls
    /// `hkdfguard_unwrap_dek` directly, exactly the way any Swift/C/other
    /// consumer of this library would, on whatever bytes the CLI tool
    /// wrote to disk.
    private static func unwrapInApplicationCode(
        _ wrapped: [UInt8],
        service: String
    ) -> (status: Int32, dek: [UInt8]) {
        var out = [UInt8](repeating: 0, count: 1024)
        var outLen = Int32(out.count)
        let status = service.withCString { serviceCStr in
            wrapped.withUnsafeBufferPointer { wrappedBuf in
                out.withUnsafeMutableBufferPointer { outBuf in
                    hkdfguard_unwrap_dek(
                        servicePtr: serviceCStr,
                        wrappedPtr: wrappedBuf.baseAddress!,
                        wrappedLen: Int32(wrapped.count),
                        outPtr: outBuf.baseAddress!,
                        outLen: &outLen
                    )
                }
            }
        }
        return (status, Array(out.prefix(Int(max(outLen, 0)))))
    }

    /// Writes `contents` to `path` as a `--dek-file` the CLI accepts: a
    /// regular file owned by this user, mode 0600 (the Linux tool's rule).
    private static func writeDekFile(_ contents: Data, to path: String, mode: Int = 0o600) throws {
        try contents.write(to: URL(fileURLWithPath: path))
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: path)
    }

    /// Where the CLI tests keep key files: a folder of this run's own in
    /// `~/.hkdfguard`, which in development mode is a folder key files may
    /// be in. The library reads a key file from nowhere else
    /// (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS), and these tests run the Release
    /// tool and library, which have no test seam to add the temporary
    /// folder. The home is the user database's, as the library's is. Run
    /// folders left by earlier runs more than a day old are removed.
    static let keyFileTestFolder: URL = {
        let home = getpwuid(geteuid()).map { String(cString: $0.pointee.pw_dir) } ?? NSHomeDirectory()
        let root = URL(fileURLWithPath: home).appendingPathComponent(".hkdfguard", isDirectory: true)
        _ = mkdir(root.path, 0o700) // or it exists already
        let stale = Date().addingTimeInterval(-86_400)
        for entry in (try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
        where entry.lastPathComponent.hasPrefix("cli-tests-") {
            if let modified = try? entry.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate, modified < stale {
                try? FileManager.default.removeItem(at: entry)
            }
        }
        let run = root.appendingPathComponent("cli-tests-\(UUID().uuidString)", isDirectory: true)
        _ = mkdir(run.path, 0o700)
        return run
    }()

    /// A file path in `keyFileTestFolder`, not yet created.
    private static func makeTempFilePath() -> String {
        keyFileTestFolder.appendingPathComponent("hkdfguard-cli-test-\(UUID().uuidString).bin").path
    }

    /// A new folder of the test's own, in `keyFileTestFolder`, for tests that
    /// check what else `wrap` leaves beside the key file: the shared folder
    /// holds other, concurrently running tests' files too.
    private static func makeTempFolder() throws -> String {
        let folder = keyFileTestFolder.appendingPathComponent("hkdfguard-cli-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        return folder.path
    }

    // MARK: - Round trip: CLI wraps, application code decrypts

    @Test(.enabled(if: legacyCrossProcessRoundTripEnabled && SecureEnclave.isAvailable, interactiveKeychainAndSecureEnclaveComment))
    func cliWrappedDekIsRecoveredByApplicationCode() throws {
        let service = "com.hkdfguard.tests.cli.roundtrip"
        defer { Self.deleteKEK(service: service) }

        let dek = Self.randomDEK()
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        try Self.provision(service: service)
        let result = try Self.runCLI(
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"],
            stdin: Self.base64Stdin(dek)
        )
        #expect(result.exitCode == 0, "CLI failed: \(result.stderr)")
        #expect(FileManager.default.fileExists(atPath: keyFilePath))

        let wrapped = try Array(Data(contentsOf: URL(fileURLWithPath: keyFilePath)))
        let recovered = Self.unwrapInApplicationCode(wrapped, service: service)
        #expect(recovered.status == 0)
        #expect(recovered.dek == dek)
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliWrappedFileHasExpectedLengthAndPermissions() throws {
        let service = "com.hkdfguard.tests.cli.file.attributes"
        defer { Self.deleteKEK(service: service) }

        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        try Self.provision(service: service)
        let result = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 0, "CLI failed: \(result.stderr)")

        let attributes = try FileManager.default.attributesOfItem(atPath: keyFilePath)
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.intValue
        #expect(permissions == 0o600)

        let wrapped = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        #expect(wrapped.count == 133) // 32-byte KEK fingerprint + 1-byte suite id + 32-byte salt + 12-byte nonce + 8-byte dek_created_at + 32-byte ciphertext + 16-byte tag
    }

    // MARK: - hkdfguard_open_file against the CLI's own files

    /// `hkdfguard_open_file` on `path`, with a 1024-byte buffer.
    private static func openFile(_ path: String) -> (status: Int32, bytes: [UInt8]) {
        var out = [UInt8](repeating: 0, count: 1024)
        var outLen: Int32 = 1024
        let status = path.withCString { pathCStr in
            out.withUnsafeMutableBufferPointer { outBuf in
                hkdfguard_open_file(pathPtr: pathCStr, outPtr: outBuf.baseAddress!, outLen: &outLen)
            }
        }
        return (status, Array(out.prefix(Int(max(outLen, 0)))))
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliWrappedFileIsReadByOpenFile() throws {
        // The file format contract between the CLI (writer) and the library
        // (reader): whatever `wrap` writes -- 0600, fsynced, 133 bytes --
        // hkdfguard_open_file accepts byte for byte.
        let service = "com.hkdfguard.tests.cli.openfile"
        defer { Self.deleteKEK(service: service) }

        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        try Self.provision(service: service)
        let result = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 0, "CLI failed: \(result.stderr)")

        let opened = Self.openFile(keyFilePath)
        #expect(opened.status == 0)
        #expect(opened.bytes == Array(try Data(contentsOf: URL(fileURLWithPath: keyFilePath))))
    }

    @Test func cliDekInputFileIsReportedAsUnprotectedByOpenFile() throws {
        // The mistake hkdfguard_open_file's -37 exists for: an application
        // pointed at the plaintext DEK file given to `wrap --dek-file`
        // (base64 plus a newline) instead of the wrapped key file `wrap`
        // wrote. Needs no enclave: the plaintext file is never wrapped here.
        let dekFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: dekFilePath) }
        try Self.base64Stdin(Self.randomDEK()).write(to: URL(fileURLWithPath: dekFilePath))

        let opened = Self.openFile(dekFilePath)
        #expect(opened.status == -37) // fileUnprotectedKey
        #expect(opened.bytes.allSatisfy { $0 == 0 }, "no byte of a plaintext key may reach the caller")
    }

    // MARK: - File handling: refuses to clobber, --force overwrites correctly

    @Test(.enabled(if: legacyCrossProcessRoundTripEnabled && SecureEnclave.isAvailable, interactiveKeychainAndSecureEnclaveComment))
    func cliRefusesToOverwriteWithoutForce() throws {
        let service = "com.hkdfguard.tests.cli.no.overwrite"
        defer { Self.deleteKEK(service: service) }

        let firstDek = Self.randomDEK()
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        try Self.provision(service: service)
        let firstResult = try Self.runCLI(
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"],
            stdin: Self.base64Stdin(firstDek)
        )
        #expect(firstResult.exitCode == 0, "CLI failed: \(firstResult.stderr)")

        let secondResult = try Self.runCLI(
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(secondResult.exitCode != 0)

        // The original file, and the DEK it wraps, must be untouched.
        let wrapped = try Array(Data(contentsOf: URL(fileURLWithPath: keyFilePath)))
        let recovered = Self.unwrapInApplicationCode(wrapped, service: service)
        #expect(recovered.status == 0)
        #expect(recovered.dek == firstDek)
    }

    @Test(.enabled(if: legacyCrossProcessRoundTripEnabled && SecureEnclave.isAvailable, interactiveKeychainAndSecureEnclaveComment))
    func cliForceOverwritesWithNewDek() throws {
        let service = "com.hkdfguard.tests.cli.force.overwrite"
        defer { Self.deleteKEK(service: service) }

        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        try Self.provision(service: service)
        let firstResult = try Self.runCLI(
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(firstResult.exitCode == 0, "CLI failed: \(firstResult.stderr)")

        let secondDek = Self.randomDEK()
        let secondResult = try Self.runCLI(
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin", "--force"],
            stdin: Self.base64Stdin(secondDek)
        )
        #expect(secondResult.exitCode == 0, "CLI --force failed: \(secondResult.stderr)")

        let wrapped = try Array(Data(contentsOf: URL(fileURLWithPath: keyFilePath)))
        let recovered = Self.unwrapInApplicationCode(wrapped, service: service)
        #expect(recovered.status == 0)
        #expect(recovered.dek == secondDek)
    }

    // MARK: - Input validation, via the real CLI's own argument handling

    @Test func cliRejectsNonBase64Dek() throws {
        let service = "com.hkdfguard.tests.cli.bad.dek"
        defer { Self.deleteKEK(service: service) } // only needed if the assertion below fails
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        let result = try Self.runCLI(
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"],
            stdin: Data("not-valid-base64!!\n".utf8)
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("not valid base64"), "stderr: \(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        // A rejected invocation must have no persistent side effects: the
        // DEK is validated before any KEK is provisioned, so a typo leaves
        // no Secure Enclave key or keychain item behind.
        #expect(!Self.kekItemExists(service: service), "a rejected --dek must not provision a KEK")
    }

    @Test func cliRejectsWrongLengthDek() throws {
        let service = "com.hkdfguard.tests.cli.short.dek"
        defer { Self.deleteKEK(service: service) }
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        let result = try Self.runCLI(
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"],
            stdin: Self.base64Stdin([UInt8](repeating: 0, count: 16))
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("exactly 32 bytes"), "stderr: \(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        #expect(!Self.kekItemExists(service: service), "a rejected --dek must not provision a KEK")
    }

    // MARK: - --force never follows symlinks or touches non-regular files

    @Test func cliForceRefusesToOverwriteThroughSymlink() throws {
        // A link planted at <key-file-path> must not redirect the
        // destructive overwrite passes onto whatever it points at. Refused
        // before any Secure Enclave/keychain work, so no KEK appears either.
        let service = "com.hkdfguard.tests.cli.force.symlink"
        defer { Self.deleteKEK(service: service) }
        let targetPath = Self.makeTempFilePath()
        let linkPath = Self.makeTempFilePath()
        defer {
            try? FileManager.default.removeItem(atPath: linkPath)
            try? FileManager.default.removeItem(atPath: targetPath)
        }
        let original = Data("do not destroy me".utf8)
        try original.write(to: URL(fileURLWithPath: targetPath))
        try FileManager.default.createSymbolicLink(atPath: linkPath, withDestinationPath: targetPath)

        let result = try Self.runCLI(
            ["wrap", "--key-file-path", linkPath, "--service-name", service, "--dek-stdin", "--force"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("symbolic link"), "stderr: \(result.stderr)")

        let targetAfter = try Data(contentsOf: URL(fileURLWithPath: targetPath))
        #expect(targetAfter == original)
        #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: linkPath)) == targetPath)
        #expect(!Self.kekItemExists(service: service))
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliForceRefusesToOverwriteThroughHardLink() throws {
        // The hard-link twin of the symlink case: O_NOFOLLOW can't see a
        // hard link, and it is a regular file, so only the link count
        // reveals that the overwrite passes would destroy another file.
        let service = "com.hkdfguard.tests.cli.force.hardlink"
        defer { Self.deleteKEK(service: service) }
        let targetPath = Self.makeTempFilePath()
        let linkPath = Self.makeTempFilePath()
        defer {
            try? FileManager.default.removeItem(atPath: linkPath)
            try? FileManager.default.removeItem(atPath: targetPath)
        }
        let original = Data("do not destroy me".utf8)
        try original.write(to: URL(fileURLWithPath: targetPath))
        #expect(link(targetPath, linkPath) == 0)

        // Provisioned, so the wrap itself would succeed: only the link-count
        // check stands between this command and the overwrite passes.
        try Self.provision(service: service)

        let result = try Self.runCLI(
            ["wrap", "--key-file-path", linkPath, "--service-name", service, "--dek-stdin", "--force"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("hard links"), "stderr: \(result.stderr)")

        #expect(try Data(contentsOf: URL(fileURLWithPath: targetPath)) == original)
        #expect(try Data(contentsOf: URL(fileURLWithPath: linkPath)) == original, "the link must not have been removed")
    }

    @Test func cliForceRefusesNonRegularFile() throws {
        let service = "com.hkdfguard.tests.cli.force.fifo"
        defer { Self.deleteKEK(service: service) }
        let fifoPath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: fifoPath) }
        #expect(mkfifo(fifoPath, 0o600) == 0)

        let result = try Self.runCLI(
            ["wrap", "--key-file-path", fifoPath, "--service-name", service, "--dek-stdin", "--force"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("not a regular file"), "stderr: \(result.stderr)")

        var st = stat()
        #expect(lstat(fifoPath, &st) == 0)
        #expect((st.st_mode & S_IFMT) == S_IFIFO, "the FIFO must still be there, untouched")
        #expect(!Self.kekItemExists(service: service))
    }

    @Test func cliRejectsMissingRequiredArguments() throws {
        let result = try Self.runCLI(["wrap", "--service-name", "com.hkdfguard.tests.cli.missing.args"])
        #expect(result.exitCode == 2) // argument-parsing failure, distinct from a runtime failure
        #expect(result.stderr.contains("--key-file-path"))
    }

    @Test func cliPrintsUsageOnHelp() throws {
        let result = try Self.runCLI(["--help"])
        #expect(result.exitCode == 0)
        #expect(result.stderr.localizedCaseInsensitiveContains("usage"))
        #expect(result.stderr.contains("provision"))
        #expect(result.stderr.contains("wrap"))
        #expect(result.stderr.contains("--key-file-path"))
        #expect(result.stderr.contains("--dek-stdin"))
        #expect(result.stderr.contains("--dek-file"))
        #expect(!result.stderr.contains("--dek|"), "usage must not advertise a --dek argument")
        #expect(!result.stderr.contains("--generate"), "usage must not advertise DEK generation")
        #expect(result.stderr.contains("--group|-g <name>"))
    }

    // MARK: - DEK sources: --dek-stdin, --dek-file (and the rejected --dek / --generate)

    @Test func cliTreatsGenerateAsAnUnknownArgument() throws {
        // There is no --generate: this tool wraps the pipeline's existing
        // DEK. -g is --group, as on Linux and Windows.
        let service = "com.hkdfguard.tests.cli.generate.rejected"
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        let result = try Self.runCLI(["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin", "--generate"])
        #expect(result.exitCode == 2, "exit \(result.exitCode), stderr: \(result.stderr)")
        #expect(result.stderr.contains("unrecognized argument for `wrap`: --generate"), "\(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        #expect(!Self.kekItemExists(service: service))
    }

    // MARK: - --group (as on Linux)

    /// A group this user belongs to that --group accepts, if any: not one of
    /// the broad groups every account is in (staff, everyone, ...).
    private static func eligibleGroup() -> (gid: gid_t, name: String)? {
        let broad: Set<String> = ["wheel", "admin", "staff", "everyone", "localaccounts", "netaccounts", "nobody", "nogroup"]
        var gids = [gid_t](repeating: 0, count: 64)
        let count = getgroups(Int32(gids.count), &gids)
        guard count > 0 else { return nil }
        for gid in gids.prefix(Int(count)) where gid != 0 {
            if let entry = getgrgid(gid), let name = entry.pointee.gr_name.map({ String(cString: $0) }), !broad.contains(name) {
                return (gid, name)
            }
        }
        return nil
    }

    @Test func cliGroupRefusesBroadAndUnknownGroupsBeforeReadingTheDek() throws {
        // Refused while resolving --group, before any DEK is read or KEK
        // used: no stdin is supplied, and nothing is written.
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let service = "com.hkdfguard.tests.cli.group.refused"
        for group in ["staff", "everyone", "admin", "wheel", "0", "20"] {
            let result = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "-g", group])
            #expect(result.exitCode == 1, "\(group): \(result.stderr)")
            #expect(result.stderr.contains("is an over-broad group"), "\(group): \(result.stderr)")
        }
        let missing = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "--group", "hkdfguard-no-such-group"])
        #expect(missing.exitCode == 1)
        #expect(missing.stderr.contains("does not name a group on this host"), "\(missing.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    @Test func cliGroupParsing() throws {
        let keyFilePath = Self.makeTempFilePath()
        let service = "com.hkdfguard.tests.cli.group.parse"
        var result = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "--group"])
        #expect(result.exitCode == 2 && result.stderr.contains("--group requires a value"), "\(result.stderr)")
        result = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "-g", ""])
        #expect(result.exitCode == 2 && result.stderr.contains("--group must not be empty"), "\(result.stderr)")
        result = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "-g", "a", "--group", "a"])
        #expect(result.exitCode == 2 && result.stderr.contains("give --group at most once"), "\(result.stderr)")
        result = try Self.runCLI(["provision", "-sn", service, "-g", "a"])
        #expect(result.exitCode == 2 && result.stderr.contains("-g is not valid for `provision`; it belongs to `wrap`"), "\(result.stderr)")
    }

    @Test func cliRefusesAFlagValueThatStartsWithADash() throws {
        // A forgotten value must not swallow the next flag: `-kf --force`
        // would otherwise write a key file named "--force" and drop --force.
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("hkdfguard.cli.dashvalue.\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let keyFilePath = dir.appendingPathComponent("out.key").path
        let service = "com.hkdfguard.tests.cli.dash.value"
        let fp = String(repeating: "ab", count: 32)

        let cases: [[String]] = [
            ["wrap", "-kf", "--force", "-sn", service, "--dek-stdin"],
            ["wrap", "-kf", keyFilePath, "-sn", "-g", "--dek-stdin"],
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "-g", "-f"],
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-file", "-fp", fp],
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "--fingerprint", "-f"],
            ["provision", "--service-name", "-h"],
            ["status", "-sn", "-sn"],
            ["retire", "-sn", service, "-fp", "--corrupt"],
        ]
        for argv in cases {
            let result = try Self.runCLI(argv)
            #expect(result.exitCode == 2, "\(argv): \(result.stderr)")
            #expect(result.stderr.contains("requires a value, but the next argument is"), "\(argv): \(result.stderr)")
        }
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty, "nothing was written")
        #expect(!FileManager.default.fileExists(atPath: "--force"))

        // Flags themselves are unaffected, short or long, in any order.
        let ok = try Self.runCLI(["status", "-sn", service])
        #expect(!ok.stderr.contains("requires a value"), "\(ok.stderr)")
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliGroupWritesTheFile0640WithThatGroup() throws {
        guard let group = Self.eligibleGroup() else {
            // Every group this account is in is a broad one; nothing to grant.
            return
        }
        let service = "com.hkdfguard.tests.cli.group.write"
        defer { Self.deleteKEK(service: service) }
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        try Self.provision(service: service)

        let result = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "-g", group.name],
            stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(result.exitCode == 0, "\(result.stderr)")
        #expect(result.stdout.contains("owner read/write + \(group.name) read-only"), "\(result.stdout)")
        var info = stat()
        try #require(stat(keyFilePath, &info) == 0)
        #expect(info.st_mode & 0o777 == 0o640)
        #expect(info.st_gid == group.gid)
        #expect(info.st_uid == geteuid())
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliDekStdinWrapsTheSuppliedDek() throws {
        let service = "com.hkdfguard.tests.cli.dek.stdin"
        defer { Self.deleteKEK(service: service) }
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        // Trailing newline on purpose: that's what `echo`/a piped tool sends.
        try Self.provision(service: service)
        let stdin = Data((Data(Self.randomDEK()).base64EncodedString() + "\n").utf8)
        let result = try Self.runCLI(["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"], stdin: stdin)
        #expect(result.exitCode == 0, "CLI failed: \(result.stderr)")
        #expect(!result.stderr.contains("could not lock"), "the DEK buffer's mlock must succeed; stderr: \(result.stderr)")
        let wrapped = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        #expect(wrapped.count == 133)
    }

    @Test(.enabled(if: legacyCrossProcessRoundTripEnabled && SecureEnclave.isAvailable, interactiveKeychainAndSecureEnclaveComment))
    func cliDekStdinDekIsRecoveredByApplicationCode() throws {
        let service = "com.hkdfguard.tests.cli.dek.stdin.roundtrip"
        defer { Self.deleteKEK(service: service) }
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        try Self.provision(service: service)
        let dek = Self.randomDEK()
        let stdin = Data((Data(dek).base64EncodedString() + "\n").utf8)
        let result = try Self.runCLI(["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"], stdin: stdin)
        #expect(result.exitCode == 0, "CLI failed: \(result.stderr)")

        let wrapped = try Array(Data(contentsOf: URL(fileURLWithPath: keyFilePath)))
        let recovered = Self.unwrapInApplicationCode(wrapped, service: service)
        #expect(recovered.status == 0)
        #expect(recovered.dek == dek)
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliDekFileWrapsTheSuppliedDek() throws {
        let service = "com.hkdfguard.tests.cli.dek.file"
        defer { Self.deleteKEK(service: service) }
        let keyFilePath = Self.makeTempFilePath()
        let dekFilePath = Self.makeTempFilePath()
        defer {
            try? FileManager.default.removeItem(atPath: keyFilePath)
            try? FileManager.default.removeItem(atPath: dekFilePath)
        }
        try Self.writeDekFile(Data((Data(Self.randomDEK()).base64EncodedString() + "\n").utf8), to: dekFilePath)

        try Self.provision(service: service)
        let result = try Self.runCLI(["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-file", dekFilePath])
        #expect(result.exitCode == 0, "CLI failed: \(result.stderr)")
        let wrapped = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        #expect(wrapped.count == 133)
    }

    @Test func cliRejectsDekAsCommandLineArgument() throws {
        // There is deliberately no --dek|-d: a DEK on argv is visible via ps
        // and lands in shell history. It must be refused at argument-parsing
        // time (exit 2) with an explanation pointing at the supported
        // sources, before any Secure Enclave or keychain work.
        let service = "com.hkdfguard.tests.cli.dek.argument.rejected"
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        for flag in ["--dek", "-d"] {
            let result = try Self.runCLI([
                "wrap",
                "--key-file-path", keyFilePath,
                "--service-name", service,
                flag, Data(Self.randomDEK()).base64EncodedString()
            ])
            #expect(result.exitCode == 2, "\(flag): exit \(result.exitCode), stderr: \(result.stderr)")
            #expect(result.stderr.contains("not supported"))
            #expect(result.stderr.contains("--dek-stdin"))
            #expect(!FileManager.default.fileExists(atPath: keyFilePath))
            #expect(!Self.kekItemExists(service: service))
        }
    }

    // MARK: - Envelope delivery (docs/specs/dek-delivery-v1.md section 12.3)

    /// Deletes what `delivery-key` stored for `service`, for the reason and
    /// in the way `deleteKEK` does.
    /// The delivery lock of the user running the tests: the folder exists
    /// once any delivery command has run (wrap with an envelope, delivery-key).
    private static func deliveryLockPath() -> String? {
        guard let home = getpwuid(geteuid())?.pointee.pw_dir else { return nil }
        let path = String(cString: home) + "/Library/Application Support/HkdfGuard/delivery/.lock"
        return FileManager.default.fileExists(atPath: path) ? path : nil
    }

    private static func deleteDeliveryKeys(service: String) {
        for account in ["delivery-key-v1", "delivery-key-prev-v1"] {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
            process.arguments = ["delete-generic-password", "-s", service.lowercased(), "-a", account]
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try? process.run()
            process.waitUntilExit()
        }
    }

    @Test func cliDekSourcesAreMutuallyExclusive() throws {
        let service = "com.hkdfguard.tests.cli.delivery.sources"
        let keyFilePath = Self.makeTempFilePath()
        let base = ["wrap", "--key-file-path", keyFilePath, "--service-name", service]
        // The two plaintext sources keep the message they had.
        let plaintext = try Self.runCLI(base + ["--dek-stdin", "--dek-file", "/nonexistent"])
        #expect(plaintext.exitCode == 2)
        #expect(plaintext.stderr.contains("give exactly one of --dek-stdin or --dek-file\n"), "\(plaintext.stderr)")
        let twice = try Self.runCLI(base + ["--dek-stdin", "--dek-stdin"])
        #expect(twice.exitCode == 2)
        #expect(twice.stderr.contains("give exactly one of --dek-stdin or --dek-file\n"), "\(twice.stderr)")
        // Any pair with an envelope source names all four.
        let pairs: [[String]] = [
            ["--dek-stdin", "--dek-envelope-stdin"],
            ["--dek-envelope-stdin", "--dek-stdin"],
            ["--dek-file", "/nonexistent", "--dek-envelope-file", "/nonexistent"],
            ["--dek-envelope-file", "/nonexistent", "--dek-file", "/nonexistent"],
            ["--dek-envelope-stdin", "--dek-envelope-file", "/nonexistent"],
            ["--dek-envelope-stdin", "--dek-envelope-stdin"],
        ]
        for pair in pairs {
            let result = try Self.runCLI(base + pair)
            #expect(result.exitCode == 2, "\(pair)")
            #expect(result.stderr.contains("give exactly one of --dek-stdin, --dek-file, --dek-envelope-stdin or --dek-envelope-file"), "\(pair): \(result.stderr)")
        }
        // None at all: the existing message, which now also names the envelope sources.
        let none = try Self.runCLI(base)
        #expect(none.exitCode == 2)
        #expect(none.stderr.contains("wrap: missing required --dek-stdin or --dek-file <path>"), "\(none.stderr)")
        #expect(none.stderr.contains("--dek-envelope-stdin"), "\(none.stderr)")
        let noPath = try Self.runCLI(base + ["--dek-envelope-file"])
        #expect(noPath.exitCode == 2)
        #expect(noPath.stderr.contains("--dek-envelope-file requires a value"), "\(noPath.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    @Test func cliDeliverySignerFingerprintReadsBothFormsOfAPublicKey() throws {
        let vectors = try #require(DeliveryVectorFile.shared)
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let raw = folder + "/signer.pub"
        let der = folder + "/signer.der"
        try Data(vectors.signerPublicKey).write(to: URL(fileURLWithPath: raw))
        try Data(vectors.signerPublicKeyDER).write(to: URL(fileURLWithPath: der))
        let fingerprint = vectors.signerFingerprint.map { String(format: "%02x", $0) }.joined()

        for path in [raw, der] {
            let bare = try Self.runCLI(["delivery-signer", "fingerprint", "--public-key", path])
            #expect(bare.exitCode == 0, "\(bare.stderr)")
            #expect(bare.stdout == fingerprint + "\n")
            // With a service: the entry for the policy's DeliveryPinnedSigners, the name normalized.
            let entry = try Self.runCLI(["delivery-signer", "fingerprint", "--public-key", path, "-sn", "Com.Company.Orders"])
            #expect(entry.exitCode == 0, "\(entry.stderr)")
            #expect(entry.stdout == "<key>com.company.orders</key>\n<array><string>\(fingerprint)</string></array>\n")
        }

        // Not a public key: by a byte, with another algorithm's prefix, a link, a folder, nothing.
        let short = folder + "/short.pub"
        try Data(vectors.signerPublicKey.dropLast()).write(to: URL(fileURLWithPath: short))
        var otherAlgorithm = vectors.signerPublicKeyDER
        otherAlgorithm[16] ^= 0x01
        let wrong = folder + "/wrong.der"
        try Data(otherAlgorithm).write(to: URL(fileURLWithPath: wrong))
        let long = folder + "/long.der"
        try Data(vectors.signerPublicKeyDER + [0, 0, 0]).write(to: URL(fileURLWithPath: long))
        for path in [short, wrong, long] {
            let result = try Self.runCLI(["delivery-signer", "fingerprint", "--public-key", path])
            #expect(result.exitCode == 1, "\(path)")
            #expect(result.stderr.contains("is not an ML-DSA-87 public key"), "\(path): \(result.stderr)")
            #expect(result.stdout.isEmpty)
        }
        let link = folder + "/link.pub"
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: raw)
        let linked = try Self.runCLI(["delivery-signer", "fingerprint", "--public-key", link])
        #expect(linked.exitCode == 1)
        #expect(linked.stderr.contains("is a symbolic link"), "\(linked.stderr)")
        let directory = try Self.runCLI(["delivery-signer", "fingerprint", "--public-key", folder])
        #expect(directory.exitCode == 1)
        #expect(directory.stderr.contains("is not a regular file"), "\(directory.stderr)")

        for arguments in [["delivery-signer"], ["delivery-signer", "fingerprint"], ["delivery-signer", "sign", "--public-key", raw],
                          ["delivery-signer", "fingerprint", "--public-key", raw, "-sn", "bad name"]] {
            let result = try Self.runCLI(arguments)
            #expect(result.exitCode != 0, "\(arguments)")
            #expect(result.stdout.isEmpty, "\(arguments)")
        }
    }

    @Test func cliRefusesTheSealingCommandsOfTheOtherPlatforms() throws {
        for command in ["seal-dek", "seal-secret", "signer-key", "attach-signature"] {
            let result = try Self.runCLI([command, "--service-name", "com.hkdfguard.tests.cli.delivery.seal"])
            #expect(result.exitCode == 2, "\(command)")
            #expect(result.stderr.contains("`\(command)` is not available on macOS"), "\(command): \(result.stderr)")
            #expect(result.stderr.contains("seal and sign them on Linux"), "\(command): \(result.stderr)")
        }
    }

    @Test func cliDeliveryKeyParsing() throws {
        let svc = "com.hkdfguard.tests.cli.delivery.parsing"
        let fp = String(repeating: "ab", count: 32)
        let cases: [(arguments: [String], says: String)] = [
            (["delivery-key"], "missing action"),
            (["delivery-key", "destroy", "-sn", svc], "unknown action \"destroy\""),
            (["delivery-key", "create", "--public-key-out", "/tmp/x"], "missing required --service-name"),
            (["delivery-key", "create", "-sn", svc], "missing required --public-key-out"),
            (["delivery-key", "rotate", "-sn", svc], "missing required --public-key-out"),
            (["delivery-key", "create", "-sn", svc, "--stdout"], "--stdout is not valid for `delivery-key create`"),
            (["delivery-key", "create", "-sn", svc, "--public-key-out", "a", "--public-key-out", "b"], "give --public-key-out at most once"),
            (["delivery-key", "retire", "-sn", svc], "missing required --fingerprint"),
            (["delivery-key", "retire", "-sn", svc, "-fp", "abcd"], "--fingerprint must be exactly 64 hex characters"),
            (["delivery-key", "retire", "-sn", svc, "-fp", fp, "--public-key-out", "a"], "--public-key-out is not valid for `delivery-key retire`"),
            (["delivery-key", "show", "-sn", svc], "give exactly one of --public-key-out <path> or --stdout"),
            (["delivery-key", "show", "-sn", svc, "--stdout", "--public-key-out", "a"], "give exactly one of --public-key-out <path> or --stdout"),
            (["delivery-key", "show", "-sn", svc, "--fingerprint", fp], "--fingerprint is not valid for `delivery-key show`"),
            (["delivery-key", "rotate", "-sn", svc, "--previous", "--public-key-out", "a"], "--previous is not valid for `delivery-key rotate`"),
            (["delivery-key", "show", "-sn", svc, "--stdout", "--bogus"], "unrecognized argument for `delivery-key show`: --bogus"),
        ]
        for (arguments, says) in cases {
            let result = try Self.runCLI(arguments)
            #expect(result.exitCode == 2, "\(arguments): exit \(result.exitCode)")
            #expect(result.stderr.contains(says), "\(arguments): \(result.stderr)")
        }
    }

    @Test func cliRefusesAnEnvelopeThatIsNotOneAndWritesNoKeyFile() throws {
        let service = "com.hkdfguard.tests.cli.delivery.malformed"
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let keyFilePath = folder + "/wrapped.key"
        // Before macOS 26 no envelope is even looked at.
        let expected: String
        if #available(macOS 26.0, *) {
            expected = "(ERR_ENVELOPE_MALFORMED, -130)"
        } else {
            expected = "(ERR_DELIVERY_UNSUPPORTED, -128)"
        }
        let junk = Data("this is not an envelope\n".utf8)
        let envelopeFile = folder + "/envelope.bin"
        try junk.write(to: URL(fileURLWithPath: envelopeFile))
        let oversized = folder + "/oversized.bin"
        try Data(repeating: 0x48, count: 20_000).write(to: URL(fileURLWithPath: oversized))

        let runs: [(arguments: [String], stdin: Data?)] = [
            (["--dek-envelope-stdin"], junk),
            (["--dek-envelope-stdin"], Data()),
            (["--dek-envelope-file", envelopeFile], nil),
            (["--dek-envelope-file", oversized], nil),
        ]
        for (arguments, stdin) in runs {
            let result = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service] + arguments, stdin: stdin)
            #expect(result.exitCode == 1, "\(arguments): exit \(result.exitCode), \(result.stderr)")
            #expect(result.stderr.contains(expected), "\(arguments): \(result.stderr)")
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder).sorted() == ["envelope.bin", "oversized.bin"], "\(arguments)")
        }
        // An envelope file that is a link, or is not there, is refused before the library is asked.
        let link = folder + "/link.bin"
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: envelopeFile)
        let linked = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-envelope-file", link])
        #expect(linked.exitCode == 1)
        #expect(linked.stderr.contains("is a symbolic link"), "\(linked.stderr)")
        let missing = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-envelope-file", folder + "/none.bin"])
        #expect(missing.exitCode == 1)
        #expect(missing.stderr.contains("--dek-envelope-file: failed to open"), "\(missing.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        #expect(!Self.kekItemExists(service: service))
    }

    @Test func cliDeliveryKeyCommandsNeedAKekAndAFreeOutputPath() throws {
        let service = "com.hkdfguard.tests.cli.delivery.nokek"
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        // The output path is checked first: an existing file is never replaced, whatever it is.
        let taken = folder + "/taken.pub"
        try Data("mine".utf8).write(to: URL(fileURLWithPath: taken))
        for action in ["create", "rotate", "show"] {
            let result = try Self.runCLI(["delivery-key", action, "-sn", service, "--public-key-out", taken])
            #expect(result.exitCode == 1, "\(action)")
            #expect(result.stderr.contains("already exists; a public key file is never replaced"), "\(action): \(result.stderr)")
        }
        #expect(try Data(contentsOf: URL(fileURLWithPath: taken)) == Data("mine".utf8))
        let nowhere = try Self.runCLI(["delivery-key", "create", "-sn", service, "--public-key-out", folder + "/missing/key.pub"])
        #expect(nowhere.exitCode == 1)
        #expect(nowhere.stderr.contains("No such file or directory"), "\(nowhere.stderr)")

        guard #available(macOS 26.0, *) else {
            let result = try Self.runCLI(["delivery-key", "create", "-sn", service, "--public-key-out", folder + "/key.pub"])
            #expect(result.exitCode == 1)
            #expect(result.stderr.contains("(ERR_DELIVERY_UNSUPPORTED, -128)"), "\(result.stderr)")
            return
        }
        // No KEK, no delivery key.
        let create = try Self.runCLI(["delivery-key", "create", "-sn", service, "--public-key-out", folder + "/key.pub"])
        #expect(create.exitCode == 1)
        #expect(create.stderr.contains("(ERR_KEK_NOT_FOUND, -17)"), "\(create.stderr)")
        #expect(create.stdout.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: folder + "/key.pub"))
        let show = try Self.runCLI(["delivery-key", "show", "-sn", service, "--stdout"])
        #expect(show.exitCode == 1)
        #expect(show.stderr.contains("(ERR_DELIVERY_KEY_NOT_FOUND, -129)"), "\(show.stderr)")
        #expect(show.stdout.isEmpty)
    }

    @Test func cliDeliveryCommandsPrintUsageOnHelpAndRefuseWhatTheyDoNotKnow() throws {
        for argv in [
            ["delivery-key", "--help"], ["delivery-key", "create", "-h"],
            ["delivery-signer", "-h"], ["delivery-signer", "fingerprint", "--help"],
        ] {
            let result = try Self.runCLI(argv)
            #expect(result.exitCode == 0, "\(argv): \(result.stderr)")
            // Usage goes to stderr, as for every other command.
            #expect(result.stderr.contains("delivery-key create") && result.stderr.contains("delivery-signer fingerprint"), "\(argv)")
        }
        let unknown = try Self.runCLI(["delivery-signer", "fingerprint", "--public-key", "k.pub", "--to-fingerprint", "x"])
        #expect(unknown.exitCode == 2)
        #expect(unknown.stderr.contains("unrecognized argument for `delivery-signer fingerprint`: --to-fingerprint"), "\(unknown.stderr)")
    }

    /// Runs the CLI with `stdin` as its standard input.
    private static func runCLI(_ arguments: [String], stdinHandle: FileHandle) throws -> (exitCode: Int32, stderr: String) {
        try toolsBuilt.get()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: cliExecutablePath)
        process.arguments = arguments
        process.environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("DYLD_") }
        process.standardInput = stdinHandle
        process.standardOutput = FileHandle.nullDevice
        let stderrPipe = Pipe()
        process.standardError = stderrPipe
        try process.run()
        let stderr = drainInBackground(stderrPipe.fileHandleForReading)
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: stderr(), as: UTF8.self))
    }

    @Test func cliReadsNoEnvelopeFromATerminalOrFromStandardInputItCannotRead() throws {
        let service = "com.hkdfguard.tests.cli.delivery.stdin"
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let argv = ["wrap", "-kf", folder + "/wrapped.key", "-sn", service, "--dek-envelope-stdin"]

        // A terminal: an envelope is binary, and is never typed.
        let primary = posix_openpt(O_RDWR | O_NOCTTY)
        #expect(primary >= 0)
        defer { close(primary) }
        #expect(grantpt(primary) == 0 && unlockpt(primary) == 0)
        let terminal = open(String(cString: ptsname(primary)), O_RDWR | O_NOCTTY)
        #expect(terminal >= 0)
        let typed = try Self.runCLI(argv, stdinHandle: FileHandle(fileDescriptor: terminal, closeOnDealloc: true))
        #expect(typed.exitCode == 1)
        #expect(typed.stderr.contains("refusing to read an envelope from an interactive terminal"), "\(typed.stderr)")

        // A folder: opened, but not readable as a stream.
        let folderFd = open(folder, O_RDONLY | O_CLOEXEC)
        #expect(folderFd >= 0)
        let unreadable = try Self.runCLI(argv, stdinHandle: FileHandle(fileDescriptor: folderFd, closeOnDealloc: true))
        #expect(unreadable.exitCode == 1)
        #expect(unreadable.stderr.contains("--dek-envelope-stdin: failed to read standard input"), "\(unreadable.stderr)")
        #expect(!FileManager.default.fileExists(atPath: folder + "/wrapped.key"))
    }

    @Test func cliDeliveryKeyRefusesAnOutputPathItCannotExamine() throws {
        // Not a key file: in the system's temporary folder, whose /var
        // spelling is what this checks.
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("hkdfguard-cli-test-\(UUID().uuidString)").path
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let file = folder + "/file"
        try Data([1]).write(to: URL(fileURLWithPath: file))
        let result = try Self.runCLI(["delivery-key", "create", "-sn", "com.hkdfguard.tests.cli.delivery.notdir", "--public-key-out", file + "/key.pub"])
        #expect(result.exitCode == 1)
        // The folder is named as walked: /var/folders/... is /private/var/folders/...
        #expect(result.stderr.contains("--public-key-out \(file)/key.pub: "), "\(result.stderr)")
        #expect(result.stderr.contains("/private\(file.hasPrefix("/private/") ? String(file.dropFirst("/private".count)) : file) is not a folder"), "\(result.stderr)")
    }

    /// Security review C4: `--public-key-out` reaches its folder as `wrap`
    /// does, with no symbolic link in it but macOS's own root-owned ones,
    /// and creates the file within the folder it checked.
    @Test func cliDeliveryKeyRefusesAnOutputPathThroughALink() throws {
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let real = folder + "/real"
        try FileManager.default.createDirectory(atPath: real, withIntermediateDirectories: false)
        try FileManager.default.createSymbolicLink(atPath: folder + "/link", withDestinationPath: real)
        let result = try Self.runCLI(["delivery-key", "create", "-sn", "com.hkdfguard.tests.cli.delivery.link", "--public-key-out", folder + "/link/key.pub"])
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("is a symbolic link; the path must be a real path"), "\(result.stderr)")
        #expect(try FileManager.default.contentsOfDirectory(atPath: real).isEmpty, "nothing was written through the link")
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliDeliveryKeyLifeOnARealKey() throws {
        let service = "com.hkdfguard.tests.cli.delivery.lifecycle"
        let folder = try Self.makeTempFolder()
        Self.deleteDeliveryKeys(service: service)
        Self.deleteKEK(service: service)
        defer {
            Self.deleteDeliveryKeys(service: service)
            Self.deleteKEK(service: service)
            try? FileManager.default.removeItem(atPath: folder)
        }
        let provision = try Self.runCLI(["provision", "--service-name", service])
        #expect(provision.exitCode == 0, "\(provision.stderr)")
        let kekFingerprint = try #require(Self.fingerprint(fromProvisionOutput: provision.stdout))
        func fingerprint(ofKeyAt path: String) throws -> String {
            let key = try Data(contentsOf: URL(fileURLWithPath: path))
            #expect(key.count == 1568)
            var info = stat()
            #expect(stat(path, &info) == 0 && info.st_mode & 0o777 == 0o644, "a public key file is world-readable and owner-writable")
            return SHA256.hash(data: key).map { String(format: "%02x", $0) }.joined()
        }

        // create: the key, its public half in a file, its fingerprint on stdout.
        let first = folder + "/first.pub"
        let create = try Self.runCLI(["delivery-key", "create", "-sn", service, "--public-key-out", first])
        #expect(create.exitCode == 0, "\(create.stderr)")
        let firstFingerprint = try fingerprint(ofKeyAt: first)
        #expect(create.stdout == firstFingerprint + "\n")
        #expect(create.stderr.contains("delivery key created"), "\(create.stderr)")
        // create again: the same key, said to be already there.
        let again = try Self.runCLI(["delivery-key", "create", "-sn", service.uppercased(), "--public-key-out", folder + "/again.pub"])
        #expect(again.exitCode == 0, "\(again.stderr)")
        #expect(again.stdout == firstFingerprint + "\n")
        #expect(again.stderr.contains("already has a delivery key"), "\(again.stderr)")
        #expect(try fingerprint(ofKeyAt: folder + "/again.pub") == firstFingerprint)

        // The key exists, and its public half cannot be written: the answer says how to get it.
        let readOnly = folder + "/read-only"
        try FileManager.default.createDirectory(atPath: readOnly, withIntermediateDirectories: false)
        chmod(readOnly, 0o500)
        defer { chmod(readOnly, 0o700) }
        let unwritable = try Self.runCLI(["delivery-key", "create", "-sn", service, "--public-key-out", readOnly + "/key.pub"])
        #expect(unwritable.exitCode == 1)
        #expect(unwritable.stderr.contains("failed to create \(readOnly)/key.pub: Permission denied"), "\(unwritable.stderr)")
        #expect(unwritable.stderr.contains("the delivery key exists (fingerprint \(firstFingerprint))"), "\(unwritable.stderr)")
        // A write cut short (RLIMIT_FSIZE) leaves no partial file behind.
        let cut = folder + "/cut.pub"
        let limited = try Self.run(
            URL(fileURLWithPath: "/bin/sh"),
            ["-c", "ulimit -f 0 && exec \"$0\" delivery-key create -sn \"$1\" --public-key-out \"$2\"", Self.cliExecutablePath, service, cut])
        #expect(limited.exitCode == 1, "\(limited.stderr)")
        #expect(limited.stderr.contains("File too large") && limited.stderr.contains("the delivery key exists"), "\(limited.stderr)")
        #expect(!FileManager.default.fileExists(atPath: cut))

        // show: to a file, and as base64 on stdout with the fingerprint on stderr.
        let shown = try Self.runCLI(["delivery-key", "show", "-sn", service, "--public-key-out", folder + "/shown.pub"])
        #expect(shown.exitCode == 0 && shown.stdout == firstFingerprint + "\n", "\(shown.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: folder + "/shown.pub")) == Data(contentsOf: URL(fileURLWithPath: first)))
        let piped = try Self.runCLI(["delivery-key", "show", "-sn", service, "--stdout"])
        #expect(piped.exitCode == 0, "\(piped.stderr)")
        #expect(Data(base64Encoded: piped.stdout.trimmingCharacters(in: .newlines)) == (try Data(contentsOf: URL(fileURLWithPath: first))))
        // Its last line: under xctest a child's os_log lines are mirrored to its stderr too.
        #expect(piped.stderr.hasSuffix(firstFingerprint + "\n"), "\(piped.stderr)")
        let noPrevious = try Self.runCLI(["delivery-key", "show", "-sn", service, "--stdout", "--previous"])
        #expect(noPrevious.exitCode == 1)
        #expect(noPrevious.stderr.contains("(ERR_DELIVERY_KEY_NOT_FOUND, -129)"), "\(noPrevious.stderr)")

        // retire never removes the current key.
        let retireCurrent = try Self.runCLI(["delivery-key", "retire", "-sn", service, "-fp", firstFingerprint])
        #expect(retireCurrent.exitCode == 1)
        #expect(retireCurrent.stderr.contains("current delivery key"), "\(retireCurrent.stderr)")

        // rotate: a new key, the old one kept and named.
        let second = folder + "/second.pub"
        let rotate = try Self.runCLI(["delivery-key", "rotate", "-sn", service, "--public-key-out", second])
        #expect(rotate.exitCode == 0, "\(rotate.stderr)")
        let secondFingerprint = try fingerprint(ofKeyAt: second)
        #expect(secondFingerprint != firstFingerprint)
        #expect(rotate.stdout == secondFingerprint + "\n")
        #expect(rotate.stderr.contains("previous key: \(firstFingerprint)"), "\(rotate.stderr)")
        let previous = try Self.runCLI(["delivery-key", "show", "-sn", service, "--stdout", "--previous"])
        #expect(previous.exitCode == 0 && previous.stderr.hasSuffix(firstFingerprint + "\n"), "\(previous.stderr)")
        // A second rotation waits for the first to be finished.
        let third = try Self.runCLI(["delivery-key", "rotate", "-sn", service, "--public-key-out", folder + "/third.pub"])
        #expect(third.exitCode == 1)
        #expect(third.stderr.contains("delivery-key retire --service-name \(service) --fingerprint \(firstFingerprint)"), "\(third.stderr)")
        #expect(!FileManager.default.fileExists(atPath: folder + "/third.pub"))

        // retire: only the previous key, by its fingerprint.
        let wrong = try Self.runCLI(["delivery-key", "retire", "-sn", service, "-fp", String(repeating: "00", count: 32)])
        #expect(wrong.exitCode == 1)
        #expect(wrong.stderr.contains("(ERR_DELIVERY_KEY_NOT_FOUND, -129)"), "\(wrong.stderr)")
        let retire = try Self.runCLI(["delivery-key", "retire", "-sn", service, "-fp", firstFingerprint])
        #expect(retire.exitCode == 0, "\(retire.stderr)")
        #expect(retire.stdout.contains("retired previous delivery key \(firstFingerprint)"), "\(retire.stdout)")

        // An envelope that is not one is still refused, now past the service's own checks.
        let junk = try Self.runCLI(["wrap", "-kf", folder + "/wrapped.key", "-sn", service, "--dek-envelope-stdin"], stdin: Data(repeating: 1, count: 9000))
        #expect(junk.exitCode == 1)
        #expect(junk.stderr.contains("(ERR_ENVELOPE_MALFORMED, -130)"), "\(junk.stderr)")
        #expect(!FileManager.default.fileExists(atPath: folder + "/wrapped.key"))

        // A rotation whose public key cannot be written: the new key is in place, and the answer says so.
        let rotatedUnwritten = try Self.runCLI(["delivery-key", "rotate", "-sn", service, "--public-key-out", readOnly + "/rotated.pub"])
        #expect(rotatedUnwritten.exitCode == 1)
        #expect(rotatedUnwritten.stderr.contains("the new delivery key exists (fingerprint "), "\(rotatedUnwritten.stderr)")

        // Retiring the KEK takes the delivery keys with it. With the delivery
        // lock held elsewhere for longer than its 30-second wait, the replay
        // state cannot be removed: the KEK is still retired, and the answer
        // says what was left.
        let lockPath = try #require(Self.deliveryLockPath())
        let lock = open(lockPath, O_RDONLY | O_CLOEXEC)
        #expect(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0, "the delivery lock could not be taken")
        let retireKek = try Self.runCLI(["retire", "-sn", service, "-fp", kekFingerprint])
        flock(lock, LOCK_UN)
        close(lock)
        #expect(retireKek.exitCode == 1, "\(retireKek.stderr)")
        #expect(retireKek.stdout.contains("retired KEK for service"), "\(retireKek.stdout)")
        #expect(retireKek.stderr.contains("the KEK was retired, but the service's delivery keys or replay state could not all be removed"), "\(retireKek.stderr)")
        #expect(retireKek.stderr.contains("(ERR_FILE_IO,"), "\(retireKek.stderr)")
        let gone = try Self.runCLI(["delivery-key", "show", "-sn", service, "--stdout"])
        #expect(gone.exitCode == 1)
        #expect(gone.stderr.contains("(ERR_DELIVERY_KEY_NOT_FOUND, -129)"), "\(gone.stderr)")
    }

    @Test func cliRejectsEmptyStdin() throws {
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        let result = try Self.runCLI(["wrap", "--key-file-path", keyFilePath, "--service-name", "com.hkdfguard.tests.cli.empty.stdin", "--dek-stdin"], stdin: Data())
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("no data on standard input"))
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        #expect(!Self.kekItemExists(service: "com.hkdfguard.tests.cli.empty.stdin"))
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliWrapWritesWhereThePathWasCheckedNotWhereALinkBeforeDotDotLeads() throws {
        // keys/link -> elsewhere/deep: to the kernel keys/link/.. is
        // `elsewhere`, while the folder check resolves `..` as text, to
        // `keys`. The CLI must write exactly there -- the Linux tool's
        // cli_wrap_writes_where_the_path_was_checked_not_where_a_link_before_dotdot_leads.
        let service = "com.hkdfguard.tests.cli.dotdot"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)

        let base = Self.keyFileTestFolder.appendingPathComponent("hkdfguard-dotdot-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: base) }
        let keys = base.appendingPathComponent("keys")
        let elsewhere = base.appendingPathComponent("elsewhere")
        try FileManager.default.createDirectory(at: elsewhere.appendingPathComponent("deep"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: keys, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: keys.appendingPathComponent("link"), withDestinationURL: elsewhere.appendingPathComponent("deep"))

        let result = try Self.runCLI(
            ["wrap", "-kf", keys.path + "/link/../wrapped.key", "-sn", service, "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 0, "\(result.stderr)")
        #expect(FileManager.default.fileExists(atPath: keys.appendingPathComponent("wrapped.key").path), "written in the checked folder")
        #expect(!FileManager.default.fileExists(atPath: elsewhere.appendingPathComponent("wrapped.key").path), "nothing where the link leads")
    }

    /// A key file only where the library will read one (KeyFileRoots, as on
    /// Linux): `wrap` refuses any other folder before the DEK is read or a
    /// KEK looked up, so no KEK is needed; `decrypt` gets the library's
    /// HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS.
    @Test func cliKeyFilesAreOnlyWrittenAndReadInAKeyFileRoot() throws {
        let outside = FileManager.default.temporaryDirectory.appendingPathComponent("hkdfguard-outside-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: outside) }
        let keyFilePath = outside.appendingPathComponent("out.key").path

        let wrap = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.outside.roots", "--dek-stdin"],
                                   stdin: Data("not read".utf8))
        #expect(wrap.exitCode == 1)
        #expect(wrap.stderr.contains("is not under a folder key files may be in") && wrap.stderr.contains("/.hkdfguard"), "\(wrap.stderr)")
        #expect(wrap.stderr.contains("HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS"), "\(wrap.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath), "nothing was written")

        try Data(repeating: 0x41, count: 133).write(to: URL(fileURLWithPath: keyFilePath))
        chmod(keyFilePath, 0o600)
        let decrypt = try Self.runCLI(["decrypt", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.outside.roots",
                                       "-alg", "aesgcm256", "--purpose", "none", "-v", String(repeating: "A", count: 48)])
        #expect(decrypt.exitCode == 1)
        #expect(decrypt.stderr.contains("HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS"), "\(decrypt.stderr)")
    }

    @Test func cliForceRefusesAFileOverTheSizeCapAndLeavesItIntact() throws {
        // A wrapped key is 133 bytes; anything over 64 KiB at the key path
        // isn't one, and --force refuses it in the Linux tool's words --
        // before any Secure Enclave or keychain work, so no KEK is needed.
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let original = Data(repeating: 0xAB, count: 64 * 1024 + 1)
        try original.write(to: URL(fileURLWithPath: keyFilePath))

        let result = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.force.overcap", "--dek-stdin", "--force"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("far larger than any wrapped key"), "stderr: \(result.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == original, "the file is left untouched")
    }

    @Test func cliForceRefusesAFileThatIsNotAWrappedKeyAndLeavesItIntact() throws {
        // --force replaces a wrapped key and nothing else: `wrap` is run as
        // root by deployment admins, and must not double as a way to destroy
        // some other small file (a machine KEK, the policy, /etc/sudoers).
        // Refused before any Secure Enclave or keychain work, so no KEK is
        // needed.
        var looksLikeOne = Data(repeating: 0xAB, count: 133)
        looksLikeOne[32] = 0x7F // a wrapped key's length, but no suite this library implements
        var zeroFingerprint = Data(repeating: 0, count: 133)
        zeroFingerprint[32] = 0x01 // a known suite, but a fingerprint of all zeros
        let cases: [(contents: Data, message: String)] = [
            (Data("do not destroy me".utf8), "is not a wrapped key (it is 17 bytes"),
            (Data(), "is not a wrapped key (it is 0 bytes"),
            (Data(repeating: 0xAB, count: 64 * 1024), "is not a wrapped key (it is 65536 bytes"),
            (looksLikeOne, "but not its format"),
            (zeroFingerprint, "but not its format"),
        ]
        for (contents, message) in cases {
            let keyFilePath = Self.makeTempFilePath()
            defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
            try contents.write(to: URL(fileURLWithPath: keyFilePath))

            let result = try Self.runCLI(
                ["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.force.notakey", "--dek-stdin", "--force"],
                stdin: Self.base64Stdin(Self.randomDEK())
            )
            #expect(result.exitCode == 1, "\(contents.count) bytes: \(result.stderr)")
            #expect(result.stderr.contains(message), "stderr: \(result.stderr)")
            #expect(result.stderr.contains("--force replaces only a wrapped key file"), "stderr: \(result.stderr)")
            #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == contents, "the file is left untouched")
        }
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliForceOverwritesTheReplacedKeyAfterPuttingTheNewOneInPlace() throws {
        // --force renames the new key over the old one, then overwrites the
        // old file's contents in full.
        //
        // The test holds its own descriptor on the old file before running
        // the CLI. An open descriptor is not a link (st_nlink stays 1, so
        // --force accepts the file), but it keeps the inode readable after
        // the name is taken from it -- which is how the overwritten bytes
        // are inspected here.
        let service = "com.hkdfguard.tests.cli.force.scrub"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)

        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let keyFilePath = folder + "/wrapped.key"
        let first = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(first.exitCode == 0, "CLI failed: \(first.stderr)")
        let original = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        #expect(original.count == 133)

        let held = open(keyFilePath, O_RDONLY)
        try #require(held >= 0)
        defer { close(held) }

        let secondDek = Self.randomDEK()
        let result = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "--force"],
            stdin: Self.base64Stdin(secondDek)
        )
        #expect(result.exitCode == 0, "CLI --force failed: \(result.stderr)")

        // The replacement: a fresh 133-byte, 0600 file holding the new DEK,
        // and no temporary file left beside it.
        let replacement = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        #expect(replacement.count == 133)
        #expect(replacement != original, "the key file still holds the old payload")
        #expect(replacement.prefix(32) == original.prefix(32), "the new payload is not wrapped under the same KEK")
        // Unwrapping it here reads, in this process, a KEK the CLI created:
        // the keychain prompt the suite's doc comment describes, which would
        // hang an unattended run. Only when that has been opted into.
        if Self.legacyCrossProcessRoundTripEnabled {
            #expect(Self.unwrapInApplicationCode(Array(replacement), service: service).dek == secondDek)
        }
        let attributes = try FileManager.default.attributesOfItem(atPath: keyFilePath)
        #expect((attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder) == ["wrapped.key"], "a temporary file was left behind")

        // The old inode: no name left, same length, its contents rewritten
        // (the last pass is a random one, so not zeros either).
        var st = stat()
        #expect(fstat(held, &st) == 0)
        #expect(st.st_nlink == 0, "the old file must have been replaced")
        #expect(Int(st.st_size) == original.count, "the overwrite must not grow or truncate the old file")
        let overwritten = FileHandle(fileDescriptor: held, closeOnDealloc: false)
        try overwritten.seek(toOffset: 0)
        let after = try #require(try overwritten.readToEnd())
        #expect(after.count == original.count)
        #expect(after.firstRange(of: original[33..<65]) == nil, "the old payload's salt survived the overwrite")
        #expect(after.firstRange(of: original[77...]) == nil, "the old payload's ciphertext survived the overwrite")
        #expect(after != Data(repeating: 0, count: original.count), "the last pass was not a random one")
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliForceLeavesTheOldKeyWhenTheNewOneCannotBeWritten() throws {
        // Everything that can fail happens on the new file, before the old
        // one is touched. `--group` naming a group this account is not in
        // passes validation and fails at fchown: the old key must still be
        // there, byte for byte, with no temporary file beside it.
        var gids = [gid_t](repeating: 0, count: 64)
        let count = getgroups(Int32(gids.count), &gids)
        let memberOf = gids.prefix(max(0, Int(count)))
        guard geteuid() != 0, let daemon = getgrnam("daemon"), !memberOf.contains(daemon.pointee.gr_gid) else {
            return // root can give any group, and a member can give this one
        }
        let service = "com.hkdfguard.tests.cli.force.atomic"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)

        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let keyFilePath = folder + "/wrapped.key"
        let firstDek = Self.randomDEK()
        let first = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"],
            stdin: Self.base64Stdin(firstDek)
        )
        #expect(first.exitCode == 0, "CLI failed: \(first.stderr)")
        let original = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))

        let result = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "--force", "-g", "daemon"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("could not give"), "stderr: \(result.stderr)")

        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == original, "the old key file must be left as it was")
        // Byte for byte is the check; unwrapping it in this process would
        // raise the cross-process keychain prompt (see the suite's doc
        // comment), so only when that has been opted into.
        if Self.legacyCrossProcessRoundTripEnabled {
            #expect(Self.unwrapInApplicationCode(Array(original), service: service).dek == firstDek)
        }
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder) == ["wrapped.key"], "a temporary file was left behind")
    }

    @Test func cliWrapRefusesToWriteAmongHkdfGuardsOwnFiles() throws {
        // Refused from the path alone, before any DEK is read: no stdin is
        // supplied. Folders are matched by identity, so another spelling of
        // the same folder (APFS is case-insensitive by default) is refused
        // too -- where the volume is case-insensitive; elsewhere that
        // spelling doesn't exist, and is skipped. Needs the installed
        // package's folder to exist.
        let installed = "/Library/Application Support/HkdfGuard/v1"
        guard FileManager.default.fileExists(atPath: installed) else {
            return
        }
        for path in ["\(installed)/wrapped.key", "/library/application support/hkdfguard/V1/wrapped.key",
                     "/Library/Application Support/HkdfGuard/policy.plist",
                     "/Library/Application Support/HkdfGuard/Policy.plist",
                     // Any name directly in the support folder, not only the policy's.
                     "/Library/Application Support/HkdfGuard/production-mode",
                     "/Library/Application Support/HkdfGuard/keks",
                     "/Library/Application Support/HkdfGuard/wrapped.key"] {
            guard FileManager.default.fileExists(atPath: (path as NSString).deletingLastPathComponent) else {
                continue
            }
            let result = try Self.runCLI(["wrap", "-kf", path, "-sn", "com.hkdfguard.tests.cli.reserved", "--dek-stdin", "--force"])
            #expect(result.exitCode == 1, "\(path): \(result.stderr)")
            #expect(result.stderr.contains("is where hkdfguard keeps its own files"), "\(path): \(result.stderr)")
        }
    }

    @Test func cliRejectsEmptyOrWhitespaceOnlyStdin() throws {
        // Empty, or nothing but the one tolerated trailing newline: no data.
        // Any other whitespace is input like any other (the Linux tool's
        // rule), so whitespace-only input is invalid base64.
        let cases: [(input: String, message: String)] = [
            ("", "no data on standard input"),
            ("\n", "no data on standard input"),
            ("\r\n", "no data on standard input"),
            (" \t\r\n\n", "not valid base64"),
        ]
        for (input, message) in cases {
            let keyFilePath = Self.makeTempFilePath()
            defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

            let result = try Self.runCLI(
                ["wrap", "--key-file-path", keyFilePath, "--service-name", "com.hkdfguard.tests.cli.blank.stdin", "--dek-stdin"],
                stdin: Data(input.utf8)
            )
            #expect(result.exitCode == 1, "\(input.debugDescription)")
            #expect(result.stderr.contains(message), "\(input.debugDescription): \(result.stderr)")
            #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        }
    }

    @Test func cliRejectsOversizedDekInputWithoutReadingItAll() throws {
        // The DEK reader uses one fixed-size buffer (so it never leaves
        // reallocated copies of the input behind); input past its limit is
        // refused outright rather than buffered.
        let keyFilePath = Self.makeTempFilePath()
        let dekFilePath = Self.makeTempFilePath()
        defer {
            try? FileManager.default.removeItem(atPath: keyFilePath)
            try? FileManager.default.removeItem(atPath: dekFilePath)
        }
        let oversized = Data(repeating: UInt8(ascii: "A"), count: 65) // the Linux tool's 64-byte limit, plus one
        try Self.writeDekFile(oversized, to: dekFilePath)

        let fromStdin = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.oversized.dek", "--dek-stdin"],
            stdin: oversized
        )
        #expect(fromStdin.exitCode == 1)
        #expect(fromStdin.stderr.contains("longer than 64 bytes"), "stderr: \(fromStdin.stderr)")

        let fromFile = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.oversized.dek", "--dek-file", dekFilePath])
        #expect(fromFile.exitCode == 1)
        #expect(fromFile.stderr.contains("longer than 64 bytes"), "stderr: \(fromFile.stderr)")

        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        #expect(!Self.kekItemExists(service: "com.hkdfguard.tests.cli.oversized.dek"))
    }

    @Test func cliRejectsNonAsciiDekInputAsInvalidBase64() throws {
        // Not decoded as UTF-8 text first: bytes the base64 decoder cannot
        // accept are reported as invalid base64.
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let result = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.nonascii.dek", "--dek-stdin"],
            // Non-ASCII that isn't a byte-order mark: FF FE would be read as
            // UTF-16 and refused as such (tested on its own below).
            stdin: Data([0xC3, 0xA9, 0x41, 0x41, 0x0A]) // UTF-8 "é", then "AA\n"
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("not valid base64"), "stderr: \(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliAcceptsDekInputWithOneTrailingCRLF() throws {
        let service = "com.hkdfguard.tests.cli.dek.crlf"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)

        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let padded = Data((Data(Self.randomDEK()).base64EncodedString() + "\r\n").utf8)
        let result = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"], stdin: padded)
        #expect(result.exitCode == 0, "CLI failed: \(result.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)).count == 133)
    }

    @Test func cliRejectsDekInputWithAnyPaddingButOneTrailingNewline() throws {
        // The Linux tool's rule: exactly one trailing "\n" or "\r\n" is
        // ignored; any other whitespace is part of the input and fails to
        // decode. Refused before the library is called, so nothing is created.
        let b64 = Data(Self.randomDEK()).base64EncodedString()
        for input in [" " + b64, "\t" + b64, b64 + " ", b64 + "\n\n", b64 + "\r\n\r\n", b64 + "\r", " " + b64 + "\n"] {
            let keyFilePath = Self.makeTempFilePath()
            defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
            let result = try Self.runCLI(
                ["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.dek.padding", "--dek-stdin"],
                stdin: Data(input.utf8)
            )
            #expect(result.exitCode == 1, "\(input.debugDescription)")
            #expect(result.stderr.contains("not valid base64"), "\(input.debugDescription): \(result.stderr)")
            #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        }
    }

    @Test func cliAcceptsDekInputWithNoneOrOneTrailingNewline() throws {
        // Passes input parsing: whatever the wrap then reports for this
        // never-provisioned service, it is not about the DEK input.
        let b64 = Data(Self.randomDEK()).base64EncodedString()
        for input in [b64, b64 + "\n", b64 + "\r\n"] {
            let keyFilePath = Self.makeTempFilePath()
            defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
            let result = try Self.runCLI(
                ["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.dek.newline", "--dek-stdin"],
                stdin: Data(input.utf8)
            )
            #expect(!result.stderr.contains("--dek-stdin"), "\(input.debugDescription): \(result.stderr)")
        }
    }

    @Test func cliDekFileThatCannotBeOpenedIsReported() throws {
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let missing = Self.makeTempFilePath() // never created
        let result = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.dek.file.missing", "--dek-file", missing])
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("--dek-file: failed to read"), "stderr: \(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    // MARK: --dek-file hardening (the Linux tool's read_dek_file rules)

    /// Runs `wrap --dek-file <dekFile>` against a never-provisioned service,
    /// so it can never write a key file or create a KEK. A refused DEK file
    /// is reported before the library is reached.
    private static func wrapWithDekFile(_ dekFile: String) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let keyFilePath = makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let result = try runCLI(["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.dek.file.rules", "--dek-file", dekFile])
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        return result
    }

    // MARK: - DEK input encoding (as on Linux and Windows)

    @Test func cliSkipsAUtf8ByteOrderMarkAndRefusesUtf16() throws {
        let dek = Data(Self.randomDEK()).base64EncodedString()

        // A UTF-8 BOM (PowerShell, .NET) is skipped: the input decodes and
        // the run gets as far as the KEK lookup.
        let bomFile = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: bomFile) }
        try Self.writeDekFile(Data([0xEF, 0xBB, 0xBF]) + Data((dek + "\n").utf8), to: bomFile)
        let bom = try Self.wrapWithDekFile(bomFile)
        #expect(bom.exitCode == 1)
        #expect(!bom.stderr.contains("not valid base64") && !bom.stderr.contains("UTF-16"), "\(bom.stderr)")

        // UTF-16, either byte order: named as such, with the fix. Its text is
        // twice as long, so it is over the 64-byte limit -- the message must
        // still say UTF-16, not just "too long".
        for bomBytes in [Data([0xFF, 0xFE]), Data([0xFE, 0xFF])] {
            let utf16 = bomBytes + Data(dek.utf8.flatMap { bomBytes[0] == 0xFF ? [$0, 0] : [0, $0] })
            let file = Self.makeTempFilePath()
            defer { try? FileManager.default.removeItem(atPath: file) }
            try Self.writeDekFile(utf16, to: file)
            let result = try Self.wrapWithDekFile(file)
            #expect(result.exitCode == 1)
            #expect(result.stderr.contains("the DEK input is UTF-16 encoded"), "\(result.stderr)")

            // And a short UTF-16 input, under the limit, the same.
            let short = try Self.runCLI(
                ["wrap", "-kf", Self.makeTempFilePath(), "-sn", "com.hkdfguard.tests.cli.utf16", "--dek-stdin"],
                stdin: bomBytes + Data("AAAA".utf8))
            #expect(short.stderr.contains("the DEK input is UTF-16 encoded"), "\(short.stderr)")
        }
    }

    @Test func cliReportsMalformedBase64WithTheOneFixedMessage() throws {
        // The Linux and Windows tools' exact sentence: it names no character
        // or position, so a mistyped DEK never puts part of itself in a log.
        let dek = Data(Self.randomDEK()).base64EncodedString()
        for bad in [String(dek.dropLast()) + "*", "=" + dek.dropFirst(), String(dek.prefix(42)) + "B=", dek + "\n\n"] {
            let result = try Self.runCLI(
                ["wrap", "-kf", Self.makeTempFilePath(), "-sn", "com.hkdfguard.tests.cli.bad.base64", "--dek-stdin"],
                stdin: Data(bad.utf8))
            #expect(result.stderr.contains("the DEK input is not valid base64 (standard alphabet, padded, at most one trailing newline)"), "\(bad.debugDescription): \(result.stderr)")
            #expect(!result.stderr.contains(String(dek.prefix(8))), "the input must not be echoed")
        }
    }

    @Test func cliRefusesToReadTheDekFromATerminal() throws {
        // stdin is a pseudo-terminal: refused before anything is read.
        let master = posix_openpt(O_RDWR | O_NOCTTY)
        try #require(master >= 0)
        defer { close(master) }
        try #require(grantpt(master) == 0 && unlockpt(master) == 0)
        let slaveName = try #require(ptsname(master).map { String(cString: $0) })
        let slave = FileHandle(forUpdatingAtPath: slaveName)
        let terminal = try #require(slave)
        defer { try? terminal.close() }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.cliExecutablePath)
        process.arguments = ["wrap", "-kf", Self.makeTempFilePath(), "-sn", "com.hkdfguard.tests.cli.tty", "--dek-stdin"]
        // As `run` does: no DYLD_* from the test host, so the CLI loads its
        // own library.
        process.environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("DYLD_") }
        let stderr = Pipe()
        process.standardInput = terminal
        process.standardOutput = Pipe()
        process.standardError = stderr
        try process.run()
        process.waitUntilExit()
        let message = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(process.terminationStatus == 1)
        #expect(message.contains("refusing to read the DEK from an interactive terminal"), "\(message)")
    }

    // MARK: - No symbolic link in the folders above a path (as on Linux)

    @Test func cliRefusesASymlinkedFolderAboveTheKeyFileOrTheDekFile() throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("hkdfguard-cli-link-\(UUID().uuidString)")
        let real = base.appendingPathComponent("real")
        let link = base.appendingPathComponent("link")
        try FileManager.default.createDirectory(at: real, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: base) }
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)

        // The key file: nothing is written through the link, and nothing in
        // the real folder.
        let viaLink = link.appendingPathComponent("out.key").path
        let wrap = try Self.runCLI(
            ["wrap", "-kf", viaLink, "-sn", "com.hkdfguard.tests.cli.folder.link", "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(wrap.exitCode == 1)
        #expect(wrap.stderr.contains("is a symbolic link; the path must be a real path with no links in it"), "\(wrap.stderr)")
        #expect(!FileManager.default.fileExists(atPath: real.appendingPathComponent("out.key").path))

        // The DEK file: refused before it is opened.
        let dekFile = real.appendingPathComponent("dek.b64").path
        try Self.writeDekFile(Data(Data(Self.randomDEK()).base64EncodedString().utf8), to: dekFile)
        let viaLinkDek = try Self.wrapWithDekFile(link.appendingPathComponent("dek.b64").path)
        #expect(viaLinkDek.exitCode == 1)
        #expect(viaLinkDek.stderr.contains("is a symbolic link; the path must be a real path with no links in it"), "\(viaLinkDek.stderr)")

        // A "/" followed by a combining mark is one Swift Character: a walk
        // that split the path on Characters would keep "link/\u{301}sub" as
        // one name, and the kernel would follow the link inside it unchecked.
        let marked = real.appendingPathComponent("\u{301}sub", isDirectory: true)
        try FileManager.default.createDirectory(at: marked, withIntermediateDirectories: false)
        let viaLinkMarked = link.path + "/\u{301}sub/out.key"
        let markedWrap = try Self.runCLI(
            ["wrap", "-kf", viaLinkMarked, "-sn", "com.hkdfguard.tests.cli.folder.link", "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(markedWrap.exitCode == 1)
        #expect(markedWrap.stderr.contains("is a symbolic link; the path must be a real path with no links in it"), "\(markedWrap.stderr)")
        #expect(!FileManager.default.fileExists(atPath: marked.appendingPathComponent("out.key").path))

        // `..` after a link is resolved as text: link/../real/x is real/x,
        // which the kernel would otherwise reach through the link.
        let dotted = link.appendingPathComponent("..").appendingPathComponent("real").appendingPathComponent("dek.b64").path
        #expect(try Self.wrapWithDekFile(dotted).stderr.contains("symbolic link") == false, "a path whose folders are real after `..` is fine")
    }

    @Test func cliAcceptsMacOSsOwnRootOwnedLinksSuchAsTmp() throws {
        // /tmp -> private/tmp is root's link in a root-owned folder: allowed,
        // as is every test's temporary folder under /var.
        var st = stat()
        try #require(lstat("/tmp", &st) == 0 && st.st_mode & S_IFMT == S_IFLNK, "/tmp is no longer a link on this macOS")
        let path = "/tmp/hkdfguard-cli-tmp-\(UUID().uuidString).key"
        defer { try? FileManager.default.removeItem(atPath: path) }
        let result = try Self.runCLI(
            ["wrap", "-kf", path, "-sn", "com.hkdfguard.tests.cli.tmp.link", "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(!result.stderr.contains("symbolic link"), "\(result.stderr)")
    }

    @Test func cliDekFileRefusesASymlink() throws {
        let target = Self.makeTempFilePath()
        let link = Self.makeTempFilePath()
        defer {
            try? FileManager.default.removeItem(atPath: target)
            try? FileManager.default.removeItem(atPath: link)
        }
        try Self.writeDekFile(Self.base64Stdin(Self.randomDEK()), to: target)
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: target)

        let result = try Self.wrapWithDekFile(link)
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("is a symlink; refusing to follow it"), "stderr: \(result.stderr)")
    }

    @Test func cliDekFileRefusesAFifoWithoutBlocking() throws {
        let fifo = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: fifo) }
        #expect(mkfifo(fifo, 0o600) == 0)

        // No writer ever opens the FIFO: without O_NONBLOCK the CLI would
        // hang in open(2) and this test with it.
        let result = try Self.wrapWithDekFile(fifo)
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("is not a regular file"), "stderr: \(result.stderr)")
    }

    @Test func cliDekFileRefusesADirectory() throws {
        let result = try Self.wrapWithDekFile(FileManager.default.temporaryDirectory.path)
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("is not a regular file"), "stderr: \(result.stderr)")
    }

    /// Gives `path` an access control entry with chmod(1), the way an
    /// administrator would: `chmod +a "<ace>" <path>`.
    private static func addACE(_ ace: String, to path: String) throws {
        let result = try run(URL(fileURLWithPath: "/bin/chmod"), ["+a", ace, path])
        try #require(result.exitCode == 0, "chmod +a failed: \(result.stderr)")
    }

    /// Whether `path` carries an access control list (its `ls -l` mode would
    /// end in `+`).
    private static func hasACL(_ path: String) -> Bool {
        guard let acl = acl_get_file(path, ACL_TYPE_EXTENDED) else { return false }
        acl_free(UnsafeMutableRawPointer(acl))
        return true
    }

    @Test func cliDekFileRefusesAFileWithAnAccessControlList() throws {
        // Mode 0600, but an ACL grants read to everyone: the mode-bit check
        // alone would accept it. Refused before the library is reached, so
        // no KEK is needed.
        let dekFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: dekFilePath) }
        try Self.writeDekFile(Self.base64Stdin(Self.randomDEK()), to: dekFilePath)
        try Self.addACE("group:everyone allow read", to: dekFilePath)
        try #require(Self.hasACL(dekFilePath))

        let result = try Self.wrapWithDekFile(dekFilePath)
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("has an access control list"), "stderr: \(result.stderr)")
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliWrapStripsAnACLInheritedFromTheKeyFilesFolder() throws {
        // A folder with an inheritable ACE passes it to every new file, and
        // neither the 0600 at creation nor fchmod removes it. The written key
        // file must carry no ACL, so "owner read/write" is true.
        let service = "com.hkdfguard.tests.cli.acl.inherit"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)

        let dir = Self.keyFileTestFolder.appendingPathComponent("hkdfguard-acl-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        try Self.addACE("group:everyone allow read,file_inherit", to: dir.path)
        let keyFilePath = dir.appendingPathComponent("wrapped.key").path

        let result = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"], stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(result.exitCode == 0, "\(result.stderr)")
        #expect(!Self.hasACL(keyFilePath), "the inherited ACL must be stripped")
        let mode = (try FileManager.default.attributesOfItem(atPath: keyFilePath)[.posixPermissions] as? NSNumber)?.intValue
        #expect(mode == 0o600)
    }

    @Test func cliRefusesARelativeKeyPathWhenTheCurrentFolderIsGone() throws {
        // With the current folder deleted, FileManager's currentDirectoryPath
        // is "", which would turn "out.key" into "/out.key" -- at the root of
        // the filesystem, as root under sudo. The CLI must refuse instead.
        // The CLI is started through a shell that deletes its own cwd first.
        try Self.toolsBuilt.get() // started directly below, not through runCLI, so build it here
        let gone = FileManager.default.temporaryDirectory.appendingPathComponent("hkdfguard-gone-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: gone, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: gone) }

        let result = try Self.run(
            URL(fileURLWithPath: "/bin/sh"),
            ["-c", "cd \"$1\" && rmdir \"$1\" && exec \"$2\" wrap -kf out.key -sn com.hkdfguard.tests.cli.gone.cwd --dek-stdin", "sh", gone.path, Self.cliExecutablePath],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("current folder can't be determined"), "stderr: \(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: "/out.key"), "nothing may be created at the filesystem root")
    }

    @Test func cliExitsNormallyWithTheStandardDescriptorsClosed() throws {
        // A daemon or job runner can start the CLI with descriptors 0-2
        // closed. Every message then has nowhere to go, but the exit code
        // must still be the ordinary one: FileHandle.standardError would
        // raise an uncatchable exception and abort (terminationStatus 6).
        try Self.toolsBuilt.get()
        for (arguments, expected) in [("--help", Int32(0)), ("status -sn 'bad!name'", 1), ("bogus", 2)] {
            let result = try Self.run(
                URL(fileURLWithPath: "/bin/sh"),
                ["-c", "exec \"$0\" \(arguments) <&- >&- 2>&-", Self.cliExecutablePath]
            )
            #expect(result.exitCode == expected, "\(arguments): exit \(result.exitCode)")
        }
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliLeavesNoPartialKeyFileWhenTheFileSizeLimitIsHit() throws {
        // With RLIMIT_FSIZE below a payload, the default SIGXFSZ would kill
        // the CLI mid-write and leave a truncated key file that blocks the
        // retry with EEXIST. The CLI ignores the signal, so the write fails
        // with EFBIG and the partial file is removed.
        let service = "com.hkdfguard.tests.cli.fsize.limit"
        defer { Self.deleteKEK(service: service) }
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        try Self.provision(service: service)

        let result = try Self.run(
            URL(fileURLWithPath: "/bin/sh"),
            ["-c", "ulimit -f 0 && exec \"$0\" wrap -kf \"$1\" -sn \"$2\" --dek-stdin", Self.cliExecutablePath, keyFilePath, service],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(result.exitCode == 1, "exit \(result.exitCode): \(result.stderr)")
        #expect(result.stderr.contains("File too large"), "stderr: \(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath), "a partial key file was left behind")

        let retry = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"], stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(retry.exitCode == 0, "retry after the failed write: \(retry.stderr)")
    }

    @Test func cliDekFileRefusesGroupOrOtherAccess() throws {
        for mode in [0o640, 0o604, 0o620, 0o602, 0o610, 0o644, 0o666] {
            let dekFilePath = Self.makeTempFilePath()
            defer { try? FileManager.default.removeItem(atPath: dekFilePath) }
            try Self.writeDekFile(Self.base64Stdin(Self.randomDEK()), to: dekFilePath, mode: mode)

            let result = try Self.wrapWithDekFile(dekFilePath)
            #expect(result.exitCode == 1, "mode \(String(mode, radix: 8))")
            #expect(result.stderr.contains("permissions are too broad"), "mode \(String(mode, radix: 8)): \(result.stderr)")
        }
    }

    /// Security review C3: a `--dek-file` on a volume that ignores ownership
    /// (a disk image a user attaches) is refused: every file there reports
    /// whoever asks as its owner, so its owner and mode prove nothing.
    @Test(.timeLimit(.minutes(1)))
    func cliDekFileRefusesAVolumeThatIgnoresOwnership() throws {
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let image = folder + "/t.dmg"
        let mount = folder + "/mnt"
        func hdiutil(_ args: [String]) throws -> Int32 {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
            p.arguments = args + ["-quiet"]
            try p.run()
            p.waitUntilExit()
            return p.terminationStatus
        }
        try #require(try hdiutil(["create", "-size", "2m", "-fs", "HFS+", "-volname", "hkgcli", image]) == 0)
        try #require(try hdiutil(["attach", "-nobrowse", "-mountpoint", mount, image]) == 0)
        defer { _ = try? hdiutil(["detach", mount, "-force"]) }
        var fs = statfs()
        try #require(statfs(mount, &fs) == 0 && fs.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) != 0, "the image should mount noowners")

        let dekFilePath = mount + "/dek.b64"
        try Self.writeDekFile(Self.base64Stdin(Self.randomDEK()), to: dekFilePath, mode: 0o600)
        let result = try Self.wrapWithDekFile(dekFilePath)
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("is on a volume that ignores ownership"), "stderr: \(result.stderr)")
    }

    @Test func cliDekFileAllowsRootOwnershipButStillChecksPermissions() throws {
        // /etc/hosts is root-owned and 0644. Root ownership is allowed, so it
        // must fail on its permissions, not its owner. (A file owned by some
        // other non-root user can't be made without root, so that branch is
        // not tested here, as on Linux.)
        let result = try Self.wrapWithDekFile("/etc/hosts")
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("permissions are too broad"), "stderr: \(result.stderr)")
        #expect(!result.stderr.contains("neither root nor"), "root ownership is allowed: \(result.stderr)")
    }

    @Test func cliDekFileAcceptsOwnerOnlyModes() throws {
        // 0600 and 0400 pass the file checks: whatever the wrap then reports
        // (no KEK for this never-provisioned service, or no Secure Enclave),
        // it is not about the --dek-file.
        for mode in [0o600, 0o400] {
            let dekFilePath = Self.makeTempFilePath()
            defer {
                chmod(dekFilePath, 0o600)
                try? FileManager.default.removeItem(atPath: dekFilePath)
            }
            try Self.writeDekFile(Self.base64Stdin(Self.randomDEK()), to: dekFilePath, mode: mode)

            let result = try Self.wrapWithDekFile(dekFilePath)
            #expect(!result.stderr.contains("--dek-file"), "mode \(String(mode, radix: 8)): \(result.stderr)")
        }
    }

    @Test func cliRejectsConflictingDekSources() throws {
        let keyFilePath = Self.makeTempFilePath()
        let result = try Self.runCLI([
            "wrap",
            "--key-file-path", keyFilePath,
            "--service-name", "com.hkdfguard.tests.cli.conflicting.sources",
            "--dek-stdin",
            "--dek-file", "/dev/null"
        ])
        #expect(result.exitCode == 2) // argument-parsing failure
        #expect(result.stderr.contains("give exactly one of --dek-stdin or --dek-file"), "\(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    @Test func cliRejectsMissingDekSource() throws {
        let keyFilePath = Self.makeTempFilePath()
        let result = try Self.runCLI(["wrap", "--key-file-path", keyFilePath, "--service-name", "com.hkdfguard.tests.cli.missing.source"])
        #expect(result.exitCode == 2)
        #expect(result.stderr.contains("missing required --dek-stdin or --dek-file <path>"), "\(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    // MARK: - provision / wrap

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliProvisionCreatesKekAndIsIdempotent() throws {
        let service = "com.hkdfguard.tests.cli.provision.idempotent"
        defer { Self.deleteKEK(service: service) }
        #expect(!Self.kekItemExists(service: service))

        let first = try Self.runCLI(["provision", "--service-name", service])
        #expect(first.exitCode == 0, "provision failed: \(first.stderr)")
        #expect(first.stdout.contains("KEK provisioned for service \"\(service)\""), "\(first.stdout)")
        #expect(Self.kekItemExists(service: service))

        let second = try Self.runCLI(["provision", "-sn", service])
        #expect(second.exitCode == 0, "second provision failed: \(second.stderr)")
        // As on Linux and Windows: create_kek runs again and verifies the
        // existing KEK, rather than provision stopping at kek_exists.
        #expect(second.stdout.contains("KEK already provisioned for service \"\(service)\"; verified, nothing to do"), "\(second.stdout)")
        #expect(Self.kekItemExists(service: service))
    }

    @Test(.enabled(if: SecureEnclave.isAvailable, secureEnclaveAvailableComment))
    func cliWrapRefusesWithoutProvision() throws {
        // `wrap` must never create a KEK. Against a
        // never-provisioned service it fails, names the fix, and leaves
        // neither a keychain item nor an output file behind -- for every
        // DEK source.
        let service = "com.hkdfguard.tests.cli.wrap.unprovisioned"
        defer { Self.deleteKEK(service: service) }
        let dekFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: dekFilePath) }
        try Self.writeDekFile(Data((Data(Self.randomDEK()).base64EncodedString() + "\n").utf8), to: dekFilePath)

        let attempts: [(args: [String], stdin: Data?)] = [
            (["--dek-stdin"], Self.base64Stdin(Self.randomDEK())),
            (["--dek-file", dekFilePath], nil),
        ]
        for attempt in attempts {
            let keyFilePath = Self.makeTempFilePath()
            defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

            let result = try Self.runCLI(
                ["wrap", "--key-file-path", keyFilePath, "--service-name", service] + attempt.args,
                stdin: attempt.stdin
            )
            #expect(result.exitCode == 1, "\(attempt.args): exit \(result.exitCode), stderr: \(result.stderr)")
            #expect(result.stderr.contains("no KEK exists"), "stderr: \(result.stderr)")
            #expect(result.stderr.contains("provision --service-name \(service)"), "stderr: \(result.stderr)")
            #expect(!FileManager.default.fileExists(atPath: keyFilePath))
            #expect(!Self.kekItemExists(service: service), "\(attempt.args): wrap must not have provisioned a KEK")
        }
    }

    @Test func cliProvisionRejectsInvalidServiceName() throws {
        let service = "com.hkdfguard.tests-provision-invalid"
        let result = try Self.runCLI(["provision", "--service-name", service])
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("alphanumeric"))
        #expect(!Self.kekItemExists(service: service))
    }

    @Test func cliRejectsLeadingAndConsecutiveDotsInServiceName() throws {
        // Same rule and messages as the Linux tool; rejected before the
        // library is called, so nothing is ever created.
        for (service, message) in [
            (".hidden", "must not start with '.'"),
            ("..", "must not start with '.'"),
            ("com..example", "must not contain consecutive dots"),
            ("com.example..", "must not contain consecutive dots"),
        ] {
            let result = try Self.runCLI(["provision", "--service-name", service])
            #expect(result.exitCode == 1, "\(service)")
            #expect(result.stderr.contains(message), "\(service): \(result.stderr)")
        }
    }

    @Test func cliRejectsMissingCommand() throws {
        let result = try Self.runCLI([])
        #expect(result.exitCode == 2)
        #expect(result.stderr.contains("missing subcommand: expected `provision`, `wrap`, `protect`, `rewrap`, `retire`, `status`, `delivery-key`, `delivery-signer` or `decrypt`"), "\(result.stderr)")
    }

    @Test func cliRejectsUnknownCommand() throws {
        let result = try Self.runCLI(["frobnicate", "--service-name", "com.hkdfguard.tests.cli.unknown.command"])
        #expect(result.exitCode == 2)
        #expect(result.stderr.contains("unknown subcommand \"frobnicate\""), "\(result.stderr)")
    }

    @Test func cliRejectsPositionalKeyFilePath() throws {
        // The key file path is not positional: a bare path is a usage
        // error that names --key-file-path, and nothing is written.
        let keyFilePath = Self.makeTempFilePath()
        let result = try Self.runCLI(["wrap", keyFilePath, "--service-name", "com.hkdfguard.tests.cli.positional.path", "--dek-stdin"])
        #expect(result.exitCode == 2)
        #expect(result.stderr.contains("--key-file-path"), "stderr: \(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    @Test func cliProvisionRejectsWrapOnlyFlags() throws {
        let result = try Self.runCLI(["provision", "--service-name", "com.hkdfguard.tests.cli.provision.extra", "--dek-stdin"])
        #expect(result.exitCode == 2)
        #expect(result.stderr.contains("--dek-stdin is not valid for `provision`; it belongs to `wrap`"), "\(result.stderr)")
    }

    @Test func cliRefusesEveryRepeatedFlag() throws {
        // A repeated flag is a usage error rather than the last value
        // winning -- the same rule and message as the Linux and Windows
        // tools. Refused while parsing, so nothing is read or written.
        let keyFilePath = Self.makeTempFilePath()
        let fp = String(repeating: "ab", count: 32)
        let svc = "com.hkdfguard.tests.cli.repeated"
        for (args, flag) in [
            (["wrap", "-kf", keyFilePath, "-kf", keyFilePath + ".b", "-sn", svc, "--dek-stdin"], "--key-file-path"),
            (["wrap", "-kf", keyFilePath, "-sn", svc, "--service-name", svc + ".b", "--dek-stdin"], "--service-name"),
            (["wrap", "-kf", keyFilePath, "-sn", svc, "--dek-stdin", "-f", "--force"], "--force"),
            (["wrap", "-kf", keyFilePath, "-sn", svc, "--dek-stdin", "-fp", fp, "--fingerprint", fp], "--fingerprint"),
            (["provision", "-sn", svc, "-sn", svc], "--service-name"),
            (["status", "-sn", svc, "-sn", svc], "--service-name"),
            (["retire", "-sn", svc, "-fp", fp, "-fp", fp], "--fingerprint"),
            (["retire", "-sn", svc, "--corrupt", "--corrupt"], "--corrupt"),
        ] {
            let result = try Self.runCLI(args)
            #expect(result.exitCode == 2, "\(args)")
            #expect(result.stderr.contains("give \(flag) at most once"), "\(args): \(result.stderr)")
        }
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    // MARK: - Data-protection mode: the bundled CLI provisions, the entitled host unwraps

    /// The bundled build of the CLI (`hkdfguard-app` target):
    /// the same main.swift inside an app bundle with an embedded provisioning
    /// profile and the test-only `com.hkdfguard.tests.keys` access group (its
    /// Debug/DebugHosted entitlements; Release ships `com.hkdfguard.keys`), which is
    /// what lets it run in data-protection mode. Built into the same
    /// products directory as the host app this bundle runs in.
    private static let bundledCLIPath = Bundle.main.bundleURL
        .deletingLastPathComponent()
        .appendingPathComponent("hkdfguard.app/Contents/MacOS/hkdfguard")
        .path

    private static let dataProtectionRoundTripEnabled =
        hkdfguardKeychainMode != .legacy && FileManager.default.fileExists(atPath: bundledCLIPath)

    /// Deletes a KEK item from the keychain *this process's mode* uses --
    /// the only way to clean up a data-protection item, which the
    /// legacy-only `security` tool used by `deleteKEK` cannot see.
    private static func deleteKEKInProcess(service: String) {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service.lowercased(),
            kSecAttrAccount as String: hkdfguardKeychainAccount,
            kSecAttrSynchronizable as String: false,
        ]
        switch hkdfguardKeychainMode {
        case .legacy:
            // Explicit false, not omitted -- see keychainItemAttributes in
            // HkdfGuardKeychain.swift.
            query[kSecUseDataProtectionKeychain as String] = false
        case .dataProtection(let accessGroup):
            query[kSecUseDataProtectionKeychain as String] = true
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        SecItemDelete(query as CFDictionary)
    }

    @Test(.enabled(if: dataProtectionRoundTripEnabled && SecureEnclave.isAvailable, "requires the entitled HkdfGuardNativeMacOSTestHost and the bundled CLI (data-protection mode)"))
    func bundledCliProvisionsAndWrapsInDataProtectionModeAndEntitledHostUnwraps() throws {
        // The production topology end to end, with no interactive prompt:
        // a Team-signed, entitled provisioner (the bundled CLI) creates the
        // KEK and wraps a DEK in the shared access group; a different
        // Team-signed, entitled process (this host) unwraps it through the
        // library. securityd grants the access from the signed identities
        // alone -- the thing legacy mode can only do after a human clicks
        // Allow.
        let service = "com.hkdfguard.tests.cli.dataprotection.roundtrip"
        defer { Self.deleteKEKInProcess(service: service) }
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let cli = URL(fileURLWithPath: Self.bundledCLIPath)

        let provision = try Self.run(cli, ["provision", "--service-name", service])
        #expect(provision.exitCode == 0, "provision failed: \(provision.stderr)")
        #expect(provision.stdout.contains("keychain: data-protection"), "stdout: \(provision.stdout)")

        let dek = Self.randomDEK()
        let wrap = try Self.run(
            cli,
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin"],
            stdin: Self.base64Stdin(dek)
        )
        #expect(wrap.exitCode == 0, "wrap failed: \(wrap.stderr)")
        #expect(wrap.stdout.contains("keychain: data-protection"), "stdout: \(wrap.stdout)")

        let wrapped = try Array(Data(contentsOf: URL(fileURLWithPath: keyFilePath)))
        #expect(wrapped.count == 133)
        let recovered = Self.unwrapInApplicationCode(wrapped, service: service)
        #expect(recovered.status == 0, "unwrap in the entitled host failed with \(recovered.status)")
        #expect(recovered.dek == dek)

        // Disjoint keychains: the legacy login keychain (what the bare CLI
        // and the `security` tool see) must have no trace of this KEK.
        #expect(!Self.kekItemExists(service: service))
    }

    @Test(.enabled(if: dataProtectionRoundTripEnabled && SecureEnclave.isAvailable, "requires the entitled HkdfGuardNativeMacOSTestHost and the bundled CLI (data-protection mode)"))
    func bundledCliRetiresDataProtectionKek() throws {
        // The case retire exists for: a data-protection item is invisible to
        // Keychain Access and `security`, so only an entitled process can
        // remove it.
        let service = "com.hkdfguard.tests.cli.dataprotection.retire"
        defer { Self.deleteKEKInProcess(service: service) }
        let cli = URL(fileURLWithPath: Self.bundledCLIPath)

        let provision = try Self.run(cli, ["provision", "--service-name", service])
        #expect(provision.exitCode == 0, "provision failed: \(provision.stderr)")
        let fingerprint = try #require(Self.fingerprint(fromProvisionOutput: provision.stdout))
        #expect(Self.libraryReportsKek(service: service) == true)

        let status = try Self.run(cli, ["status", "--service-name", service])
        #expect(status.exitCode == 0, "status failed: \(status.stderr)")
        #expect(status.stdout.contains("keychain: data-protection"), "stdout: \(status.stdout)")
        #expect(Self.fingerprint(fromProvisionOutput: status.stdout) == fingerprint)

        let retire = try Self.run(cli, ["retire", "--service-name", service, "--fingerprint", fingerprint])
        #expect(retire.exitCode == 0, "retire failed: \(retire.stderr)")
        #expect(retire.stdout.contains("keychain: data-protection"), "stdout: \(retire.stdout)")
        #expect(Self.libraryReportsKek(service: service) == false)
    }

    @Test(.enabled(if: dataProtectionRoundTripEnabled && SecureEnclave.isAvailable, "requires the entitled HkdfGuardNativeMacOSTestHost and the bundled CLI (data-protection mode)"))
    func bundledCliRetiresCorruptDataProtectionItem() throws {
        // The case --corrupt exists for: a corrupt data-protection item is
        // invisible to Keychain Access and `security`, and has no
        // fingerprint for the --fingerprint path to confirm.
        let service = "com.hkdfguard.tests.cli.dataprotection.retire.corrupt"
        defer { Self.deleteKEKInProcess(service: service) }
        guard case .dataProtection(let accessGroup) = hkdfguardKeychainMode else { return }

        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: hkdfguardKeychainAccount,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessGroup as String: accessGroup,
            kSecValueData as String: Data("not-a-key-blob".utf8),
        ]
        #expect(SecItemAdd(item as CFDictionary, nil) == errSecSuccess)
        var exists: Int32 = -1
        #expect(service.withCString { hkdfguard_kek_exists(servicePtr: $0, outExists: &exists) } == -19)

        let cli = URL(fileURLWithPath: Self.bundledCLIPath)
        let retire = try Self.run(cli, ["retire", "--service-name", service, "--corrupt"])
        #expect(retire.exitCode == 0, "retire --corrupt failed: \(retire.stderr)")
        #expect(retire.stdout.contains("keychain: data-protection"), "stdout: \(retire.stdout)")
        #expect(Self.libraryReportsKek(service: service) == false)
    }

    /// Whether the library, in this host's mode, sees a KEK for `service`.
    /// `nil` when the lookup itself failed.
    private static func libraryReportsKek(service: String) -> Bool? {
        var exists: Int32 = -1
        let status = service.withCString { hkdfguard_kek_exists(servicePtr: $0, outExists: &exists) }
        return status == 0 ? exists == 1 : nil
    }

    // MARK: - retire

    /// The 64-hex-character value from provision's "fingerprint: <hex>" line.
    private static func fingerprint(fromProvisionOutput stdout: String) -> String? {
        for line in stdout.split(separator: "\n") where line.hasPrefix("fingerprint: ") {
            let hex = line.dropFirst("fingerprint: ".count).prefix(64)
            return hex.count == 64 ? String(hex) : nil
        }
        return nil
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliRetireRequiresTheMatchingFingerprint() throws {
        let service = "com.hkdfguard.tests.cli.retire.roundtrip"
        defer { Self.deleteKEK(service: service) }

        let provision = try Self.runCLI(["provision", "--service-name", service])
        #expect(provision.exitCode == 0, "provision failed: \(provision.stderr)")
        let fingerprint = try #require(Self.fingerprint(fromProvisionOutput: provision.stdout), "stdout: \(provision.stdout)")

        // Re-provisioning reports the same KEK, by the same fingerprint.
        let again = try Self.runCLI(["provision", "--service-name", service])
        #expect(Self.fingerprint(fromProvisionOutput: again.stdout) == fingerprint)

        // One nibble off: refused, nothing deleted.
        let lastNibble = fingerprint.last == "0" ? "1" : "0"
        let wrong = String(fingerprint.dropLast()) + lastNibble
        let refused = try Self.runCLI(["retire", "--service-name", service, "--fingerprint", wrong])
        #expect(refused.exitCode == 1)
        #expect(refused.stderr.contains("fingerprint mismatch"), "stderr: \(refused.stderr)")
        #expect(Self.kekItemExists(service: service))

        // Exact match, supplied in uppercase: deleted.
        let retired = try Self.runCLI(["retire", "-sn", service, "-fp", fingerprint.uppercased()])
        #expect(retired.exitCode == 0, "retire failed: \(retired.stderr)")
        #expect(retired.stdout.contains("retired KEK"))
        #expect(!Self.kekItemExists(service: service))

        let secondRetire = try Self.runCLI(["retire", "--service-name", service, "--fingerprint", fingerprint])
        #expect(secondRetire.exitCode == 1)
        #expect(secondRetire.stderr.contains("nothing to retire"), "stderr: \(secondRetire.stderr)")
    }

    @Test(.enabled(if: SecureEnclave.isAvailable, secureEnclaveAvailableComment))
    func cliRetireWithoutKekReportsNothingToRetire() throws {
        let service = "com.hkdfguard.tests.cli.retire.unprovisioned"
        defer { Self.deleteKEK(service: service) }
        let result = try Self.runCLI(["retire", "--service-name", service, "--fingerprint", String(repeating: "ab", count: 32)])
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("nothing to retire"), "stderr: \(result.stderr)")
        #expect(!Self.kekItemExists(service: service))
    }

    // MARK: - wrap: prints, and can pin, the KEK fingerprint

    /// The 64-hex-character value from a "fingerprint: <hex>" line, whichever
    /// command printed it.
    private static func fingerprintLine(in stdout: String) -> String? {
        fingerprint(fromProvisionOutput: stdout)
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliWrapPrintsTheFingerprintOfTheKekItUsedAndAcceptsAMatchingPin() throws {
        let service = "com.hkdfguard.tests.cli.wrap.fingerprint.match"
        defer { Self.deleteKEK(service: service) }

        let provision = try Self.runCLI(["provision", "--service-name", service])
        #expect(provision.exitCode == 0, "provision failed: \(provision.stderr)")
        let fingerprint = try #require(Self.fingerprint(fromProvisionOutput: provision.stdout), "stdout: \(provision.stdout)")

        // Unpinned: the fingerprint is still printed, and it is exactly the
        // payload's own first 32 bytes.
        let unpinnedPath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: unpinnedPath) }
        let unpinned = try Self.runCLI(
            ["wrap", "-kf", unpinnedPath, "-sn", service, "--dek-stdin"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(unpinned.exitCode == 0, "wrap failed: \(unpinned.stderr)")
        #expect(Self.fingerprintLine(in: unpinned.stdout) == fingerprint, "stdout: \(unpinned.stdout)")
        #expect(unpinned.stdout.contains("confirm it matches"), "stdout: \(unpinned.stdout)")
        #expect(unpinned.stderr.contains("not pinned to a KEK"), "a first wrap without --fingerprint warns; stderr: \(unpinned.stderr)")
        let payload = try Data(contentsOf: URL(fileURLWithPath: unpinnedPath))
        let embedded = payload.prefix(32).map { String(format: "%02x", $0) }.joined()
        #expect(embedded == fingerprint)

        // Pinned to the right KEK, supplied in uppercase: written and confirmed.
        let pinnedPath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: pinnedPath) }
        let pinned = try Self.runCLI(
            ["wrap", "-kf", pinnedPath, "-sn", service, "--dek-stdin", "-fp", fingerprint.uppercased()],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(pinned.exitCode == 0, "pinned wrap failed: \(pinned.stderr)")
        #expect(pinned.stdout.contains("fingerprint: \(fingerprint) (confirmed)"), "stdout: \(pinned.stdout)")
        #expect(!pinned.stderr.contains("not pinned"), "stderr: \(pinned.stderr)")
        #expect(FileManager.default.fileExists(atPath: pinnedPath))
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliForceWithoutFingerprintIsPinnedToTheReplacedKeyFilesKek() throws {
        // Two services stand in for one service whose keychain item was
        // replaced (planted ahead of provision, or swapped since): the key
        // file was wrapped under `original`'s KEK, and `swapped`'s KEK is a
        // different one.
        let original = "com.hkdfguard.tests.cli.wrap.pin.original"
        let swapped = "com.hkdfguard.tests.cli.wrap.pin.swapped"
        defer { Self.deleteKEK(service: original) }
        defer { Self.deleteKEK(service: swapped) }

        let provisionOriginal = try Self.runCLI(["provision", "-sn", original])
        #expect(provisionOriginal.exitCode == 0, "provision failed: \(provisionOriginal.stderr)")
        let originalFingerprint = try #require(Self.fingerprint(fromProvisionOutput: provisionOriginal.stdout))
        let provisionSwapped = try Self.runCLI(["provision", "-sn", swapped])
        #expect(provisionSwapped.exitCode == 0, "provision failed: \(provisionSwapped.stderr)")
        let swappedFingerprint = try #require(Self.fingerprint(fromProvisionOutput: provisionSwapped.stdout))

        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let first = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", original, "--dek-stdin", "-fp", originalFingerprint],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(first.exitCode == 0, "wrap failed: \(first.stderr)")
        let existing = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))

        // A different KEK, no --fingerprint: refused before the overwrite.
        let refused = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", swapped, "--dek-stdin", "--force"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(refused.exitCode == 1)
        #expect(refused.stderr.contains("fingerprint mismatch"), "stderr: \(refused.stderr)")
        #expect(refused.stderr.contains("was wrapped under \(originalFingerprint)"), "stderr: \(refused.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == existing, "the old file is left intact")

        // The same KEK, no --fingerprint: confirmed by the file it replaces.
        let same = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", original, "--dek-stdin", "--force"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(same.exitCode == 0, "re-wrap failed: \(same.stderr)")
        #expect(same.stdout.contains("same KEK as the key file it replaced"), "stdout: \(same.stdout)")
        #expect(!same.stderr.contains("not pinned"), "stderr: \(same.stderr)")

        // A deliberate change of KEK, named with --fingerprint: allowed.
        let moved = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", swapped, "--dek-stdin", "--force", "-fp", swappedFingerprint],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(moved.exitCode == 0, "pinned re-wrap failed: \(moved.stderr)")
        #expect(moved.stdout.contains("replaced a key file wrapped under \(originalFingerprint)"), "stdout: \(moved.stdout)")
        let embedded = try Data(contentsOf: URL(fileURLWithPath: keyFilePath)).prefix(32).map { String(format: "%02x", $0) }.joined()
        #expect(embedded == swappedFingerprint)
    }

    /// Security review M1: `wrap --force` checks what it will replace (whose
    /// KEK pins the wrap, and decides whether root needs a role) before it
    /// reads the DEK. A key file put there while it waits for the DEK has
    /// been through neither, and is left alone.
    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliForceLeavesAKeyFileThatAppearedWhileItWaitedForTheDek() async throws {
        let service = "com.hkdfguard.tests.cli.wrap.force.late"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let (deployed, late) = (folder + "/deployed.key", folder + "/late.key")
        let first = try Self.runCLI(["wrap", "-kf", deployed, "-sn", service, "--dek-stdin"], stdin: Self.base64Stdin(Self.randomDEK()))
        try #require(first.exitCode == 0, "\(first.stderr)")

        let dek = Pipe()
        let waiting = Task.detached {
            try Self.runCLI(["wrap", "-kf", late, "-sn", service, "--dek-stdin", "--force"], stdinHandle: dek.fileHandleForReading)
        }
        // Long enough for the command to look at the path and reach its read.
        try await Task.sleep(for: .seconds(3))
        try FileManager.default.moveItem(atPath: deployed, toPath: late)
        let existing = try Data(contentsOf: URL(fileURLWithPath: late))
        dek.fileHandleForWriting.write(Self.base64Stdin(Self.randomDEK()))
        try dek.fileHandleForWriting.close()
        let result = try await waiting.value
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("appeared after this command checked it"), "stderr: \(result.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: late)) == existing, "the file is left intact")
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder) == ["late.key"], "a temporary file was left behind")
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliWrapWithTheWrongFingerprintWritesNothing() throws {
        let service = "com.hkdfguard.tests.cli.wrap.fingerprint.mismatch"
        defer { Self.deleteKEK(service: service) }

        let provision = try Self.runCLI(["provision", "--service-name", service])
        #expect(provision.exitCode == 0, "provision failed: \(provision.stderr)")
        let fingerprint = try #require(Self.fingerprint(fromProvisionOutput: provision.stdout), "stdout: \(provision.stdout)")
        let lastNibble = fingerprint.last == "0" ? "1" : "0"
        let wrong = String(fingerprint.dropLast()) + lastNibble

        // No output file may appear.
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }
        let refused = try Self.runCLI(
            ["wrap", "--key-file-path", keyFilePath, "--service-name", service, "--dek-stdin", "--fingerprint", wrong],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(refused.exitCode == 1)
        #expect(refused.stderr.contains("fingerprint mismatch"), "stderr: \(refused.stderr)")
        #expect(refused.stderr.contains("nothing was written"), "stderr: \(refused.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        #expect(Self.kekItemExists(service: service), "a refused wrap must not touch the KEK")

        // With --force against an existing key file, the mismatch is
        // detected before anything is written: the old file is left
        // byte-for-byte.
        let first = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "-fp", fingerprint],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(first.exitCode == 0, "wrap failed: \(first.stderr)")
        let existing = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        let forced = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "-fp", wrong, "--force"],
            stdin: Self.base64Stdin(Self.randomDEK())
        )
        #expect(forced.exitCode == 1)
        #expect(forced.stderr.contains("fingerprint mismatch"), "stderr: \(forced.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == existing)
    }

    @Test(.enabled(if: SecureEnclave.isAvailable, secureEnclaveAvailableComment))
    func cliWrapRejectsAMalformedFingerprintBeforeTouchingAnything() throws {
        let service = "com.hkdfguard.tests.cli.wrap.fingerprint.malformed"
        defer { Self.deleteKEK(service: service) }
        let keyFilePath = Self.makeTempFilePath()
        defer { try? FileManager.default.removeItem(atPath: keyFilePath) }

        for bad in ["abc", String(repeating: "zz", count: 32), String(repeating: "ab", count: 31)] {
            let result = try Self.runCLI(
                ["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "--fingerprint", bad],
                stdin: Self.base64Stdin(Self.randomDEK())
            )
            #expect(result.exitCode == 2, "\(bad): \(result.stderr)")
            #expect(result.stderr.contains("--fingerprint must"), "stderr: \(result.stderr)")
        }
        let missing = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin", "--fingerprint"])
        #expect(missing.exitCode == 2)
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
        #expect(!Self.kekItemExists(service: service))
    }

    // MARK: - status

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliStatusReportsAbsentThenPresentWithoutCreatingAnything() throws {
        let service = "com.hkdfguard.tests.cli.status"
        defer { Self.deleteKEK(service: service) }

        let absent = try Self.runCLI(["status", "--service-name", service])
        #expect(absent.exitCode == 0, "status failed: \(absent.stderr)")
        #expect(absent.stdout.contains("kek: absent"), "stdout: \(absent.stdout)")
        #expect(absent.stdout.contains("keychain: legacy"), "stdout: \(absent.stdout)")
        #expect(!Self.kekItemExists(service: service), "status must never create a KEK")

        let provision = try Self.runCLI(["provision", "--service-name", service])
        let fingerprint = try #require(Self.fingerprint(fromProvisionOutput: provision.stdout), "stdout: \(provision.stdout)")

        let present = try Self.runCLI(["status", "-sn", service])
        #expect(present.exitCode == 0, "status failed: \(present.stderr)")
        #expect(present.stdout.contains("kek: present"), "stdout: \(present.stdout)")
        #expect(Self.fingerprint(fromProvisionOutput: present.stdout) == fingerprint)
    }

    @Test func cliStatusRejectsInvalidOrMissingServiceName() throws {
        let invalid = try Self.runCLI(["status", "--service-name", "com.hkdfguard.tests-status-invalid"])
        #expect(invalid.exitCode == 1)
        #expect(invalid.stderr.contains("alphanumeric"), "stderr: \(invalid.stderr)")

        let missing = try Self.runCLI(["status"])
        #expect(missing.exitCode == 2)
        #expect(missing.stderr.contains("missing required --service-name"), "stderr: \(missing.stderr)")
    }

    /// Plants a legacy-keychain item under `service` whose data is not a
    /// Secure Enclave key, so the library reports it as kekCorrupted (-19).
    /// The item is created by `security`, not by the CLI, so the CLI reading
    /// it is a cross-process legacy access: even with `-A`, it can raise an
    /// interactive keychain prompt. Tests using this are gated
    /// on the interactive opt-in for that reason.
    private static func plantCorruptLegacyItem(service: String) throws {
        let result = try run(
            URL(fileURLWithPath: "/usr/bin/security"),
            ["add-generic-password", "-s", service.lowercased(), "-a", hkdfguardKeychainAccount, "-w", "not-a-key-blob", "-A"]
        )
        #expect(result.exitCode == 0, "security add-generic-password failed: \(result.stderr)")
    }

    @Test(.enabled(if: legacyCrossProcessRoundTripEnabled && SecureEnclave.isAvailable, interactiveKeychainAndSecureEnclaveComment))
    func cliRetireCorruptDeletesOnlyACorruptItem() throws {
        let service = "com.hkdfguard.tests.cli.retire.corrupt"
        defer { Self.deleteKEK(service: service) }
        try Self.plantCorruptLegacyItem(service: service)

        // No fingerprint exists to confirm, so the fingerprint path refuses
        // and points at --corrupt.
        let byFingerprint = try Self.runCLI(["retire", "-sn", service, "-fp", String(repeating: "ab", count: 32)])
        #expect(byFingerprint.exitCode == 1)
        #expect(byFingerprint.stderr.contains("--corrupt"), "stderr: \(byFingerprint.stderr)")
        #expect(Self.kekItemExists(service: service))

        let retired = try Self.runCLI(["retire", "-sn", service, "--corrupt"])
        #expect(retired.exitCode == 0, "retire --corrupt failed: \(retired.stderr)")
        #expect(retired.stdout.contains("retired corrupt KEK item"), "stdout: \(retired.stdout)")
        #expect(!Self.kekItemExists(service: service))
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliRetireCorruptRefusesAValidKek() throws {
        let service = "com.hkdfguard.tests.cli.retire.corrupt.valid"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)

        let result = try Self.runCLI(["retire", "-sn", service, "--corrupt"])
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("is valid, not corrupt"), "stderr: \(result.stderr)")
        #expect(Self.kekItemExists(service: service), "a valid KEK must never be deleted by --corrupt")
    }

    @Test(.enabled(if: SecureEnclave.isAvailable, secureEnclaveAvailableComment))
    func cliRetireCorruptWithoutItemReportsNothingToRetire() throws {
        let service = "com.hkdfguard.tests.cli.retire.corrupt.absent"
        defer { Self.deleteKEK(service: service) }
        let result = try Self.runCLI(["retire", "-sn", service, "--corrupt"])
        #expect(result.exitCode == 1)
        #expect(result.stderr.contains("nothing to retire"), "stderr: \(result.stderr)")
    }

    @Test func cliRetireRejectsMalformedOrMissingFingerprint() throws {
        let service = "com.hkdfguard.tests.cli.retire.malformed"
        let cases: [(args: [String], message: String)] = [
            ([], "missing required --fingerprint"),
            (["--fingerprint", "abc"], "exactly 64 hex characters"),
            (["--fingerprint", String(repeating: "zz", count: 32)], "only hex characters"),
            (["--fingerprint", String(repeating: "ab", count: 33)], "exactly 64 hex characters"),
            (["--fingerprint", String(repeating: "ab", count: 32), "--corrupt"], "mutually exclusive"),
        ]
        for testCase in cases {
            let result = try Self.runCLI(["retire", "--service-name", service] + testCase.args)
            #expect(result.exitCode == 2, "\(testCase.args): exit \(result.exitCode)")
            #expect(result.stderr.contains(testCase.message), "\(testCase.args): stderr: \(result.stderr)")
        }
    }

    // MARK: - decrypt (docs/specs/aead-sessions-v1.md section 15.8)

    /// The shared vectors' `cli` section, and the DEK their values are
    /// sealed under.
    private struct DecryptVectors {
        struct Valid {
            let id: String, algorithm: String, purpose: String, secretName: String
            let value: String, plaintext: [UInt8], plaintextIsText: Bool
        }
        let dek: [UInt8]
        let valid: [Valid]
        let equivalentNames: [[String: Any]]
        let invalid: [[String: Any]]

        func valid(_ id: String) -> Valid? { valid.first { $0.id == id } }
    }

    private static func hexBytes(_ hex: String) -> [UInt8] {
        let digits = Array(hex.utf8)
        return stride(from: 0, to: digits.count, by: 2).compactMap {
            UInt8(String(decoding: digits[$0 ..< $0 + 2], as: UTF8.self), radix: 16)
        }
    }

    private static func decryptVectors() throws -> DecryptVectors {
        let url = repoRoot.appendingPathComponent("docs/specs/aead-sessions-v1-vectors.json")
        let root = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cli = try #require(root["cli"] as? [String: Any])
        let dekHex = try #require(root["dek"] as? String)
        let valid = try #require(cli["valid"] as? [[String: Any]]).map { entry in
            DecryptVectors.Valid(
                id: entry["id"] as? String ?? "",
                algorithm: entry["algorithm"] as? String ?? "",
                purpose: entry["purpose"] as? String ?? "",
                secretName: entry["secret_name"] as? String ?? "",
                value: entry["value"] as? String ?? "",
                plaintext: hexBytes(entry["plaintext"] as? String ?? ""),
                plaintextIsText: entry["plaintext_is_text"] as? Bool ?? false
            )
        }
        return DecryptVectors(
            dek: hexBytes(dekHex),
            valid: valid,
            equivalentNames: try #require(cli["equivalent_names"] as? [[String: Any]]),
            invalid: try #require(cli["invalid"] as? [[String: Any]])
        )
    }

    /// Provisions `service`, wraps the vectors' DEK into a fresh key file
    /// with the CLI's own `wrap`, and returns the file's path.
    private static func wrapVectorDek(service: String, dek: [UInt8]) throws -> String {
        try provision(service: service)
        let path = makeTempFilePath()
        let wrapped = try runCLI(["wrap", "-kf", path, "-sn", service, "--dek-stdin"], stdin: base64Stdin(dek))
        try #require(wrapped.exitCode == 0, "wrap failed: \(wrapped.stderr)")
        return path
    }

    private enum ValueVia: CaseIterable { case argument, stdin, file }

    /// Runs the CLI with exactly these argv bytes, through posix_spawn.
    /// Foundation's Process rewrites arguments into decomposed Unicode
    /// (NFD): "Caf\u{e9}" would arrive as "Cafe\u{301}", another AAD. stdin
    /// comes from a file, stdout and stderr go to files, so nothing blocks.
    private static func spawnCLI(_ arguments: [String], stdin: Data? = nil) throws -> (exitCode: Int32, stdout: Data, stderr: Data) {
        try toolsBuilt.get()
        let folder = try makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let inPath = folder + "/stdin", outPath = folder + "/stdout", errPath = folder + "/stderr"
        try (stdin ?? Data()).write(to: URL(fileURLWithPath: inPath))
        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addopen(&actions, 0, stdin == nil ? "/dev/null" : inPath, O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&actions, 1, outPath, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        posix_spawn_file_actions_addopen(&actions, 2, errPath, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        let argv = ([cliExecutablePath] + arguments).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        let environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("DYLD_") }
            .map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { environment.forEach { free($0) } }
        var pid: pid_t = 0
        let spawned = posix_spawn(&pid, cliExecutablePath, &actions, nil, argv, environment)
        try #require(spawned == 0, "posix_spawn: \(spawned)")
        var status: Int32 = 0
        while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
        let exitCode = status & 0x7F == 0 ? (status >> 8) & 0xFF : 128 + (status & 0x7F)
        return (exitCode, try Data(contentsOf: URL(fileURLWithPath: outPath)), try Data(contentsOf: URL(fileURLWithPath: errPath)))
    }

    /// Runs `decrypt` with `value` passed `via` one of the three sources.
    private static func decrypt(_ arguments: [String], value: String, via: ValueVia) throws -> (exitCode: Int32, stdout: Data, stderr: String) {
        try toolsBuilt.get()
        var full = ["decrypt"] + arguments
        var stdin: Data?
        switch via {
        case .argument:
            full += ["--value", value]
        case .stdin:
            full += ["--value-stdin"]
            stdin = Data((value + "\n").utf8)
        case .file:
            let path = makeTempFilePath()
            try Data((value + "\r\n").utf8).write(to: URL(fileURLWithPath: path))
            full += ["--value-file", path]
        }
        let result = try spawnCLI(full, stdin: stdin)
        return (result.exitCode, result.stdout, String(decoding: result.stderr, as: UTF8.self))
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliDecryptRevealsEveryVectorFromEverySource() throws {
        let vectors = try Self.decryptVectors()
        let service = "com.hkdfguard.tests.cli.decrypt.vectors"
        defer { Self.deleteKEK(service: service) }
        let keyFile = try Self.wrapVectorDek(service: service, dek: vectors.dek)
        defer { unlink(keyFile) }

        for vector in vectors.valid {
            let common = ["-kf", keyFile, "-sn", service, "-alg", vector.algorithm,
                          "--purpose", vector.purpose, "-sid", vector.secretName]
            for via in ValueVia.allCases {
                let text = try Self.decrypt(common, value: vector.value, via: via)
                if vector.plaintextIsText {
                    #expect(text.exitCode == 0, "\(vector.id) \(via): \(text.stderr)")
                    #expect(text.stdout == Data(vector.plaintext + [0x0A]), "\(vector.id) \(via)")
                } else {
                    #expect(text.exitCode == 1, "\(vector.id) \(via)")
                    #expect(text.stdout.isEmpty, "\(vector.id) \(via)")
                    #expect(text.stderr.contains("plaintext is not printable text; use --raw or --base64"), "\(vector.id) \(via): \(text.stderr)")
                }
                let raw = try Self.decrypt(common + ["--raw"], value: vector.value, via: via)
                #expect(raw.exitCode == 0, "\(vector.id) \(via) --raw: \(raw.stderr)")
                #expect(raw.stdout == Data(vector.plaintext), "\(vector.id) \(via) --raw")
                let base64 = try Self.decrypt(common + ["--base64"], value: vector.value, via: via)
                #expect(base64.exitCode == 0, "\(vector.id) \(via) --base64: \(base64.stderr)")
                #expect(base64.stdout == Data((Data(vector.plaintext).base64EncodedString() + "\n").utf8), "\(vector.id) \(via) --base64")
                // Hygiene: no message carries the plaintext.
                for stderr in [text.stderr, raw.stderr, base64.stderr] where vector.plaintextIsText {
                    #expect(!stderr.contains(String(decoding: vector.plaintext, as: UTF8.self)), "\(vector.id): plaintext on stderr")
                }
            }
        }

        for equivalent in vectors.equivalentNames {
            let ofID = try #require(equivalent["of"] as? String)
            let of = try #require(vectors.valid(ofID))
            let name = try #require(equivalent["secret_name"] as? String)
            let result = try Self.decrypt(["-kf", keyFile, "-sn", service, "-alg", of.algorithm, "--purpose", of.purpose, "-sid", name, "--raw"],
                                          value: of.value, via: .argument)
            #expect(result.exitCode == 0, "\(equivalent["id"] ?? ""): \(result.stderr)")
            #expect(result.stdout == Data(of.plaintext), "\(equivalent["id"] ?? "")")
        }

        for invalid in vectors.invalid {
            let id = invalid["id"] as? String ?? "?"
            let expect = try #require(invalid["expect"] as? String)
            let of = (invalid["of"] as? String).flatMap { vectors.valid($0) }
            var value = invalid["value"] as? String ?? of?.value ?? ""
            if let prefix = invalid["value_prefix"] as? String { value = prefix + value }
            var arguments = ["-kf", keyFile, "-sn", service,
                             "-alg", invalid["algorithm"] as? String ?? of?.algorithm ?? "aesgcm256",
                             "--purpose", invalid["purpose"] as? String ?? of?.purpose ?? "configuration",
                             "-sid", invalid["secret_name"] as? String ?? of?.secretName ?? "Name"]
            if let output = invalid["output"] as? String, output != "text" { arguments.append("--\(output)") }
            let result = try Self.decrypt(arguments, value: value, via: .argument)
            let stem = switch expect {
            case "VALUE_MALFORMED": "value is not a valid encrypted value"
            case "PLAINTEXT_NOT_TEXT": "plaintext is not printable text; use --raw or --base64"
            default: "HKDFGUARD_ERR_" + expect
            }
            #expect(result.exitCode == 1, "\(id): exit \(result.exitCode)")
            #expect(result.stdout.isEmpty, "\(id): stdout must be empty")
            #expect(result.stderr.contains(stem), "\(id): \(result.stderr)")
            #expect(!result.stderr.contains(value), "\(id): the value is echoed")
            if expect == "CIPHERTEXT_AUTH_FAILED" {
                #expect(result.stderr.contains("wrong key file, service, secret name, purpose or algorithm, or the value was altered"), "\(id)")
            }
        }
    }

    /// A value sealed here, with the vectors' DEK, for a plaintext no vector
    /// has: AES-256-GCM, the ports' configuration AAD.
    private static func sealForDecrypt(_ plaintext: [UInt8], dek: [UInt8], secretName: String) throws -> String {
        let aad = Data(("HkdfGuard.EncryptedConfiguration:" + secretName.uppercased()).utf8)
        let box = try AES.GCM.seal(plaintext, using: SymmetricKey(data: dek), authenticating: aad)
        return try #require(box.combined).base64EncodedString()
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliDecryptRefusesTerminalControlsOnATerminalButNotThroughAPipe() throws {
        let vectors = try Self.decryptVectors()
        let service = "com.hkdfguard.tests.cli.decrypt.tty"
        defer { Self.deleteKEK(service: service) }
        let keyFile = try Self.wrapVectorDek(service: service, dek: vectors.dek)
        defer { unlink(keyFile) }
        let plaintext = Array("clear\u{1B}[2Jscreen".utf8)
        let value = try Self.sealForDecrypt(plaintext, dek: vectors.dek, secretName: "TTY")
        let arguments = ["decrypt", "-kf", keyFile, "-sn", service, "-alg", "aesgcm256", "-sid", "TTY", "-v", value]

        // Through a pipe: text mode lets it through.
        let piped = try Self.runData(URL(fileURLWithPath: Self.cliExecutablePath), arguments)
        #expect(piped.exitCode == 0, "\(String(decoding: piped.stderr, as: UTF8.self))")
        #expect(piped.stdout == Data(plaintext + [0x0A]))

        // stdout a pseudo-terminal: refused, and nothing reaches it.
        let master = posix_openpt(O_RDWR | O_NOCTTY)
        try #require(master >= 0)
        defer { close(master) }
        try #require(grantpt(master) == 0 && unlockpt(master) == 0)
        let slaveName = try #require(ptsname(master).map { String(cString: $0) })
        let terminal = try #require(FileHandle(forUpdatingAtPath: slaveName))
        defer { try? terminal.close() }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.cliExecutablePath)
        process.arguments = arguments
        process.environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("DYLD_") }
        let stderr = Pipe()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = terminal
        process.standardError = stderr
        try process.run()
        process.waitUntilExit()
        let message = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(process.terminationStatus == 1)
        #expect(message.contains("plaintext is not printable text; use --raw or --base64"), "\(message)")
        // Whatever reached the terminal: nothing of the plaintext.
        _ = fcntl(master, F_SETFL, fcntl(master, F_GETFL) | O_NONBLOCK)
        var buffer = [UInt8](repeating: 0, count: 4096)
        let n = read(master, &buffer, buffer.count)
        #expect(n <= 0, "the terminal received \(n) bytes")
    }

    @Test func cliDecryptUsageErrorsExitTwo() throws {
        let base = ["decrypt", "-kf", "k.key", "-sn", "svc", "-alg", "aesgcm256", "-sid", "Db", "-v", "AAAA"]
        func without(_ flag: String) -> [String] {
            var copy = base
            if let i = copy.firstIndex(of: flag) { copy.removeSubrange(i ... i + 1) }
            return copy
        }
        let cases: [(args: [String], message: String)] = [
            (without("-kf"), "missing required --key-file-path"),
            (without("-sn"), "missing required --service-name"),
            (without("-alg"), "missing required --algorithm"),
            (without("-v"), "missing required --value"),
            (without("-sid"), "missing required --secret-name"),
            (base + ["--value-stdin"], "give exactly one of --value, --value-stdin or --value-file"),
            (without("-v") + ["--value-stdin", "--value-file", "f"], "give exactly one of --value, --value-stdin or --value-file"),
            (base + ["--raw", "--base64"], "give at most one of --raw or --base64"),
            (base + ["--raw", "--raw"], "give at most one of --raw or --base64"),
            (without("-sid") + ["--aad-hex", "00", "-sid", "Db"], "can't be combined"),
            (without("-sid") + ["--aad-hex", "00", "--purpose", "cache"], "can't be combined"),
            (base + ["--purpose", "none"], "--purpose none takes no --secret-name"),
            (without("-alg") + ["-alg", "aes-256-gcm"], "--algorithm must be aesgcm256 or chachapoly"),
            (without("-alg") + ["-alg", "aes-256-gcm-legacy"], "--algorithm must be aesgcm256 or chachapoly"),
            (without("-alg") + ["-alg", "AESGCM256"], "--algorithm must be aesgcm256 or chachapoly"),
            (base + ["--purpose", "secrets"], "--purpose must be configuration, cache or none"),
            (base + ["-sn", "svc"], "give --service-name at most once"),
            (base + ["-kf", "other.key"], "give --key-file-path at most once"),
            (base + ["-alg", "aesgcm256"], "give --algorithm at most once"),
            (base + ["-sid", "Db"], "give --secret-name at most once"),
            (without("-sid") + ["--aad-hex", "0", ], "even number of hex digits"),
            (without("-sid") + ["--aad-hex", "zz"], "even number of hex digits"),
            (base + ["--dek-stdin"], "--dek-stdin is not valid for `decrypt`"),
            (base + ["--force"], "--force is not valid for `decrypt`"),
            (base + ["--group", "g"], "--group is not valid for `decrypt`"),
            (base + ["--fingerprint", String(repeating: "ab", count: 32)], "--fingerprint is not valid for `decrypt`"),
            (base + ["--frobnicate"], "unrecognized argument for `decrypt`"),
            (without("-sn") + ["-sn", "-v"], "a value can't start with \"-\""),
        ]
        for testCase in cases {
            let result = try Self.runCLI(testCase.args)
            #expect(result.exitCode == 2, "\(testCase.args): exit \(result.exitCode)")
            #expect(result.stderr.contains(testCase.message), "\(testCase.args): stderr: \(result.stderr)")
            #expect(result.stdout.isEmpty, "\(testCase.args): stdout: \(result.stdout)")
        }
    }

    @Test func cliDecryptRefusesMalformedValuesBeforeTheKeyFileIsRead() throws {
        // The key file doesn't exist: a malformed value is refused first.
        let missing = Self.makeTempFilePath()
        let base = ["decrypt", "-kf", missing, "-sn", "com.hkdfguard.tests.cli.decrypt.malformed", "-alg", "chachapoly", "--purpose", "none"]
        let values = ["not*base64", "enc::v3::AAAA", "AAAA", "AAA=", " AAAA", "AAAA\n\n"]
        for value in values {
            let result = try Self.runCLI(base + ["--value-stdin"], stdin: Data(value.utf8))
            #expect(result.exitCode == 1, "\(value.debugDescription): exit \(result.exitCode)")
            #expect(result.stderr.contains("value is not a valid encrypted value"), "\(value.debugDescription): \(result.stderr)")
            #expect(result.stdout.isEmpty)
        }
        let empty = try Self.runCLI(base + ["--value-stdin"], stdin: Data())
        #expect(empty.exitCode == 1)
        #expect(empty.stderr.contains("value is not a valid encrypted value"), "\(empty.stderr)")
        let oversized = try Self.runCLI(base + ["--value-stdin"], stdin: Data(repeating: 0x41, count: (1 << 20) + 4))
        #expect(oversized.exitCode == 1)
        #expect(oversized.stderr.contains("value is not a valid encrypted value"), "\(oversized.stderr)")
        // Well-formed but no key file: the library's code, named.
        let wellFormed = try Self.runCLI(base + ["-v", "gIGCg4SFhoeIiYqLC4hfKXKjWwpwe8oRAVIoMnuYtQUo"])
        #expect(wellFormed.exitCode == 1)
        #expect(wellFormed.stderr.contains("HKDFGUARD_ERR_FILE_NOT_FOUND"), "\(wellFormed.stderr)")
        #expect(wellFormed.stdout.isEmpty)
    }

    @Test func cliDecryptValueFileRefusesASymlinkAndANonRegularFile() throws {
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let target = folder + "/value.txt"
        try Data("AAAA".utf8).write(to: URL(fileURLWithPath: target))
        let link = folder + "/link.txt"
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: target)
        let fifo = folder + "/fifo"
        try #require(mkfifo(fifo, 0o600) == 0)
        let base = ["decrypt", "-kf", folder + "/k.key", "-sn", "svc", "-alg", "aesgcm256", "--purpose", "none"]
        let viaLink = try Self.runCLI(base + ["--value-file", link])
        #expect(viaLink.exitCode == 1)
        #expect(viaLink.stderr.contains("--value-file"), "\(viaLink.stderr)")
        for path in [fifo, folder] {
            let result = try Self.runCLI(base + ["--value-file", path])
            #expect(result.exitCode == 1, "\(path)")
            #expect(result.stderr.contains("not a regular file") || result.stderr.contains("--value-file"), "\(path): \(result.stderr)")
        }
    }

    @Test func cliHardensBeforeParsingAnyCommand() throws {
        // Spec 15.4 step 1, and the hygiene test "hardening failure refuses
        // to run": a hardening failure can't be produced from outside
        // without attaching a debugger, so check that the one hardening
        // gate, which exits 1 on failure, comes before argument parsing --
        // decrypt's included.
        let source = try String(contentsOf: Self.cliPackageDir.appendingPathComponent("Sources/hkdfguard/main.swift"), encoding: .utf8)
        let gate = try #require(source.range(of: "guard hardenStatus == HKDFGuardStatus.success.rawValue else {"))
        let parse = try #require(source.range(of: "switch try parseArgs(CommandLine.arguments) {"))
        #expect(gate.upperBound < parse.lowerBound)
        #expect(source.contains("case .decrypt(let args):\n        runOrExit { try runDecrypt(args) }"))
    }

    // MARK: - rewrap (docs/specs/aead-sessions-v1.md section 17.6)

    @Test func cliRewrapNeedsAWrappedKeyAtThePath() throws {
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let service = "com.hkdfguard.tests.cli.rewrap.missing"
        let missing = try Self.runCLI(["rewrap", "-kf", folder + "/missing.key", "-sn", service])
        #expect(missing.exitCode == 1, "\(missing.stderr)")
        #expect(missing.stderr.contains("ERR_FILE_NOT_FOUND"), "\(missing.stderr)")
        let notAKey = folder + "/notes.txt"
        try Data(repeating: 0x41, count: 40).write(to: URL(fileURLWithPath: notAKey))
        let refused = try Self.runCLI(["rewrap", "-kf", notAKey, "-sn", service])
        #expect(refused.exitCode == 1, "\(refused.stderr)")
        #expect(refused.stderr.contains("is not a wrapped key"), "\(refused.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: notAKey)) == Data(repeating: 0x41, count: 40))
        let invalidService = try Self.runCLI(["rewrap", "-kf", notAKey, "-sn", "bad name"])
        #expect(invalidService.exitCode == 1, "\(invalidService.stderr)")
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliRewrapReplacesTheKeyFileKeepingItsDekAgeOwnerGroupAndMode() throws {
        let service = "com.hkdfguard.tests.cli.rewrap"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let keyFilePath = folder + "/wrapped.key"
        let wrapped = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"], stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(wrapped.exitCode == 0, "\(wrapped.stderr)")
        let original = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))

        // Another group this account is in, and the group-readable mode:
        // both kept.
        var folderInfo = stat()
        #expect(stat(folder, &folderInfo) == 0)
        var gids = [gid_t](repeating: 0, count: 64)
        let count = getgroups(Int32(gids.count), &gids)
        let otherGroup = gids.prefix(max(0, Int(count))).first { $0 != folderInfo.st_gid }
        if let otherGroup {
            #expect(chown(keyFilePath, uid_t.max, otherGroup) == 0)
        }
        #expect(chmod(keyFilePath, 0o640) == 0)
        var before = stat()
        #expect(stat(keyFilePath, &before) == 0)

        let result = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", service])
        #expect(result.exitCode == 0, "\(result.stderr)")
        let fingerprint = original.prefix(32).map { String(format: "%02x", $0) }.joined()
        #expect(result.stdout.contains("re-wrapped \(keyFilePath) (service \"\(service)\"): old KEK \(fingerprint), new KEK \(fingerprint), dek_created_at 20"), "\(result.stdout)")
        let replacement = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        #expect(replacement.count == 133 && replacement != original)
        #expect(replacement.prefix(33) == original.prefix(33), "the same KEK and suite")
        #expect(replacement[77..<85] == original[77..<85], "the same dek_created_at")
        var after = stat()
        #expect(stat(keyFilePath, &after) == 0)
        #expect(after.st_mode & 0o7777 == 0o640 && after.st_uid == before.st_uid && after.st_gid == before.st_gid)
        #expect(after.st_ino != before.st_ino, "replaced, not rewritten in place")
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder) == ["wrapped.key"], "a temporary file was left behind")
        if Self.legacyCrossProcessRoundTripEnabled {
            #expect(Self.unwrapInApplicationCode(Array(replacement), service: service).dek
                    == Self.unwrapInApplicationCode(Array(original), service: service).dek)
        }

        // Owner-only stays owner-only.
        #expect(chmod(keyFilePath, 0o600) == 0)
        let again = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", service.uppercased()])
        #expect(again.exitCode == 0, "\(again.stderr)")
        #expect(stat(keyFilePath, &after) == 0 && after.st_mode & 0o7777 == 0o600)

        // The library's refusals name their code, and leave the file as it was.
        let current = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        let noKEK = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.rewrap.nokek"])
        #expect(noKEK.exitCode == 1 && noKEK.stderr.contains("ERR_KEK_NOT_FOUND"), "\(noKEK.stderr)")
        #expect(chmod(keyFilePath, 0o660) == 0)
        let untrusted = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", service])
        #expect(untrusted.exitCode == 1 && untrusted.stderr.contains("ERR_FILE_UNTRUSTED"), "\(untrusted.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == current)
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliRewrapLeavesTheFileWhenItCannotGiveItsGroupBack() throws {
        // A key file whose group this account is not in (wheel, from
        // /private/tmp), in a folder that now gives new files another group:
        // the new file can't be given the old one's group, so nothing is
        // replaced. The folder is made in /private/tmp, where it gets wheel,
        // then moved (keeping its group) into the folder key files may be in.
        var gids = [gid_t](repeating: 0, count: 64)
        let count = getgroups(Int32(gids.count), &gids)
        guard geteuid() != 0, !gids.prefix(max(0, Int(count))).contains(0) else { return }
        let service = "com.hkdfguard.tests.cli.rewrap.group"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)
        let made = "/private/tmp/hkdfguard.rewrap.\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: made, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let folder = Self.keyFileTestFolder.appendingPathComponent((made as NSString).lastPathComponent).path
        defer { try? FileManager.default.removeItem(atPath: made); try? FileManager.default.removeItem(atPath: folder) }
        try #require(rename(made, folder) == 0, "moving \(made) into \(folder): \(String(cString: strerror(errno)))")
        let keyFilePath = folder + "/wrapped.key"
        let wrapped = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"], stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(wrapped.exitCode == 0, "\(wrapped.stderr)")
        var info = stat()
        #expect(stat(keyFilePath, &info) == 0 && info.st_gid == 0, "the folder did not give its file wheel")
        #expect(chown(folder, uid_t.max, getegid()) == 0)
        let original = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        let result = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", service])
        #expect(result.exitCode == 1, "\(result.stderr)")
        // Refused before the KEK is used (spec §17.6 step 2).
        #expect(result.stderr.contains("its group is gid 0, which this account is not in"), "\(result.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == original)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder) == ["wrapped.key"], "a temporary file was left behind")
    }

    // Spec §17.6 steps 4 and 6, with the Mac's rule for step 4: a key file is
    // always under the service's one KEK, so a re-wrap always happens and
    // --fingerprint only says which KEK that must be.
    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliRewrapChecksTheFingerprintAndKeepsTheModeWithinOwnerAndGroupRead() throws {
        let service = "com.hkdfguard.tests.cli.rewrap.fingerprint"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let keyFilePath = folder + "/wrapped.key"
        let wrapped = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"], stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(wrapped.exitCode == 0, "\(wrapped.stderr)")
        let original = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        let fingerprint = original.prefix(32).map { String(format: "%02x", $0) }.joined()

        // Another KEK named: refused before the KEK is used, file untouched.
        var before = stat()
        #expect(stat(keyFilePath, &before) == 0)
        let other = String(repeating: "0", count: 63) + "1"
        let named = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", service, "-fp", other])
        #expect(named.exitCode == 1 && named.stderr.contains("not the --fingerprint given"), "\(named.stderr)")
        var after = stat()
        #expect(stat(keyFilePath, &after) == 0 && after.st_ino == before.st_ino)
        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == original)

        // Its own KEK named: re-wrapped, under the same KEK.
        let matching = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", service, "--fingerprint", fingerprint.uppercased()])
        #expect(matching.exitCode == 0, "\(matching.stderr)")
        #expect(matching.stdout.contains("old KEK \(fingerprint), new KEK \(fingerprint)"), "\(matching.stdout)")
        let replaced = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        #expect(replaced != original && replaced.prefix(33) == original.prefix(33))

        // The mode: owner read and write and group read kept, nothing added.
        for (start, expected) in [(mode_t(0o400), mode_t(0o400)), (0o440, 0o440), (0o600, 0o600), (0o640, 0o640), (0o644, 0o640)] {
            #expect(chmod(keyFilePath, start) == 0)
            let result = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", service])
            #expect(result.exitCode == 0, "\(String(start, radix: 8)): \(result.stderr)")
            #expect(stat(keyFilePath, &after) == 0 && after.st_mode & 0o7777 == expected,
                    "\(String(start, radix: 8)) became \(String(after.st_mode & 0o7777, radix: 8))")
        }
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder) == ["wrapped.key"], "a temporary file was left behind")
    }

    // Spec §17.6 step 7: a failure after the re-wrap leaves the file as it
    // was. (Its event 2005 is the library's; HkdfGuardSessionTests checks it.)
    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliRewrapThatCannotPublishLeavesTheFile() throws {
        guard geteuid() != 0 else { return } // root writes a read-only folder
        let service = "com.hkdfguard.tests.cli.rewrap.publish"
        defer { Self.deleteKEK(service: service) }
        try Self.provision(service: service)
        let folder = try Self.makeTempFolder()
        defer {
            chmod(folder, 0o700)
            try? FileManager.default.removeItem(atPath: folder)
        }
        let keyFilePath = folder + "/wrapped.key"
        let wrapped = try Self.runCLI(["wrap", "-kf", keyFilePath, "-sn", service, "--dek-stdin"], stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(wrapped.exitCode == 0, "\(wrapped.stderr)")
        let original = try Data(contentsOf: URL(fileURLWithPath: keyFilePath))
        #expect(chmod(folder, 0o500) == 0) // still trusted; the temporary file can't be made
        let result = try Self.runCLI(["rewrap", "-kf", keyFilePath, "-sn", service])
        #expect(result.exitCode == 1, "\(result.stderr)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: keyFilePath)) == original)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder) == ["wrapped.key"])
    }

    // MARK: - protect (docs/specs/secret-delivery-v1.md section 8)

    @Test func cliProtectUsageErrorsExitTwo() throws {
        let base = ["protect", "-sn", "com.hkdfguard.tests.cli.protect.usage", "-sid", "vault.password"]
        let service = Array(base[0...2])
        let cases: [(args: [String], message: String)] = [
            (["protect", "-sid", "a", "--secret-stdin", "--stdout"], "protect: missing required --service-name|-sn"),
            (service + ["--secret-stdin", "--stdout"], "protect: missing required --secret-name|-sid"),
            (base + ["--stdout"], "protect: missing required --secret-stdin or --secret-file <path>"),
            (base + ["--secret-stdin"], "protect: missing required --key-file-path|-kf <path> or --stdout"),
            (base + ["--secret-stdin", "--stdout", "-kf", "a.key"], "protect: give exactly one of --key-file-path or --stdout"),
            (base + ["--secret-stdin", "--stdout", "--force"], "protect: --force and --group apply only to --key-file-path"),
            (base + ["--secret-stdin", "--stdout", "-g", "staff"], "protect: --force and --group apply only to --key-file-path"),
            (base + ["--secret-stdin", "--secret-file", "a", "--stdout"], "give exactly one of --secret-stdin or --secret-file\n"),
            (base + ["--secret-stdin", "--secret-envelope-stdin", "--stdout"],
             "give exactly one of --secret-stdin, --secret-file, --secret-envelope-stdin or --secret-envelope-file"),
            (base + ["--secret-envelope-stdin", "--base64", "--stdout"], "protect: --base64 applies only to --secret-stdin and --secret-file"),
            (base + ["--dek-stdin", "--stdout"], "--dek-stdin is not valid for `protect`; give the secret with --secret-stdin or --secret-file"),
            (base + ["--secret", "hunter2", "--stdout"], "unrecognized argument for `protect`: --secret"),
            (base + ["-sid", "b", "--secret-stdin", "--stdout"], "give --secret-name at most once"),
            (base + ["--secret-stdin", "--stdout", "--stdout"], "give --stdout at most once"),
            (base + ["--secret-stdin", "--stdout", "--base64", "--base64"], "give --base64 at most once"),
        ]
        for (args, message) in cases {
            let result = try Self.runCLI(args)
            #expect(result.exitCode == 2, "\(args): exit \(result.exitCode)")
            #expect(result.stderr.contains(message), "\(args): \(result.stderr)")
            #expect(result.stdout.isEmpty, "\(args)")
        }
    }

    @Test func cliProtectRefusesASecretNameThatIsNotOneBeforeReadingTheSecret() throws {
        for (name, message) in [("Vault.Password", "may contain only lowercase"), ("a b", "may contain only lowercase"),
                                ("a/b", "may contain only lowercase"), (String(repeating: "a", count: 65), "must be 1 to 64 bytes, got 65")] {
            let result = try Self.runCLI(["protect", "-sn", "com.hkdfguard.tests.cli.protect.name", "-sid", name, "--secret-stdin", "--stdout"], stdin: Data())
            #expect(result.exitCode == 1, "\(name)")
            #expect(result.stderr.contains(message), "\(name): \(result.stderr)")
            #expect(!result.stderr.contains("input is empty"), "\(name): the secret was read")
        }
    }

    /// Everything about the input is checked before the library is asked, and
    /// no message holds any of it.
    @Test func cliProtectRefusesInputThatIsNotASecretAndNeverEchoesIt() throws {
        let base = ["protect", "-sn", "com.hkdfguard.tests.cli.protect.input", "-sid", "vault.password", "--secret-stdin", "--stdout"]
        let long = String(repeating: "q", count: 257)
        let cases: [(input: Data, extra: [String], message: String)] = [
            (Data(), [], "the secret input is empty"),
            (Data("\n".utf8), [], "the secret input is empty"),
            (Data([0xEF, 0xBB, 0xBF]), [], "the secret input is empty"),
            (Data([0xFF, 0xFE, 0x71, 0x00]), [], "the secret input is UTF-16 encoded"),
            (Data(long.utf8), [], "the secret must be 1 to 256 bytes, got 257"),
            (Data(String(repeating: "q", count: 5000).utf8), [], "is longer than 349 bytes"),
            (Data("qqqqq!".utf8), ["--base64"], "the secret input is not valid base64"),
            (Data((Data(long.utf8).base64EncodedString()).utf8), ["--base64"], "the secret must be 1 to 256 bytes, got 257"),
        ]
        for (input, extra, message) in cases {
            let result = try Self.runCLI(base + extra, stdin: input)
            #expect(result.exitCode == 1, "\(message): \(result.stderr)")
            #expect(result.stderr.contains(message), "\(message): \(result.stderr)")
            #expect(!result.stderr.contains("qq"), "\(message): the input was echoed")
            #expect(result.stdout.isEmpty)
        }
        // One that is a secret gets as far as the missing KEK.
        for (input, extra) in [("hunter2", []), ("hunter2\r\n", []), (String(repeating: "q", count: 256) + "\n", []),
                               (Data([0, 1, 2, 10]).base64EncodedString() + "\n", ["--base64"])] as [(String, [String])] {
            let result = try Self.runCLI(base + extra, stdin: Data(input.utf8))
            #expect(result.exitCode == 1)
            #expect(result.stderr.contains("provision"), "\(result.stderr)")
            #expect(result.stdout.isEmpty)
        }
    }

    @Test func cliProtectRefusesASealedSecretThatIsNotOne() throws {
        let folder = try Self.makeTempFolder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let expected: String
        if #available(macOS 26.0, *) { expected = "(ERR_ENVELOPE_MALFORMED, -130)" } else { expected = "(ERR_DELIVERY_UNSUPPORTED, -128)" }
        for bytes in [Data("not a sealed secret".utf8), Data(), Data(repeating: 0x48, count: 20_000)] {
            let result = try Self.runCLI(
                ["protect", "-sn", "com.hkdfguard.tests.cli.protect.malformed", "-sid", "a", "-kf", folder + "/secret.key", "--secret-envelope-stdin"], stdin: bytes)
            #expect(result.exitCode == 1)
            #expect(result.stderr.contains(expected), "\(result.stderr)")
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder).isEmpty)
        }
    }

    /// Neither command replaces the other's file.
    @Test func cliForceReplacesOnlyItsOwnKindOfWrappedFile() throws {
        func payload(_ count: Int) -> Data {
            var bytes = Data(repeating: 0xAB, count: count)
            bytes[32] = 0x02
            return bytes
        }
        let service = "com.hkdfguard.tests.cli.protect.force"
        for (args, contents, message) in [
            (["wrap", "-sn", service, "--dek-stdin"], payload(359), "is not a wrapped key (it is 359 bytes; a wrapped key is 133)"),
            (["protect", "-sn", service, "-sid", "a", "--secret-stdin"], payload(133), "is not a wrapped secret (it is 133 bytes; a wrapped secret is 359)"),
        ] {
            let path = Self.makeTempFilePath()
            defer { try? FileManager.default.removeItem(atPath: path) }
            try contents.write(to: URL(fileURLWithPath: path))
            let result = try Self.runCLI(args + ["-kf", path, "--force"], stdin: Self.base64Stdin(Self.randomDEK()))
            #expect(result.exitCode == 1)
            #expect(result.stderr.contains(message), "\(result.stderr)")
            #expect(try Data(contentsOf: URL(fileURLWithPath: path)) == contents)
        }
    }

    @Test(.enabled(if: cliCanProvision, cliCanProvisionComment))
    func cliProtectWritesAFileOrPrintsBase64AndKeepsToItsKek() throws {
        let service = "com.hkdfguard.tests.cli.protect"
        defer { Self.deleteKEK(service: service) }
        let provision = try Self.runCLI(["provision", "--service-name", service])
        #expect(provision.exitCode == 0, "\(provision.stderr)")
        let fingerprint = try #require(Self.fingerprint(fromProvisionOutput: provision.stdout))
        let base = ["protect", "-sn", service, "-sid", "vault.password"]
        let secret = Data("correct horse battery staple\n".utf8)

        // --stdout: the payload alone on standard output, the rest on standard error.
        let printed = try Self.runCLI(base + ["--secret-stdin", "--stdout", "-fp", fingerprint], stdin: secret)
        #expect(printed.exitCode == 0, "\(printed.stderr)")
        #expect(printed.stdout.hasSuffix("\n") && printed.stdout.split(separator: "\n").count == 1)
        let payload = try #require(Data(base64Encoded: printed.stdout.trimmingCharacters(in: .newlines)))
        #expect(payload.count == 359)
        #expect(payload.prefix(32).map { String(format: "%02x", $0) }.joined() == fingerprint)
        #expect(printed.stderr.contains("fingerprint: \(fingerprint) (confirmed)"), "\(printed.stderr)")

        // --key-file-path, from a file; the library reads it back as a secret's file and not as a key's.
        let path = Self.makeTempFilePath()
        let input = Self.makeTempFilePath()
        defer { for file in [path, input] { try? FileManager.default.removeItem(atPath: file) } }
        try Self.writeDekFile(secret, to: input)
        let written = try Self.runCLI(base + ["--secret-file", input, "-kf", path])
        #expect(written.exitCode == 0, "\(written.stderr)")
        #expect(written.stdout.contains("protected secret written to \(path) (359 bytes, owner read/write, service \"\(service)\", secret \"vault.password\""), "\(written.stdout)")
        var info = stat()
        #expect(stat(path, &info) == 0 && info.st_mode & 0o777 == 0o600 && info.st_size == 359)
        var out = [UInt8](repeating: 0, count: 512)
        var length = Int32(out.count)
        #expect(path.withCString { hkdfguard_open_secret_file(pathPtr: $0, outPtr: &out, outLen: &length) } == 0)
        #expect(length == 359)
        length = Int32(out.count)
        #expect(path.withCString { hkdfguard_open_file(pathPtr: $0, outPtr: &out, outLen: &length) } == HKDFGuardStatus.fileTooLong.rawValue)

        // Again: only with --force, and to the same KEK.
        let clobber = try Self.runCLI(base + ["--secret-stdin", "-kf", path], stdin: secret)
        #expect(clobber.exitCode == 1 && clobber.stderr.contains("already exists"), "\(clobber.stderr)")
        let replaced = try Self.runCLI(base + ["--secret-stdin", "-kf", path, "--force"], stdin: secret)
        #expect(replaced.exitCode == 0, "\(replaced.stderr)")
        #expect(replaced.stdout.contains("same KEK as the key file it replaced"), "\(replaced.stdout)")
        let wrong = try Self.runCLI(base + ["--secret-stdin", "--stdout", "-fp", String(repeating: "ab", count: 32)], stdin: secret)
        #expect(wrong.exitCode == 1 && wrong.stdout.isEmpty, "\(wrong.stderr)")
        #expect(wrong.stderr.contains("the secret was NOT committed to that key"), "\(wrong.stderr)")
        // A payload that can't be printed is an error.
        let closed = try Self.run(URL(fileURLWithPath: "/bin/sh"),
                                  ["-c", "exec \"$0\" protect -sn \"$1\" -sid a --secret-stdin --stdout >&-", Self.cliExecutablePath, service], stdin: secret)
        #expect(closed.exitCode == 1, "\(closed.stderr)")
    }

    // MARK: - Argument paths the tests above don't take

    @Test func cliEveryCommandPrintsUsageOnHelp() throws {
        for command in ["provision", "wrap", "protect", "rewrap", "retire", "status", "decrypt"] {
            for flag in ["--help", "-h"] {
                let result = try Self.runCLI([command, flag])
                #expect(result.exitCode == 0, "\(command) \(flag): exit \(result.exitCode)")
                #expect(result.stderr.localizedCaseInsensitiveContains("usage"), "\(command) \(flag): \(result.stderr)")
                #expect(result.stdout.isEmpty)
            }
        }
        // Help wins wherever it appears, before anything is looked up.
        let late = try Self.runCLI(["status", "-sn", "com.hkdfguard.tests.cli.help.late", "--help"])
        #expect(late.exitCode == 0 && late.stdout.isEmpty, "\(late.stderr)")
    }

    @Test func cliEveryCommandRefusesAnArgumentItDoesNotKnow() throws {
        let service = "com.hkdfguard.tests.cli.unknown.argument"
        let cases: [(args: [String], message: String)] = [
            (["status", "-sn", service, "--frobnicate"], "unrecognized argument for `status`: --frobnicate"),
            (["retire", "-sn", service, "--frobnicate"], "unrecognized argument for `retire`: --frobnicate"),
            (["provision", "-sn", service, "--frobnicate"], "unrecognized argument for `provision`: --frobnicate"),
            (["rewrap", "-sn", service, "--frobnicate"], "unrecognized argument for `rewrap`: --frobnicate"),
            (["rewrap", "-sn", service, "-kf", "a.key", "--force"], "--force is not valid for `rewrap`: it re-wraps the key file's own DEK, in place"),
            (["rewrap", "-sn", service, "-kf", "a.key", "-g", "staff"], "-g is not valid for `rewrap`"),
            (["rewrap", "-sn", service, "-kf", "a.key", "--dek-stdin"], "--dek-stdin is not valid for `rewrap`"),
            (["rewrap", "-sn", service, "-kf", "a.key", "-kf", "b.key"], "give --key-file-path at most once"),
            (["rewrap", "-sn", service, "-sn", service, "-kf", "a.key"], "give --service-name at most once"),
            (["rewrap", "-sn", service, "-kf", "a.key", "-fp", String(repeating: "ab", count: 32), "--fingerprint", String(repeating: "ab", count: 32)], "give --fingerprint at most once"),
            (["rewrap", "-sn", service, "-kf", "a.key", "-fp", "abcd"], "--fingerprint must be exactly 64 hex characters, got 4"),
            (["rewrap", "-sn", service, "-kf", "a.key", "-fp", String(repeating: "zz", count: 32)], "--fingerprint"),
            (["rewrap", "-sn", service], "rewrap: missing required --key-file-path|-kf"),
            (["rewrap", "-kf", "a.key"], "rewrap: missing required --service-name|-sn"),
            (["rewrap", "-kf"], "-kf requires a value"),
            (["status", service], "unrecognized argument for `status`: \(service)"),
            (["decrypt", "-kf", "k.key", "-sn", "svc", "-alg", "aesgcm256", "-v", "AAAA", "--aad-hex"], "--aad-hex requires a value (\"\" for none)"),
            (["decrypt", "-kf", "k.key", "-sn", "svc", "-alg", "aesgcm256", "-v", "AAAA", "--aad-hex", "--raw"], "--aad-hex requires a value, but the next argument is \"--raw\""),
            // Internal, and never in the usage: exactly one argument.
            (["__system-job"], "__system-job is internal to"),
            (["__system-job", "a", "b"], "__system-job is internal to"),
        ]
        for testCase in cases {
            let result = try Self.runCLI(testCase.args)
            #expect(result.exitCode == 2, "\(testCase.args): exit \(result.exitCode)")
            #expect(result.stderr.contains(testCase.message), "\(testCase.args): stderr: \(result.stderr)")
            #expect(result.stdout.isEmpty, "\(testCase.args): stdout: \(result.stdout)")
        }
    }

    @Test(.enabled(if: geteuid() != 0, "root is the one account the internal command runs as"))
    func cliSystemJobRunsOnlyAsRoot() throws {
        let result = try Self.runCLI(["__system-job", "/nonexistent/hkdfguard/job"])
        #expect(result.exitCode == 1, "\(result.stderr)")
        #expect(result.stderr.contains("__system-job is internal to hkdfguard and runs only as root"), "\(result.stderr)")
        #expect(result.stdout.isEmpty)
    }

    @Test func cliRefusesAServiceNameLongerThanTheLibraryAllows() throws {
        let longest = String(repeating: "a", count: 128)
        let tooLong = longest + "a"
        let refused = try Self.runCLI(["status", "-sn", tooLong])
        #expect(refused.exitCode == 1)
        #expect(refused.stderr.contains("must be at most 128 characters, got 129"), "\(refused.stderr)")
        // 128 is a name like any other: no KEK, and nothing created.
        let accepted = try Self.runCLI(["status", "-sn", longest])
        #expect(accepted.exitCode == 0, "\(accepted.stderr)")
        #expect(accepted.stdout.contains("kek: absent"), "\(accepted.stdout)")
    }

    @Test func cliRefusesAGroupNumberThatIsNotAGid() throws {
        let keyFilePath = Self.makeTempFilePath()
        let result = try Self.runCLI(
            ["wrap", "-kf", keyFilePath, "-sn", "com.hkdfguard.tests.cli.group.gid", "--dek-stdin", "-g", "99999999999999999999"],
            stdin: Self.base64Stdin(Self.randomDEK()))
        #expect(result.exitCode == 1, "\(result.stderr)")
        #expect(result.stderr.contains("--group 99999999999999999999 is not a valid gid"), "\(result.stderr)")
        #expect(!FileManager.default.fileExists(atPath: keyFilePath))
    }

    @Test func cliRefusesAKeyFilePathThatNamesNoFile() throws {
        for path in ["/", "/.", "/tmp/.."] {
            let result = try Self.runCLI(
                ["wrap", "-kf", path, "-sn", "com.hkdfguard.tests.cli.no.file.name", "--dek-stdin"],
                stdin: Self.base64Stdin(Self.randomDEK()))
            #expect(result.exitCode == 1, "\(path): \(result.stderr)")
            #expect(result.stderr.contains("has no file name"), "\(path): \(result.stderr)")
        }
    }
}
