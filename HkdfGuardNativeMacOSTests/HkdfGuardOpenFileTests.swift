//
//  HkdfGuardOpenFileTests.swift
//  HkdfGuardNativeMacOSTests
//

import Testing
import Foundation
import CryptoKit
import os
@testable import HkdfGuardNativeMacOS

/// Exercises `hkdfguard_open_file`: reading a wrapped payload from disk and
/// every way a file can fail to be one.
///
/// Status codes mirrored from the module's private `HKDFGuardStatus`:
///   0 = success, -1 = invalidInputLength, -2 = outputBufferTooSmall,
///   -32 = fileNotFound, -33 = fileAccessDenied,
///   -34 = fileIO, -35 = fileTooShort, -36 = fileTooLong,
///   -37 = fileUnprotectedKey, -38 = fileMalformed, -39 = fileInsecure,
///   -40 = fileOutsideRoots
///   (the shared HkdfGuard status table; see hkdfguard.h).
///
/// `hkdfguard_open_file` never touches the keychain or the Secure Enclave,
/// so unlike `HkdfGuardNativeMacOSWrapUnwrapTests` this suite runs anywhere,
/// CI and VMs included. The round trip through a real KEK
/// (`wrapWriteOpenFileThenUnwrapRecoversOriginalDEK`) lives in that suite.
@Suite
struct HkdfGuardOpenFileTests {

    /// Sets the calling thread's own working directory (nil: back to the
    /// process's). In libSystem, but in no public header.
    @_silgen_name("pthread_chdir_np")
    private static func pthreadChdir(_ path: UnsafePointer<CChar>?) -> Int32

    private static let wrappedLength = 133 // 32 fingerprint + 1 suite + 32 salt + 12 nonce + 8 dek_created_at + 32 ct + 16 tag

    /// A fresh, empty directory for one test; removed by the caller's defer.
    private static func makeTempDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("hkdfguard.openfile.\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        return url
    }

    private static func write(_ bytes: [UInt8], to url: URL) throws {
        try Data(bytes).write(to: url)
    }

    /// A payload that passes every structural check: a non-zero fingerprint,
    /// the supported suite byte, and random salt, nonce, dek_created_at, ciphertext and tag.
    /// It would fail the AEAD at unwrap, which is not `hkdfguard_open_file`'s
    /// concern.
    private static func structurallyValidPayload() -> [UInt8] {
        var payload = (0..<32).map { _ in UInt8.random(in: 1 ... .max) }
        payload.append(0x01) // suite id
        payload += (0..<(32 + 12 + 8 + 32 + 16)).map { _ in UInt8.random(in: .min ... .max) }
        return payload
    }

    private static func openFile(
        _ path: String,
        bufferCapacity: Int32 = 1024
    ) -> (status: Int32, bytes: [UInt8], outLen: Int32, zeroed: Bool) {
        var out = [UInt8](repeating: 0xA5, count: Int(bufferCapacity))
        var outLen = bufferCapacity
        let status = path.withCString { pathCStr in
            out.withUnsafeMutableBufferPointer { outBuf in
                hkdfguard_open_file(pathPtr: pathCStr, outPtr: outBuf.baseAddress!, outLen: &outLen)
            }
        }
        // `zeroed`: on failure the whole declared capacity is cleared (as on
        // Linux), so no byte of a rejected file -- or the marker -- remains.
        return (status, Array(out.prefix(Int(max(outLen, 0)))), outLen, out.allSatisfy { $0 == 0 })
    }

    // MARK: - Success

    @Test func readsAWrappedPayloadFile() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("ingest.key")
        let payload = Self.structurallyValidPayload()
        try Self.write(payload, to: file)

        let result = Self.openFile(file.path)
        #expect(result.status == 0)
        #expect(result.outLen == Int32(Self.wrappedLength))
        #expect(result.bytes == payload)
    }

    @Test func acceptsABufferOfExactlyThePayloadLength() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("ingest.key")
        let payload = Self.structurallyValidPayload()
        try Self.write(payload, to: file)

        let result = Self.openFile(file.path, bufferCapacity: Int32(Self.wrappedLength))
        #expect(result.status == 0)
        #expect(result.bytes == payload)
    }

    // MARK: - Length

    @Test func rejectsFilesShorterThanAPayload() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let payload = Self.structurallyValidPayload()

        for length in [0, 1, 31, 33, 100, Self.wrappedLength - 1] {
            let file = dir.appendingPathComponent("short.\(length)")
            try Self.write(Array(payload.prefix(length)), to: file)
            let result = Self.openFile(file.path)
            #expect(result.status == -35, "length \(length)")
            #expect(result.outLen == 1024, "length \(length): *out_len left as the caller set it")
            #expect(result.zeroed, "length \(length): out must be zeroed")
        }
    }

    @Test func rejectsFilesLongerThanAPayload() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let payload = Self.structurallyValidPayload()

        for extra in [1, 2, 156, 1 << 20] {
            let file = dir.appendingPathComponent("long.\(extra)")
            try Self.write(payload + [UInt8](repeating: 0x41, count: extra), to: file)
            let result = Self.openFile(file.path)
            #expect(result.status == -36, "extra \(extra)")
            #expect(result.outLen == 1024, "extra \(extra): *out_len left as the caller set it")
            #expect(result.zeroed, "extra \(extra)")
        }
    }

    // MARK: - Unprotected (plaintext) keys

    @Test func reportsAPlaintextDEKAsUnprotectedRatherThanTooShort() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let dek = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
        let base64 = Data(dek).base64EncodedString()
        let base64URLUnpadded = base64
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let hex = dek.map { String(format: "%02x", $0) }.joined()

        let cases: [(String, [UInt8])] = [
            ("raw 32 bytes", dek),
            ("base64", Array(base64.utf8)),
            ("base64 + LF", Array((base64 + "\n").utf8)),
            ("base64 + CRLF, leading spaces", Array(("  " + base64 + "\r\n").utf8)),
            ("base64url unpadded", Array(base64URLUnpadded.utf8)),
            ("hex lowercase + LF", Array((hex + "\n").utf8)),
            ("hex uppercase", Array(hex.uppercased().utf8)),
        ]
        for (name, bytes) in cases {
            let file = dir.appendingPathComponent(name.replacingOccurrences(of: " ", with: "."))
            try Self.write(bytes, to: file)
            let result = Self.openFile(file.path)
            #expect(result.status == -37, "\(name)")
            #expect(result.outLen == 1024, "\(name): *out_len left as the caller set it")
            #expect(result.zeroed, "\(name): a plaintext key must never reach the caller's buffer")
        }
    }

    @Test func shortTextThatIsNotAKeyIsTooShortNotUnprotected() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        let cases: [(String, String)] = [
            ("hex of 31 bytes", String(repeating: "ab", count: 31)),
            ("hex with a non-hex char", String(repeating: "ab", count: 31) + "zz"),
            ("44 chars without padding", String(repeating: "A", count: 44)),
            ("base64 with a space inside", String(repeating: "A", count: 21) + " " + String(repeating: "A", count: 21) + "="),
            ("plain words", "this is not a key"),
        ]
        for (name, text) in cases {
            let file = dir.appendingPathComponent(name.replacingOccurrences(of: " ", with: "."))
            try Self.write(Array(text.utf8), to: file)
            #expect(Self.openFile(file.path).status == -35, "\(name)")
        }
    }

    @Test func theDetectorsEdgeCasesMatchLinuxAndWindows() {
        // The same cases as the Linux build's
        // the_detector_s_edge_cases_match_the_windows_build and the Windows
        // build's "detector:" checks, so all three agree on every one.
        let b64 = Data(repeating: 0, count: 32).base64EncodedString() // "AAAA...A="
        let prefix42 = String(b64.prefix(42))
        func plain(_ s: String) -> Bool { looksLikePlaintextDek(ArraySlice(Array(s.utf8))) }
        #expect(plain(String(repeating: " ", count: 30) + b64 + String(repeating: "\n", count: 22)), "96 bytes in all")
        #expect(!plain(String(repeating: " ", count: 31) + b64 + String(repeating: "\n", count: 22)), "nothing over 96 bytes")
        #expect(!plain(prefix42 + "B="), "unused trailing bits set")
        #expect(plain(prefix42 + "E="), "trailing bits zero")
        #expect(plain("+" + String(b64.dropFirst().prefix(41)) + "A"), "43 characters, standard alphabet")
        #expect(!plain("+" + String(b64.dropFirst().prefix(40)) + "-A"), "mixed alphabets")
        #expect(!plain(prefix42 + "=="), "\"==\"")
        #expect(!plain(b64 + "="), "an extra '='")
        #expect(!plain("\u{0B}" + b64), "vertical tab is not trimmed")
        #expect(plain("\u{0C}" + b64 + "\u{0C}"), "form feed is")
        #expect(!plain(""), "empty")
        #expect(!plain(String(repeating: " ", count: 50)), "only whitespace")
        #expect(plain(String(repeating: "F", count: 64)), "64 uppercase hex digits")
        #expect(!plain(String(repeating: "a", count: 63) + "g"), "one character not hex")
        #expect(!plain(String(repeating: "a", count: 32) + "\n" + String(repeating: "a", count: 32)), "whitespace inside")
        #expect(plain(String(repeating: "_", count: 42) + "w"), "URL-safe, unpadded, canonical")
        #expect(looksLikePlaintextDek(ArraySlice([UInt8](repeating: 0, count: 32))), "any 32 raw bytes")
    }

    // MARK: - Malformed payloads

    @Test func rejectsAPayloadLengthFileWithAnAllZeroFingerprint() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("zero.fingerprint")
        var payload = Self.structurallyValidPayload()
        payload.replaceSubrange(0..<32, with: [UInt8](repeating: 0, count: 32))
        try Self.write(payload, to: file)

        let result = Self.openFile(file.path)
        #expect(result.status == -38)
        #expect(result.zeroed)
    }

    @Test func acceptsAnyBytesAfterTheHeader() throws {
        // Salt, nonce and ciphertext are random by design: with a good
        // fingerprint and suite byte, all-zero or all-0xFF bodies are
        // structurally fine. Only unwrap, with the KEK, can judge them.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        for fill: UInt8 in [0x00, 0xFF] {
            let file = dir.appendingPathComponent("body.\(fill)")
            var payload = Self.structurallyValidPayload()
            payload.replaceSubrange(33..<Self.wrappedLength, with: [UInt8](repeating: fill, count: Self.wrappedLength - 33))
            try Self.write(payload, to: file)
            #expect(Self.openFile(file.path).status == 0, "fill \(fill)")
        }
    }

    @Test func reportsAnUnknownSuiteByteAsMalformedAsOnLinuxAndWindows() throws {
        // A plausible payload (non-zero fingerprint) with a suite this build
        // doesn't implement. In a key file every format problem is -38, the
        // Linux and Windows answer; unwrap names the suite itself (-12).
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        for suite: UInt8 in [0x00, 0x03, 0xFF] {
            let file = dir.appendingPathComponent("suite.\(suite)")
            var payload = Self.structurallyValidPayload()
            payload[32] = suite
            try Self.write(payload, to: file)
            let result = Self.openFile(file.path)
            #expect(result.status == -38, "suite \(suite)")
            #expect(result.zeroed, "suite \(suite)")
        }

        // Both implemented suites are well-formed key files.
        for suite: UInt8 in [0x01, 0x02] {
            let file = dir.appendingPathComponent("suite.\(suite)")
            var payload = Self.structurallyValidPayload()
            payload[32] = suite
            try Self.write(payload, to: file)
            #expect(Self.openFile(file.path).status == 0, "suite \(suite)")
        }
    }

    @Test func rejectsAnAllZeroPayloadLengthFile() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("zeros")
        try Self.write([UInt8](repeating: 0, count: Self.wrappedLength), to: file)

        #expect(Self.openFile(file.path).status == -38)
    }

    // MARK: - Path and file type

    @Test func aSizeProbeWithANullOutReportsTheSizeWithoutOpeningTheFile() {
        // As on Linux: `out = NULL, *out_len = 0` is -2 with 133, answered
        // before the path is opened -- so even a missing file gives the size.
        var len: Int32 = 0
        #expect(hkdfguard_open_file(pathPtr: "/nonexistent/hkdfguard/probe.key", outPtr: nil, outLen: &len) == -2)
        #expect(len == Int32(Self.wrappedLength))

        len = 200
        #expect(hkdfguard_open_file(pathPtr: "/nonexistent/hkdfguard/probe.key", outPtr: nil, outLen: &len) == -1, "NULL out with a positive capacity")
        #expect(len == 200, "*out_len left as the caller set it")

        var out = [UInt8](repeating: 0, count: 256)
        len = -1
        let rc = out.withUnsafeMutableBufferPointer { hkdfguard_open_file(pathPtr: "/nonexistent/hkdfguard/probe.key", outPtr: $0.baseAddress, outLen: &len) }
        #expect(rc == -1, "negative capacity")
        #expect(len == -1, "*out_len left as the caller set it")
    }

    @Test func zeroesTheDeclaredOutCapacityOnFailure() throws {
        // A missing file (-32) and a too-small buffer (-2): either way the
        // declared capacity is zeroed and nothing past it is touched.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let missing = dir.appendingPathComponent("absent.key").path

        for (declared, status) in [(Int32(200), Int32(-32)), (Int32(100), Int32(-2))] {
            var out = [UInt8](repeating: 0xAA, count: 256)
            var outLen = declared
            let rc = out.withUnsafeMutableBufferPointer { buf in
                hkdfguard_open_file(pathPtr: missing, outPtr: buf.baseAddress, outLen: &outLen)
            }
            #expect(rc == status)
            #expect(out[0..<Int(declared)].allSatisfy { $0 == 0 }, "declared \(declared)")
            #expect(out[Int(declared)...].allSatisfy { $0 == 0xAA }, "declared \(declared)")
        }
    }

    @Test func reportsAMissingFileAsNotFound() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        #expect(Self.openFile(dir.appendingPathComponent("absent.key").path).status == -32)
        // An empty path names nothing to look for: an argument error, as on
        // Linux, not a missing file.
        #expect(Self.openFile("").status == -1)

        // A path that runs *through* a regular file: ENOTDIR.
        let file = dir.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        #expect(Self.openFile(file.path + "/inner").status == -32)
    }

    @Test(.enabled(if: geteuid() != 0, "root bypasses file permissions"))
    func reportsAnUnreadableFileAsAccessDenied() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.path)

        #expect(Self.openFile(file.path).status == -33)
    }

    @Test func refusesASymlinkEvenToAValidPayload() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let target = dir.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: target)
        let link = dir.appendingPathComponent("link.key")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)

        // Untrusted (-39), as Windows reports any link -- not an I/O error.
        let result = Self.openFile(link.path)
        #expect(result.status == -39)
        #expect(result.zeroed)
    }

    @Test func refusesADirectory() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        #expect(Self.openFile(dir.path).status == -34)
    }

    // MARK: - Ownership, permissions, links

    @Test func acceptsOwnerOnlyAndOwnerWritableFiles() throws {
        // 0600 is what the CLI writes; 0644 (the test helper's default) is
        // readable by others but writable by no one else, so it passes too.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        for mode in [0o600, 0o644, 0o400] {
            let file = dir.appendingPathComponent("mode.\(String(mode, radix: 8))")
            try Self.write(Self.structurallyValidPayload(), to: file)
            try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: file.path)
            #expect(Self.openFile(file.path).status == 0, "mode \(String(mode, radix: 8))")
        }
    }

    @Test func refusesAFileWritableByGroupOrOthers() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        for mode in [0o620, 0o602, 0o666, 0o777] {
            let file = dir.appendingPathComponent("mode.\(String(mode, radix: 8))")
            try Self.write(Self.structurallyValidPayload(), to: file)
            try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: file.path)
            let result = Self.openFile(file.path)
            #expect(result.status == -39, "mode \(String(mode, radix: 8))")
            #expect(result.zeroed, "mode \(String(mode, radix: 8))")
        }
    }

    @Test func acceptsARootOwnedFileForAnAdministratorDeployment() throws {
        // A test can't create a root-owned file without sudo, so this uses
        // one the OS ships: root-owned, 0444, one link. It isn't a payload,
        // so it can't succeed -- but it must get past the ownership check
        // and fail on its size (-36), never as fileInsecure (-39).
        let path = "/System/Library/CoreServices/SystemVersion.plist"
        var info = stat()
        try #require(stat(path, &info) == 0, "\(path) missing")
        try #require(info.st_uid == 0 && info.st_mode & (S_IWGRP | S_IWOTH) == 0 && info.st_nlink == 1,
                     "\(path) is no longer root-owned, owner-writable only, single-link")
        try #require(info.st_size > off_t(Self.wrappedLength), "\(path) is no longer larger than a payload")

        // Its folder is no key file root; made one here, the ownership
        // check is what's tested.
        let status = KeyFileRootsTestSeam.$only.withValue(["/System/Library/CoreServices"]) { Self.openFile(path).status }
        #expect(status == -36)
    }

    // MARK: - Where key files may be (KeyFileRoots, as on Linux)

    /// Only a file whose folder -- every link followed -- is a key file root
    /// or beneath one is read; judged before the file is opened, after the
    /// folder checks. Linux's `only_a_file_beneath_a_key_file_root_is_read`.
    @Test func onlyAFileBeneathAKeyFileRootIsRead() throws {
        let base = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: base) }
        let inside = base.appendingPathComponent("keys")
        let sibling = base.appendingPathComponent("keys-old")
        let outside = base.appendingPathComponent("elsewhere")
        for dir in [inside, sibling, outside, inside.appendingPathComponent("orders")] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
            chmod(dir.path, 0o700)
        }
        func put(_ folder: URL, _ name: String, _ bytes: [UInt8] = Self.structurallyValidPayload()) throws -> String {
            let file = folder.appendingPathComponent(name)
            try Self.write(bytes, to: file)
            chmod(file.path, 0o600)
            return file.path
        }
        func open(_ path: String) -> Int32 {
            KeyFileRootsTestSeam.$only.withValue([inside.path]) { Self.openFile(path).status }
        }

        #expect(open(try put(inside, "a.key")) == 0)
        #expect(open(try put(inside.appendingPathComponent("orders"), "a.key")) == 0, "any depth")
        #expect(open(try put(outside, "a.key")) == -40)
        #expect(open(try put(sibling, "a.key")) == -40, "a shared prefix is not a root")
        #expect(open(inside.path) == -40, "the root itself")

        // A link to a folder is judged by where it leads.
        let outLink = inside.appendingPathComponent("leads-out")
        try FileManager.default.createSymbolicLink(at: outLink, withDestinationURL: outside)
        #expect(open(outLink.path + "/a.key") == -40, "a link in a root leading out of it")
        let inLink = outside.appendingPathComponent("leads-in")
        try FileManager.default.createSymbolicLink(at: inLink, withDestinationURL: inside)
        #expect(open(inLink.path + "/a.key") == 0, "a link elsewhere leading into a root")
        #expect(open(inside.path + "/orders/../../elsewhere/a.key") == -40, "`..` is followed before the roots are asked")

        // Nothing outside the roots is opened, not even to see what it is:
        // a 32-byte file is not a plaintext key, a folder not an I/O error,
        // an unreadable file not access denied.
        #expect(open(try put(outside, "dek.raw", [UInt8](repeating: 0x5A, count: 32))) == -40)
        #expect(open(outside.path + "/orders-not-a-file") == -32)
        try FileManager.default.createDirectory(at: outside.appendingPathComponent("sub"), withIntermediateDirectories: false)
        #expect(open(outside.appendingPathComponent("sub").path) == -40)
        if geteuid() != 0 {
            let locked = try put(outside, "locked.key")
            chmod(locked, 0o000)
            #expect(open(locked) == -40)
        }
        // ...and the folder checks still come first: a root listed by
        // mistake holds nothing someone else could have replaced.
        chmod(inside.path, 0o777)
        #expect(open(inside.path + "/a.key") == -39)
        chmod(inside.path, 0o700)
        chmod(outside.path, 0o777)
        #expect(open(outside.path + "/a.key") == -39, "untrusted, wherever it is")
        chmod(outside.path, 0o700)
        // A missing file is missing, wherever it would have been.
        #expect(open(outside.path + "/absent.key") == -32)

        // A root that is missing allows nothing; nor does one reached
        // through a link someone else could retarget.
        let gone = KeyFileRootsTestSeam.$only.withValue([base.appendingPathComponent("gone").path]) {
            Self.openFile(inside.path + "/a.key").status
        }
        #expect(gone == -40)
    }

    /// Without `KeyFileRoots`, and with no policy, the defaults apply, and
    /// `~/.hkdfguard` of the effective user's home in development mode only.
    @Test func theDefaultRootsDependOnTheMode() throws {
        let home = try #require(effectiveUserHomeFolder())
        let developerFolder = (home.hasSuffix("/") ? String(home.dropLast()) : home) + "/.hkdfguard"
        #expect(keyFileRoots(under: .none) == ["/Library/Application Support/HkdfGuard/keys", developerFolder])
        let policy = MachinePolicy(source: "p", securityAdminGroup: nil, deploymentAdminGroup: nil, machineServices: [:])
        #expect(keyFileRoots(under: .loaded(policy)) == ["/Library/Application Support/HkdfGuard/keys"], "not ~/.hkdfguard")
        var listed = policy
        listed.keyFileRoots = ["/opt/keys"]
        #expect(keyFileRoots(under: .loaded(listed)) == ["/opt/keys"], "listing roots replaces the defaults")
        #expect(keyFileRoots(under: .invalid("x")) == nil)
    }

    /// hkdfguard_open_file records a file outside every root as event 2003,
    /// naming it, as on Linux.
    @Test func aFileOutsideTheRootsIsAudited() throws {
        auditCapture.withLock { if $0 == nil { $0 = [] } }
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("stray-\(UUID().uuidString).key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        let status = KeyFileRootsTestSeam.$only.withValue([dir.path + "/nowhere"]) { Self.openFile(file.path).status }
        #expect(status == -40)
        let record = auditCapture.withLock { ($0 ?? []).last { $0.contains(file.lastPathComponent) } }
        #expect(record?.contains("event=2003 op=hkdfguard_open_file result=FILE_OUTSIDE_ROOTS(-40)") == true, "\(record ?? "(no record)")")
    }

    // MARK: - Folders above the file (as on Linux)

    @Test func refusesAFileInAFolderGroupOrOthersCanWrite() throws {
        // Someone who can write the folder can rename a file of their choosing
        // over the key, whatever the key's own mode.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        #expect(Self.openFile(file.path).status == 0)

        for mode in [0o775, 0o757, 0o777] {
            try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: dir.path)
            let result = Self.openFile(file.path)
            #expect(result.status == -39, "folder mode \(String(mode, radix: 8))")
            #expect(result.zeroed, "folder mode \(String(mode, radix: 8))")
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path)
        #expect(Self.openFile(file.path).status == 0, "a 0755 folder is trusted again")
    }

    @Test func refusesAFileDirectlyInAStickyWorldWritableFolder() throws {
        // /tmp-style. Sticky stops others renaming or removing the key, but
        // not adding an entry -- and macOS lets any user hard-link a file
        // they don't own, so with the key's name free someone else could
        // link an older payload of this user's there. The folder is refused
        // for the key itself; it is fine further up (the next test).
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        #expect(Self.openFile(file.path).status == 0)
        for mode in [0o1777, 0o1775, 0o1757] {
            try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: dir.path)
            let result = Self.openFile(file.path)
            #expect(result.status == -39, "folder mode \(String(mode, radix: 8))")
            #expect(result.zeroed, "folder mode \(String(mode, radix: 8))")
        }
    }

    @Test func refusesAnOlderPayloadHardLinkedIntoAStickyFolder() throws {
        // The rollback itself: an older payload this user owns, kept alive
        // under another name, linked to the key's name in a sticky folder
        // while that name is free -- with the other name then dropped, so
        // the link count is 1 again and says nothing.
        let base = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: base) }
        let stash = base.appendingPathComponent("stash", isDirectory: true)
        let shared = base.appendingPathComponent("shared", isDirectory: true)
        try FileManager.default.createDirectory(at: stash, withIntermediateDirectories: false)
        try FileManager.default.createDirectory(at: shared, withIntermediateDirectories: false)
        let older = stash.appendingPathComponent("older.key")
        try Self.write(Self.structurallyValidPayload(), to: older)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: older.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o1777], ofItemAtPath: shared.path)

        let key = shared.appendingPathComponent("ingest.key")
        try FileManager.default.linkItem(at: older, to: key)
        #expect(Self.openFile(key.path).status == -39, "two links")
        try FileManager.default.removeItem(at: older)
        var info = stat()
        try #require(stat(key.path, &info) == 0 && info.st_nlink == 1)
        #expect(Self.openFile(key.path).status == -39, "one link again")
    }

    @Test func refusesAFileBelowAWritableAncestorFolder() throws {
        // Not just the file's own folder: anyone who can write an ancestor
        // can rename the whole subtree aside and put their own in its place.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let sub = dir.appendingPathComponent("sub", isDirectory: true)
        try FileManager.default.createDirectory(at: sub, withIntermediateDirectories: false)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: sub.path)
        let file = sub.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        #expect(Self.openFile(file.path).status == 0)

        try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: dir.path)
        #expect(Self.openFile(file.path).status == -39)
        try FileManager.default.setAttributes([.posixPermissions: 0o1777], ofItemAtPath: dir.path)
        #expect(Self.openFile(file.path).status == 0, "a sticky ancestor protects the subtree beneath it")
    }

    @Test func checksTheFolderTheFileIsIn_notTheSpellingOfThePath() throws {
        // A symlinked folder in the path resolves (as /tmp and /etc do); the
        // folders checked are the ones the opened file really sits in.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let real = dir.appendingPathComponent("real", isDirectory: true)
        try FileManager.default.createDirectory(at: real, withIntermediateDirectories: false)
        let file = real.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        let alias = dir.appendingPathComponent("alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: real)
        let viaAlias = alias.appendingPathComponent("ingest.key").path

        #expect(Self.openFile(viaAlias).status == 0)
        try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: real.path)
        #expect(Self.openFile(viaAlias).status == -39, "the real folder is writable, whatever the path says")
    }

    /// Security review L2: a symlink in the folder part of the path is
    /// followed only if nobody but this user or root can retarget it. A link
    /// in a folder others can write -- `/opt/app/current` in a group-writable
    /// `/opt/app`, say -- could be pointed at another genuine payload, an
    /// older one included, by whoever can write there.
    @Test func refusesAPathThroughASymlinkInAFolderOthersCanWrite() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let app = dir.appendingPathComponent("app", isDirectory: true)
        let release = app.appendingPathComponent("releases", isDirectory: true)
        try FileManager.default.createDirectory(at: release, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: release.path)
        let file = release.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        // Relative, as a deployment's `current` link usually is.
        try FileManager.default.createSymbolicLink(atPath: app.appendingPathComponent("current").path, withDestinationPath: "releases")
        let viaLink = app.appendingPathComponent("current/ingest.key").path

        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: app.path)
        #expect(Self.openFile(viaLink).status == 0, "a link in a folder only this user can write is followed")
        #expect(Self.openFile(file.path).status == 0)

        // The folder holding the link is group-writable; the folder the
        // key is in (the link's target) is still trusted.
        try FileManager.default.setAttributes([.posixPermissions: 0o775], ofItemAtPath: app.path)
        let refused = Self.openFile(viaLink)
        #expect(refused.status == -39, "the link's folder is writable by its group")
        #expect(refused.zeroed)

        // Sticky: others can't replace this user's link, but whenever the
        // name is free anyone can hard-link a root-owned link to it.
        try FileManager.default.setAttributes([.posixPermissions: 0o1777], ofItemAtPath: app.path)
        #expect(Self.openFile(viaLink).status == -39, "a sticky folder holding the link")
        // Further up than the folder holding the link, sticky is excused.
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: app.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o1777], ofItemAtPath: dir.path)
        #expect(Self.openFile(viaLink).status == 0, "a sticky ancestor protects the subtree beneath it")
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        // A link whose ACL lets others delete it is refused even there.
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: app.path)
        let chmod = Process()
        chmod.executableURL = URL(fileURLWithPath: "/bin/chmod")
        chmod.arguments = ["-h", "+a", "everyone allow delete", app.appendingPathComponent("current").path]
        try chmod.run()
        chmod.waitUntilExit()
        try #require(chmod.terminationStatus == 0)
        #expect(Self.openFile(viaLink).status == -39, "the link's ACL lets everyone delete it")
    }

    @Test func followsLinksInTrustedFoldersAsTheKernelWould() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let real = dir.appendingPathComponent("real", isDirectory: true)
        let sub = real.appendingPathComponent("sub", isDirectory: true)
        try FileManager.default.createDirectory(at: sub, withIntermediateDirectories: true)
        let file = real.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        let fm = FileManager.default
        // An absolute target, a chain of two links, ".." after a link (the
        // target's parent, not the link's), and /tmp-style system links.
        try fm.createSymbolicLink(atPath: dir.appendingPathComponent("absolute").path, withDestinationPath: real.path)
        try fm.createSymbolicLink(atPath: dir.appendingPathComponent("chain").path, withDestinationPath: "absolute")
        try fm.createSymbolicLink(atPath: dir.appendingPathComponent("deep").path, withDestinationPath: "real/sub")
        for path in ["absolute/ingest.key", "chain/ingest.key", "deep/../ingest.key", "./real/./ingest.key"] {
            #expect(Self.openFile(dir.appendingPathComponent(path).path).status == 0, "\(path)")
        }
        // A loop is an error, not a hang.
        try fm.createSymbolicLink(atPath: dir.appendingPathComponent("loop").path, withDestinationPath: "loop")
        #expect(Self.openFile(dir.appendingPathComponent("loop/ingest.key").path).status != 0)
        // A dangling link is "not found", as before.
        try fm.createSymbolicLink(atPath: dir.appendingPathComponent("gone").path, withDestinationPath: "nowhere")
        #expect(Self.openFile(dir.appendingPathComponent("gone/ingest.key").path).status == Self.openFile(dir.appendingPathComponent("nowhere/ingest.key").path).status)
        // And a relative path from the current folder: this thread's own
        // (pthread_chdir_np), so tests running alongside keep theirs.
        try #require(Self.pthreadChdir(dir.path) == 0)
        let relative = Self.openFile("chain/ingest.key").status
        _ = Self.pthreadChdir(nil)
        #expect(relative == 0)
    }

    @Test func checksEveryFolderEvenOneWhoseNameStartsWithACombiningMark() throws {
        // A name starting with U+0301 fuses with the "/" before it into one
        // Swift Character; a walk that split the path at "/" characters
        // would skip that slash, and with it the writable folder above.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let sub = dir.appendingPathComponent("\u{301}sub", isDirectory: true)
        try FileManager.default.createDirectory(at: sub, withIntermediateDirectories: false)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: sub.path)
        let file = sub.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        #expect(Self.openFile(file.path).status == 0)

        try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: dir.path)
        #expect(Self.openFile(file.path).status == -39, "the writable folder above the odd name is checked")
    }

    // MARK: - Access control lists

    /// Adds one ACE with /bin/chmod +a, e.g. "everyone allow write".
    private static func addACE(_ ace: String, to path: String) throws {
        let chmod = Process()
        chmod.executableURL = URL(fileURLWithPath: "/bin/chmod")
        chmod.arguments = ["+a", ace, path]
        try chmod.run()
        chmod.waitUntilExit()
        try #require(chmod.terminationStatus == 0, "chmod +a \(ace)")
    }

    @Test func refusesAKeyFileWhoseACLLetsOthersChangeIt() throws {
        // Mode 0600 says owner-only; an allow entry says otherwise, and the
        // kernel honours the entry.
        for ace in ["everyone allow write", "everyone allow append", "everyone allow delete",
                    "group:staff allow writesecurity", "everyone allow chown"] {
            let dir = try Self.makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let file = dir.appendingPathComponent("ingest.key")
            try Self.write(Self.structurallyValidPayload(), to: file)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            try Self.addACE(ace, to: file.path)
            let result = Self.openFile(file.path)
            #expect(result.status == -39, "\(ace)")
            #expect(result.zeroed, "\(ace)")
        }
    }

    @Test func refusesAFileInAFolderWhoseACLLetsOthersAddOrRemoveEntries() throws {
        for ace in ["everyone allow add_file", "everyone allow add_subdirectory",
                    "everyone allow delete_child", "group:staff allow add_file,delete_child"] {
            let dir = try Self.makeTempDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let sub = dir.appendingPathComponent("sub", isDirectory: true)
            try FileManager.default.createDirectory(at: sub, withIntermediateDirectories: false)
            let file = sub.appendingPathComponent("ingest.key")
            try Self.write(Self.structurallyValidPayload(), to: file)
            #expect(Self.openFile(file.path).status == 0)

            // On an ancestor, not just the file's own folder.
            try Self.addACE(ace, to: dir.path)
            #expect(Self.openFile(file.path).status == -39, "\(ace)")
        }
    }

    @Test func acceptsACLsThatOnlyDenyOrOnlyGrantReadingOrGrantThisUser() throws {
        // The standard "everyone deny delete" on home folders must pass, as
        // must entries that grant only reading, or grant only the owner.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        let me = try #require(getpwuid(geteuid())).pointee.pw_name.map { String(cString: $0) } ?? ""
        try #require(!me.isEmpty)

        try Self.addACE("everyone deny delete", to: dir.path)
        try Self.addACE("everyone allow list,search", to: dir.path)
        try Self.addACE("user:\(me) allow add_file,delete_child", to: dir.path)
        try Self.addACE("everyone deny write,delete", to: file.path)
        try Self.addACE("everyone allow read", to: file.path)
        try Self.addACE("user:\(me) allow write,delete", to: file.path)
        #expect(Self.openFile(file.path).status == 0)
    }

    // MARK: - Volumes

    @Test(.timeLimit(.minutes(1)))
    func refusesAFileOnAVolumeThatIgnoresOwnership() throws {
        // A disk image a user attaches mounts "noowners": every file on it
        // reports whoever asks as its owner, so owner checks prove nothing.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let image = dir.appendingPathComponent("t.dmg").path
        let mount = dir.appendingPathComponent("mnt").path

        func hdiutil(_ args: [String]) throws -> Int32 {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
            p.arguments = args + ["-quiet"]
            try p.run()
            p.waitUntilExit()
            return p.terminationStatus
        }
        try #require(try hdiutil(["create", "-size", "2m", "-fs", "HFS+", "-volname", "hkgtest", image]) == 0)
        try #require(try hdiutil(["attach", "-nobrowse", "-mountpoint", mount, image]) == 0)
        defer { _ = try? hdiutil(["detach", mount, "-force"]) }

        var fs = statfs()
        try #require(statfs(mount, &fs) == 0)
        try #require(fs.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) != 0, "the image should mount noowners")

        let file = URL(fileURLWithPath: mount).appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        #expect(Self.openFile(file.path).status == -39)
    }

    @Test func acceptsAFileWithMoreThanOneHardLinkAsOnLinuxAndWindows() throws {
        // A second name only matters if it could put an older payload where
        // the service looks, and that takes an entry in the key's own folder
        // -- which the folder checks limit to the owner and root. Accepted
        // through either name, as on the other platforms.
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let original = dir.appendingPathComponent("ingest.key")
        let payload = Self.structurallyValidPayload()
        try Self.write(payload, to: original)

        let alias = dir.appendingPathComponent("alias.key")
        try FileManager.default.linkItem(at: original, to: alias)
        for path in [original.path, alias.path] {
            let result = Self.openFile(path)
            #expect(result.status == 0, "\(path)")
            #expect(result.bytes == payload, "\(path)")
        }

        // But a link name in a folder others can write is still refused,
        // by the folder rule.
        try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: dir.path)
        #expect(Self.openFile(alias.path).status == -39)
    }

    @Test(.timeLimit(.minutes(1)))
    func judgesAHardLinkedFileByTheFolderItWasOpenedThroughNotItsOtherName() throws {
        // One file, two names: one in a trusted folder, one in a folder
        // anyone can write. macOS's F_GETPATH reports whichever name of a
        // hard-linked file was looked up *last*, so a check that works back
        // from the open file to its folder can judge the wrong folder when
        // another name is looked up between the open and that check. Here a
        // background thread looks the other name up continuously while the
        // key is opened many times: every open must be judged by the folder
        // its own path names, every time.
        let base = try Self.makeTempDirectory()
        let trusted = base.appendingPathComponent("trusted", isDirectory: true)
        let shared = base.appendingPathComponent("shared", isDirectory: true)
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: shared.path)
            try? FileManager.default.removeItem(at: base)
        }
        try FileManager.default.createDirectory(at: trusted, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createDirectory(at: shared, withIntermediateDirectories: false)
        try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: shared.path) // not sticky
        let key = trusted.appendingPathComponent("ingest.key")
        try Self.write(Self.structurallyValidPayload(), to: key)
        let otherName = shared.appendingPathComponent("planted.key")
        try FileManager.default.linkItem(at: key, to: otherName)

        /// Opens `path` `rounds` times while another thread keeps looking up
        /// `meanwhile`, returning how many times each status came back.
        func openRepeatedly(_ path: String, whileLookingUp meanwhile: String, rounds: Int = 3000) -> [Int32: Int] {
            let stop = OSAllocatedUnfairLock(initialState: false)
            let looker = Thread {
                var st = stat()
                while !stop.withLock({ $0 }) { _ = lstat(meanwhile, &st) }
            }
            looker.start()
            defer { stop.withLock { $0 = true } }
            var counts: [Int32: Int] = [:]
            for _ in 0..<rounds {
                counts[Self.openFile(path).status, default: 0] += 1
            }
            return counts
        }

        // The genuine key, opened through its trusted folder: always
        // accepted, never refused because of where its other name lives.
        let genuine = openRepeatedly(key.path, whileLookingUp: otherName.path)
        #expect(genuine == [0: 3000], "through the trusted folder: \(genuine)")

        // Through the folder anyone can write: always refused -- whoever
        // controls it could have put any older payload there -- never passed
        // on the strength of the trusted folder.
        let planted = openRepeatedly(otherName.path, whileLookingUp: key.path)
        #expect(planted == [-39: 3000], "through the shared folder: \(planted)")
    }

    @Test(.timeLimit(.minutes(1)))
    func refusesAFIFOWithoutBlocking() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let fifo = dir.appendingPathComponent("ingest.fifo")
        #expect(mkfifo(fifo.path, 0o600) == 0)

        // No writer ever opens the FIFO: a blocking open would hang here.
        #expect(Self.openFile(fifo.path).status == -34)
    }

    // MARK: - Arguments and buffer sizing

    @Test func reportsRequiredCapacityBeforeOpeningTheFile() {
        // The path does not exist, yet the answer is -2, not -19: sizing is
        // checked first, so a sizing call never touches the filesystem.
        let result = Self.openFile("/nonexistent/hkdfguard/ingest.key", bufferCapacity: Int32(Self.wrappedLength - 1))
        #expect(result.status == -2)
        #expect(result.outLen == Int32(Self.wrappedLength))
    }

    @Test func aPathWithNoTerminatorWithinPathMaxIsAnArgumentError() {
        // As on Linux: the terminator is looked for in at most PATH_MAX
        // bytes, and a path with none there is -1 -- never read past. The
        // buffer here is exactly PATH_MAX bytes with no NUL at all.
        var unterminated = [CChar](repeating: 0x61, count: Int(PATH_MAX)) // "aaaa..."
        var out = [UInt8](repeating: 0, count: 256)
        var outLen: Int32 = 256
        let rc = unterminated.withUnsafeMutableBufferPointer { path in
            out.withUnsafeMutableBufferPointer { hkdfguard_open_file(pathPtr: path.baseAddress, outPtr: $0.baseAddress, outLen: &outLen) }
        }
        #expect(rc == -1)

        // One byte shorter, terminated: not an argument error (it just
        // doesn't exist).
        unterminated[Int(PATH_MAX) - 1] = 0
        unterminated[0] = 0x2F // "/aaa..."
        outLen = 256
        let rc2 = unterminated.withUnsafeMutableBufferPointer { path in
            out.withUnsafeMutableBufferPointer { hkdfguard_open_file(pathPtr: path.baseAddress, outPtr: $0.baseAddress, outLen: &outLen) }
        }
        #expect(rc2 != -1, "a terminated path within PATH_MAX is examined, got \(rc2)")
    }

    @Test func nullPointersAreReportedNotDereferenced() {
        var out = [UInt8](repeating: 0, count: 1024)
        var outLen: Int32 = 1024

        out.withUnsafeMutableBufferPointer { outBuf in
            #expect(hkdfguard_open_file(pathPtr: nil, outPtr: outBuf.baseAddress, outLen: &outLen) == -1)
            #expect(outLen == 1024, "*out_len left as the caller set it, as on Linux")
            outLen = 1024
            #expect(hkdfguard_open_file(pathPtr: "/tmp/x", outPtr: nil, outLen: &outLen) == -1)
            #expect(hkdfguard_open_file(pathPtr: "/tmp/x", outPtr: outBuf.baseAddress, outLen: nil) == -1)
        }
    }

    @Test func aPathEndingInASlashNamesAFolderNotAFile() throws {
        let dir = try Self.makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let result = Self.openFile(dir.path + "/")
        #expect(result.status == HKDFGuardStatus.fileIO.rawValue)
        #expect(result.zeroed)
    }

    @Test func theFolderAndVolumeChecksFailClosedOnADescriptorTheyCannotRead() {
        // A descriptor that is not open: nothing can be learned about it,
        // so it is not trusted.
        #expect(!keyFileFoldersAreTrusted(folderFd: -1))
        #expect(!keyFileFoldersAreTrusted(folderFd: -1, rootOnly: true))
        #expect(onUntrustedVolume(-1), "a volume that can't be examined is untrusted")
        #expect(!volumeMounterIsTrusted(502, rootOnly: false, user: 501), "mounted by another user")
        #expect(!volumeMounterIsTrusted(501, rootOnly: false, user: 0), "mounted by a user, read by root")
        #expect(volumeMounterIsTrusted(501, rootOnly: false, user: 501) && !volumeMounterIsTrusted(501, rootOnly: true, user: 501))
        #expect(volumeMounterIsTrusted(0, rootOnly: true, user: 501))
    }

    @Test func copyOutRefusesWhatItCannotCopyWhole() {
        var out = [UInt8](repeating: 0xA5, count: 4)
        #expect(!copyOut([UInt8]([1, 2, 3]), to: &out, count: 0))
        #expect(!copyOut([UInt8]([1, 2, 3]), to: &out, count: 4), "more than the source holds")
        #expect(out == [0xA5, 0xA5, 0xA5, 0xA5], "a refused copy writes nothing")
        #expect(copyOut([UInt8]([1, 2, 3]), to: &out, count: 3))
        #expect(out == [1, 2, 3, 0xA5])
    }
}
