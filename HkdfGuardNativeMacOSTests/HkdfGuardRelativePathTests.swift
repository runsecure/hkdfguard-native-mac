//
//  HkdfGuardRelativePathTests.swift
//  HkdfGuardNativeMacOSTests
//
//  A relative key file path (spec §5.1): its session is per working
//  directory, and its audit records name the directory it was resolved
//  against.
//

import Testing
import Foundation
import CryptoKit
@testable import HkdfGuardNativeMacOS

/// Sets the calling thread's own working directory (nil: back to the
/// process's), leaving every other thread's alone. In libSystem, but in no
/// public header.
@_silgen_name("pthread_chdir_np")
private func pthreadChdir(_ path: UnsafePointer<CChar>?) -> Int32

extension HkdfGuardSessionTests {
    /// Runs `body` with this thread in `directory`. `body` must not suspend:
    /// a test task can resume on another thread, which has its own.
    private func inDirectory<T>(_ directory: String, _ body: () throws -> T) throws -> T {
        try #require(pthreadChdir(directory) == 0, "pthread_chdir_np \(directory): \(errno)")
        defer { _ = pthreadChdir(nil) }
        return try body()
    }

    /// Two folders of this test's, each with a `k.key` of its own DEK for
    /// one service.
    @available(macOS 26.0, *)
    private func twoFolders() throws -> (service: String, a: String, b: String, deks: [[UInt8]]) {
        let service = Self.service("relative")
        SessionTestSeams.plantKEK(try Self.softwareKEK(), service: service)
        var folders: [String] = []
        var deks: [[UInt8]] = []
        for name in ["a", "b"] {
            let path = folder.appendingPathComponent(name).path
            try #require(mkdir(path, 0o700) == 0)
            let dek = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
            try write(try Self.wrap(dek, service: service), "\(name)/k.key")
            folders.append(path)
            deks.append(dek)
        }
        return (service, folders[0], folders[1], deks)
    }

    @Test func aRelativePathsSessionIsPerWorkingDirectory() throws {
        guard #available(macOS 26.0, *) else { return }
        let (service, a, b, _) = try twoFolders()
        let plaintext = Array("relative".utf8)

        let inA = try inDirectory(a) { Self.encrypt(service, "k.key", Self.aes, plaintext) }
        try #require(inA.status == 0)
        // The same spelling, from b: b's key file, never a's session.
        let inB = try inDirectory(b) { Self.encrypt(service, "k.key", Self.aes, plaintext) }
        try #require(inB.status == 0)
        #expect(Self.decrypt(service, b + "/k.key", Self.aes, inB.bytes).bytes == plaintext)
        #expect(Self.decrypt(service, a + "/k.key", Self.aes, inB.bytes).status == HKDFGuardStatus.ciphertextAuthFailed.rawValue,
                "the value from b was sealed with a's DEK")
        #expect(Self.decrypt(service, a + "/k.key", Self.aes, inA.bytes).bytes == plaintext)
        // Back in a, a's session again.
        let again = try inDirectory(a) { Self.decrypt(service, "k.key", Self.aes, inA.bytes) }
        #expect(again.bytes == plaintext)
        #expect(sessionCache().countForTests == 4, "a and b relative, and each absolute")
    }

    @Test func aRelativePathsKeyHoldsItsDirectoryAndAnAbsoluteOneNone() throws {
        let identity = try #require(SessionIdentity.current())
        let absolute = SessionCacheKey(identity: identity, service: "svc", source: .keyFile(Array("/k.key".utf8)))
        #expect(absolute.directory == nil)
        let wrapped = SessionCacheKey(identity: identity, service: "svc", source: .payload([1]))
        #expect(wrapped.directory == nil)

        var info = stat()
        try #require(stat(folder.path, &info) == 0)
        let relative = try inDirectory(folder.path) {
            SessionCacheKey(identity: identity, service: "svc", source: .keyFile(Array("k.key".utf8)))
        }
        #expect(relative.directory == KeyFileID(device: info.st_dev, inode: info.st_ino))
        let dotted = try inDirectory(folder.path) {
            SessionCacheKey(identity: identity, service: "svc", source: .keyFile(Array("./k.key".utf8)))
        }
        #expect(dotted.directory == relative.directory && dotted != relative, "another spelling: another session")

        let unreadable = WorkingDirectoryTestSeam.$unreadable.withValue(true) {
            SessionCacheKey(identity: identity, service: "svc", source: .keyFile(Array("k.key".utf8)))
        }
        #expect(unreadable.directory == KeyFileID(device: 0, inode: 0))
    }

    /// A `chdir` on another thread between the session key and the read: the
    /// file is read from the folder the key names, or not at all.
    @Test func aRelativePathIsReadOnlyFromItsSessionsDirectory() throws {
        guard #available(macOS 26.0, *) else { return }
        let (_, a, b, _) = try twoFolders()
        let name = Array("k.key".utf8)
        let path = name.map { CChar(bitPattern: $0) } + [0]
        let inA = try inDirectory(a) { workingDirectoryID() }
        let same = try inDirectory(a) { readSessionKeyFile(.encrypt, path: path, pathBytes: name, workingDirectory: inA) }
        #expect(same.status == 0 && same.payload != nil)
        let moved = try inDirectory(b) { readSessionKeyFile(.encrypt, path: path, pathBytes: name, workingDirectory: inA) }
        #expect(moved.status == HKDFGuardStatus.fileIO.rawValue && moved.payload == nil)
    }

    @Test func anAuditRecordForARelativePathNamesItsWorkingDirectory() throws {
        guard #available(macOS 26.0, *) else { return }
        let (service, a, _, _) = try twoFolders()
        try #require(try inDirectory(a) { Self.encrypt(service, "k.key", Self.aes, [1]) }.status == 0)
        let real = try #require(realpath(a, nil))
        defer { free(real) }
        let opened = Self.events(1008, service)
        #expect(opened.count == 1)
        #expect(opened.first?.contains(" key_file=\"k.key\" cwd=\"\(String(cString: real))\" msg=") == true, "\(opened)")

        try #require(Self.encrypt(service, a + "/k.key", Self.aes, [1]).status == 0)
        let absolute = Self.events(1008, service).filter { $0.contains("key_file=\"\(a)/k.key\"") }
        #expect(absolute.count == 1 && absolute.first?.contains(" cwd=") == false, "an absolute path needs none: \(absolute)")

        #expect(WorkingDirectoryTestSeam.$unreadable.withValue(true) { auditWorkingDirectory(for: Array("k.key".utf8)) }
                == " cwd=\"(unknown)\"")
        #expect(auditWorkingDirectory(for: Array("/k.key".utf8)).isEmpty)
    }
}
