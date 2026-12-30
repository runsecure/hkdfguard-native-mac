//
//  HkdfGuardKeyFile.swift
//  HkdfGuardNativeMacOS
//
//  hkdfguard_open_file, and the file and folder trust checks it shares
//  with the policy and machine KEK readers.
//

import Foundation
import Darwin.membership // mbr_uuid_to_id, mbr_check_membership: not re-exported by Foundation in every SDK

// MARK: - Read a wrapped payload from a file

/// Maps an `open(2)` failure to the status `hkdfguard_open_file` reports.
private func fileOpenStatus(errno code: Int32) -> HKDFGuardStatus {
    switch code {
    case ENOENT, ENOTDIR:
        return .fileNotFound
    case EACCES, EPERM:
        return .fileAccessDenied
    case ELOOP:
        // O_NOFOLLOW found a symbolic link as the final component (or the
        // path loops through links): a link is refused as untrusted, as the
        // Windows build refuses any reparse point -- not as an I/O failure.
        return .fileInsecure
    default:
        // Including EOPNOTSUPP (the path names a socket): HKDFGUARD_ERR_FILE_IO
        // covers "not a regular file" and "could not be read" alike.
        return .fileIO
    }
}

/// Whether the key file's folder, open as `folderFd`, and every folder above
/// it up to `/` are ones nobody untrusted can rename, replace or
/// delete entries in: a directory owned by root or this process's
/// effective user, and not writable by group or others. The sticky bit
/// (`/tmp`-style) excuses that for the folders *above* the key's own: there
/// the kernel lets only an entry's owner, or the folder's, rename or remove
/// it, so nobody else can swap out the subtree the key is in. It does not
/// excuse the key's own folder, because sticky stops nobody *adding* an
/// entry, and macOS lets any user hard-link a file they don't own: whenever
/// the key's name is free, someone else could link an older payload -- still
/// owned by this user or root, so passing every check on the file -- to that
/// name. (Its link count can't tell: they can drop their other name for it
/// afterwards.) Write bits are ignored on the sealed system volume.
///
/// The folder is the one the path names the file in, opened by
/// `readWrappedFile` before the file, which is then opened *within* it
/// (`openat`): so the file read is that folder's entry, whatever other
/// names (hard links) it has elsewhere, and the folder checked is where it
/// was found. (Working back from
/// the open file instead, with F_GETPATH, fails for a hard-linked file:
/// macOS reports whichever of its names was looked up last.)
/// The folders that symlinks inside the path live in are checked as the
/// path is opened (`openKeyFileFolder`), not here.
///
/// A folder writable by the `admin` group (`/Applications`, say) fails.
/// Every administrator could replace the key there without root.
///
/// `rootOnly` (the policy file's and machine keys' folders): every folder
/// must be root's, not this user's, and no group or other write bit is
/// excused by the sticky bit either.
///
/// `folderFd` is the folder an entry is about to be looked up in: the key
/// file's, or a symlink's the path goes through. The sticky bit excuses
/// neither: it stops nobody adding an entry, and macOS lets any user
/// hard-link a file or symlink they don't own into such a folder.
func keyFileFoldersAreTrusted(folderFd: Int32, rootOnly: Bool = false) -> Bool {
    // Walked by descriptor, from the key file's own folder up through
    // openat(fd, "..") until a folder is its own parent (/): no path string
    // is decoded, split or looked up again, so neither an odd folder name
    // (one starting with a combining mark fuses with the "/" before it in a
    // Swift String, and its parent would be skipped) nor a folder renamed
    // mid-walk can make a folder be skipped or judged in its stead.
    var current = dup(folderFd)
    guard current >= 0 else {
        return false
    }
    defer { close(current) }

    let uid = geteuid()
    var isEntryFolder = true
    for _ in 0..<Int(MAXPATHLEN) { // a path has at most this many folders
        var info = stat()
        guard fstat(current, &info) == 0,
              info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == 0 || (!rootOnly && info.st_uid == uid),
              !onUntrustedVolume(current, rootOnly: rootOnly),
              !aclGrantsOthersAChange(fd: current, isFolder: true, rootOnly: rootOnly) else {
            return false
        }
        let writable = info.st_mode & (S_IWGRP | S_IWOTH) != 0
        let sticky = info.st_mode & S_ISVTX != 0
        if writable && (rootOnly || !sticky || isEntryFolder) && !onSealedSystemVolume(current) {
            return false
        }
        isEntryFolder = false

        let parent = openat(current, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard parent >= 0 else {
            return false
        }
        var parentInfo = stat()
        guard fstat(parent, &parentInfo) == 0 else {
            close(parent)
            return false
        }
        if parentInfo.st_dev == info.st_dev && parentInfo.st_ino == info.st_ino {
            close(parent) // "/" is its own parent: the whole chain passed
            return true
        }
        close(current)
        current = parent
    }
    return false
}

/// What opening the folder part of a key-file path came to.
enum KeyFileFolderOpen: Equatable {
    case opened(Int32)
    /// The open failed with this errno.
    case failed(Int32)
    /// A symlink in the path is one someone other than this user or root
    /// could retarget: FILE_INSECURE.
    case untrustedLink
}

/// Opens the folder `path` names, one component at a time, following no
/// symlink until the folder holding it, and the link itself, have been
/// found trustworthy (security review L2).
///
/// The folders the key file sits in are walked after the open
/// (`keyFileFoldersAreTrusted`, going up through ".."). That walk never
/// sees a folder that only holds a symlink the path goes through --
/// `/opt/app/current -> releases/41`, say: the folder walked up from is the
/// link's target. Whoever can retarget such a link can send the service to
/// another genuine payload for the same KEK, an older one included. So each
/// link met is checked where it is: the folder holding it must pass the
/// same walk (a sticky folder is refused as the key's own would be: anyone
/// can hard-link a root-owned link into it), and the link must be this
/// user's or root's, with no ACL letting anyone else delete or change it. `/etc`, `/tmp` and `/var` work:
/// they are root's links in `/`.
///
/// A relative path starts at the current folder; absolute link targets
/// restart at `/`. At most `MAXSYMLINKS` links are followed (ELOOP past
/// that), as the kernel would.
///
/// With `workingDirectory`, a relative path is resolved only if the current
/// folder, once open, is that one: ESTALE otherwise.
func openKeyFileFolder(_ path: [UInt8], workingDirectory: KeyFileID? = nil) -> KeyFileFolderOpen {
    func openRetrying(_ open: () -> Int32) -> Int32 {
        var fd: Int32
        repeat { fd = open() } while fd < 0 && errno == EINTR
        return fd
    }
    func start(_ absolute: Bool) -> Int32 {
        openRetrying { Darwin.open(absolute ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC) }
    }
    func components(_ bytes: ArraySlice<UInt8>) -> [[UInt8]] {
        bytes.split(separator: 0x2F, omittingEmptySubsequences: true).map(Array.init).filter { $0 != [0x2E] } // "." changes nothing
    }

    var current = start(path.first == 0x2F)
    guard current >= 0 else { return .failed(errno) }
    if path.first != 0x2F, let workingDirectory {
        var info = stat()
        guard fstat(current, &info) == 0,
              KeyFileID(device: info.st_dev, inode: info.st_ino) == workingDirectory else {
            close(current)
            return .failed(ESTALE)
        }
    }
    var pending = Array(components(path[...]).reversed()) // a stack: next component last
    var linksFollowed = 0
    let uid = geteuid()

    while let name = pending.popLast() {
        let cName = name.map { CChar(bitPattern: $0) } + [0]
        let next = openRetrying { openat(current, cName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
        if next >= 0 {
            close(current)
            current = next
            continue
        }
        let openErrno = errno
        // Not a folder: a symlink to follow, or the open's own error.
        let link = openRetrying { openat(current, cName, O_RDONLY | O_SYMLINK | O_NONBLOCK | O_CLOEXEC) }
        var info = stat()
        guard link >= 0, fstat(link, &info) == 0, info.st_mode & S_IFMT == S_IFLNK else {
            if link >= 0 { close(link) }
            close(current)
            return .failed(openErrno)
        }
        let linkTrusted = (info.st_uid == 0 || info.st_uid == uid)
            && !onUntrustedVolume(link)
            && !aclGrantsOthersAChange(fd: link, isFolder: false)
        close(link)
        linksFollowed += 1
        guard linksFollowed <= Int(MAXSYMLINKS) else {
            close(current)
            return .failed(ELOOP)
        }
        guard linkTrusted, keyFileFoldersAreTrusted(folderFd: current) else {
            close(current)
            return .untrustedLink
        }
        // The link and its folder are this user's or root's alone, so what
        // is read here is what was just checked.
        var target = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let length = readlinkat(current, cName, &target, target.count)
        guard length > 0, length < target.count else {
            let readErrno = length < 0 ? errno : ENAMETOOLONG
            close(current)
            return .failed(readErrno)
        }
        let targetBytes = target[..<length].map { UInt8(bitPattern: $0) }
        pending += components(targetBytes[...]).reversed()
        if targetBytes.first == 0x2F {
            close(current)
            current = start(true)
            guard current >= 0 else { return .failed(errno) }
        }
    }
    return .opened(current)
}

/// Whether the folder open as `folderFd` is one of `roots`, or beneath one
/// at any depth. Compared by identity (device and inode), walking up from
/// the descriptor through ".." to "/", so no path is decoded or looked up
/// again, and `/srv/keys` never allows `/srv/keys-old`. Each root is opened
/// as a key file's folder is (`openKeyFileFolder`: a link in it followed
/// only if this user or root controls it), so a root that is missing, or
/// reached through a link someone else could retarget, matches nothing.
func folderIsWithinKeyFileRoots(folderFd: Int32, roots: [String]) -> Bool {
    var identities: [(dev: dev_t, ino: ino_t)] = []
    for root in roots {
        guard case .opened(let fd) = openKeyFileFolder(Array(root.utf8)) else {
            continue
        }
        var info = stat()
        if fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFDIR {
            identities.append((info.st_dev, info.st_ino))
        }
        close(fd)
    }
    guard !identities.isEmpty else {
        return false
    }
    var current = dup(folderFd)
    guard current >= 0 else {
        return false
    }
    defer { close(current) }
    for _ in 0..<Int(MAXPATHLEN) { // a path has at most this many folders
        var info = stat()
        guard fstat(current, &info) == 0 else {
            return false
        }
        if identities.contains(where: { $0.dev == info.st_dev && $0.ino == info.st_ino }) {
            return true
        }
        let parent = openat(current, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard parent >= 0 else {
            return false
        }
        var parentInfo = stat()
        guard fstat(parent, &parentInfo) == 0 else {
            close(parent)
            return false
        }
        if parentInfo.st_dev == info.st_dev && parentInfo.st_ino == info.st_ino {
            close(parent) // reached "/" without meeting a root
            return false
        }
        close(current)
        current = parent
    }
    return false
}

/// Whether `fd` is on a volume where owners prove nothing:
///
/// - one mounted with ownership ignored (the default for disk images and
///   removable media a user mounts), where the kernel reports every file and
///   folder as owned by whoever asks; or
/// - one mounted by someone other than root or this user (with `rootOnly`,
///   other than root), ownership honored or not: whoever mounted it can have
///   built it elsewhere, with files owned by anyone they chose.
func onUntrustedVolume(_ fd: Int32, rootOnly: Bool = false) -> Bool {
    var fs = statfs()
    guard fstatfs(fd, &fs) == 0 else {
        return true // can't tell: treat as untrusted
    }
    return fs.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) != 0
        || !volumeMounterIsTrusted(fs.f_owner, rootOnly: rootOnly)
}

/// Internal: tested directly, since mounting as another user takes root.
func volumeMounterIsTrusted(_ mounter: uid_t, rootOnly: Bool, user: uid_t = geteuid()) -> Bool {
    mounter == 0 || (!rootOnly && mounter == user)
}

/// Whether `fd` is on the sealed, read-only system volume, the one place
/// write bits on a folder can be ignored: nothing on it can change. Any
/// other read-only volume -- a disk image someone built and mounted, say --
/// gets no exemption, since whoever built it chose its contents.
private func onSealedSystemVolume(_ fd: Int32) -> Bool {
    var fs = statfs()
    guard fstatfs(fd, &fs) == 0 else {
        return false
    }
    let required = UInt32(MNT_RDONLY) | UInt32(MNT_ROOTFS)
    return fs.f_flags & required == required
}

/// Whether `fd` has an access control list that grants anything at all:
/// any allow entry, whoever it names and whatever right it gives, or an
/// ACL that can't be read (fail closed). Deny entries only take rights
/// away, so they don't count.
///
/// For a file whose *contents* are the secret -- a machine KEK file --
/// `aclGrantsOthersAChange` is not enough: an entry granting only read to
/// `everyone` leaves the 0640 mode untouched while letting every account
/// read the Secure Enclave blobs, and a LaunchDaemon holding a copy can use
/// the key. The library never writes such an ACL, so none is accepted.
func aclGrantsAnything(fd: Int32) -> Bool {
    guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
        return errno != ENOENT // no ACL at all; any other failure fails closed
    }
    defer { acl_free(UnsafeMutableRawPointer(acl)) }
    var entry: acl_entry_t?
    var which = ACL_FIRST_ENTRY.rawValue
    while acl_get_entry(acl, Int32(which), &entry) == 0, let current = entry {
        which = ACL_NEXT_ENTRY.rawValue
        var tag = ACL_UNDEFINED_TAG
        guard acl_get_tag_type(current, &tag) == 0, tag == ACL_EXTENDED_DENY else {
            return true
        }
    }
    return false
}

/// Whether the access control list on `fd` grants anyone other than root or
/// this user a right that could change what the key path reads. Mode bits
/// alone miss this: on macOS an ACL can grant write to anyone regardless of
/// a 0600 or 0755 mode.
///
/// For a file: writing or appending its data, deleting it, or changing its
/// permissions, owner, ACL or attributes. For a folder: adding, removing or
/// renaming entries (add_file, add_subdirectory, delete_child), and changing
/// its permissions, owner or ACL. Deny entries only take rights away, so
/// only allow entries count -- the standard "everyone deny delete" on home
/// folders passes. Entries for root or this user are harmless. An ACL that
/// can't be read, or an entry whose principal can't be resolved, counts as
/// granting (fail closed).
///
/// `rootOnly`: an entry for this user counts as granting too -- for files
/// only root may control (the policy, machine keys), whoever reads them.
func aclGrantsOthersAChange(fd: Int32, isFolder: Bool, rootOnly: Bool = false) -> Bool {
    guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
        return errno != ENOENT // no ACL at all; any other failure fails closed
    }
    defer { acl_free(UnsafeMutableRawPointer(acl)) }

    let risky: [acl_perm_t] = isFolder
        ? [ACL_ADD_FILE, ACL_ADD_SUBDIRECTORY, ACL_DELETE_CHILD, ACL_DELETE,
           ACL_WRITE_SECURITY, ACL_CHANGE_OWNER]
        : [ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_WRITE_ATTRIBUTES,
           ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER]
    let uid = geteuid()

    var entry: acl_entry_t?
    var which = ACL_FIRST_ENTRY.rawValue
    while acl_get_entry(acl, Int32(which), &entry) == 0, let current = entry {
        which = ACL_NEXT_ENTRY.rawValue
        var tag = ACL_UNDEFINED_TAG
        guard acl_get_tag_type(current, &tag) == 0 else {
            return true
        }
        guard tag == ACL_EXTENDED_ALLOW else {
            continue // deny entries can only take rights away
        }
        var permset: acl_permset_t?
        guard acl_get_permset(current, &permset) == 0, let perms = permset else {
            return true
        }
        guard risky.contains(where: { acl_get_perm_np(perms, $0) == 1 }) else {
            continue // grants only reading or listing
        }
        // Who is granted it: harmless if root or this user, else refuse.
        guard let qualifier = acl_get_qualifier(current) else {
            return true
        }
        defer { acl_free(qualifier) }
        var id: id_t = 0
        var type: Int32 = 0
        let resolved = qualifier.withMemoryRebound(to: UInt8.self, capacity: 16) {
            mbr_uuid_to_id($0, &id, &type) == 0
        }
        guard resolved, type == ID_TYPE_UID, id == 0 || (!rootOnly && id == uid) else {
            return true
        }
    }
    return false
}

/// What a key file is read as: a DEK's payload or a secret's.
enum WrappedFileKind {
    case dek
    case secret

    /// The one length its files have.
    var length: Int { self == .dek ? hkdfguardWrappedLength : secretWrappedLength }
    var op: AuditOp { self == .dek ? .openFile : .openSecretFile }
}

/// Reads at most `buffer.count` bytes of the regular file at `path` into
/// `buffer`, returning how many were read. A file whose size already
/// exceeds a wrapped payload is rejected from `fstat` alone, before any
/// read. The caller zeroes `buffer`, which may end up holding a plaintext
/// DEK. `fileID` receives the device and inode of the file read, for a
/// session's change detection (spec §5.4). `workingDirectory`: see
/// `openKeyFileFolder`.
private func readWrappedFile(
    path: UnsafePointer<CChar>,
    length: Int, // the path's length, already bounded by openFileCore
    kind: WrappedFileKind,
    into buffer: inout [UInt8],
    fileID: inout KeyFileID,
    workingDirectory: KeyFileID? = nil
) -> (status: HKDFGuardStatus, count: Int) {
    // The path is split, as bytes, into the folder it names and its last
    // component. The folder is opened first and the file then opened within
    // it (openat), so the file read is exactly that folder's entry and the
    // folder is the one checked below -- never inferred back from the file,
    // which a hard link makes ambiguous (see keyFileFoldersAreTrusted).
    var lastSlash = -1
    for i in 0..<length where path[i] == 0x2F { // '/'
        lastSlash = i
    }
    guard lastSlash + 1 < length else {
        return (.fileIO, 0) // ends in '/': names a folder, not a file
    }
    let folderPath: [CChar] = lastSlash < 0
        ? [0x2E, 0] // "." -- a bare file name is in the current folder
        : lastSlash == 0 ? [0x2F, 0] : Array(UnsafeBufferPointer(start: path, count: lastSlash)) + [0]

    // Symlinks in the folder part are followed only where nobody but this
    // user or root can retarget them (openKeyFileFolder), so /etc and
    // /tmp -- root's symlinks into /private -- work.
    let folderFd: Int32
    switch openKeyFileFolder(folderPath.dropLast().map { UInt8(bitPattern: $0) }, workingDirectory: workingDirectory) {
    case .opened(let fd): folderFd = fd
    case .failed(let error): return (fileOpenStatus(errno: error), 0)
    case .untrustedLink: return (.fileInsecure, 0)
    }
    defer { close(folderFd) }

    // Only in a folder key files may be in (KeyFileRoots, or the defaults),
    // at any depth, as on Linux: judged on the folder just opened, every
    // link followed, and before the file is opened -- a file outside every
    // root is never opened, not even to see what it is. Linux's order of
    // refusals is kept: a folder someone else could change is untrusted,
    // and a missing file missing, wherever they are.
    guard let roots = currentKeyFileRoots() else {
        return (.policyInvalid, 0)
    }
    guard folderIsWithinKeyFileRoots(folderFd: folderFd, roots: roots) else {
        guard keyFileFoldersAreTrusted(folderFd: folderFd) else {
            return (.fileInsecure, 0)
        }
        var named = stat()
        guard fstatat(folderFd, path + lastSlash + 1, &named, AT_SYMLINK_NOFOLLOW) == 0 else {
            return (fileOpenStatus(errno: errno), 0)
        }
        return (.fileOutsideRoots, 0)
    }

    // O_NOFOLLOW: a symlink as the final component is refused, not followed.
    // O_NONBLOCK: a FIFO with no writer would otherwise block here; it has
    // no effect on the regular files actually accepted. O_CLOEXEC: never
    // inherited by a child.
    var fd: Int32
    repeat {
        fd = openat(folderFd, path + lastSlash + 1, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    } while fd < 0 && errno == EINTR
    guard fd >= 0 else {
        return (fileOpenStatus(errno: errno), 0)
    }
    defer { close(fd) }

    // Everything below is judged on the open descriptor, so it describes the
    // file that will be read, not whatever the path names by now.
    var info = stat()
    guard fstat(fd, &info) == 0 else {
        return (.fileIO, 0)
    }
    guard info.st_mode & S_IFMT == S_IFREG else {
        return (.fileIO, 0)
    }
    fileID = KeyFileID(device: info.st_dev, inode: info.st_ino)
    // Same rules the CLI's `wrap` writes to (0600) and the install scripts
    // apply to the library itself: nobody but the owner can have put these
    // bytes here, and the owner is either this user or root (an admin- or
    // MDM-deployed file; root can alter anything anyway).
    //
    // A file with more than one hard link is accepted.
    // Another name for the file only matters if someone could use
    // it to put an older payload where the service looks -- and that takes
    // creating an entry in the key's own folder: the folder the file was
    // just opened within, which `keyFileFoldersAreTrusted` below limits to
    // the owner and root (it refuses that folder if group or others can
    // write it, sticky or not).
    guard info.st_uid == geteuid() || info.st_uid == 0,
          info.st_mode & (S_IWGRP | S_IWOTH) == 0,
          // Where owners prove nothing, st_uid above doesn't either.
          !onUntrustedVolume(fd),
          // Nor may an ACL let anyone else rewrite, replace or re-permission it.
          !aclGrantsOthersAChange(fd: fd, isFolder: false) else {
        return (.fileInsecure, 0)
    }
    // And the folders that decide what the path names, as on Linux --
    // otherwise someone else could rename a file of their choosing over the
    // key, and the checks above would pass on whatever they put there.
    guard keyFileFoldersAreTrusted(folderFd: folderFd) else {
        return (.fileInsecure, 0)
    }
    // Exactly a DEK's size: a plaintext key, refused from its size alone,
    // never read into this process -- as on Linux (key_file.rs). A 32-byte
    // file rewritten mid-call is still caught on its contents below. A
    // secret has no form to recognise.
    guard kind != .dek || info.st_size != off_t(hkdfguardDekLength) else {
        return (.fileUnprotectedKey, 0)
    }
    guard info.st_size <= off_t(kind.length) else {
        return (.fileTooLong, 0)
    }

    // Read until EOF or the buffer is full, whatever fstat said: the file
    // may change between the two, and the bytes actually read decide.
    var count = 0
    let status: HKDFGuardStatus = buffer.withUnsafeMutableBytes { raw in
        guard let base = raw.baseAddress else {
            return .unexpectedOutputLength
        }
        while count < raw.count {
            let n = read(fd, base + count, raw.count - count)
            let readErrno = errno // captured before anything else can run
            if n > 0 {
                count += n
            } else if n == 0 {
                return .success
            } else if readErrno != EINTR {
                return .fileIO
            }
        }
        return .success
    }
    return (status, status == .success ? count : 0)
}

/// Longest text form of a DEK recognised, surrounding whitespace included.
/// Every length up to it is below a payload's,
/// so no payload can be mistaken for a plaintext key.
private let hkdfguardMaxPlaintextTextLength = 96

// Branch-free byte classification for `looksLikePlaintextDek`. Every helper
// returns 0 or 1 and is straight-line arithmetic on UInt32 (`&-`, `&+`:
// wrapping, never trapping), with no data-dependent branch or table lookup.

/// 1 if a == b, else 0 (inputs below 2^31).
@inline(__always) private func ctEq(_ a: UInt32, _ b: UInt32) -> UInt32 {
    ((a ^ b) &- 1) >> 31
}

/// 1 if lo <= c <= hi, else 0 (inputs below 2^31): both differences wrap
/// negative exactly when c is inside.
@inline(__always) private func ctInRange(_ c: UInt32, _ lo: UInt32, _ hi: UInt32) -> UInt32 {
    (((lo &- 1) &- c) & (c &- (hi &+ 1))) >> 31 & 1
}

/// a if cond is 1, b if it is 0.
@inline(__always) private func ctSelect(_ cond: UInt32, _ a: UInt32, _ b: UInt32) -> UInt32 {
    b ^ ((a ^ b) & (0 &- cond))
}

/// What trim_ascii removes: space, tab, LF, form feed, CR.
@inline(__always) private func ctIsWhitespace(_ c: UInt32) -> UInt32 {
    ctEq(c, 0x20) | ctEq(c, 0x09) | ctEq(c, 0x0A) | ctEq(c, 0x0C) | ctEq(c, 0x0D)
}

@inline(__always) private func ctIsHex(_ c: UInt32) -> UInt32 {
    ctInRange(c, 0x30, 0x39) | ctInRange(c, 0x61, 0x66) | ctInRange(c, 0x41, 0x46) // 0-9 a-f A-F
}

/// (member, 6-bit value) of `c` in the base64 alphabet whose 62nd and 63rd
/// characters are `c62` and `c63`.
@inline(__always) private func ctBase64(_ c: UInt32, _ c62: UInt32, _ c63: UInt32) -> (member: UInt32, value: UInt32) {
    let upper = ctInRange(c, 0x41, 0x5A) // A-Z
    let lower = ctInRange(c, 0x61, 0x7A) // a-z
    let digit = ctInRange(c, 0x30, 0x39) // 0-9
    let s62 = ctEq(c, c62)
    let s63 = ctEq(c, c63)
    // One typed term per class: as a single expression of untyped literals,
    // this is more than older Swift 6.2 type checkers (Xcode 26.3) finish.
    let upperValue: UInt32 = (c &- 0x41) & (0 &- upper)
    let lowerValue: UInt32 = (c &- (0x61 - 26)) & (0 &- lower)
    let digitValue: UInt32 = (c &+ (52 - 0x30)) & (0 &- digit)
    let s62Value: UInt32 = 62 & (0 &- s62)
    let s63Value: UInt32 = 63 & (0 &- s63)
    let value = upperValue | lowerValue | digitValue | s62Value | s63Value
    return (upper | lower | digit | s62 | s63, value)
}

/// True when `bytes` look like a bare 32-byte DEK rather than a wrapped
/// payload: exactly 32 raw bytes, or -- with any surrounding whitespace an
/// editor or `echo` adds -- the 64-digit hex (either case) or base64
/// (standard or URL-safe, with or without its one `=` of padding) of 32
/// bytes. The same set the Linux and Windows builds recognise: base64 is
/// 43 characters, or 44 ending in `=`, all in one alphabet, whose last
/// character's 2 unused bits are zero.
///
/// Constant-time in the contents: the only
/// branches are on the length, which the file's size already gives away.
/// Every byte is visited twice (once to find the text between the
/// surrounding whitespace, once to test it against all three alphabets at
/// once) and every decision is mask arithmetic, so how long this takes says
/// nothing about where in a would-be key the first non-matching byte sits.
/// Nothing is decoded, so the key is never reassembled.
func looksLikePlaintextDek(_ bytes: ArraySlice<UInt8>) -> Bool { // internal: tested directly
    if bytes.count == hkdfguardDekLength {
        return true
    }
    if bytes.count > hkdfguardMaxPlaintextTextLength {
        return false
    }
    let base = bytes.startIndex

    // Pass 1: the first and last non-whitespace positions.
    var seen: UInt32 = 0, start: UInt32 = 0, end: UInt32 = 0
    for offset in 0..<bytes.count {
        let i = UInt32(offset)
        let text = ctIsWhitespace(UInt32(bytes[base + offset])) ^ 1
        start = ctSelect(text & (seen ^ 1), i, start)
        end = ctSelect(text, i, end)
        seen |= text
    }
    let textLength = ((end &- start) &+ 1) & (0 &- seen)

    // Pass 2: every byte between them against every alphabet, plus the
    // values of the last two (the last may be the `=` of padding).
    var hexOK: UInt32 = 1, stdOK: UInt32 = 1, urlOK: UInt32 = 1, padded: UInt32 = 0
    var stdLast: UInt32 = 0, stdPrev: UInt32 = 0, urlLast: UInt32 = 0, urlPrev: UInt32 = 0
    for offset in 0..<bytes.count {
        let i = UInt32(offset)
        let c = UInt32(bytes[base + offset])
        let outside = (ctInRange(i, start, end) & seen) ^ 1
        let isEnd = ctEq(i, end)
        let isPrev = ctEq(i &+ 1, end)
        let pad = isEnd & ctEq(c, 0x3D) // '='
        let std = ctBase64(c, 0x2B, 0x2F) // + /
        let url = ctBase64(c, 0x2D, 0x5F) // - _
        hexOK &= ctIsHex(c) | outside
        stdOK &= std.member | pad | outside
        urlOK &= url.member | pad | outside
        padded |= pad
        stdLast = ctSelect(isEnd, std.value, stdLast)
        stdPrev = ctSelect(isPrev, std.value, stdPrev)
        urlLast = ctSelect(isEnd, url.value, urlLast)
        urlPrev = ctSelect(isPrev, url.value, urlPrev)
    }

    // 43 data characters carry 258 bits: the last one's low 2 must be 0.
    let shape = (ctEq(textLength, 43) & (padded ^ 1)) | (ctEq(textLength, 44) & padded)
    let stdCanonical = ctEq(ctSelect(padded, stdPrev, stdLast) & 3, 0)
    let urlCanonical = ctEq(ctSelect(padded, urlPrev, urlLast) & 3, 0)
    let hex = hexOK & ctEq(textLength, UInt32(hkdfguardDekLength * 2))
    let base64 = shape & ((stdOK & stdCanonical) | (urlOK & urlCanonical))
    return seen & (hex | base64) == 1
}

/// Reads the wrapped payload stored at `path` — the 133-byte file the CLI's
/// `wrap` writes — validates it, and copies it to `out`, ready for
/// `hkdfguard_unwrap_dek`. Never touches the keychain or the Secure
/// Enclave, and never unwraps anything.
///
/// `*outLen` is the capacity on entry. It is written only with 133: on
/// success, and on `outputBufferTooSmall` (the required size, reported
/// before the file is opened). Every other failure leaves it as the caller
/// set it, as on Linux and as wrap and unwrap do. File contents are
/// copied to `out` only on success, so a rejected file — in particular one
/// holding a plaintext DEK — never reaches the caller's buffer; on any
/// failure every byte of the declared capacity is zeroed instead, as on
/// Linux (see `zeroingOutOnFailure`).
@_cdecl("hkdfguard_open_file")
public func hkdfguard_open_file(
    pathPtr: UnsafePointer<CChar>?,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    openFile(.dek, pathPtr: pathPtr, outPtr: outPtr, outLen: outLen)
}

/// `hkdfguard_open_file` for a file holding a secret's payload, as
/// `hkdfguard protect --key-file-path` writes: the same checks, with a
/// secret payload's one size (359) and no plaintext-key detection. A secret
/// saved unwrapped, or a wrapped DEK, is `fileTooShort`.
@_cdecl("hkdfguard_open_secret_file")
public func hkdfguard_open_secret_file(
    pathPtr: UnsafePointer<CChar>?,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    openFile(.secret, pathPtr: pathPtr, outPtr: outPtr, outLen: outLen)
}

private func openFile(
    _ kind: WrappedFileKind,
    pathPtr: UnsafePointer<CChar>?,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    // Copied once: the path that is checked, opened and recorded is this
    // copy, whatever another thread does to the caller's buffer meanwhile.
    // The terminator is looked for in at most PATH_MAX bytes, as on Linux
    // (cstr_to_path), and nothing past it is ever read; openFileCore refuses
    // a path that has none there.
    let path = pathPtr.map { pointer -> [CChar] in
        Array(UnsafeBufferPointer(start: pointer, count: strnlen(pointer, Int(PATH_MAX)))) + [0]
    }
    let status = zeroingOutOnFailure(outPtr, outLen) {
        openFileCore(kind, path: path, outPtr: outPtr, outLen: outLen)
    }
    if status == HKDFGuardStatus.fileUnprotectedKey.rawValue || status == HKDFGuardStatus.fileOutsideRoots.rawValue, let path {
        let path = path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        if status == HKDFGuardStatus.fileUnprotectedKey.rawValue {
            auditPlaintextKeyFile(path: path)
        } else {
            auditKeyFileOutsideRoots(kind.op, path: path)
        }
    }
    return status
}

private func openFileCore(
    _ kind: WrappedFileKind,
    path: [CChar]?,
    outPtr: UnsafeMutablePointer<UInt8>?,
    outLen: UnsafeMutablePointer<Int32>?
) -> Int32 {
    // Argument checks, before the file is
    // opened. As on Linux (and as wrap and unwrap do), `*out_len` is written
    // only on success (the payload's length) and on buffer-too-small (the size to retry
    // with); every other failure leaves it as the caller set it.
    guard let outLen else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    let capacity = outLen.pointee
    guard capacity >= 0 else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    // NULL, empty, or with no terminator within PATH_MAX (an unterminated
    // buffer, or a path no open could take): an argument error.
    guard let path, let pathLength = path.firstIndex(of: 0), pathLength > 0, pathLength < Int(PATH_MAX) else {
        return HKDFGuardStatus.invalidInputLength.rawValue
    }
    // Too small for a payload -- including the 0 of a size probe, which may
    // pass a NULL `out`: answered without opening the file.
    guard Int(capacity) >= kind.length else {
        outLen.pointee = Int32(kind.length)
        return HKDFGuardStatus.outputBufferTooSmall.rawValue
    }
    guard let outPtr else {
        return HKDFGuardStatus.invalidInputLength.rawValue // a declared capacity with nowhere to write
    }

    // One byte more than a payload, so a file that grew past the fstat
    // check is still seen as too long without reading the rest of it. Zeroed
    // on every exit: a rejected file may have been a plaintext key.
    var buffer = [UInt8](repeating: 0, count: kind.length + 1)
    defer { secureZero(&buffer) }

    var fileID = KeyFileID(device: 0, inode: 0)
    let (readStatus, count) = readWrappedFile(path: path, length: pathLength, kind: kind, into: &buffer, fileID: &fileID)
    guard readStatus == .success else {
        return readStatus.rawValue
    }
    let checked = checkWrappedFileContents(buffer, count: count, kind: kind)
    guard checked == .success else {
        return checked.rawValue
    }

    guard copyOut(buffer, to: outPtr, count: kind.length) else {
        return HKDFGuardStatus.unexpectedOutputLength.rawValue
    }
    outLen.pointee = Int32(kind.length)
    return HKDFGuardStatus.success.rawValue
}

/// Which file a key file path named when it was read: its device and inode.
/// A session compares them at every refresh, so another file put at the
/// path ends it even when its bytes are identical (spec §5.4).
struct KeyFileID: Hashable, Sendable {
    var device: dev_t
    var inode: ino_t
}

/// Reads the key file at `path` (`length` bytes, NUL-terminated, already
/// bounded by PATH_MAX) with every check `hkdfguard_open_file` makes, for a
/// session's open and each of its refreshes (spec §5.2 step 3, §5.4). The
/// payload is returned on success only; a refused file's bytes are wiped.
/// A relative path is read only from `workingDirectory`, the folder its
/// session belongs to: FILE_IO if the current folder is now another.
func readKeyFileForSession(path: UnsafePointer<CChar>, length: Int, workingDirectory: KeyFileID? = nil) -> (status: HKDFGuardStatus, payload: Data?, fileID: KeyFileID) {
    var buffer = [UInt8](repeating: 0, count: hkdfguardWrappedLength + 1)
    defer { secureZero(&buffer) }
    var fileID = KeyFileID(device: 0, inode: 0)
    let (readStatus, count) = readWrappedFile(path: path, length: length, kind: .dek, into: &buffer, fileID: &fileID, workingDirectory: workingDirectory)
    guard readStatus == .success else {
        return (readStatus, nil, fileID)
    }
    let checked = checkWrappedFileContents(buffer, count: count, kind: .dek)
    guard checked == .success else {
        return (checked, nil, fileID)
    }
    return (.success, Data(buffer[0..<hkdfguardWrappedLength]), fileID)
}

/// `hkdfguard_open_file`'s checks on the `count` bytes read into `buffer`:
/// the payload's exact length (and, short of it, whether the bytes look like
/// a plaintext DEK), then its structure.
private func checkWrappedFileContents(_ buffer: [UInt8], count: Int, kind: WrappedFileKind) -> HKDFGuardStatus {
    guard count <= kind.length else {
        return .fileTooLong
    }
    guard count == kind.length, buffer.count >= kind.length else {
        // A plaintext DEK is always shorter than a payload; naming it
        // matters more than "too short", because the key is now exposed.
        return kind == .dek && looksLikePlaintextDek(buffer[0..<count]) ? .fileUnprotectedKey : .fileTooShort
    }

    // Structural checks only -- authenticity is the AEAD's job at unwrap.
    // A SHA-256 fingerprint of all zeros does not occur in practice (checked
    // first), and the suite byte must be one this build implements. Either
    // failure is `fileMalformed`, report every format
    // problem in a key file; unwrap, given the same bytes, still names an
    // unknown suite specifically (-12). The salt, nonce and ciphertext are
    // random-looking by design; nothing more can be checked without the KEK.
    let fingerprint = buffer[0..<hkdfguardFingerprintLength]
    guard fingerprint.contains(where: { $0 != 0 }) else {
        return .fileMalformed
    }
    guard KEKSuite(rawValue: buffer[hkdfguardSuiteIdOffset]) != nil else {
        return .fileMalformed
    }
    return .success
}
