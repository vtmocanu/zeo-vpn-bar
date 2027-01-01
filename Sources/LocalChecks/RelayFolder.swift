import Darwin

/// A private folder for one relay's Unix socket, and the socket's file in it.
/// Both are gone as soon as the app's own connection was accepted, and at the
/// latest when the relay ends. If the app ends in between, the folder stays until
/// the next app that needs one removes it.
struct RelayFolder {
    private static let prefix = "zeo-p."
    private static let file = "s"
    /// Longer than any check may last. In seconds.
    static let oldAge = 60

    private let folder: String
    var socketPath: String { folder + "/" + Self.file }

    /// The user's own temporary folder, as the system names it: no environment
    /// variable can lead it elsewhere. What earlier apps left there is removed
    /// once, before the first use.
    static let parent: String? = {
        let size = confstr(_CS_DARWIN_USER_TEMP_DIR, nil, 0)
        guard size > 1 else { return nil }
        var buffer = [CChar](repeating: 0, count: size)
        guard confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, size) == size else { return nil }
        var path = String(decoding: buffer.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
        while path.count > 1, path.hasSuffix("/") { path.removeLast() }
        removeOld(in: path)
        return path
    }()

    /// Mode 0700, under a name that nothing had.
    init?(in parent: String) {
        var template = Array((parent + "/" + Self.prefix + "XXXXXX").utf8CString)
        guard mkdtemp(&template) != nil else { return nil }
        folder = String(decoding: template.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }

    /// A socket that listens in the folder, or -1. A path that does not fit the
    /// system's limit is refused and not cut.
    func listen() -> Int32 {
        var address = sockaddr_un()
        let path = Array(socketPath.utf8CString)
        guard path.count <= MemoryLayout.size(ofValue: address.sun_path) else { return -1 }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { target in path.withUnsafeBytes { target.copyMemory(from: $0) } }
        let listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else { return -1 }
        let isBound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0 }
        }
        guard isBound, Darwin.listen(listener, 1) == 0 else {
            close(listener)
            return -1
        }
        return listener
    }

    func remove() {
        unlink(socketPath)
        rmdir(folder)
    }

    /// Removes the folders that an app left when it ended in the middle of a
    /// check: only a folder of this user with such a name, closed to others and
    /// old enough, and nothing in it but the socket. No link is followed.
    ///
    /// Another app that was stopped for longer than that, just between opening its
    /// socket and its own connection to it, loses the folder. Its check then ends as
    /// "not connected"; nothing goes another way.
    static func removeOld(in parent: String, now: Int = time(nil)) {
        let folder = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard folder >= 0 else { return }
        defer { close(folder) }
        for name in names(in: folder) ?? [] where name.hasPrefix(prefix) && name.utf8.count == prefix.utf8.count + 6 {
            removeOld(name, in: folder, now: now)
        }
    }

    /// Nil when they cannot all be read.
    private static func names(in folder: Int32) -> [String]? {
        // The listing closes the descriptor it reads, so it gets one of its own.
        let copy = openat(folder, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard copy >= 0 else { return nil }
        guard let listing = fdopendir(copy) else {
            close(copy)
            return nil
        }
        defer { closedir(listing) }
        var names: [String] = []
        errno = 0
        while let entry = readdir(listing) {
            let name = withUnsafeBytes(of: &entry.pointee.d_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            if name != ".", name != ".." { names.append(name) }
            errno = 0
        }
        return errno == 0 ? names : nil
    }

    private static func removeOld(_ name: String, in parent: Int32, now: Int) {
        let old = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard old >= 0 else { return }
        defer { close(old) }
        var status = stat()
        guard fstat(old, &status) == 0, status.st_uid == getuid(), status.st_mode & 0o7777 == 0o700,
              status.st_mtimespec.tv_sec <= now - oldAge
        else { return }
        // Looked at before anything is removed.
        guard let names = names(in: old), names.isEmpty || names == [file] else { return }
        if !names.isEmpty {
            guard fstatat(old, file, &status, AT_SYMLINK_NOFOLLOW) == 0, status.st_mode & S_IFMT == S_IFSOCK else { return }
            unlinkat(old, file, 0)
        }
        unlinkat(parent, name, AT_REMOVEDIR)
    }
}
