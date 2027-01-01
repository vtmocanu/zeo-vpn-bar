import Darwin
import OpenConnectRunnerTestSupport

public enum LiveStateError: Error, Equatable, Sendable {
    case directoryPath, directoryOpen, directoryType, directoryOwner, directoryMode
    case keyName, keyOpen, keyType, keyOwner, keyMode, keyLinks, keySize, keyRead, keyCreate, keyMaterial
}

/// The fixture state directory, held by descriptor.
///
/// The directory is opened once with `O_DIRECTORY|O_NOFOLLOW` and checked on
/// that descriptor. Every key file is then opened relative to it with
/// `O_NOFOLLOW` and checked on its own descriptor, so no check ever applies to
/// a path that could be re-resolved to another object.
public final class LiveStateDirectory: @unchecked Sendable {
    public let descriptor: Int32
    private let keyOwner: uid_t
    static let maximumKeyBytes = 16_384

    /// `owner` and `keyOwner` are the users the directory and the key files
    /// must belong to; only tests pass other values, to exercise each check.
    public init(path: String, owner: uid_t = getuid(), keyOwner: uid_t? = nil) throws(LiveStateError) {
        guard path.hasPrefix("/"), !path.utf8.contains(0), path.utf8.count < Int(PATH_MAX) else {
            throw .directoryPath
        }
        let opened = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard opened >= 0 else { throw errno == ENOTDIR ? .directoryType : .directoryOpen }
        var info = stat()
        guard fstat(opened, &info) == 0 else { close(opened); throw .directoryOpen }
        guard info.st_mode & S_IFMT == S_IFDIR else { close(opened); throw .directoryType }
        guard info.st_uid == owner else { close(opened); throw .directoryOwner }
        guard info.st_mode & 0o7777 == 0o700 else { close(opened); throw .directoryMode }
        descriptor = opened
        self.keyOwner = keyOwner ?? owner
    }

    deinit { close(descriptor) }

    /// Reads the named key, creating it first if it does not exist.
    public func loadOrCreateKey(named name: String) throws(LiveStateError) -> [UInt8] {
        try Self.checkName(name)
        if let existing = try readKey(named: name) { return existing }
        try createKey(named: name)
        guard let created = try readKey(named: name) else { throw .keyCreate }
        return created
    }

    /// Reads the named key, or nil when it does not exist.
    public func readKey(named name: String) throws(LiveStateError) -> [UInt8]? {
        try Self.checkName(name)
        // O_NONBLOCK keeps a FIFO planted under the name from blocking the open.
        let file = openat(descriptor, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard file >= 0 else {
            if errno == ENOENT { return nil }
            throw errno == ELOOP ? .keyType : .keyOpen
        }
        defer { close(file) }
        var info = stat()
        guard fstat(file, &info) == 0 else { throw .keyOpen }
        guard info.st_mode & S_IFMT == S_IFREG else { throw .keyType }
        guard info.st_uid == keyOwner else { throw .keyOwner }
        guard info.st_mode & 0o7777 == 0o600 else { throw .keyMode }
        guard info.st_nlink == 1 else { throw .keyLinks }
        guard info.st_size > 0, info.st_size <= Self.maximumKeyBytes else { throw .keySize }
        var bytes = [UInt8](repeating: 0, count: Int(info.st_size) + 1)
        var total = 0
        while total < bytes.count {
            let count = bytes.withUnsafeMutableBytes { read(file, $0.baseAddress! + total, $0.count - total) }
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw .keyRead }
            if count == 0 { break }
            total += count
        }
        // Exactly the size fstat reported: a file that changed while being
        // read is refused.
        guard total == Int(info.st_size) else { throw .keyRead }
        bytes.removeLast()
        return bytes
    }

    private func createKey(named name: String) throws(LiveStateError) {
        var der: UnsafeMutablePointer<UInt8>?
        var size = 0
        guard live_gateway_key_generate(&der, &size) == 0, let der else { throw .keyMaterial }
        defer { live_gateway_bytes_free(der, size) }
        let temporary = ".\(name).\(LiveLoginExchange.randomToken()).tmp"
        let file = openat(descriptor, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw .keyCreate }
        var written = 0
        var failed = fchmod(file, 0o600) != 0
        while !failed && written < size {
            let count = write(file, der + written, size - written)
            if count < 0 && errno == EINTR { continue }
            if count <= 0 { failed = true } else { written += count }
        }
        if !failed && fsync(file) != 0 { failed = true }
        close(file)
        // RENAME_EXCL never replaces a key another process created meanwhile.
        if failed || renameatx_np(descriptor, temporary, descriptor, name, UInt32(RENAME_EXCL)) != 0 {
            let raced = !failed && errno == EEXIST
            unlinkat(descriptor, temporary, 0)
            if raced { return }
            throw .keyCreate
        }
        _ = fsync(descriptor)
    }

    private static func checkName(_ name: String) throws(LiveStateError) {
        guard !name.isEmpty, name.utf8.count <= 64, name != ".", name != "..", !name.hasPrefix("."),
              name.utf8.allSatisfy({ $0 != UInt8(ascii: "/") && $0 > 0x20 && $0 < 0x7f }) else { throw .keyName }
    }
}

/// The TLS identity of one slot, from its two persistent keys.
public final class LiveSlotIdentity: @unchecked Sendable {
    public let pointer: OpaquePointer
    public let pin: String

    public init(directory: LiveStateDirectory, slot: LiveSlotConfiguration, limits: LiveGatewayLimits) throws(LiveStateError) {
        var server = try directory.loadOrCreateKey(named: slot.serverKeyFile)
        var authority = try directory.loadOrCreateKey(named: slot.caKeyFile)
        defer {
            _ = server.withUnsafeMutableBytes { memset_s($0.baseAddress, $0.count, 0, $0.count) }
            _ = authority.withUnsafeMutableBytes { memset_s($0.baseAddress, $0.count, 0, $0.count) }
        }
        var error: Int32 = 0
        let created = server.withUnsafeBufferPointer { serverBytes in
            authority.withUnsafeBufferPointer { authorityBytes in
                live_gateway_tls_new(serverBytes.baseAddress, serverBytes.count, authorityBytes.baseAddress,
                                     authorityBytes.count, limits.certificateSeconds, &error)
            }
        }
        guard let created else { throw .keyMaterial }
        pointer = created
        pin = String(cString: live_gateway_tls_pin(created))
        guard let file = slot.clientCertificateFile else { return }
        guard let certificate = try directory.readKey(named: file),
              live_gateway_tls_require_client(created, certificate, certificate.count) == 0 else { throw .keyMaterial }
    }

    deinit { live_gateway_tls_free(pointer) }
}
