import AppControl
import Darwin
import Foundation
import Testing

@Suite("Control socket: private directory, single owner and stale sockets", .timeLimit(.minutes(1)))
struct ControlSocketTests {
    private func mode(_ path: String) -> mode_t? {
        var status = stat()
        guard lstat(path, &status) == 0 else { return nil }
        return status.st_mode
    }

    @Test("the listener creates the endpoint directory with mode 0700 and the socket 0600")
    func createsPrivateDirectory() throws {
        let scratch = try ScratchDirectory()
        let listener = try ControlListener(location: scratch.location)
        defer { listener.close() }
        let directory = try #require(mode(scratch.location.directory))
        #expect(directory & S_IFMT == S_IFDIR)
        #expect(directory & 0o777 == 0o700)
        let socket = try #require(mode(scratch.location.socketPath))
        #expect(socket & S_IFMT == S_IFSOCK)
        #expect(socket & 0o777 == 0o600)
    }

    @Test("a second listener on a served location is alreadyServed; after close a new one succeeds")
    func singleOwner() throws {
        let scratch = try ScratchDirectory()
        let first = try ControlListener(location: scratch.location)
        #expect(throws: ControlSocketError.alreadyServed) { _ = try ControlListener(location: scratch.location) }
        // The refused listener did not remove the live socket.
        let fd = try ControlConnector.connect(to: scratch.location)
        close(fd)
        first.close()
        let second = try ControlListener(location: scratch.location)
        second.close()
    }

    @Test("a stale socket left without a lock holder is removed and a new listener serves")
    func staleSocketRemoved() throws {
        let scratch = try ScratchDirectory()
        let location = scratch.location
        try #require(mkdir(location.directory, 0o700) == 0)
        // Bind a socket at the path and close it without unlinking.
        let stale = socket(AF_UNIX, SOCK_STREAM, 0)
        try #require(stale >= 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(location.socketPath.utf8)
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.copyBytes(from: bytes)
            raw[bytes.count] = 0
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(stale, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        try #require(bound == 0)
        close(stale)
        #expect(mode(location.socketPath).map { $0 & S_IFMT } == S_IFSOCK)
        #expect(throws: ControlSocketError.notListening) { _ = try ControlConnector.connect(to: location) }

        let listener = try ControlListener(location: location)
        defer { listener.close() }
        let fd = try ControlConnector.connect(to: location)
        close(fd)
    }

    @Test("a regular file at the socket path is untrusted and left in place")
    func regularFileNotDeleted() throws {
        let scratch = try ScratchDirectory()
        let location = scratch.location
        try #require(mkdir(location.directory, 0o700) == 0)
        try #require(FileManager.default.createFile(atPath: location.socketPath, contents: Data("keep".utf8)))
        #expect(throws: ControlSocketError.untrusted) { _ = try ControlListener(location: location) }
        #expect(FileManager.default.contents(atPath: location.socketPath) == Data("keep".utf8))
        // The refusal released the lock, so it is not left looking served.
        try FileManager.default.removeItem(atPath: location.socketPath)
        let listener = try ControlListener(location: location)
        listener.close()
    }

    @Test("an endpoint directory with mode 0755 is untrusted for listener and connector")
    func widenedDirectoryUntrusted() throws {
        let scratch = try ScratchDirectory()
        let location = scratch.location
        try #require(mkdir(location.directory, 0o700) == 0)
        try #require(chmod(location.directory, 0o755) == 0)
        #expect(throws: ControlSocketError.untrusted) { _ = try ControlListener(location: location) }
        #expect(throws: ControlSocketError.untrusted) { _ = try ControlConnector.connect(to: location) }
        #expect(mode(location.lockPath) == nil)
    }

    @Test("an endpoint directory that is a symlink to a 0700 directory is untrusted")
    func symlinkedDirectoryUntrusted() throws {
        let scratch = try ScratchDirectory()
        let real = scratch.base + "/real"
        try #require(mkdir(real, 0o700) == 0)
        try #require(symlink(real, scratch.location.directory) == 0)
        #expect(throws: ControlSocketError.untrusted) { _ = try ControlListener(location: scratch.location) }
        #expect(throws: ControlSocketError.untrusted) { _ = try ControlConnector.connect(to: scratch.location) }
        #expect(mode(real + "/" + ControlContract.lockName) == nil)
    }

    @Test("the connector reports notListening with no directory, and after the listener closes")
    func connectorNotListening() throws {
        let scratch = try ScratchDirectory()
        #expect(throws: ControlSocketError.notListening) { _ = try ControlConnector.connect(to: scratch.location) }
        let listener = try ControlListener(location: scratch.location)
        let fd = try ControlConnector.connect(to: scratch.location)
        close(fd)
        listener.close()
        #expect(throws: ControlSocketError.notListening) { _ = try ControlConnector.connect(to: scratch.location) }
    }

    @Test("a socket path longer than sun_path is pathTooLong")
    func pathTooLong() throws {
        let scratch = try ScratchDirectory()
        let deep = ControlEndpointLocation(directory: scratch.base + "/" + String(repeating: "d", count: 120))
        #expect(throws: ControlSocketError.pathTooLong) { _ = try ControlListener(location: deep) }
    }
}
