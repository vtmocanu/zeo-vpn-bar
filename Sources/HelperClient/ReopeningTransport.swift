import Foundation

/// Opens its connection on the first send, so building it opens nothing, and
/// opens a new one on the first send after that connection was invalidated.
///
/// An invalidated connection never works again, for example after the helper
/// was removed. Keeping it would leave a helper that was installed again or
/// restarted out of reach until the app quits.
///
/// A failed send is reported, never repeated: the helper may have acted on it.
public final class ReopeningTransport: PrivilegedIPCTransport, @unchecked Sendable {
    /// Opens a connection, or returns nil when none can be opened now. The
    /// connection calls its argument once it can no longer be used, and never
    /// before `Open` has returned on the same thread.
    public typealias Open = @Sendable (_ invalidated: @escaping @Sendable () -> Void) -> (any PrivilegedIPCTransport)?

    private let open: Open
    private let lock = NSLock()
    private var current: (any PrivilegedIPCTransport)?
    /// Identifies `current`, so a late report about an earlier connection
    /// does not drop its successor.
    private var generation: UInt64 = 0

    public init(open: @escaping Open) {
        self.open = open
    }

    public func send(_ request: Data) async throws -> Data {
        guard let transport = transport() else {
            throw PrivilegedHelperClientError.helperUnavailableOrUntrusted
        }
        return try await transport.send(request)
    }

    public var helperConnection: HelperConnectionNumber {
        lock.withLock {
            guard let current else { return HelperConnectionNumber(opened: generation + 1) }
            return HelperConnectionNumber(opened: generation, interruptions: current.helperConnection.interruptions)
        }
    }

    /// Opens nothing, and does not use a connection that was opened since.
    public func send(_ request: Data, channel: FileHandle, over connection: HelperConnectionNumber) async throws -> Data {
        guard let transport = lock.withLock({ generation == connection.opened ? current : nil }) else {
            throw PrivilegedHelperClientError.helperUnavailableOrUntrusted
        }
        return try await transport.send(request, channel: channel, over: connection)
    }

    private func transport() -> (any PrivilegedIPCTransport)? {
        lock.withLock {
            if let current { return current }
            generation += 1
            let opened = generation
            current = open { [weak self] in self?.drop(opened) }
            return current
        }
    }

    private func drop(_ opened: UInt64) {
        lock.withLock {
            if generation == opened { current = nil }
        }
    }
}
