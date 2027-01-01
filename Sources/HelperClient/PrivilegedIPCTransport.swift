import Foundation
import PrivilegedIPC

/// A one-shot request/reply transport to the privileged helper.
///
/// A conforming transport returns the helper's response `Data` on success and
/// throws on any transport-level failure (connection invalidation, an untrusted
/// or missing peer, or a transport `NSError`). The client collapses every such
/// failure to the single actionable `helperUnavailableOrUntrusted` state,
/// because public XPC cannot distinguish a missing helper from a requirement
/// mismatch.
public protocol PrivilegedIPCTransport: Sendable {
    func send(_ request: Data) async throws -> Data
    /// The connection that the next request goes over.
    var helperConnection: HelperConnectionNumber { get }
    /// Sends a request with a descriptor, only on a session whose version has
    /// ``PrivilegedIPCChannelService``, and only over the connection on which
    /// that version was agreed: to a helper without the method it would end the
    /// connection and every VPN on it. The descriptor stays the caller's.
    func send(_ request: Data, channel: FileHandle, over connection: HelperConnectionNumber) async throws -> Data
}

/// Which connection it is, and to which run of the helper: the system can carry
/// on with the same connection after the helper ended, perhaps to another one.
public struct HelperConnectionNumber: Equatable, Sendable {
    public var opened: UInt64 = 0
    public var interruptions: UInt64 = 0
}

extension PrivilegedIPCTransport {
    /// For a transport that has one connection, to one helper, for its whole
    /// life.
    public var helperConnection: HelperConnectionNumber { HelperConnectionNumber() }

    /// A transport that cannot carry a descriptor sends nothing.
    public func send(_ request: Data, channel: FileHandle, over connection: HelperConnectionNumber) async throws -> Data {
        throw PrivilegedHelperClientError.helperUnavailableOrUntrusted
    }
}

/// Errors surfaced by `PrivilegedHelperClient`.
public enum PrivilegedHelperClientError: Error, Equatable, Sendable {
    /// Any transport-level failure before a valid semantic reply is observed.
    /// This is the single pre-health actionable state.
    case helperUnavailableOrUntrusted
    /// The helper returned a bounded semantic error envelope.
    case protocolError(PrivilegedIPCErrorPayload)
    /// The reply was not a well-formed wire-v1 response envelope, or its typed
    /// result did not match the requested operation.
    case malformedResponse
    /// The reply did not echo the request's correlation ID.
    case requestIDMismatch
}

#if DEBUG
/// An in-process transport for development and tests, gated to development
/// builds. Release builds define neither this nor the live transport, so a
/// release client has no transport and fails closed.
///
/// The responder mirrors the helper's `perform(_:withReply:)` contract exactly
/// (one non-nil value), letting a test drive the client against real codec bytes
/// without a daemon.
public struct InProcessTransport: PrivilegedIPCTransport {
    public typealias Responder = @Sendable (Data) -> (Data?, NSError?)

    private let responder: Responder

    public init(responder: @escaping Responder) {
        self.responder = responder
    }

    public func send(_ request: Data) async throws -> Data {
        let (data, error) = responder(request)
        if let error { throw error }
        guard let data else { throw PrivilegedHelperClientError.helperUnavailableOrUntrusted }
        return data
    }
}
#endif
