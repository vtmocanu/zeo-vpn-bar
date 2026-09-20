import Foundation
import PrivilegedIPC

/// A semantic (non-transport) failure produced while decoding a payload or
/// routing a request. It always maps to a bounded response envelope with a
/// frozen `PrivilegedIPCErrorCode`; it never carries free-form text.
public struct CodecSemanticError: Error, Equatable, Sendable {
    public let code: PrivilegedIPCErrorCode

    public init(_ code: PrivilegedIPCErrorCode) {
        self.code = code
    }
}

/// The single source of truth for the `retryable` flag attached to each error
/// code, so every error envelope for a given code is byte-identical. Only a
/// transient internal failure invites a plain retry; every other code reflects a
/// caller-side or protocol-sequence problem that an identical retry cannot fix.
public enum CodecErrorCatalog {
    public static func payload(for code: PrivilegedIPCErrorCode) -> PrivilegedIPCErrorPayload {
        PrivilegedIPCErrorPayload(code: code, retryable: code == .internalFailure)
    }
}
