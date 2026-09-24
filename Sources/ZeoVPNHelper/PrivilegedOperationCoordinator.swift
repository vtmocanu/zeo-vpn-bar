import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec

/// The seam for `lease.*` and `lifecycle.*` operations.
///
/// The router owns everything up to and including negotiation, protocol-version
/// enforcement, and the strict codec. Lease and lifecycle behaviour (creation,
/// the capability verifier, the journal, recovery, and safe unregister) lives in
/// `LeaseCoordinator`. The router validates the wire envelope, enforces
/// negotiation and the selected protocol version, then hands the already-parsed,
/// bounded payload tree to this seam. An implementation decodes the payload with
/// `RequestPayloadDecoders` and encodes its result with `PayloadEncoders`, so no
/// untrusted-byte handling leaks past the codec.
///
/// A router constructed without a coordinator answers every lease/lifecycle
/// request with `internalFailure`.
public protocol PrivilegedOperationCoordinating: Sendable {
    /// Produces the semantic response body for a lease/lifecycle operation. The
    /// `operation` is guaranteed to be one of the six lease/lifecycle request
    /// operations; `payload` is the bounded payload object from the request.
    func handle(
        operation: PrivilegedIPCOperation,
        payload: JSONValue,
        requestID: RequestID,
        negotiatedVersion: UInt16
    ) -> ResponseBody
}
