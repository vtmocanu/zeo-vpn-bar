import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec

/// Engine calls (operation protocol v2). Each takes a consuming move-only
/// request, so no secret member is ever built into a `JSONValue`.
///
/// M1 stubs: nothing is sent, and every call throws `internalFailure`.
extension PrivilegedHelperClient {
    public func startEngine(_ request: consuming EngineStartRequest) async throws -> EngineStartResult {
        _ = consume request
        throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .internalFailure))
    }

    public func engineStatus(_ request: consuming EngineStatusRequest) async throws -> EngineStatusResult {
        _ = consume request
        throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .internalFailure))
    }

    public func stopEngine(_ request: consuming EngineStopRequest) async throws -> EngineStopResult {
        _ = consume request
        throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .internalFailure))
    }
}
