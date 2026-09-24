import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import VPNCore

/// Typed lease and lifecycle calls. Each builds its request with the shared
/// codec, sends it through `perform(operation:payload:)`, and maps the reply to
/// a typed result, `protocolError` for a helper error envelope, or
/// `malformedResponse` for a result that does not decode.
extension PrivilegedHelperClient {
    /// Creates a lease. A `.created` result carries the only copy of the
    /// capability; the app keeps it in memory for query and remove.
    public func createLease(profileID: ProfileID, operationID: OperationID) async throws -> LeaseCreateResult {
        let payload = PayloadEncoders.leaseCreateRequestPayload(
            LeaseCreateRequest(profileID: profileID, operationID: operationID)
        )
        let result = try Self.successResult(try await perform(operation: .leaseCreate, payload: payload))
        do {
            return try ResultPayloadDecoders.decodeLeaseCreate(result)
        } catch {
            throw PrivilegedHelperClientError.malformedResponse
        }
    }

    public func queryLease(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: borrowing LeaseCapability
    ) async throws -> LeaseQueryResult {
        let request = LeaseQueryRequest(profileID: profileID, leaseID: leaseID, capability: try Self.copy(capability))
        let payload = PayloadEncoders.leaseQueryRequestPayload(request)
        return try Self.decode(try await perform(operation: .leaseQuery, payload: payload), ResultPayloadDecoders.decodeLeaseQuery)
    }

    public func removeLease(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: borrowing LeaseCapability
    ) async throws -> LeaseRemoveResult {
        let request = LeaseRemoveRequest(profileID: profileID, leaseID: leaseID, capability: try Self.copy(capability))
        let payload = PayloadEncoders.leaseRemoveRequestPayload(request)
        return try Self.decode(try await perform(operation: .leaseRemove, payload: payload), ResultPayloadDecoders.decodeLeaseRemove)
    }

    /// Removes the lease created by `operationID` for `profileID` without its
    /// capability: the path after a lost create reply or a helper restart.
    public func recoverLease(profileID: ProfileID, operationID: OperationID) async throws -> LeaseRecoverResult {
        let payload = PayloadEncoders.leaseRecoverRequestPayload(
            LeaseRecoverRequest(profileID: profileID, operationID: operationID)
        )
        return try Self.decode(try await perform(operation: .leaseRecover, payload: payload), ResultPayloadDecoders.decodeLeaseRecover)
    }

    public func beginUnregister(operationID: OperationID) async throws -> BeginUnregisterResult {
        let payload = PayloadEncoders.beginUnregisterRequestPayload(BeginUnregisterRequest(operationID: operationID))
        return try Self.decode(
            try await perform(operation: .lifecycleBeginUnregister, payload: payload),
            ResultPayloadDecoders.decodeBeginUnregister
        )
    }

    public func cancelUnregister(operationID: OperationID) async throws -> CancelUnregisterResult {
        let payload = PayloadEncoders.cancelUnregisterRequestPayload(CancelUnregisterRequest(operationID: operationID))
        return try Self.decode(
            try await perform(operation: .lifecycleCancelUnregister, payload: payload),
            ResultPayloadDecoders.decodeCancelUnregister
        )
    }

    // MARK: Helpers

    private static func successResult(_ body: ResponseBody) throws -> JSONValue {
        switch body {
        case .failure(let error):
            throw PrivilegedHelperClientError.protocolError(error)
        case .success(let result):
            return result
        }
    }

    private static func decode<Result>(
        _ body: ResponseBody,
        _ decoder: (JSONValue) throws -> Result
    ) throws -> Result {
        let result = try successResult(body)
        do {
            return try decoder(result)
        } catch {
            throw PrivilegedHelperClientError.malformedResponse
        }
    }

    /// Copies a borrowed capability into a request-owned one, wiping the
    /// intermediate array best-effort, so the caller keeps its capability.
    private static func copy(_ capability: borrowing LeaseCapability) throws -> LeaseCapability {
        var staging = capability.withUnsafeBytes { [UInt8]($0) }
        defer {
            staging.withUnsafeMutableBytes { buffer in
                if let base = buffer.baseAddress { memset_s(base, buffer.count, 0, buffer.count) }
            }
        }
        return try LeaseCapability(copying: staging)
    }
}
