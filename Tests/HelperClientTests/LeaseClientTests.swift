import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import HelperClient

private let profile = ProfileID(rawValue: "aaaaaaaa-0000-4000-8000-00000000000a")!
private let otherProfile = ProfileID(rawValue: "bbbbbbbb-0000-4000-8000-00000000000b")!
private let leaseID = LeaseID(rawValue: "0000beef-0000-4000-8000-000000000001")!
private let createOperation = OperationID(rawValue: "0000cafe-0000-4000-8000-000000000001")!
private let capabilityBytes = [UInt8](repeating: 0x5A, count: 32)

/// A codec-driven fake helper that answers every lease and lifecycle call with
/// fixed results and records each decoded request payload.
private final class LeaseFakeHelper: @unchecked Sendable {
    private let lock = NSLock()
    private var payloads: [PrivilegedIPCOperation: JSONValue] = [:]
    var failure: PrivilegedIPCErrorCode?

    func payload(for operation: PrivilegedIPCOperation) -> JSONValue? {
        lock.lock()
        defer { lock.unlock() }
        return payloads[operation]
    }

    func respond(_ request: Data) -> (Data?, NSError?) {
        guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request),
              case .known(let operation) = frame.operation
        else {
            return (nil, PrivilegedIPCTransportErrorCode.invalidFrame.error)
        }
        lock.lock()
        payloads[operation] = frame.payload
        let failure = failure
        lock.unlock()

        if operation == .negotiate {
            let versions = try! SupportedProtocolVersions([1])
            let result = try! NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: versions)
            return (encode(frame, .success(PayloadEncoders.negotiateResultPayload(result))), nil)
        }
        if let failure {
            return (encode(frame, .failure(CodecErrorCatalog.payload(for: failure))), nil)
        }
        let result: JSONValue
        switch operation {
        case .leaseCreate:
            result = PayloadEncoders.leaseCreateResultPayload(
                .created(leaseID: leaseID, capability: try! LeaseCapability(copying: capabilityBytes))
            )
        case .leaseQuery:
            result = PayloadEncoders.leaseQueryResultPayload(LeaseQueryResult(state: .cleanupPending))
        case .leaseRemove:
            result = PayloadEncoders.leaseRemoveResultPayload(LeaseRemoveResult(outcome: .removed))
        case .leaseRecover:
            result = PayloadEncoders.leaseRecoverResultPayload(LeaseRecoverResult(outcome: .alreadyAbsent))
        case .lifecycleBeginUnregister:
            let begin = try! BeginUnregisterResult(
                outcome: .partial,
                leases: [LeaseCleanupResult(leaseID: leaseID, outcome: .failed(.cleanupFailed))]
            )
            result = PayloadEncoders.beginUnregisterResultPayload(begin)
        case .lifecycleCancelUnregister:
            result = PayloadEncoders.cancelUnregisterResultPayload(CancelUnregisterResult(outcome: .active))
        default:
            result = .object([:])
        }
        return (encode(frame, .success(result)), nil)
    }

    private func encode(_ frame: DecodedRequestFrame, _ body: ResponseBody) -> Data {
        guard case .known(let operation) = frame.operation else { return Data() }
        return WireEnvelopeCodec.encodeResponseFrame(
            requestID: frame.requestID,
            protocolVersion: operation == .negotiate ? 0 : 1,
            operation: operation,
            body: body
        )
    }
}

private func negotiatedClient(_ fake: LeaseFakeHelper) async throws -> PrivilegedHelperClient {
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: { fake.respond($0) }))
    try await client.negotiate()
    return client
}

@Test
func typedLeaseCallsEncodeRequestsAndDecodeResults() async throws {
    let fake = LeaseFakeHelper()
    let client = try await negotiatedClient(fake)

    let created = try await client.createLease(profileID: profile, operationID: createOperation)
    switch consume created {
    case .created(let id, let capability):
        #expect(id == leaseID)
        #expect(capability.withUnsafeBytes { [UInt8]($0) } == capabilityBytes)
    case .alreadyCreated:
        Issue.record("expected a created lease")
    }
    #expect(try RequestPayloadDecoders.decodeLeaseCreate(#require(fake.payload(for: .leaseCreate))).profileID == profile)

    let capability = try LeaseCapability(copying: capabilityBytes)
    #expect(try await client.queryLease(profileID: profile, leaseID: leaseID, capability: capability).state == .cleanupPending)
    #expect(try await client.removeLease(profileID: profile, leaseID: leaseID, capability: capability).outcome == .removed)
    // The borrowed capability is still usable by the caller afterwards.
    #expect(capability.withUnsafeBytes { [UInt8]($0) } == capabilityBytes)
    let sent = try RequestPayloadDecoders.decodeLeaseRemove(#require(fake.payload(for: .leaseRemove)))
    #expect(sent.leaseID == leaseID)
    #expect(sent.withCapabilityBytes { [UInt8]($0) } == capabilityBytes)

    #expect(try await client.recoverLease(profileID: otherProfile, operationID: createOperation).outcome == .alreadyAbsent)
    #expect(try RequestPayloadDecoders.decodeLeaseRecover(#require(fake.payload(for: .leaseRecover))).profileID == otherProfile)

    let begin = try await client.beginUnregister(operationID: createOperation)
    #expect(begin.outcome == .partial)
    #expect(try await client.cancelUnregister(operationID: createOperation).outcome == .active)
}

@Test
func typedLeaseCallsSurfaceHelperErrors() async throws {
    let fake = LeaseFakeHelper()
    let client = try await negotiatedClient(fake)
    fake.failure = .quiescing
    let expected = PrivilegedHelperClientError.protocolError(PrivilegedIPCErrorPayload(code: .quiescing, retryable: false))
    await #expect(throws: expected) {
        _ = try await client.createLease(profileID: profile, operationID: createOperation)
    }
    await #expect(throws: expected) {
        _ = try await client.recoverLease(profileID: profile, operationID: createOperation)
    }
    await #expect(throws: expected) {
        _ = try await client.beginUnregister(operationID: createOperation)
    }
}

@Test
func typedLeaseCallRejectsMismatchedResultShape() async throws {
    // A helper answering remove with a query-shaped result is malformed.
    let responder: InProcessTransport.Responder = { request in
        guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request),
              case .known(let operation) = frame.operation
        else {
            return (nil, PrivilegedIPCTransportErrorCode.invalidFrame.error)
        }
        let result: JSONValue = operation == .negotiate
            ? PayloadEncoders.negotiateResultPayload(
                try! NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: try! SupportedProtocolVersions([1]))
            )
            : PayloadEncoders.leaseQueryResultPayload(LeaseQueryResult(state: .active))
        return (WireEnvelopeCodec.encodeResponseFrame(
            requestID: frame.requestID,
            protocolVersion: operation == .negotiate ? 0 : 1,
            operation: operation,
            body: .success(result)
        ), nil)
    }
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: responder))
    try await client.negotiate()
    await #expect(throws: PrivilegedHelperClientError.malformedResponse) {
        _ = try await client.recoverLease(profileID: profile, operationID: createOperation)
    }
    // Positive control: the same helper's query-shaped reply decodes for query.
    let capability = try LeaseCapability(copying: capabilityBytes)
    #expect(try await client.queryLease(profileID: profile, leaseID: leaseID, capability: capability).state == .active)
}

// MARK: Unregister gate

private func health(_ mode: HelperMode, _ count: UInt16) throws -> HealthResult {
    try HealthResult(mode: mode, buildVersion: HelperBuildVersion(rawValue: "0.0.1")!, activeLeaseCount: count)
}

@Test
func unregistrationPredicateTruthTable() throws {
    let complete = try BeginUnregisterResult(outcome: .complete, leases: [])
    let partial = try BeginUnregisterResult(
        outcome: .partial,
        leases: [LeaseCleanupResult(leaseID: leaseID, outcome: .failed(.cleanupFailed))]
    )
    for result in [complete, partial] {
        for mode in HelperMode.allCases {
            for count: UInt16 in [0, 1, 128] {
                let permitted = HelperUnregistration.permitsServiceUnregistration(
                    result: result,
                    health: try health(mode, count)
                )
                let expected = result.outcome == .complete && mode == .quiescing && count == 0
                #expect(permitted == expected, "outcome \(result.outcome) mode \(mode) count \(count)")
                if expected {
                    try HelperUnregistration.requirePermission(result: result, health: try health(mode, count))
                } else {
                    #expect(throws: HelperUnregistrationError.cleanupIncomplete) {
                        try HelperUnregistration.requirePermission(result: result, health: try health(mode, count))
                    }
                }
            }
        }
    }
}

@Test
func alreadyUnregisteredJobIsRecognizedOnlyInItsDomain() {
    let domains: Set<String> = ["service.domain"]
    #expect(HelperUnregistration.isAlreadyUnregistered(
        NSError(domain: "service.domain", code: 6),
        jobNotFoundDomains: domains,
        jobNotFoundCode: 6
    ))
    #expect(!HelperUnregistration.isAlreadyUnregistered(
        NSError(domain: NSPOSIXErrorDomain, code: 6),
        jobNotFoundDomains: domains,
        jobNotFoundCode: 6
    ))
    #expect(!HelperUnregistration.isAlreadyUnregistered(
        NSError(domain: "service.domain", code: 7),
        jobNotFoundDomains: domains,
        jobNotFoundCode: 6
    ))
    #expect(!HelperUnregistration.isAlreadyUnregistered(
        NSError(domain: "service.domain", code: 6),
        jobNotFoundDomains: [],
        jobNotFoundCode: 6
    ))
}
