import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

private let reqIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private let profileIDString = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let operationIDString = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
private let leaseIDString = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
private let zeroCapability = String(repeating: "A", count: 43)

private func requestID() throws -> RequestID { try #require(RequestID(rawValue: reqIDString)) }

private func frame(
    operation: PrivilegedIPCOperation,
    protocolVersion: UInt16,
    payload: JSONValue
) throws -> Data {
    WireEnvelopeCodec.encodeRequestFrame(
        requestID: try requestID(),
        protocolVersion: protocolVersion,
        operation: operation,
        payload: payload
    )
}

private func negotiatePayload(_ versions: [UInt16]) throws -> JSONValue {
    PayloadEncoders.negotiateRequestPayload(
        NegotiateRequest(supportedProtocolVersions: try SupportedProtocolVersions(versions))
    )
}

private func responseData(_ pair: (Data?, NSError?)) throws -> Data {
    #expect(pair.1 == nil)
    return try #require(pair.0)
}

private func decode(_ pair: (Data?, NSError?)) throws -> DecodedResponseFrame {
    try WireEnvelopeCodec.decodeResponseFrame(try responseData(pair))
}

private func expectFailure(_ frame: DecodedResponseFrame, _ code: PrivilegedIPCErrorCode) {
    guard case .failure(let payload) = frame.body else {
        Issue.record("expected a failure body, code \(code)")
        return
    }
    #expect(payload.code == code)
}

@Test
func negotiateSelectsHighestCommonVersion() throws {
    let router = HelperRequestRouter()
    let response = try decode(router.handle(try frame(operation: .negotiate, protocolVersion: 0, payload: negotiatePayload([1]))))
    #expect(response.operation == .negotiate)
    #expect(response.protocolVersion == 0)
    #expect(response.requestID.rawValue == reqIDString)
    guard case .success(let result) = response.body else {
        Issue.record("expected success")
        return
    }
    let negotiated = try ResultPayloadDecoders.decodeNegotiate(result)
    #expect(negotiated.selectedProtocolVersion == 1)
    #expect(negotiated.supportedProtocolVersions.values == PrivilegedIPCWireContract.supportedProtocolVersions)

    let both = HelperRequestRouter()
    let reply = try decode(both.handle(try frame(operation: .negotiate, protocolVersion: 0, payload: negotiatePayload([1, 2]))))
    guard case .success(let bothResult) = reply.body else {
        Issue.record("expected success")
        return
    }
    #expect(try ResultPayloadDecoders.decodeNegotiate(bothResult).selectedProtocolVersion == 2)
}

@Test
func negotiateWithNoCommonVersionFails() throws {
    let router = HelperRequestRouter()
    let response = try decode(router.handle(try frame(operation: .negotiate, protocolVersion: 0, payload: negotiatePayload([PrivilegedIPCWireContract.supportedProtocolVersions.last! + 1]))))
    #expect(response.protocolVersion == 0)
    expectFailure(response, .noCommonProtocolVersion)
}

@Test
func negotiateRejectsNonZeroProtocolVersion() throws {
    let router = HelperRequestRouter()
    let response = try decode(router.handle(try frame(operation: .negotiate, protocolVersion: 1, payload: negotiatePayload([1]))))
    expectFailure(response, .invalidRequest)
}

@Test
func healthBeforeNegotiationIsNotNegotiated() throws {
    let router = HelperRequestRouter()
    let response = try decode(router.handle(try frame(operation: .health, protocolVersion: 1, payload: PayloadEncoders.healthRequestPayload())))
    #expect(response.protocolVersion == 0)
    expectFailure(response, .notNegotiated)
}

@Test
func healthAfterNegotiationSucceeds() throws {
    let router = HelperRequestRouter()
    _ = router.handle(try frame(operation: .negotiate, protocolVersion: 0, payload: negotiatePayload([1])))
    let response = try decode(router.handle(try frame(operation: .health, protocolVersion: 1, payload: PayloadEncoders.healthRequestPayload())))
    #expect(response.operation == .health)
    #expect(response.protocolVersion == 1)
    guard case .success(let result) = response.body else {
        Issue.record("expected success")
        return
    }
    let health = try ResultPayloadDecoders.decodeHealth(result)
    #expect(health.mode == .active)
    #expect(health.activeLeaseCount == 0)
}

@Test
func healthWithWrongSelectedVersionMismatches() throws {
    let router = HelperRequestRouter()
    _ = router.handle(try frame(operation: .negotiate, protocolVersion: 0, payload: negotiatePayload([1])))
    let response = try decode(router.handle(try frame(operation: .health, protocolVersion: 2, payload: PayloadEncoders.healthRequestPayload())))
    #expect(response.protocolVersion == 1)
    expectFailure(response, .protocolVersionMismatch)
}

@Test
func unknownOperationNeverReflectsAttackerToken() throws {
    let router = HelperRequestRouter()
    let hostile = "{\"operation\":\"bogus-token\",\"payload\":{},\"protocolVersion\":0,\"requestID\":\"\(reqIDString)\",\"wireEnvelopeVersion\":1}"
    let raw = try responseData(router.handle(Data(hostile.utf8)))
    #expect(!String(decoding: raw, as: UTF8.self).contains("bogus-token"))
    let response = try WireEnvelopeCodec.decodeResponseFrame(raw)
    #expect(response.operation == .error)
    #expect(response.requestID.rawValue == reqIDString)
    expectFailure(response, .unknownOperation)
}

@Test
func leaseOperationBeforeNegotiationIsNotNegotiated() throws {
    let router = HelperRequestRouter()
    let payload = PayloadEncoders.leaseRecoverRequestPayload(
        LeaseRecoverRequest(
            profileID: try #require(ProfileID(rawValue: profileIDString)),
            operationID: try #require(OperationID(rawValue: operationIDString))
        )
    )
    let response = try decode(router.handle(try frame(operation: .leaseRecover, protocolVersion: 1, payload: payload)))
    expectFailure(response, .notNegotiated)
}

@Test
func leaseOperationWithoutCoordinatorIsInternalFailure() throws {
    let router = HelperRequestRouter()
    _ = router.handle(try frame(operation: .negotiate, protocolVersion: 0, payload: negotiatePayload([1])))
    let payload = PayloadEncoders.leaseRecoverRequestPayload(
        LeaseRecoverRequest(
            profileID: try #require(ProfileID(rawValue: profileIDString)),
            operationID: try #require(OperationID(rawValue: operationIDString))
        )
    )
    let response = try decode(router.handle(try frame(operation: .leaseRecover, protocolVersion: 1, payload: payload)))
    #expect(response.operation == .leaseRecover)
    expectFailure(response, .internalFailure)
}

@Test
func leaseOperationRoutesToCoordinatorSeam() throws {
    let coordinator = RecordingCoordinator(
        body: .success(PayloadEncoders.leaseRemoveResultPayload(LeaseRemoveResult(outcome: .removed)))
    )
    let router = HelperRequestRouter(coordinator: coordinator)
    _ = router.handle(try frame(operation: .negotiate, protocolVersion: 0, payload: negotiatePayload([1])))
    let payload = "{\"capability\":\"\(zeroCapability)\",\"leaseID\":\"\(leaseIDString)\",\"profileID\":\"\(profileIDString)\"}"
    let request = WireEnvelopeCodec.encodeRequestFrame(
        requestID: try requestID(),
        protocolVersion: 1,
        operation: .leaseRemove,
        payload: try StrictJSONParser.parse(Data(payload.utf8))
    )
    let response = try decode(router.handle(request))
    #expect(response.operation == .leaseRemove)
    #expect(response.protocolVersion == 1)
    #expect(coordinator.lastOperation == .leaseRemove)
    #expect(coordinator.lastNegotiatedVersion == 1)
    guard case .success(let result) = response.body else {
        Issue.record("expected success")
        return
    }
    #expect(try ResultPayloadDecoders.decodeLeaseRemove(result).outcome == .removed)
}

@Test
func transportErrorsAreSurfacedAsNSError() throws {
    let router = HelperRequestRouter()

    let oversized = router.handle(Data(repeating: UInt8(ascii: "a"), count: PrivilegedIPCWireContract.maximumFrameBytes + 1))
    #expect(oversized.0 == nil)
    #expect(oversized.1?.code == PrivilegedIPCTransportErrorCode.invalidFrame.rawValue)
    #expect(oversized.1?.domain == PrivilegedIPCWireContract.transportErrorDomain)

    let malformed = router.handle(Data("{".utf8))
    #expect(malformed.1?.code == PrivilegedIPCTransportErrorCode.invalidFrame.rawValue)

    let badWire = "{\"operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(reqIDString)\",\"wireEnvelopeVersion\":2}"
    let unsupported = router.handle(Data(badWire.utf8))
    #expect(unsupported.0 == nil)
    #expect(unsupported.1?.code == PrivilegedIPCTransportErrorCode.unsupportedWireEnvelope.rawValue)
}

/// A test double for the M5 coordinator seam that records what it received.
private final class RecordingCoordinator: PrivilegedOperationCoordinating, @unchecked Sendable {
    private let lock = NSLock()
    private let body: ResponseBody
    private var operation: PrivilegedIPCOperation?
    private var negotiatedVersion: UInt16?

    init(body: ResponseBody) {
        self.body = body
    }

    var lastOperation: PrivilegedIPCOperation? {
        lock.lock(); defer { lock.unlock() }
        return operation
    }

    var lastNegotiatedVersion: UInt16? {
        lock.lock(); defer { lock.unlock() }
        return negotiatedVersion
    }

    func handle(
        operation: PrivilegedIPCOperation,
        payload: JSONValue,
        requestID: RequestID,
        negotiatedVersion: UInt16,
        connection: EngineConnectionToken
    ) -> ResponseBody {
        lock.lock()
        self.operation = operation
        self.negotiatedVersion = negotiatedVersion
        lock.unlock()
        return body
    }

    func connectionEnded(_ connection: EngineConnectionToken) {}
}
