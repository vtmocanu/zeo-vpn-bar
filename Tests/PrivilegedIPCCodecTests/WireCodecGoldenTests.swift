import Foundation
import Testing
import VPNCore
@testable import PrivilegedIPC
@testable import PrivilegedIPCCodec

private let reqIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private let profileIDString = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let operationIDString = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
private let leaseIDString = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
private let zeroCapability = String(repeating: "A", count: 43)

private func text(_ data: Data) -> String { String(decoding: data, as: UTF8.self) }

private func requestID() throws -> RequestID { try #require(RequestID(rawValue: reqIDString)) }
private func profileID() throws -> ProfileID { try #require(ProfileID(rawValue: profileIDString)) }
private func operationID() throws -> OperationID { try #require(OperationID(rawValue: operationIDString)) }
private func leaseID() throws -> LeaseID { try #require(LeaseID(rawValue: leaseIDString)) }

// MARK: Request golden bytes

@Test
func negotiateRequestGoldenBytes() throws {
    let versions = try SupportedProtocolVersions([1])
    let data = WireEnvelopeCodec.encodeRequestFrame(
        requestID: try requestID(),
        protocolVersion: 0,
        operation: .negotiate,
        payload: PayloadEncoders.negotiateRequestPayload(NegotiateRequest(supportedProtocolVersions: versions))
    )
    #expect(text(data) == """
    {"operation":"negotiate","payload":{"supportedProtocolVersions":[1]},"protocolVersion":0,"requestID":"\(reqIDString)","wireEnvelopeVersion":1}
    """)
}

@Test
func healthRequestGoldenBytes() throws {
    let data = WireEnvelopeCodec.encodeRequestFrame(
        requestID: try requestID(),
        protocolVersion: 1,
        operation: .health,
        payload: PayloadEncoders.healthRequestPayload()
    )
    #expect(text(data) == """
    {"operation":"health","payload":{},"protocolVersion":1,"requestID":"\(reqIDString)","wireEnvelopeVersion":1}
    """)
}

@Test
func leaseCreateRequestGoldenBytes() throws {
    let request = LeaseCreateRequest(profileID: try profileID(), operationID: try operationID())
    let data = WireEnvelopeCodec.encodeRequestFrame(
        requestID: try requestID(),
        protocolVersion: 1,
        operation: .leaseCreate,
        payload: PayloadEncoders.leaseCreateRequestPayload(request)
    )
    #expect(text(data) == """
    {"operation":"lease.create","payload":{"operationID":"\(operationIDString)","profileID":"\(profileIDString)"},"protocolVersion":1,"requestID":"\(reqIDString)","wireEnvelopeVersion":1}
    """)
}

@Test
func leaseQueryRequestGoldenBytes() throws {
    let capability = try LeaseCapability(copying: [UInt8](repeating: 0, count: 32))
    let request = LeaseQueryRequest(profileID: try profileID(), leaseID: try leaseID(), capability: capability)
    let data = WireEnvelopeCodec.encodeRequestFrame(
        requestID: try requestID(),
        protocolVersion: 1,
        operation: .leaseQuery,
        payload: PayloadEncoders.leaseQueryRequestPayload(request)
    )
    #expect(text(data) == """
    {"operation":"lease.query","payload":{"capability":"\(zeroCapability)","leaseID":"\(leaseIDString)","profileID":"\(profileIDString)"},"protocolVersion":1,"requestID":"\(reqIDString)","wireEnvelopeVersion":1}
    """)
}

// MARK: Response golden bytes

@Test
func negotiateResultGoldenBytes() throws {
    let versions = try SupportedProtocolVersions([1])
    let result = try NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: versions)
    let data = WireEnvelopeCodec.encodeResponseFrame(
        requestID: try requestID(),
        protocolVersion: 0,
        operation: .negotiate,
        body: .success(PayloadEncoders.negotiateResultPayload(result))
    )
    #expect(text(data) == """
    {"operation":"negotiate","payload":{"error":null,"result":{"selectedProtocolVersion":1,"supportedProtocolVersions":[1]},"status":"ok"},"protocolVersion":0,"requestID":"\(reqIDString)","wireEnvelopeVersion":1}
    """)
}

@Test
func healthResultGoldenBytes() throws {
    let version = try #require(HelperBuildVersion(rawValue: "0.0.1+foundation"))
    let result = try HealthResult(mode: .active, buildVersion: version, activeLeaseCount: 0)
    let data = WireEnvelopeCodec.encodeResponseFrame(
        requestID: try requestID(),
        protocolVersion: 1,
        operation: .health,
        body: .success(PayloadEncoders.healthResultPayload(result))
    )
    #expect(text(data) == """
    {"operation":"health","payload":{"error":null,"result":{"activeLeaseCount":0,"buildVersion":"0.0.1+foundation","mode":"active"},"status":"ok"},"protocolVersion":1,"requestID":"\(reqIDString)","wireEnvelopeVersion":1}
    """)
}

@Test
func errorResponseGoldenBytes() throws {
    let data = WireEnvelopeCodec.encodeResponseFrame(
        requestID: try requestID(),
        protocolVersion: 0,
        operation: .health,
        body: .failure(CodecErrorCatalog.payload(for: .notNegotiated))
    )
    #expect(text(data) == """
    {"operation":"health","payload":{"error":{"code":"notNegotiated","retryable":false},"result":null,"status":"error"},"protocolVersion":0,"requestID":"\(reqIDString)","wireEnvelopeVersion":1}
    """)
}

@Test
func internalFailureIsTheOnlyRetryableCode() {
    for code in PrivilegedIPCErrorCode.allCases {
        let payload = CodecErrorCatalog.payload(for: code)
        #expect(payload.retryable == (code == .internalFailure))
    }
}

@Test
func leaseCreateCreatedResultGoldenBytes() throws {
    let capability = try LeaseCapability(copying: [UInt8](repeating: 0, count: 32))
    let result = LeaseCreateResult.created(leaseID: try leaseID(), capability: capability)
    let data = WireEnvelopeCodec.encodeResponseFrame(
        requestID: try requestID(),
        protocolVersion: 1,
        operation: .leaseCreate,
        body: .success(PayloadEncoders.leaseCreateResultPayload(result))
    )
    #expect(text(data) == """
    {"operation":"lease.create","payload":{"error":null,"result":{"capability":"\(zeroCapability)","leaseID":"\(leaseIDString)","outcome":"created"},"status":"ok"},"protocolVersion":1,"requestID":"\(reqIDString)","wireEnvelopeVersion":1}
    """)
}

// MARK: Round trips

@Test
func requestFrameRoundTrips() throws {
    let versions = try SupportedProtocolVersions([1])
    let data = WireEnvelopeCodec.encodeRequestFrame(
        requestID: try requestID(),
        protocolVersion: 0,
        operation: .negotiate,
        payload: PayloadEncoders.negotiateRequestPayload(NegotiateRequest(supportedProtocolVersions: versions))
    )
    guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(data) else {
        Issue.record("expected a decoded frame")
        return
    }
    #expect(frame.requestID.rawValue == reqIDString)
    #expect(frame.protocolVersion == 0)
    #expect(frame.operation == .known(.negotiate))
    let decoded = try RequestPayloadDecoders.decodeNegotiate(frame.payload)
    #expect(decoded.supportedProtocolVersions.values == [1])
}

@Test
func leaseCreateResponseRoundTripsCapability() throws {
    let bytes = (0..<32).map { UInt8($0) }
    let capability = try LeaseCapability(copying: bytes)
    let result = LeaseCreateResult.created(leaseID: try leaseID(), capability: capability)
    let data = WireEnvelopeCodec.encodeResponseFrame(
        requestID: try requestID(),
        protocolVersion: 1,
        operation: .leaseCreate,
        body: .success(PayloadEncoders.leaseCreateResultPayload(result))
    )
    let frame = try WireEnvelopeCodec.decodeResponseFrame(data)
    #expect(frame.operation == .leaseCreate)
    guard case .success(let resultValue) = frame.body else {
        Issue.record("expected success body")
        return
    }
    let decoded = try ResultPayloadDecoders.decodeLeaseCreate(resultValue)
    switch consume decoded {
    case .created(let decodedLeaseID, let decodedCapability):
        #expect(decodedLeaseID.rawValue == leaseIDString)
        let recovered = decodedCapability.withUnsafeBytes { [UInt8]($0) }
        #expect(recovered == bytes)
    case .alreadyCreated:
        Issue.record("expected created outcome")
    }
}

// MARK: Transport error mapping

@Test
func oversizedFrameIsInvalidFrame() {
    let data = Data(repeating: UInt8(ascii: "a"), count: PrivilegedIPCWireContract.maximumFrameBytes + 1)
    #expect(WireEnvelopeCodec.decodeRequestFrame(data).isTransportError(.invalidFrame))
}

@Test
func malformedJSONIsInvalidFrame() {
    #expect(WireEnvelopeCodec.decodeRequestFrame(Data("{".utf8)).isTransportError(.invalidFrame))
}

@Test
func unsupportedWireEnvelopeVariants() {
    let unsupported = [
        // wireEnvelopeVersion other than 1
        "{\"operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(reqIDString)\",\"wireEnvelopeVersion\":2}",
        // a missing envelope key
        "{\"operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(reqIDString)\"}",
        // an unknown envelope key
        "{\"extra\":1,\"operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(reqIDString)\",\"wireEnvelopeVersion\":1}",
        // a non-canonical requestID
        "{\"operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"not-a-uuid\",\"wireEnvelopeVersion\":1}",
        // operation of the wrong JSON type
        "{\"operation\":5,\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(reqIDString)\",\"wireEnvelopeVersion\":1}",
        // payload of the wrong JSON type
        "{\"operation\":\"health\",\"payload\":5,\"protocolVersion\":1,\"requestID\":\"\(reqIDString)\",\"wireEnvelopeVersion\":1}",
        // protocolVersion out of UInt16 range
        "{\"operation\":\"health\",\"payload\":{},\"protocolVersion\":70000,\"requestID\":\"\(reqIDString)\",\"wireEnvelopeVersion\":1}",
    ]
    for document in unsupported {
        #expect(
            WireEnvelopeCodec.decodeRequestFrame(Data(document.utf8)).isTransportError(.unsupportedWireEnvelope),
            "expected unsupportedWireEnvelope for \(document)"
        )
    }
}

@Test
func unknownOperationIsSemanticNotTransport() {
    let document = "{\"operation\":\"bogus\",\"payload\":{},\"protocolVersion\":0,\"requestID\":\"\(reqIDString)\",\"wireEnvelopeVersion\":1}"
    guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(Data(document.utf8)) else {
        Issue.record("expected a decoded frame for an unknown operation")
        return
    }
    #expect(frame.operation == .unknown)
    #expect(frame.requestID.rawValue == reqIDString)
}

private extension RequestFrameResult {
    func isTransportError(_ code: PrivilegedIPCTransportErrorCode) -> Bool {
        if case .transportError(let actual) = self { return actual == code }
        return false
    }
}
