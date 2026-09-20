import Foundation
import Testing
import VPNCore
@testable import PrivilegedIPC
@testable import PrivilegedIPCCodec

private let profileIDString = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let operationIDString = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
private let leaseIDString = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
private let zeroCapability = String(repeating: "A", count: 43)

private func parsePayload(_ string: String) throws -> JSONValue {
    try StrictJSONParser.parse(Data(string.utf8))
}

private func expectSemantic(_ code: PrivilegedIPCErrorCode, _ body: () throws -> Void) {
    #expect { try body() } throws: { error in
        (error as? CodecSemanticError) == CodecSemanticError(code)
    }
}

@Test
func negotiateDecoderAcceptsAndRejects() throws {
    let request = try RequestPayloadDecoders.decodeNegotiate(parsePayload("{\"supportedProtocolVersions\":[1,2,3]}"))
    #expect(request.supportedProtocolVersions.values == [1, 2, 3])

    // Unknown / extra keys are a request-shape problem.
    expectSemantic(.invalidRequest) {
        _ = try RequestPayloadDecoders.decodeNegotiate(parsePayload("{\"supportedProtocolVersions\":[1],\"x\":1}"))
    }
    // A version list that violates the domain rules is an argument problem.
    expectSemantic(.invalidArgument) {
        _ = try RequestPayloadDecoders.decodeNegotiate(parsePayload("{\"supportedProtocolVersions\":[2,1]}"))
    }
    expectSemantic(.invalidArgument) {
        _ = try RequestPayloadDecoders.decodeNegotiate(parsePayload("{\"supportedProtocolVersions\":[0]}"))
    }
    expectSemantic(.invalidArgument) {
        _ = try RequestPayloadDecoders.decodeNegotiate(parsePayload("{\"supportedProtocolVersions\":[70000]}"))
    }
}

@Test
func healthDecoderRequiresEmptyObject() throws {
    _ = try RequestPayloadDecoders.decodeHealth(parsePayload("{}"))
    expectSemantic(.invalidRequest) {
        _ = try RequestPayloadDecoders.decodeHealth(parsePayload("{\"x\":1}"))
    }
}

@Test
func leaseCreateDecoderAcceptsAndRejects() throws {
    let payload = "{\"operationID\":\"\(operationIDString)\",\"profileID\":\"\(profileIDString)\"}"
    let request = try RequestPayloadDecoders.decodeLeaseCreate(parsePayload(payload))
    #expect(request.profileID.rawValue == profileIDString)
    #expect(request.operationID.rawValue == operationIDString)

    // Missing a required key.
    expectSemantic(.invalidRequest) {
        _ = try RequestPayloadDecoders.decodeLeaseCreate(parsePayload("{\"profileID\":\"\(profileIDString)\"}"))
    }
    // A non-canonical UUID value.
    expectSemantic(.invalidArgument) {
        _ = try RequestPayloadDecoders.decodeLeaseCreate(
            parsePayload("{\"operationID\":\"\(operationIDString)\",\"profileID\":\"nope\"}")
        )
    }
    // The nil UUID is rejected by the nominal ID type.
    expectSemantic(.invalidArgument) {
        _ = try RequestPayloadDecoders.decodeLeaseCreate(
            parsePayload("{\"operationID\":\"00000000-0000-0000-0000-000000000000\",\"profileID\":\"\(profileIDString)\"}")
        )
    }
}

@Test
func leaseQueryDecoderValidatesCapability() throws {
    let payload = "{\"capability\":\"\(zeroCapability)\",\"leaseID\":\"\(leaseIDString)\",\"profileID\":\"\(profileIDString)\"}"
    let request = try RequestPayloadDecoders.decodeLeaseQuery(parsePayload(payload))
    #expect(request.leaseID.rawValue == leaseIDString)
    let bytes = request.withCapabilityBytes { [UInt8]($0) }
    #expect(bytes == [UInt8](repeating: 0, count: 32))

    // A capability of the wrong length is an argument-domain error.
    let short = "{\"capability\":\"AAA\",\"leaseID\":\"\(leaseIDString)\",\"profileID\":\"\(profileIDString)\"}"
    expectSemantic(.invalidArgument) {
        _ = try RequestPayloadDecoders.decodeLeaseQuery(parsePayload(short))
    }
    // A non-canonical capability spelling is rejected.
    let nonCanonical = "{\"capability\":\"\(String(repeating: "A", count: 42))B\",\"leaseID\":\"\(leaseIDString)\",\"profileID\":\"\(profileIDString)\"}"
    expectSemantic(.invalidArgument) {
        _ = try RequestPayloadDecoders.decodeLeaseQuery(parsePayload(nonCanonical))
    }
}

@Test
func lifecycleDecodersAcceptAndReject() throws {
    let begin = try RequestPayloadDecoders.decodeBeginUnregister(parsePayload("{\"operationID\":\"\(operationIDString)\"}"))
    #expect(begin.operationID.rawValue == operationIDString)
    let cancel = try RequestPayloadDecoders.decodeCancelUnregister(parsePayload("{\"operationID\":\"\(operationIDString)\"}"))
    #expect(cancel.operationID.rawValue == operationIDString)

    expectSemantic(.invalidRequest) {
        _ = try RequestPayloadDecoders.decodeBeginUnregister(parsePayload("{}"))
    }
}
