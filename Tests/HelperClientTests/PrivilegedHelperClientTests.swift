import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
@testable import HelperClient

/// A stateless codec-driven fake helper for exercising client orchestration:
/// request-ID correlation, negotiated-version tracking, and reply mapping. Helper
/// semantics are covered separately against the real router.
private enum FakeHelper {
    static func standardResponse(_ request: Data) -> (Data?, NSError?) {
        guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request) else {
            return (nil, PrivilegedIPCTransportErrorCode.unsupportedWireEnvelope.error)
        }
        switch frame.operation {
        case .known(.negotiate):
            let versions = try! SupportedProtocolVersions([1])
            let result = try! NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: versions)
            return (encode(frame, version: 0, operation: .negotiate, result: PayloadEncoders.negotiateResultPayload(result)), nil)
        case .known(.health):
            let version = HelperBuildVersion(rawValue: "0.0.1+foundation")!
            let result = try! HealthResult(mode: .active, buildVersion: version, activeLeaseCount: 0)
            return (encode(frame, version: 1, operation: .health, result: PayloadEncoders.healthResultPayload(result)), nil)
        default:
            return (failure(frame, version: 0, operation: .error, code: .unknownOperation), nil)
        }
    }

    static func encode(
        _ frame: DecodedRequestFrame,
        version: UInt16,
        operation: PrivilegedIPCOperation,
        result: JSONValue
    ) -> Data {
        WireEnvelopeCodec.encodeResponseFrame(
            requestID: frame.requestID,
            protocolVersion: version,
            operation: operation,
            body: .success(result)
        )
    }

    static func failure(
        _ frame: DecodedRequestFrame,
        version: UInt16,
        operation: PrivilegedIPCOperation,
        code: PrivilegedIPCErrorCode
    ) -> Data {
        WireEnvelopeCodec.encodeResponseFrame(
            requestID: frame.requestID,
            protocolVersion: version,
            operation: operation,
            body: .failure(CodecErrorCatalog.payload(for: code))
        )
    }
}

@Test
func negotiateThenHealthRoundTrips() async throws {
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: FakeHelper.standardResponse))
    let negotiated = try await client.negotiate()
    #expect(negotiated.selectedProtocolVersion == 1)
    let selected = await client.selectedProtocolVersion
    #expect(selected == 1)

    let health = try await client.health()
    #expect(health.mode == .active)
    #expect(health.activeLeaseCount == 0)
}

@Test
func transportFailureMapsToHelperUnavailableOrUntrusted() async throws {
    let responder: InProcessTransport.Responder = { _ in
        (nil, PrivilegedIPCTransportErrorCode.unsupportedWireEnvelope.error)
    }
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: responder))
    await #expect(throws: PrivilegedHelperClientError.helperUnavailableOrUntrusted) {
        _ = try await client.negotiate()
    }
}

@Test
func mismatchedRequestIDIsRejected() async throws {
    let foreignID = RequestID()
    let responder: InProcessTransport.Responder = { _ in
        let versions = try! SupportedProtocolVersions([1])
        let result = try! NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: versions)
        let data = WireEnvelopeCodec.encodeResponseFrame(
            requestID: foreignID,
            protocolVersion: 0,
            operation: .negotiate,
            body: .success(PayloadEncoders.negotiateResultPayload(result))
        )
        return (data, nil)
    }
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: responder))
    await #expect(throws: PrivilegedHelperClientError.requestIDMismatch) {
        _ = try await client.negotiate()
    }
}

@Test
func semanticErrorSurfacesAsProtocolError() async throws {
    let responder: InProcessTransport.Responder = { request in
        guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request) else {
            return (nil, PrivilegedIPCTransportErrorCode.invalidFrame.error)
        }
        return (FakeHelper.failure(frame, version: 0, operation: .negotiate, code: .noCommonProtocolVersion), nil)
    }
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: responder))
    await #expect(
        throws: PrivilegedHelperClientError.protocolError(
            PrivilegedIPCErrorPayload(code: .noCommonProtocolVersion, retryable: false)
        )
    ) {
        _ = try await client.negotiate()
    }
}

@Test
func garbageReplyIsMalformedResponse() async throws {
    let responder: InProcessTransport.Responder = { _ in (Data("not json".utf8), nil) }
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: responder))
    await #expect(throws: PrivilegedHelperClientError.malformedResponse) {
        _ = try await client.negotiate()
    }
}

/// A helper that answers negotiation by selecting `selected`, whatever was offered.
private func selectingHelper(_ selected: UInt16, requests: RequestCounter) -> InProcessTransport.Responder {
    { request in
        requests.increment()
        guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request) else {
            return (nil, PrivilegedIPCTransportErrorCode.invalidFrame.error)
        }
        let versions = try! SupportedProtocolVersions([selected])
        let result = try! NegotiateResult(selectedProtocolVersion: selected, supportedProtocolVersions: versions)
        return (FakeHelper.encode(frame, version: 0, operation: .negotiate,
                                  result: PayloadEncoders.negotiateResultPayload(result)), nil)
    }
}

private final class RequestCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func increment() { lock.withLock { value += 1 } }
    var count: Int { lock.withLock { value } }
}

@Test
func unofferedSelectedVersionIsRefused() async throws {
    // An older route-slice helper answering its own slice version to a client
    // that never offered it.
    let requests = RequestCounter()
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: selectingHelper(0x7F04, requests: requests)),
                                            supportedProtocolVersions: [1, 0x7F0E])
    await #expect(throws: PrivilegedHelperClientError.malformedResponse) {
        _ = try await client.negotiate()
    }
    #expect(await client.selectedProtocolVersion == 0)
    #expect(requests.count == 1)
}

@Test
func offeredSelectedVersionIsKept() async throws {
    let requests = RequestCounter()
    let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: selectingHelper(0x7F0E, requests: requests)),
                                            supportedProtocolVersions: [1, 0x7F0E])
    let negotiated = try await client.negotiate()
    #expect(negotiated.selectedProtocolVersion == 0x7F0E)
    #expect(await client.selectedProtocolVersion == 0x7F0E)
    #expect(requests.count == 1)
}
