import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore

// The engine payload seam stubs fail closed until the codec implements them.

private let requestIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

private let statusPayload = JSONValue.object([
    "attemptID": .string(requestIDString),
    "capability": .string(String(repeating: "A", count: 43)),
    "leaseID": .string(requestIDString),
    "profileID": .string(requestIDString),
])

/// A success response carrying `result`, as the helper would frame it, read
/// back by the client's response decoder.
private func clientDecodesSuccess(carrying result: JSONValue) throws {
    let data = WireEnvelopeCodec.encodeResponseFrame(
        requestID: try #require(RequestID(rawValue: requestIDString)),
        protocolVersion: 2,
        operation: .engineStatus,
        body: .success(result)
    )
    _ = try WireEnvelopeCodec.decodeResponseFrame(data)
}

@Suite("Codec: the engine payload stubs fail closed")
struct EnginePayloadStubTests {
    @Test
    func engineStatusRequestDecodeThrowsInternalFailure() {
        #expect(throws: CodecSemanticError(.internalFailure)) {
            _ = try RequestPayloadDecoders.decodeEngineStatus(statusPayload)
        }
    }

    @Test
    func engineStopRequestDecodeThrowsInternalFailure() {
        #expect(throws: CodecSemanticError(.internalFailure)) {
            _ = try RequestPayloadDecoders.decodeEngineStop(statusPayload)
        }
    }

    @Test
    func engineStartResultEncodeIsNullAndTheClientRejectsIt() throws {
        let payload = PayloadEncoders.engineStartResultPayload(try EngineStartResult(engineState: .starting))
        #expect(payload == .null)
        #expect(throws: ResponseDecodeError.malformed) { try clientDecodesSuccess(carrying: payload) }
    }

    @Test
    func engineStatusResultEncodeIsNullAndTheClientRejectsIt() throws {
        let result = try EngineStatusResult(
            engineState: .starting,
            interfaceName: nil,
            metadata: nil,
            exitReason: nil,
            diagnostics: []
        )
        let payload = PayloadEncoders.engineStatusResultPayload(result)
        #expect(payload == .null)
        #expect(throws: ResponseDecodeError.malformed) { try clientDecodesSuccess(carrying: payload) }
    }

    @Test
    func engineStopResultEncodeIsNullAndTheClientRejectsIt() throws {
        let payload = PayloadEncoders.engineStopResultPayload(try EngineStopResult(engineState: .stopping))
        #expect(payload == .null)
        #expect(throws: ResponseDecodeError.malformed) { try clientDecodesSuccess(carrying: payload) }
    }

    @Test
    func engineStartResultDecodeThrowsInternalFailure() {
        #expect(throws: CodecSemanticError(.internalFailure)) {
            _ = try ResultPayloadDecoders.decodeEngineStart(.object(["engineState": .string("starting")]))
        }
    }

    @Test
    func engineStatusResultDecodeThrowsInternalFailure() {
        let value = JSONValue.object([
            "diagnostics": .array([]),
            "engineState": .string("starting"),
            "exitReason": .null,
            "interfaceName": .null,
            "metadata": .null,
        ])
        #expect(throws: CodecSemanticError(.internalFailure)) {
            _ = try ResultPayloadDecoders.decodeEngineStatus(value)
        }
    }

    @Test
    func engineStopResultDecodeThrowsInternalFailure() {
        #expect(throws: CodecSemanticError(.internalFailure)) {
            _ = try ResultPayloadDecoders.decodeEngineStop(.object(["engineState": .string("stopping")]))
        }
    }
}
