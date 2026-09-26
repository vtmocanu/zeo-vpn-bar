import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore

// The decode entry point's M1 stub fails closed. Sentinel values only: the
// stub still parses secret keys into strings before refusing the frame.

private let requestIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

private func frame(operation: String, payload: String, protocolVersion: UInt16 = 2) -> Data {
    Data("{\"operation\":\"\(operation)\",\"payload\":\(payload),\"protocolVersion\":\(protocolVersion),\"requestID\":\"\(requestIDString)\",\"wireEnvelopeVersion\":1}".utf8)
}

private enum Outcome: Equatable {
    case transport(PrivilegedIPCTransportErrorCode)
    case generic(FrameOperation)
    case engineStart
    case refused(FrameOperation, PrivilegedIPCErrorCode)
}

private func outcome(_ data: Data) -> Outcome {
    let result = WireEnvelopeCodec.decodeRequest(data)
    switch consume result {
    case .transportError(let code): return .transport(code)
    case .generic(let frame): return .generic(frame.operation)
    case .engineStart: return .engineStart
    case .refused(let refused): return .refused(refused.operation, refused.code)
    }
}

private let leasePayload = "{\"capability\":\"\(String(repeating: "A", count: 43))\",\"leaseID\":\"\(requestIDString)\",\"profileID\":\"\(requestIDString)\"}"

@Suite("Codec: the M1 decode stub fails closed")
struct RequestDecodeStubTests {
    @Test(arguments: ["cookie", "certificatePassphrase", "pkcs12Chunks"])
    func aSecretKeyOnAKnownOperationIsInvalidRequest(_ key: String) {
        let payload = "{\"\(key)\":\"sentinel\",\"leaseID\":\"\(requestIDString)\"}"
        #expect(outcome(frame(operation: "lease.query", payload: payload)) == .refused(.known(.leaseQuery), .invalidRequest))
        let nullValued = "{\"\(key)\":null}"
        #expect(outcome(frame(operation: "health", payload: nullValued)) == .refused(.known(.health), .invalidRequest))
    }

    @Test
    func aSecretKeyOnAnUnknownOperationIsUnknownOperation() {
        #expect(outcome(frame(operation: "bogus", payload: "{\"cookie\":\"sentinel\"}")) == .refused(.unknown, .unknownOperation))
    }

    @Test
    func engineStartIsAlwaysRefused() {
        #expect(outcome(frame(operation: "engine.start", payload: "{\"cookie\":\"sentinel\"}")) == .refused(.known(.engineStart), .invalidRequest))
        #expect(outcome(frame(operation: "engine.start", payload: "{}")) == .refused(.known(.engineStart), .invalidRequest))
    }

    @Test
    func secretFreeFramesDecodeAsBefore() {
        #expect(outcome(frame(operation: "lease.query", payload: leasePayload)) == .generic(.known(.leaseQuery)))
        #expect(outcome(frame(operation: "engine.status", payload: leasePayload)) == .generic(.known(.engineStatus)))
        #expect(outcome(frame(operation: "bogus", payload: "{}")) == .generic(.unknown))
        // A secret key nested below the payload's own members is not a secret path.
        #expect(outcome(frame(operation: "health", payload: "{\"nested\":{\"cookie\":\"x\"}}")) == .generic(.known(.health)))
    }

    @Test
    func transportErrorsPassThrough() {
        #expect(outcome(Data("{".utf8)) == .transport(.invalidFrame))
        let badWire = Data("{\"operation\":\"health\",\"payload\":{},\"protocolVersion\":1,\"requestID\":\"\(requestIDString)\",\"wireEnvelopeVersion\":2}".utf8)
        #expect(outcome(badWire) == .transport(.unsupportedWireEnvelope))
    }

    @Test
    func engineEncodersAreStubs() throws {
        let capability = try LeaseCapability(copying: [UInt8](repeating: 1, count: 32))
        let status = EngineStatusRequest(profileID: ProfileID(), leaseID: LeaseID(), capability: capability.duplicate(), attemptID: AttemptID())
        #expect(throws: CodecSemanticError(.internalFailure)) {
            _ = try WireEnvelopeCodec.encodeEngineStatusRequest(requestID: RequestID(), protocolVersion: 2, request: status)
        }
        let stop = EngineStopRequest(profileID: ProfileID(), leaseID: LeaseID(), capability: capability.duplicate(), attemptID: AttemptID())
        #expect(throws: CodecSemanticError(.internalFailure)) {
            _ = try WireEnvelopeCodec.encodeEngineStopRequest(requestID: RequestID(), protocolVersion: 2, request: stop)
        }
        let start = try EngineStartRequest(
            profileID: ProfileID(),
            leaseID: LeaseID(),
            capability: capability.duplicate(),
            attemptID: AttemptID(),
            engineProtocol: .globalProtect,
            connectURL: #require(EngineConnectURL(rawValue: "https://vpn.example.com")),
            gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
            serverPin: #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")),
            cookie: SecretBytes(copying: Array("sentinel".utf8)),
            clientIdentity: nil
        )
        #expect(throws: CodecSemanticError(.internalFailure)) {
            _ = try WireEnvelopeCodec.encodeEngineStartRequest(requestID: RequestID(), protocolVersion: 2, request: start)
        }
    }
}
