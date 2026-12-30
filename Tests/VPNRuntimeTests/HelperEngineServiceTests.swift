import Foundation
import HelperClient
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
import VPNRuntime

// A route-slice client starts engines only on a slice session.
#if ZEOVPN_ROUTE_SLICE
private let sessionVersion = PrivilegedIPCWireContract.routeSliceProtocolVersion
private let supportedVersions: [UInt16] = [1, 2, PrivilegedIPCWireContract.routeSliceProtocolVersion]
private let routeSlice = true
#else
private let sessionVersion: UInt16 = 2
private let supportedVersions: [UInt16] = [1, 2]
private let routeSlice = false
#endif

actor EngineWireTransport: PrivilegedIPCTransport {
    enum Mode: Sendable {
        case normal, down, malformed, wrongID, refused
    }
    private var mode: Mode = .normal
    private(set) var operations: [PrivilegedIPCOperation] = []
    func setMode(_ mode: Mode) { self.mode = mode }

    func send(_ bytes: Data) async throws -> Data {
        let decoded = WireEnvelopeCodec.decodeRequest(bytes)
        let id: RequestID
        let operation: PrivilegedIPCOperation
        switch consume decoded {
        case .generic(let frame):
            id = frame.requestID
            guard case .known(let op) = frame.operation else { throw PrivilegedHelperClientError.malformedResponse }
            operation = op
        case .engineStart(let frame): id = frame.requestID; operation = .engineStart
        default: throw PrivilegedHelperClientError.malformedResponse
        }
        operations.append(operation)
        if mode == .down { throw PrivilegedHelperClientError.helperUnavailableOrUntrusted }
        if mode == .malformed { return Data([0xff]) }
        if mode == .refused {
            return WireEnvelopeCodec.encodeResponseFrame(requestID: id, protocolVersion: sessionVersion, operation: operation,
                body: .failure(CodecErrorCatalog.payload(for: .conflict)))
        }
        let payload: JSONValue
        switch operation {
        case .negotiate:
            payload = PayloadEncoders.negotiateResultPayload(try NegotiateResult(selectedProtocolVersion: sessionVersion, supportedProtocolVersions: SupportedProtocolVersions(supportedVersions)))
        case .engineStart: payload = PayloadEncoders.engineStartResultPayload(try EngineStartResult(engineState: .starting))
        case .engineStatus:
            payload = PayloadEncoders.engineStatusResultPayload(try EngineStatusResult(engineState: .starting, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: []),
                                                                 routeSlice: routeSlice)
        case .engineStop: payload = PayloadEncoders.engineStopResultPayload(try EngineStopResult(engineState: .exited))
        default: throw PrivilegedHelperClientError.malformedResponse
        }
        return WireEnvelopeCodec.encodeResponseFrame(requestID: mode == .wrongID ? RequestID() : id,
            protocolVersion: operation == .negotiate ? 0 : sessionVersion, operation: operation, body: .success(payload))
    }
}

@Suite("Runtime: client forwards engine operations", .timeLimit(.minutes(1)))
struct HelperEngineServiceTests {
    private func lease(_ client: PrivilegedHelperClient) throws -> EngineLeaseHandle {
        EngineLeaseHandle(profileID: ProfileID(), leaseID: LeaseID(), attemptID: AttemptID(),
            capability: try LeaseCapability(copying: Array(repeating: 0x5a, count: 32)), service: client)
    }

    @Test func allThreeCallsTraverseTheRealClientCodec() async throws {
        let transport = EngineWireTransport()
        let client = try PrivilegedHelperClient(transport: transport)
        try await client.negotiate()
        let handle = try lease(client)
        let start = try EngineStartParameters(engineProtocol: .anyConnect,
            connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!, gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!,
            serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
            cookie: SecretBytes(copying: Array("fixture-cookie".utf8)), clientIdentity: nil)
        if case .success(let result) = await handle.start(start) { #expect(result.engineState == .starting) }
        else { Issue.record("start not forwarded") }
        if case .success(let result) = await handle.status() { #expect(result.engineState == .starting) }
        else { Issue.record("status not forwarded") }
        if case .success(let result) = await handle.stop() { #expect(result.engineState == .exited) }
        else { Issue.record("stop not forwarded") }
        #expect(await transport.operations == [.negotiate, .engineStart, .engineStatus, .engineStop])
    }

    @Test(arguments: [
        (EngineWireTransport.Mode.down, HelperFailure.unavailable),
        (.malformed, .malformedResponse), (.wrongID, .requestIDMismatch), (.refused, .protocolError(.conflict)),
    ])
    func closedClientErrorsRemainFailures(_ mode: EngineWireTransport.Mode, _ expected: HelperFailure) async throws {
        let transport = EngineWireTransport()
        let client = try PrivilegedHelperClient(transport: transport)
        try await client.negotiate()
        await transport.setMode(mode)
        let handle = try lease(client)
        let start = try EngineStartParameters(engineProtocol: .anyConnect,
            connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!, gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!,
            serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
            cookie: SecretBytes(copying: Array("fixture-cookie".utf8)), clientIdentity: nil)
        if case .failed(let failure) = await handle.start(start) { #expect(failure == expected) }
        else { Issue.record("start failure became success") }
        if case .failed(let failure) = await handle.status() { #expect(failure == expected) }
        else { Issue.record("status failure became success") }
        if case .failed(let failure) = await handle.stop() { #expect(failure == expected) }
        else { Issue.record("stop failure became success") }
        #expect(await transport.operations == [.negotiate, .engineStart, .engineStatus, .engineStop])
    }
}
