import Foundation
import PrivilegedIPC
@testable import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import HelperClient

// Route slice S4a, client side: route-slice-only wire values are accepted
// only on a session negotiated at the route-slice version.

private final class AnsweringTransport: PrivilegedIPCTransport, @unchecked Sendable {
    let selected: UInt16
    private let lock = NSLock()
    private var sent: [PrivilegedIPCOperation] = []
    var operations: [PrivilegedIPCOperation] { lock.withLock { sent } }
    init(selected: UInt16) { self.selected = selected }
    func send(_ request: Data) async throws -> Data {
        let decoded = WireEnvelopeCodec.decodeRequest(request)
        let requestID: RequestID, operation: PrivilegedIPCOperation
        switch consume decoded {
        case .generic(let frame):
            guard case .known(let known) = frame.operation else { throw CancellationError() }
            requestID = frame.requestID; operation = known
        case .engineStart(let frame):
            requestID = frame.requestID; operation = .engineStart
        default: throw CancellationError()
        }
        lock.withLock { sent.append(operation) }
        let body: ResponseBody
        switch operation {
        case .negotiate:
            body = .success(PayloadEncoders.negotiateResultPayload(try NegotiateResult(
                selectedProtocolVersion: selected, supportedProtocolVersions: try SupportedProtocolVersions(PrivilegedIPCWireContract.supportedProtocolVersions))))
        case .engineStart:
            body = .failure(.init(code: .routeSliceBusy, retryable: true))
        case .engineStatus:
            body = .success(PayloadEncoders.engineStatusResultPayload(try EngineStatusResult(
                engineState: .exited, interfaceName: nil, metadata: nil, exitReason: .networkApplyFailed, diagnostics: []),
                routeSlice: PrivilegedIPCWireContract.isRouteSlice(selected)))
        case .health:
            body = .success(PayloadEncoders.healthResultPayload(try activeHealth()))
        default: throw CancellationError()
        }
        return WireEnvelopeCodec.encodeResponseFrame(requestID: requestID, protocolVersion: operation == .negotiate ? 0 : selected,
                                                     operation: operation, body: body)
    }
}

private func activeHealth() throws -> HealthResult {
    try HealthResult(mode: .active, buildVersion: #require(HelperBuildVersion(rawValue: "0.0.1")), activeLeaseCount: 0)
}

private func startRequest() throws -> EngineStartRequest {
    try EngineStartRequest(
        profileID: ProfileID(), leaseID: LeaseID(), capability: LeaseCapability(copying: [UInt8](repeating: 0xC3, count: 32)),
        attemptID: AttemptID(), engineProtocol: .globalProtect,
        connectURL: #require(EngineConnectURL(rawValue: "https://vpn.example.com")),
        gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
        serverPin: #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")),
        cookie: SecretBytes(copying: Array("sentinel-cookie".utf8)), clientIdentity: nil)
}

private func statusRequest() throws -> EngineStatusRequest {
    EngineStatusRequest(profileID: ProfileID(), leaseID: LeaseID(),
                        capability: try LeaseCapability(copying: [UInt8](repeating: 0xC3, count: 32)), attemptID: AttemptID())
}

@Suite("Route slice: client gating of route-slice-only values")
struct RouteSliceClientTests {
    @Test("on a route-slice session the new error code and exit reason are delivered")
    func sliceSession() async throws {
        let client = try PrivilegedHelperClient(transport: AnsweringTransport(selected: PrivilegedIPCWireContract.routeSliceProtocolVersion))
        _ = try await client.negotiate()
        await #expect(throws: PrivilegedHelperClientError.protocolError(.init(code: .routeSliceBusy, retryable: true))) {
            try await client.startEngine(startRequest())
        }
        #expect(try await client.engineStatus(statusRequest()).exitReason == .networkApplyFailed)
    }

    @Test("on a v2 session a slice-only exit reason is a malformed response")
    func versionTwoSession() async throws {
        let client = try PrivilegedHelperClient(transport: AnsweringTransport(selected: 2))
        _ = try await client.negotiate()
        await #expect(throws: PrivilegedHelperClientError.malformedResponse) { try await client.engineStatus(statusRequest()) }
    }

    @Test("a route-slice app never falls back: against a v2 helper it sends no engine.start")
    func noFallbackStart() async throws {
        let transport = AnsweringTransport(selected: 2)
        let client = try PrivilegedHelperClient(transport: transport)
        _ = try await client.negotiate()
        await #expect(throws: PrivilegedHelperClientError.protocolError(.init(code: .noCommonProtocolVersion, retryable: false))) {
            try await client.startEngine(startRequest())
        }
        #expect(transport.operations == [.negotiate])
    }

    @Test("a helper that cannot start VPNs is incompatible, not ready", arguments: [UInt16(1), 2])
    func olderHelperIsNotReady(selected: UInt16) async throws {
        let transport = AnsweringTransport(selected: selected)
        let client = try PrivilegedHelperClient(transport: transport)
        await #expect(throws: PrivilegedHelperClientError.protocolError(.init(code: .noCommonProtocolVersion, retryable: false))) {
            _ = try await client.healthForStarting()
        }
        #expect(transport.operations == [.negotiate])
    }

    @Test("a helper that can start VPNs reports its health")
    func currentHelperIsReady() async throws {
        let transport = AnsweringTransport(selected: PrivilegedIPCWireContract.routeSliceProtocolVersion)
        let client = try PrivilegedHelperClient(transport: transport)
        let expected = try activeHealth()
        #expect(try await client.healthForStarting() == expected)
        #expect(transport.operations == [.negotiate, .health])
    }
}
