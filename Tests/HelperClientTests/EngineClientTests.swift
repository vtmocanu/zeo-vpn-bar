import Foundation
import PrivilegedIPC
@testable import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import HelperClient

// The client's engine calls: version gating without sending, results through
// the real helper decode, error mapping, and the wipe of the one `Data` copy
// of each secret-bearing frame. Sentinel values only.

private let pinString = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let sentinelCookie = "sentinel-cookie-7f3a"

/// A transport that keeps every request it is sent, as a transport that
/// bridges or stores the `Data` would, and records its storage address.
private final class RetainingTransport: PrivilegedIPCTransport, @unchecked Sendable {
    typealias Responder = @Sendable (Data) throws -> Data

    private let lock = NSLock()
    private let responder: Responder
    private var requests: [Data] = []
    private var addresses: [Int] = []

    init(responder: @escaping Responder) {
        self.responder = responder
    }

    var retained: [Data] { lock.withLock { requests } }
    var sentAddresses: [Int] { lock.withLock { addresses } }

    func send(_ request: Data) async throws -> Data {
        let address = request.withUnsafeBytes { Int(bitPattern: $0.baseAddress) }
        lock.withLock {
            requests.append(request)
            addresses.append(address)
        }
        return try responder(request)
    }
}

private enum TransportDown: Error { case down }

/// A transport that bridges each request to `NSData` and keeps the bridge.
private final class BridgingTransport: PrivilegedIPCTransport, @unchecked Sendable {
    private let lock = NSLock()
    private let responder: RetainingTransport.Responder
    private var bridges: [NSData] = []

    init(responder: @escaping RetainingTransport.Responder) {
        self.responder = responder
    }

    var kept: [NSData] { lock.withLock { bridges } }

    func send(_ request: Data) async throws -> Data {
        let bridge = request as NSData
        lock.withLock { bridges.append(bridge) }
        return try responder(request)
    }
}

/// The engine protocol version this build's client starts engines on: a
/// route-slice build starts only on the route-slice version.
#if ZEOVPN_ROUTE_SLICE
private let engineVersion = PrivilegedIPCWireContract.routeSliceProtocolVersion
#else
private let engineVersion: UInt16 = 2
#endif

/// A codec-level helper that negotiates `selected` and answers the engine
/// operations through the real request decode.
private func fakeHelper(
    selected: UInt16 = engineVersion,
    status: EngineStatusResult? = nil,
    override: (@Sendable (PrivilegedIPCOperation, RequestID) -> Data?)? = nil
) -> RetainingTransport.Responder {
    { request in
        let decoded = WireEnvelopeCodec.decodeRequest(request)
        let requestID: RequestID
        let operation: PrivilegedIPCOperation
        var startCookie: [UInt8]?
        switch consume decoded {
        case .generic(let frame):
            guard case .known(let known) = frame.operation else { throw TransportDown.down }
            requestID = frame.requestID
            operation = known
        case .engineStart(let frame):
            requestID = frame.requestID
            operation = .engineStart
            startCookie = frame.takeRequest().withCookieBytes { Array($0) }
        default:
            throw TransportDown.down
        }
        if let replaced = override?(operation, requestID) { return replaced }
        let result: JSONValue
        switch operation {
        case .negotiate:
            let versions = try SupportedProtocolVersions(Set(PrivilegedIPCWireContract.supportedProtocolVersions + [selected]).sorted())
            result = PayloadEncoders.negotiateResultPayload(
                try NegotiateResult(selectedProtocolVersion: selected, supportedProtocolVersions: versions)
            )
        case .engineStart:
            guard startCookie == Array(sentinelCookie.utf8) else { throw TransportDown.down }
            result = PayloadEncoders.engineStartResultPayload(try EngineStartResult(engineState: .starting))
        case .engineStatus:
            let fallback = try EngineStatusResult(engineState: .starting, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: [])
            result = PayloadEncoders.engineStatusResultPayload(
                status ?? fallback, routeSlice: PrivilegedIPCWireContract.isRouteSlice(selected),
                openVPN: PrivilegedIPCWireContract.hasOpenVPN(selected))
        case .engineStop:
            result = PayloadEncoders.engineStopResultPayload(try EngineStopResult(engineState: .stopping))
        default:
            throw TransportDown.down
        }
        return WireEnvelopeCodec.encodeResponseFrame(
            requestID: requestID,
            protocolVersion: operation == .negotiate ? 0 : selected,
            operation: operation,
            body: .success(result)
        )
    }
}

private func startRequest() throws -> EngineStartRequest {
    try EngineStartRequest(
        profileID: ProfileID(),
        leaseID: LeaseID(),
        capability: LeaseCapability(copying: [UInt8](repeating: 0xC3, count: 32)),
        attemptID: AttemptID(),
        engineProtocol: .globalProtect,
        connectURL: #require(EngineConnectURL(rawValue: "https://vpn.example.com")),
        gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
        serverPin: #require(ServerPin(rawValue: pinString)),
        cookie: SecretBytes(copying: Array(sentinelCookie.utf8)),
        clientIdentity: nil
    )
}

private func statusRequest() throws -> EngineStatusRequest {
    EngineStatusRequest(
        profileID: ProfileID(), leaseID: LeaseID(),
        capability: try LeaseCapability(copying: [UInt8](repeating: 0xC3, count: 32)), attemptID: AttemptID()
    )
}

private func stopRequest() throws -> EngineStopRequest {
    EngineStopRequest(
        profileID: ProfileID(), leaseID: LeaseID(),
        capability: try LeaseCapability(copying: [UInt8](repeating: 0xC3, count: 32)), attemptID: AttemptID()
    )
}

@Suite("Client: engine operations")
struct EngineClientTests {
    @Test
    func engineCallsRoundTripThroughTheHelperDecode() async throws {
        let line = try #require(EngineDiagnosticLine(rawValue: "tunnel up"))
        let status = try EngineStatusResult(
            engineState: .up,
            interfaceName: #require(TunnelInterfaceName(rawValue: "utun300")),
            metadata: sampleMetadata(),
            exitReason: nil,
            diagnostics: [line]
        )
        let transport = RetainingTransport(responder: fakeHelper(status: status))
        let client = try PrivilegedHelperClient(transport: transport)
        try await client.negotiate()
        #expect(try await client.startEngine(startRequest()) == EngineStartResult(engineState: .starting))
        #expect(try await client.engineStatus(statusRequest()) == status)
        #expect(try await client.stopEngine(stopRequest()) == EngineStopResult(engineState: .stopping))
        #expect(transport.retained.count == 4)
    }

    @Test
    func aVersionOneOrUnnegotiatedSessionSendsNothing() async throws {
        let transport = RetainingTransport(responder: fakeHelper(selected: 1))
        let client = try PrivilegedHelperClient(transport: transport)
        let unknown = PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .unknownOperation))
        // Before negotiation, the helper's own answer for that state (A16 item 18).
        let notNegotiated = PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .notNegotiated))
        await #expect(throws: notNegotiated) { _ = try await client.startEngine(startRequest()) }
        await #expect(throws: notNegotiated) { _ = try await client.engineStatus(statusRequest()) }
        await #expect(throws: notNegotiated) { _ = try await client.stopEngine(stopRequest()) }
        #expect(transport.retained.isEmpty)
        try await client.negotiate()
        #expect(transport.retained.count == 1)
        await #expect(throws: unknown) { _ = try await client.startEngine(startRequest()) }
        await #expect(throws: unknown) { _ = try await client.engineStatus(statusRequest()) }
        await #expect(throws: unknown) { _ = try await client.stopEngine(stopRequest()) }
        #expect(transport.retained.count == 1)
    }

    @Test
    func helperErrorsAndMalformedResultsMap() async throws {
        let transport = RetainingTransport(responder: fakeHelper(override: { operation, requestID in
            switch operation {
            case .engineStart:
                WireEnvelopeCodec.encodeResponseFrame(
                    requestID: requestID, protocolVersion: engineVersion, operation: .engineStart,
                    body: .failure(CodecErrorCatalog.payload(for: .conflict))
                )
            case .engineStatus:
                WireEnvelopeCodec.encodeResponseFrame(
                    requestID: requestID, protocolVersion: engineVersion, operation: .engineStatus,
                    body: .success(.object(["engineState": .string("up")]))
                )
            case .engineStop:
                // Correlated to another request.
                WireEnvelopeCodec.encodeResponseFrame(
                    requestID: RequestID(), protocolVersion: engineVersion, operation: .engineStop,
                    body: .success(.object(["engineState": .string("stopping")]))
                )
            default:
                nil
            }
        }))
        let client = try PrivilegedHelperClient(transport: transport)
        try await client.negotiate()
        await #expect(throws: PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .conflict))) {
            _ = try await client.startEngine(startRequest())
        }
        await #expect(throws: PrivilegedHelperClientError.malformedResponse) { _ = try await client.engineStatus(statusRequest()) }
        await #expect(throws: PrivilegedHelperClientError.requestIDMismatch) { _ = try await client.stopEngine(stopRequest()) }
    }

    /// Carries a descriptor and answers an OpenVPN start; everything else is
    /// `fakeHelper`'s.
    private final class ChannelTransport: PrivilegedIPCTransport, @unchecked Sendable {
        let plain: RetainingTransport
        private let lock = NSLock()
        private var requests: [Data] = []
        private var channels: [FileHandle] = []
        private var interruptions: UInt64 = 0

        var helperConnection: HelperConnectionNumber { lock.withLock { HelperConnectionNumber(interruptions: interruptions) } }
        func interrupt() { lock.withLock { interruptions += 1 } }

        init(selected: UInt16) { plain = RetainingTransport(responder: fakeHelper(selected: selected)) }

        var carried: (requests: [Data], channels: [FileHandle]) { lock.withLock { (requests, channels) } }

        func send(_ request: Data) async throws -> Data { try await plain.send(request) }

        func send(_ request: Data, channel: FileHandle, over connection: HelperConnectionNumber) async throws -> Data {
            guard connection.interruptions == helperConnection.interruptions,
                  case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request) else { throw TransportDown.down }
            _ = try RequestPayloadDecoders.decodeEngineStartOpenVPN(frame.payload)
            lock.withLock {
                requests.append(request)
                channels.append(channel)
            }
            return WireEnvelopeCodec.encodeResponseFrame(
                requestID: frame.requestID, protocolVersion: frame.protocolVersion, operation: .engineStartOpenVPN,
                body: .success(PayloadEncoders.engineStartOpenVPNResultPayload(
                    try EngineStartOpenVPNResult(engineState: .starting, number: [UInt8](repeating: 9, count: 32)))))
        }
    }

    private func openVPNRequest() throws -> EngineStartOpenVPNRequest {
        try EngineStartOpenVPNRequest(
            profileID: ProfileID(), leaseID: LeaseID(), capability: LeaseCapability(copying: [UInt8](repeating: 0xC3, count: 32)),
            attemptID: AttemptID(), server: VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: .udp,
            gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
            trustDigest: #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32))),
            excludedRoutes: [])
    }

    /// The versions are given here, because only a build with OpenVPN offers them.
    @Test
    func anOpenVPNStartGoesWithItsDescriptorAndOnlyToAHelperThatHasIt() async throws {
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion, openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
        let versions: [UInt16] = [1, 2, slice, openVPN]
        let transport = ChannelTransport(selected: openVPN), channel = FileHandle.nullDevice
        let client = try PrivilegedHelperClient(transport: transport, supportedProtocolVersions: versions)
        try await client.negotiate()
        #expect(try await client.startOpenVPNEngine(openVPNRequest(), channel: channel).number == [UInt8](repeating: 9, count: 32))
        #expect(transport.carried.channels.count == 1 && transport.carried.channels.first === channel)
        #expect(transport.carried.requests.first?.allSatisfy { $0 == 0 } == true, "the capability is still in the frame")
        #expect(transport.plain.retained.count == 1)

        for selected in [1, 2, slice] {
            let older = ChannelTransport(selected: selected)
            let client = try PrivilegedHelperClient(transport: older, supportedProtocolVersions: versions)
            try await client.negotiate()
            await #expect(throws: PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .unknownOperation))) {
                _ = try await client.startOpenVPNEngine(openVPNRequest(), channel: channel)
            }
            #expect(older.carried.requests.isEmpty && older.plain.retained.count == 1)
        }
    }

    /// The version was agreed on the first connection. An ordinary request
    /// opens the second one, to a helper that may not have the method.
    @Test
    func anOpenVPNStartGoesOnlyToTheHelperThatAgreedOnIt() async throws {
        let openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
        let first = ChannelTransport(selected: openVPN), second = ChannelTransport(selected: openVPN)
        let opened = OpenedConnections([first, second])
        let client = try PrivilegedHelperClient(
            transport: ReopeningTransport { opened.next($0) }, supportedProtocolVersions: [1, 2, openVPN])
        try await client.negotiate()
        opened.endLatest()
        _ = try? await client.health()
        #expect(second.plain.retained.count == 1)
        await #expect(throws: PrivilegedHelperClientError.helperUnavailableOrUntrusted) {
            _ = try await client.startOpenVPNEngine(openVPNRequest(), channel: .nullDevice)
        }
        #expect(first.carried.requests.isEmpty && second.carried.requests.isEmpty)
        try await client.negotiate()
        _ = try await client.startOpenVPNEngine(openVPNRequest(), channel: .nullDevice)
        #expect(first.carried.requests.isEmpty && second.carried.requests.count == 1)
        // The helper ends and is started again on the same connection.
        second.interrupt()
        await #expect(throws: PrivilegedHelperClientError.helperUnavailableOrUntrusted) {
            _ = try await client.startOpenVPNEngine(openVPNRequest(), channel: .nullDevice)
        }
        #expect(second.carried.requests.count == 1)
        try await client.negotiate()
        _ = try await client.startOpenVPNEngine(openVPNRequest(), channel: .nullDevice)
        #expect(second.carried.requests.count == 2)
    }

    private final class OpenedConnections: @unchecked Sendable {
        private let lock = NSLock()
        private var waiting: [ChannelTransport]
        private var report: (@Sendable () -> Void)?

        init(_ transports: [ChannelTransport]) { waiting = transports }

        func next(_ invalidated: @escaping @Sendable () -> Void) -> (any PrivilegedIPCTransport)? {
            lock.withLock {
                report = invalidated
                return waiting.isEmpty ? nil : waiting.removeFirst()
            }
        }

        func endLatest() { lock.withLock { report }?() }
    }

    /// R N6: a transport that retains the `Data` still sees it wiped, at the
    /// same storage address it was sent at, on success and on a throw.
    @Test
    func theSentFrameIsWipedInPlaceEvenWhenRetained() async throws {
        let failing = RetainingTransport(responder: { request in
            if WireEnvelopeCodec.decodeRequestFrame(request).isNegotiate {
                return try fakeHelper()(request)
            }
            throw TransportDown.down
        })
        for (transport, throwsOnSend) in [(RetainingTransport(responder: fakeHelper()), false), (failing, true)] {
            let client = try PrivilegedHelperClient(transport: transport)
            try await client.negotiate()
            if throwsOnSend {
                await #expect(throws: PrivilegedHelperClientError.helperUnavailableOrUntrusted) {
                    _ = try await client.startEngine(startRequest())
                }
            } else {
                _ = try await client.startEngine(startRequest())
            }
            let frame = try #require(transport.retained.last)
            let sentAddress = try #require(transport.sentAddresses.last)
            #expect(frame.count > 100)
            #expect(frame.withUnsafeBytes { Int(bitPattern: $0.baseAddress) } == sentAddress)
            #expect(frame.allSatisfy { $0 == 0 }, "the retained frame still holds bytes")
            // The negotiate frame is plain and is not wiped.
            #expect(transport.retained.first?.allSatisfy { $0 == 0 } == false)
        }
    }

    /// A7 item 9, K01: a transport that bridges the frame to `NSData` (as
    /// XPC does) and keeps it sees zeros after the call.
    @Test
    func aBridgedAndRetainedFrameIsWiped() async throws {
        let bridged = BridgingTransport(responder: fakeHelper())
        let client = try PrivilegedHelperClient(transport: bridged)
        try await client.negotiate()
        _ = try await client.startEngine(startRequest())
        let kept = try #require(bridged.kept.last)
        #expect(kept.length > 100)
        #expect((kept as Data).allSatisfy { $0 == 0 })
    }

    /// A7 item 9, R15: a reply for another operation is malformed.
    @Test
    func aReplyForAnotherOperationIsMalformed() async throws {
        let transport = RetainingTransport(responder: fakeHelper(override: { operation, requestID in
            guard operation == .engineStop else { return nil }
            return WireEnvelopeCodec.encodeResponseFrame(
                requestID: requestID, protocolVersion: engineVersion, operation: .engineStatus,
                body: .success(.object(["engineState": .string("stopping")]))
            )
        }))
        let client = try PrivilegedHelperClient(transport: transport)
        try await client.negotiate()
        await #expect(throws: PrivilegedHelperClientError.malformedResponse) { _ = try await client.stopEngine(stopRequest()) }
    }

    @Test
    func wipeZeroesSharedStorageWithoutACopy() {
        let original = Data((0..<256).map { UInt8($0) })
        let alias = original
        let address = alias.withUnsafeBytes { Int(bitPattern: $0.baseAddress) }
        PrivilegedHelperClient.wipe(original)
        #expect(alias.allSatisfy { $0 == 0 })
        #expect(alias.withUnsafeBytes { Int(bitPattern: $0.baseAddress) } == address)
    }
}

private extension RequestFrameResult {
    var isNegotiate: Bool {
        if case .decoded(let frame) = self, frame.operation == .known(.negotiate) { return true }
        return false
    }
}

/// A dual-stack metadata record.
private func sampleMetadata() throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: #require(IPAddressLiteral(rawValue: "198.51.100.2")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.0"))),
        ipv6: nil,
        mtu: 1_400,
        dnsServers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))],
        defaultDomain: #require(DNSDomain(rawValue: "example.com")),
        splitDNSDomains: [],
        ipv4SplitInclude: [#require(IPPrefix(rawValue: "192.0.2.0/24"))],
        ipv4SplitExclude: [],
        ipv6SplitInclude: [],
        ipv6SplitExclude: [],
        gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
        overflow: []
    )
}
