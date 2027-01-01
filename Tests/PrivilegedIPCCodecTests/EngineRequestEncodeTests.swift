import Foundation
import PrivilegedIPC
@testable import PrivilegedIPCCodec
import Testing
import VPNCore

// The engine request encoders: golden bytes, agreement with the plain
// canonical writer, round trips through the helper's decode, and no secret on
// the plain-writer path. Sentinel values only.

private let requestIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private let profileString = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let leaseString = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
private let attemptString = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
private let pinString = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let capabilityBytes = (0..<32).map { UInt8($0) }
private let pkcs12Bytes: [UInt8] = (0..<4_000).map { UInt8(truncatingIfNeeded: $0 &* 13 &+ 5) }

private func text(_ secret: borrowing SecretBytes) -> String {
    secret.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
}

private func requestID() throws -> RequestID { try #require(RequestID(rawValue: requestIDString)) }

private func startRequest(
    cookie: String = "sentinel-cookie-7f3a",
    identity: (passphrase: [UInt8], pkcs12: [UInt8])? = nil,
    excludedRoutes: [String] = [],
    includedRoutes: [String] = [],
    extraDomains: [String] = [],
    dnsServers: [String] = [],
    connectURL: String = "https://vpn.example.com/gateway",
    gateways: ProfileGateways? = nil,
    usesGatewayNames: Bool = true,
    usesGatewayRoutes: Bool = true
) throws -> EngineStartRequest {
    let clientIdentity: EngineClientIdentity? = try identity.map {
        try EngineClientIdentity(passphrase: SecretBytes(copying: $0.passphrase), pkcs12: SecretBytes(copying: $0.pkcs12))
    }
    return try EngineStartRequest(
        profileID: #require(ProfileID(rawValue: profileString)),
        leaseID: #require(LeaseID(rawValue: leaseString)),
        capability: LeaseCapability(copying: capabilityBytes),
        attemptID: #require(AttemptID(rawValue: attemptString)),
        engineProtocol: identity == nil ? .globalProtect : .anyConnect,
        connectURL: #require(EngineConnectURL(rawValue: connectURL)),
        gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
        serverPin: #require(ServerPin(rawValue: pinString)),
        cookie: SecretBytes(copying: Array(cookie.utf8)),
        clientIdentity: clientIdentity,
        excludedRoutes: excludedRoutes.map { try #require(IPPrefix(rawValue: $0)) },
        includedRoutes: includedRoutes.map { try #require(IPPrefix(rawValue: $0)) },
        extraDomains: extraDomains.map { try #require(DNSDomain(rawValue: $0)) },
        dnsServers: dnsServers.map { try #require(IPAddressLiteral(rawValue: $0)) },
        gateways: gateways,
        usesGatewayNames: usesGatewayNames,
        usesGatewayRoutes: usesGatewayRoutes
    )
}

private func statusRequest() throws -> EngineStatusRequest {
    try EngineStatusRequest(
        profileID: #require(ProfileID(rawValue: profileString)),
        leaseID: #require(LeaseID(rawValue: leaseString)),
        capability: LeaseCapability(copying: capabilityBytes),
        attemptID: #require(AttemptID(rawValue: attemptString))
    )
}

private func stopRequest() throws -> EngineStopRequest {
    try EngineStopRequest(
        profileID: #require(ProfileID(rawValue: profileString)),
        leaseID: #require(LeaseID(rawValue: leaseString)),
        capability: LeaseCapability(copying: capabilityBytes),
        attemptID: #require(AttemptID(rawValue: attemptString))
    )
}

private let capabilityText = Base64URLCodec.encode(capabilityBytes)

@Suite("Codec: engine request encoders")
struct EngineRequestEncodeTests {
    @Test
    func startWithoutIdentityGoldenBytes() throws {
        let frame = try WireEnvelopeCodec.encodeEngineStartRequest(requestID: requestID(), protocolVersion: 2, request: startRequest())
        #expect(text(frame) == """
        {"operation":"engine.start","payload":{"attemptID":"\(attemptString)","capability":"\(capabilityText)","certificatePassphrase":null,"connectURL":"https://vpn.example.com/gateway","cookie":"sentinel-cookie-7f3a","gatewayAddress":"203.0.113.1","leaseID":"\(leaseString)","pkcs12Chunks":null,"profileID":"\(profileString)","protocol":"globalProtect","serverPin":"\(pinString)"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
    }

    @Test
    func startWithIdentityGoldenBytes() throws {
        let passphrase = Array("sentinel-passphrase".utf8)
        let request = try startRequest(identity: (passphrase, pkcs12Bytes))
        let frame = try WireEnvelopeCodec.encodeEngineStartRequest(requestID: requestID(), protocolVersion: 2, request: request)
        let first = Base64URLCodec.encode(Array(pkcs12Bytes[0..<3_072]))
        let second = Base64URLCodec.encode(Array(pkcs12Bytes[3_072...]))
        #expect(first.utf8.count == 4_096)
        #expect(text(frame) == """
        {"operation":"engine.start","payload":{"attemptID":"\(attemptString)","capability":"\(capabilityText)","certificatePassphrase":"\(Base64URLCodec.encode(passphrase))","connectURL":"https://vpn.example.com/gateway","cookie":"sentinel-cookie-7f3a","gatewayAddress":"203.0.113.1","leaseID":"\(leaseString)","pkcs12Chunks":["\(first)","\(second)"],"profileID":"\(profileString)","protocol":"anyConnect","serverPin":"\(pinString)"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
    }

    @Test
    func statusAndStopGoldenBytes() throws {
        let status = try WireEnvelopeCodec.encodeEngineStatusRequest(requestID: requestID(), protocolVersion: 2, request: statusRequest())
        #expect(text(status) == """
        {"operation":"engine.status","payload":{"attemptID":"\(attemptString)","capability":"\(capabilityText)","leaseID":"\(leaseString)","profileID":"\(profileString)"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        let stop = try WireEnvelopeCodec.encodeEngineStopRequest(requestID: requestID(), protocolVersion: 2, request: stopRequest())
        #expect(text(stop) == """
        {"operation":"engine.stop","payload":{"attemptID":"\(attemptString)","capability":"\(capabilityText)","leaseID":"\(leaseString)","profileID":"\(profileString)"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
    }

    @Test
    func reconnectGoldenBytesAndRoundTrip() throws {
        let stop = try stopRequest()
        let request = EngineReconnectRequest(profileID: stop.profileID, leaseID: stop.leaseID,
                                             capability: try LeaseCapability(copying: capabilityBytes), attemptID: stop.attemptID)
        let frame = try WireEnvelopeCodec.encodeEngineReconnectRequest(requestID: requestID(), protocolVersion: 2, request: request)
        #expect(text(frame) == """
        {"operation":"engine.reconnect","payload":{"attemptID":"\(attemptString)","capability":"\(capabilityText)","leaseID":"\(leaseString)","profileID":"\(profileString)"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        guard case .decoded(let decoded) = WireEnvelopeCodec.decodeRequestFrame(frame.withUnsafeBytes { Data($0) }) else {
            Issue.record("expected a decoded reconnect frame"); return
        }
        let read = try RequestPayloadDecoders.decodeEngineReconnect(decoded.payload)
        #expect(read.attemptID.rawValue == attemptString)
        #expect(read.withCapabilityBytes { Array($0) } == capabilityBytes)
    }

    private static let digestText = OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32)

    private func openVPNRequest(_ gateways: ProfileGateways? = nil) throws -> EngineStartOpenVPNRequest {
        try EngineStartOpenVPNRequest(
            profileID: #require(ProfileID(rawValue: profileString)),
            leaseID: #require(LeaseID(rawValue: leaseString)),
            capability: LeaseCapability(copying: capabilityBytes),
            attemptID: #require(AttemptID(rawValue: attemptString)),
            server: VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: .tcp,
            gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
            trustDigest: #require(OpenVPNTrustDigest(rawValue: Self.digestText)),
            excludedRoutes: [#require(IPPrefix(rawValue: "192.0.2.0/24"))],
            includedRoutes: [#require(IPPrefix(rawValue: "198.51.100.0/24"))],
            extraDomains: [#require(DNSDomain(rawValue: "a.example"))],
            dnsServers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))],
            gateways: gateways, usesGatewayRoutes: false
        )
    }

    private func openVPNGateways() throws -> ProfileGateways {
        let digest = try #require(OpenVPNTrustDigest(rawValue: Self.digestText))
        return try #require(ProfileGateways(
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 1_194), VPNEndpoint(host: "backup.example.com", port: 443)],
            checks: [.openVPNTrust(digest)]))
    }

    @Test
    func openVPNStartGoldenBytesAndRoundTrip() throws {
        let version = PrivilegedIPCWireContract.openVPNProtocolVersion
        let frame = try WireEnvelopeCodec.encodeEngineStartOpenVPNRequest(
            requestID: requestID(), protocolVersion: version, request: openVPNRequest(openVPNGateways()))
        #expect(text(frame) == """
        {"operation":"engine.startOpenVPN","payload":{"attemptID":"\(attemptString)","capability":"\(capabilityText)","dnsServers":["198.51.100.53"],"excludedRoutes":["192.0.2.0/24"],"extraDomains":["a.example"],"gatewayAddress":"203.0.113.1","gateways":{"endpoints":[{"host":"vpn.example.com","port":1194},{"host":"backup.example.com","port":443}],"keys":["\(Self.digestText)"]},"host":"vpn.example.com","includedRoutes":["198.51.100.0/24"],"leaseID":"\(leaseString)","port":1194,"profileID":"\(profileString)","transport":"tcp-client","trustDigest":"\(Self.digestText)","usesGatewayNames":true,"usesGatewayRoutes":false},"protocolVersion":\(version),"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        // The helper's own decode: no secret path, so a generic frame.
        let result = WireEnvelopeCodec.decodeRequest(frame.withUnsafeBytes { Data($0) })
        guard case .generic(let decoded) = consume result else { Issue.record("expected a generic frame"); return }
        #expect(decoded.operation == .known(.engineStartOpenVPN))
        let read = try RequestPayloadDecoders.decodeEngineStartOpenVPN(decoded.payload)
        #expect(read.profileID.rawValue == profileString && read.leaseID.rawValue == leaseString && read.attemptID.rawValue == attemptString)
        #expect(try read.server == VPNEndpoint(host: "vpn.example.com", port: 1_194) && read.transport == .tcp)
        #expect(read.gatewayAddress.rawValue == "203.0.113.1" && read.trustDigest.rawValue == Self.digestText)
        #expect(read.excludedRoutes.map(\.rawValue) == ["192.0.2.0/24"] && read.includedRoutes.map(\.rawValue) == ["198.51.100.0/24"])
        #expect(read.extraDomains.map(\.rawValue) == ["a.example"] && read.dnsServers.map(\.rawValue) == ["198.51.100.53"])
        #expect(try read.gateways == openVPNGateways())
        #expect(read.usesGatewayNames && !read.usesGatewayRoutes)
        #expect(read.withCapabilityBytes { Array($0) } == capabilityBytes)
    }

    @Test("a session without OpenVPN gets no frame", arguments: [2, PrivilegedIPCWireContract.routeSliceProtocolVersion])
    func openVPNStartNeedsItsVersion(version: UInt16) {
        #expect(throws: CodecSemanticError(.invalidArgument)) {
            _ = try WireEnvelopeCodec.encodeEngineStartOpenVPNRequest(requestID: requestID(), protocolVersion: version, request: openVPNRequest())
        }
    }

    @Test
    func damagedOpenVPNStartsAreRefused() throws {
        let version = PrivilegedIPCWireContract.openVPNProtocolVersion
        let frame = try WireEnvelopeCodec.encodeEngineStartOpenVPNRequest(requestID: requestID(), protocolVersion: version, request: openVPNRequest())
        guard case .decoded(let decoded) = WireEnvelopeCodec.decodeRequestFrame(frame.withUnsafeBytes { Data($0) }),
              case .object(let members) = decoded.payload else { Issue.record("expected a decoded frame"); return }
        func code(_ key: String, _ value: JSONValue?) -> PrivilegedIPCErrorCode? {
            var members = members
            members[key] = value
            do { _ = try RequestPayloadDecoders.decodeEngineStartOpenVPN(.object(members)) } catch { return (error as? CodecSemanticError)?.code }
            return nil
        }
        #expect(code("host", members["host"]) == nil)
        func gateways(_ host: String, _ key: String) -> JSONValue {
            .object(["endpoints": .array([.object(["host": .string(host), "port": .number("1194")])]), "keys": .array([.string(key)])])
        }
        #expect(code("gateways", gateways("vpn.example.com", Self.digestText)) == nil)
        #expect(code("gateways", .string("x")) == .invalidRequest && code("gateways", .object([:])) == .invalidArgument)
        for bad in [gateways("backup.example.com", Self.digestText), gateways("vpn.example.com", OpenVPNTrustDigest.prefix + String(repeating: "0b", count: 32)),
                    gateways("vpn.example.com", "pin-sha256:" + String(repeating: "A", count: 43) + "=")] {
            #expect(code("gateways", bad) == .invalidArgument)
        }
        for key in members.keys {
            #expect(code(key, nil) == .invalidRequest, "\(key) absent")
            // Null there says that the profile's list is not known.
            #expect((code(key, .null) == nil) == (key == "gateways"), "\(key) null")
        }
        let wrongType: [(String, JSONValue)] = [
            ("cookie", .string("x")), ("host", .number("1")), ("port", .string("1194")), ("transport", .null), ("trustDigest", .array([])),
            ("gatewayAddress", .bool(true)), ("excludedRoutes", .string("192.0.2.0/24")), ("excludedRoutes", .array([.number("1")])),
            ("includedRoutes", .string("192.0.2.0/24")), ("extraDomains", .array([.null])), ("dnsServers", .bool(true)),
            ("usesGatewayNames", .string("true")), ("usesGatewayRoutes", .number("1")),
        ]
        for (key, value) in wrongType { #expect(code(key, value) == .invalidRequest, "\(key)") }
        let wrongValue: [(String, JSONValue)] = [
            // Not in the form that the runner compares.
            ("host", .string("VPN.example.com")), ("host", .string("vpn.example.com.")), ("host", .string("")), ("host", .string("a b")),
            ("port", .number("0")), ("port", .number("65536")), ("port", .number("-1")), ("port", .number("1.5")),
            ("transport", .string("tcp")), ("transport", .string("udp6")), ("gatewayAddress", .string("2001:db8::1")),
            ("gatewayAddress", .string("vpn.example.com")), ("trustDigest", .string(String(repeating: "0a", count: 32))),
            ("trustDigest", .string(Self.digestText.uppercased())), ("excludedRoutes", .array([.string("0.0.0.0/0")])),
            // The same range left out and added, a whole top level domain, and
            // a server that DNS is not published for.
            ("includedRoutes", .array([.string("192.0.2.0/24")])), ("extraDomains", .array([.string("corp")])),
            ("dnsServers", .array([.string("2001:db8::53")])),
            ("excludedRoutes", .array([.string("192.0.2.1/24")])), ("attemptID", .string("x")), ("capability", .string("x")),
        ]
        for (key, value) in wrongValue { #expect(code(key, value) == .invalidArgument, "\(key) \(value)") }
    }

    @Test
    func openVPNStartAnswers() throws {
        let answer = try EngineStartOpenVPNResult(engineState: .starting, number: capabilityBytes)
        let payload = PayloadEncoders.engineStartOpenVPNResultPayload(answer)
        #expect(payload == .object(["engineState": .string("starting"), "number": .string(capabilityText)]))
        #expect(try ResultPayloadDecoders.decodeEngineStartOpenVPN(payload) == answer)
        let bad: [JSONValue] = [
            .object(["engineState": .string("starting")]), .object(["engineState": .string("up"), "number": .string(capabilityText)]),
            .object(["engineState": .string("starting"), "number": .string("AAAA")]), .object(["engineState": .string("starting"), "number": .null]),
            .object(["engineState": .string("starting"), "number": .string(capabilityText), "extra": .null]),
        ]
        for value in bad { #expect(throws: ResponseDecodeError.malformed) { _ = try ResultPayloadDecoders.decodeEngineStartOpenVPN(value) } }
    }

    /// The builder encoder and the plain canonical writer agree byte for byte
    /// on the same document with its secrets projected to plain strings.
    @Test
    func agreesWithTheCanonicalWriter() throws {
        let passphrase = [UInt8](repeating: 0x42, count: 700)
        let frame = try WireEnvelopeCodec.encodeEngineStartRequest(
            requestID: requestID(), protocolVersion: 2, request: startRequest(identity: (passphrase, pkcs12Bytes))
        )
        let projection = JSONValue.object([
            "operation": .string("engine.start"),
            "payload": .object([
                "attemptID": .string(attemptString),
                "capability": .string(capabilityText),
                "certificatePassphrase": .string(Base64URLCodec.encode(passphrase)),
                "connectURL": .string("https://vpn.example.com/gateway"),
                "cookie": .string("sentinel-cookie-7f3a"),
                "gatewayAddress": .string("203.0.113.1"),
                "leaseID": .string(leaseString),
                "pkcs12Chunks": .array([
                    .string(Base64URLCodec.encode(Array(pkcs12Bytes[0..<3_072]))),
                    .string(Base64URLCodec.encode(Array(pkcs12Bytes[3_072...]))),
                ]),
                "profileID": .string(profileString),
                "protocol": .string("anyConnect"),
                "serverPin": .string(pinString),
            ]),
            "protocolVersion": .number("2"),
            "requestID": .string(requestIDString),
            "wireEnvelopeVersion": .number("1"),
        ])
        #expect(frame.withUnsafeBytes { Data($0) } == CanonicalJSONWriter.data(from: projection))
    }

    @Test
    func encodedFramesRoundTripThroughTheHelperDecode() throws {
        for identity: ([UInt8], [UInt8])? in [nil, (Array("p".utf8), [0x01]), (Array("sentinel".utf8), pkcs12Bytes)] {
            let frame = try WireEnvelopeCodec.encodeEngineStartRequest(
                requestID: requestID(), protocolVersion: 2, request: startRequest(identity: identity)
            )
            let result = WireEnvelopeCodec.decodeRequest(frame.withUnsafeBytes { Data($0) })
            switch consume result {
            case .engineStart(let decodedFrame):
                let request = decodedFrame.takeRequest()
                #expect(request.withCapabilityBytes { Array($0) } == capabilityBytes)
                #expect(request.withCookieBytes { Array($0) } == Array("sentinel-cookie-7f3a".utf8))
                #expect(request.withClientIdentity { $0.withPassphraseBytes { Array($0) } } == identity?.0)
                #expect(request.withClientIdentity { $0.withPKCS12Bytes { Array($0) } } == identity?.1)
            default:
                Issue.record("expected engine.start")
            }
        }
        let status = try WireEnvelopeCodec.encodeEngineStatusRequest(requestID: requestID(), protocolVersion: 2, request: statusRequest())
        guard case .decoded(let statusFrame) = WireEnvelopeCodec.decodeRequestFrame(status.withUnsafeBytes { Data($0) }) else {
            Issue.record("expected a decoded status frame")
            return
        }
        let decodedStatus = try RequestPayloadDecoders.decodeEngineStatus(statusFrame.payload)
        #expect(decodedStatus.attemptID.rawValue == attemptString)
        #expect(decodedStatus.withCapabilityBytes { Array($0) } == capabilityBytes)
        let stop = try WireEnvelopeCodec.encodeEngineStopRequest(requestID: requestID(), protocolVersion: 2, request: stopRequest())
        guard case .decoded(let stopFrame) = WireEnvelopeCodec.decodeRequestFrame(stop.withUnsafeBytes { Data($0) }) else {
            Issue.record("expected a decoded stop frame")
            return
        }
        #expect(try RequestPayloadDecoders.decodeEngineStop(stopFrame.payload).attemptID.rawValue == attemptString)
    }

    @Test
    func aMaximalStartFitsTheEnvelopeBudget() throws {
        let request = try startRequest(
            cookie: String(repeating: "c", count: 4_096),
            identity: ([UInt8](repeating: 0x5A, count: 1_024), [UInt8](repeating: 0xA5, count: 30_720))
        )
        let frame = try WireEnvelopeCodec.encodeEngineStartRequest(requestID: requestID(), protocolVersion: 2, request: request)
        #expect(frame.count < 50_000)
    }

    // MARK: Ranges left out (route-slice sessions)

    private static let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion

    private func sliceFrame(_ routes: [String], added: [String] = [], names: [String] = [], servers: [String] = [], identity: ([UInt8], [UInt8])? = nil,
                            cookie: String = "sentinel-cookie-7f3a") throws -> String {
        text(try WireEnvelopeCodec.encodeEngineStartRequest(
            requestID: requestID(), protocolVersion: Self.slice,
            request: startRequest(cookie: cookie, identity: identity, excludedRoutes: routes, includedRoutes: added, extraDomains: names,
                                  dnsServers: servers)))
    }

    @Test("the servers and keys of the profile arrive as sent; a list without this connection's own is refused")
    func gateways() throws {
        let frame = try sliceFrame([]), own = "\"gateways\":null"
        func read(_ value: String) -> Result<Ranges, CodecSemanticError> { decodedStart(frame.replacingOccurrences(of: own, with: "\"gateways\":" + value)) }
        let second = #"{"host":"backup.example.com","port":8443}"#, first = #"{"host":"vpn.example.com","port":443}"#
        let key = "\"\(pinString)\""
        #expect(read("{\"endpoints\":[\(second),\(first)],\"keys\":[\(key)]}") == .success(Ranges()) && read("null") == .success(Ranges()))
        for bad in ["{\"endpoints\":[\(second)],\"keys\":[\(key)]}", "{\"endpoints\":[],\"keys\":[\(key)]}", "{\"endpoints\":[\(first)],\"keys\":[]}",
                    "{\"endpoints\":[\(first),\(first)],\"keys\":[\(key)]}", "{\"endpoints\":[\(first)]}", "[]", "\"vpn.example.com\""] {
            #expect(read(bad) == .failure(CodecSemanticError(.invalidArgument)), "\(bad)")
        }
        #expect(decodedStart(frame.replacingOccurrences(of: own + ",", with: "")) == .failure(CodecSemanticError(.invalidRequest)))
    }

    /// The ranges the helper reads from a frame, or the code it refuses with.
    private func decoded(_ frame: String) -> Result<[String], CodecSemanticError> { decodedStart(frame).map(\.off) }

    private struct Ranges: Equatable { var off: [String] = [], added: [String] = [], names: [String] = [], servers: [String] = [] }

    private func decodedStart(_ frame: String) -> Result<Ranges, CodecSemanticError> {
        let result = WireEnvelopeCodec.decodeRequest(Data(frame.utf8))
        switch consume result {
        case .engineStart(let start):
            let request = start.takeRequest()
            return .success(Ranges(off: request.excludedRoutes.map(\.rawValue), added: request.includedRoutes.map(\.rawValue),
                                   names: request.extraDomains.map(\.rawValue), servers: request.dnsServers.map(\.rawValue)))
        case .refused(let refused): return .failure(CodecSemanticError(refused.code))
        default:
            Issue.record("expected engine.start or a refusal")
            return .success(Ranges())
        }
    }

    @Test("a route-slice start always carries the ranges left out, in address order")
    func excludedRoutesGoldenBytes() throws {
        for (routes, list) in [([], ""), (["198.51.100.0/24", "192.0.2.0/24"], #""192.0.2.0/24","198.51.100.0/24""#)] {
            let frame = try sliceFrame(routes)
            #expect(frame == """
            {"operation":"engine.start","payload":{"attemptID":"\(attemptString)","capability":"\(capabilityText)","certificatePassphrase":null,"connectURL":"https://vpn.example.com/gateway","cookie":"sentinel-cookie-7f3a","dnsServers":[],"excludedRoutes":[\(list)],"extraDomains":[],"gatewayAddress":"203.0.113.1","gateways":null,"includedRoutes":[],"leaseID":"\(leaseString)","pkcs12Chunks":null,"profileID":"\(profileString)","protocol":"globalProtect","serverPin":"\(pinString)","usesGatewayNames":true,"usesGatewayRoutes":true},"protocolVersion":\(Self.slice),"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
            """)
            #expect(decoded(frame) == .success(routes.sorted()))
        }
    }

    @Test("an ordinary session cannot carry ranges left out: the start is refused, never sent without them")
    func excludedRoutesNeedARouteSliceSession() throws {
        #expect(throws: CodecSemanticError(.invalidArgument)) {
            _ = try WireEnvelopeCodec.encodeEngineStartRequest(
                requestID: requestID(), protocolVersion: 2, request: startRequest(excludedRoutes: ["192.0.2.0/24"]))
        }
        // The member on an ordinary session, or none on a route-slice one.
        let frame = try sliceFrame([])
        #expect(decoded(frame.replacingOccurrences(of: "\"protocolVersion\":\(Self.slice)", with: "\"protocolVersion\":2"))
            == .failure(CodecSemanticError(.invalidRequest)))
        #expect(decoded(frame.replacingOccurrences(of: #""excludedRoutes":[],"#, with: "")) == .failure(CodecSemanticError(.invalidRequest)))
    }

    @Test("the helper's decode checks the list again", arguments: [
        ("null", PrivilegedIPCErrorCode.invalidRequest), (#""192.0.2.0/24""#, .invalidRequest), ("[1]", .invalidRequest),
        (#"["192.0.2.1/24"]"#, .invalidArgument), (#"["192.0.2.0"]"#, .invalidArgument), (#"["2001:DB8::/32"]"#, .invalidArgument),
        (#"["192.0.2.0/24","192.0.2.0/24"]"#, .invalidArgument),
        ("[" + (0..<65).map { "\"198.51.100.\($0)/32\"" }.joined(separator: ",") + "]", .invalidArgument),
    ])
    func excludedRoutesAreValidated(list: String, code: PrivilegedIPCErrorCode) throws {
        let frame = try sliceFrame([]).replacingOccurrences(of: #""excludedRoutes":[]"#, with: "\"excludedRoutes\":\(list)")
        #expect(decoded(frame) == .failure(CodecSemanticError(code)))
    }

    @Test("added ranges travel beside the ones left out, are checked again, and need a route-slice session too")
    func includedRoutes() throws {
        let frame = try sliceFrame(["203.0.113.0/24"], added: ["198.51.100.0/24", "192.0.2.0/24"])
        let list = #""includedRoutes":["192.0.2.0/24","198.51.100.0/24"]"#
        #expect(frame.contains(list))
        #expect(decodedStart(frame) == .success(Ranges(off: ["203.0.113.0/24"], added: ["192.0.2.0/24", "198.51.100.0/24"])))
        for (bad, code) in [("null", PrivilegedIPCErrorCode.invalidRequest), ("[1]", .invalidRequest), (#"["192.0.2.1/24"]"#, .invalidArgument),
                            (#"["0.0.0.0/0"]"#, .invalidArgument), (#"["203.0.113.0/24"]"#, .invalidArgument)] {
            #expect(decodedStart(frame.replacingOccurrences(of: list, with: "\"includedRoutes\":\(bad)")) == .failure(CodecSemanticError(code)), "\(bad)")
        }
        #expect(decodedStart(frame.replacingOccurrences(of: list + ",", with: "")) == .failure(CodecSemanticError(.invalidRequest)))
        #expect(throws: CodecSemanticError(.invalidArgument)) {
            _ = try WireEnvelopeCodec.encodeEngineStartRequest(
                requestID: requestID(), protocolVersion: 2, request: startRequest(includedRoutes: ["192.0.2.0/24"]))
        }
    }

    @Test("added names travel in alphabetical order, are checked again, and need a route-slice session too")
    func extraDomains() throws {
        let frame = try sliceFrame([], names: ["b.example", "a.example"]), list = #""extraDomains":["a.example","b.example"]"#
        #expect(frame.contains(list) && decodedStart(frame) == .success(Ranges(names: ["a.example", "b.example"])))
        for (bad, code) in [("null", PrivilegedIPCErrorCode.invalidRequest), ("[1]", .invalidRequest), (#"["A.example"]"#, .invalidArgument),
                            (#"["corp"]"#, .invalidArgument), (#"["printer.local"]"#, .invalidArgument), (#"["a.example","a.example"]"#, .invalidArgument)] {
            #expect(decodedStart(frame.replacingOccurrences(of: list, with: "\"extraDomains\":\(bad)")) == .failure(CodecSemanticError(code)), "\(bad)")
        }
        #expect(decodedStart(frame.replacingOccurrences(of: list + ",", with: "")) == .failure(CodecSemanticError(.invalidRequest)))
        #expect(throws: CodecSemanticError(.invalidArgument)) {
            _ = try WireEnvelopeCodec.encodeEngineStartRequest(
                requestID: requestID(), protocolVersion: 2, request: startRequest(extraDomains: ["a.example"]))
        }
    }

    @Test("whether the gateway's names and routes are used travels as two truth values, and needs a route-slice session too", arguments: [(false, true), (true, false)])
    func gatewaySwitches(names: Bool, routes: Bool) throws {
        let frame = text(try WireEnvelopeCodec.encodeEngineStartRequest(
            requestID: requestID(), protocolVersion: Self.slice, request: startRequest(usesGatewayNames: names, usesGatewayRoutes: routes)))
        #expect(frame.contains("\"usesGatewayNames\":\(names),\"usesGatewayRoutes\":\(routes)"))
        guard case .engineStart(let start) = WireEnvelopeCodec.decodeRequest(Data(frame.utf8)) else { Issue.record("expected engine.start"); return }
        let request = start.takeRequest()
        #expect(request.usesGatewayNames == names && request.usesGatewayRoutes == routes)
        for bad in ["null", "0", "\"true\""] {
            #expect(decodedStart(frame.replacingOccurrences(of: "\"usesGatewayRoutes\":\(routes)", with: "\"usesGatewayRoutes\":\(bad)"))
                == .failure(CodecSemanticError(.invalidRequest)), "\(bad)")
        }
        #expect(decodedStart(frame.replacingOccurrences(of: "\"usesGatewayNames\":\(names),", with: "")) == .failure(CodecSemanticError(.invalidRequest)))
        #expect(throws: CodecSemanticError(.invalidArgument)) {
            _ = try WireEnvelopeCodec.encodeEngineStartRequest(
                requestID: requestID(), protocolVersion: 2, request: startRequest(usesGatewayNames: names, usesGatewayRoutes: routes))
        }
    }

    @Test("own DNS servers travel in the user's order, are checked again, and need a route-slice session too")
    func dnsServers() throws {
        let frame = try sliceFrame([], servers: ["198.51.100.54", "198.51.100.53"]), list = #""dnsServers":["198.51.100.54","198.51.100.53"]"#
        #expect(frame.contains(list) && decodedStart(frame) == .success(Ranges(servers: ["198.51.100.54", "198.51.100.53"])))
        for (bad, code) in [("null", PrivilegedIPCErrorCode.invalidRequest), ("[1]", .invalidRequest), (#"["dns.example"]"#, .invalidArgument),
                            (#"["2001:db8::53"]"#, .invalidArgument), (#"["198.51.100.53","198.51.100.53"]"#, .invalidArgument)] {
            #expect(decodedStart(frame.replacingOccurrences(of: list, with: "\"dnsServers\":\(bad)")) == .failure(CodecSemanticError(code)), "\(bad)")
        }
        #expect(decodedStart(frame.replacingOccurrences(of: list + ",", with: "")) == .failure(CodecSemanticError(.invalidRequest)))
        #expect(throws: CodecSemanticError(.invalidArgument)) {
            _ = try WireEnvelopeCodec.encodeEngineStartRequest(
                requestID: requestID(), protocolVersion: 2, request: startRequest(dnsServers: ["198.51.100.53"]))
        }
    }

    @Test("64 of the longest ranges and 32 of the longest names beside maximal secrets, servers and address fit the frame, and come back whole")
    func aMaximalRouteSliceStartFits() throws {
        let routes = (0..<64).map { "2001:db8:ffff:ffff:ffff:ffff:ffff:\(String(0xff00 + $0, radix: 16))/128" }
        let added = (0..<64).map { "2001:db8:ffff:ffff:ffff:ffff:fffe:\(String(0xff00 + $0, radix: 16))/128" }
        let label = String(repeating: "a", count: 63)
        let names = (10..<42).map { "n\($0)\(String(repeating: "c", count: 60)).\(label).\(label).\(String(repeating: "e", count: 54)).test" }
        let endpoints = try (10..<26).map { try VPNEndpoint(host: "d\($0)\(String(repeating: "c", count: 60)).\(String(repeating: "e", count: 11)).test", port: 65_000) }
        let keys = try [pinString] + ["B", "C", "D"].map { "pin-sha256:" + String(repeating: $0, count: 42) + "A=" }
        let pins = try keys.map { try #require(ServerPin(rawValue: $0)) }
        let gateways = try #require(ProfileGateways(endpoints: endpoints, keys: pins))
        #expect(endpoints.reduce(0) { $0 + $1.host.utf8.count } == ProfileGateways.maximumHostBytes)
        let start = "https://\(endpoints[0].host):65000/", url = start + String(repeating: "p", count: EngineConnectURL.maximumBytes - start.utf8.count)
        let servers = ["198.51.100.201", "198.51.100.202", "198.51.100.203"]
        let frame = text(try WireEnvelopeCodec.encodeEngineStartRequest(requestID: requestID(), protocolVersion: Self.slice, request: startRequest(
            cookie: String(repeating: "c", count: 4_096), identity: ([UInt8](repeating: 0x5A, count: 1_024), [UInt8](repeating: 0xA5, count: 30_720)),
            excludedRoutes: routes, includedRoutes: added, extraDomains: names, dnsServers: servers, connectURL: url, gateways: gateways)))
        #expect(frame.utf8.count <= PrivilegedIPCWireContract.maximumFrameBytes)
        #expect(decodedStart(frame) == .success(Ranges(off: routes, added: added, names: names, servers: servers)))
    }

    /// The plain-writer path carries the same bytes whatever the secrets are,
    /// so no secret passes through `JSONValue` or `CanonicalJSONWriter`.
    @Test
    func noSecretTakesThePlainPath() throws {
        let fields = WireEnvelopeCodec.EngineStartPlainFields(try startRequest())
        let rid = try requestID()
        func plainBytes(cookie: [UInt8], identity: ([UInt8], [UInt8])?) -> Int {
            capabilityBytes.withUnsafeBytes { capability in
                cookie.withUnsafeBytes { cookie in
                    func count(_ identity: (UnsafeRawBufferPointer, UnsafeRawBufferPointer)?) -> Int {
                        SecretJSON.plainByteCount(WireEnvelopeCodec.engineStartDocument(
                            requestID: rid, protocolVersion: 2, fields: fields,
                            capability: capability, cookie: cookie, identity: identity
                        ))
                    }
                    guard let identity else { return count(nil) }
                    return identity.0.withUnsafeBytes { passphrase in
                        identity.1.withUnsafeBytes { pkcs12 in count((passphrase, pkcs12)) }
                    }
                }
            }
        }
        let small = plainBytes(cookie: [0x61], identity: ([0x01], [0x02]))
        let large = plainBytes(
            cookie: [UInt8](repeating: 0x61, count: 4_096),
            identity: ([UInt8](repeating: 1, count: 1_024), [UInt8](repeating: 2, count: 30_720))
        )
        #expect(small == large)
        #expect(plainBytes(cookie: [0x61], identity: nil) == plainBytes(cookie: [UInt8](repeating: 0x62, count: 999), identity: nil))
    }
}
