import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore

// The engine payload seam: status and stop request decoders, the three result
// encoders and decoders, and the metadata wire form they share with the
// tunnel runner frames.

private let requestIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private let idString = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let leaseString = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
private let attemptString = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
private let zeroCapability = String(repeating: "A", count: 43)

private func text(_ data: Data) -> String { String(decoding: data, as: UTF8.self) }

private func tuplePayload(_ overrides: [String: JSONValue] = [:], removing: String? = nil) -> JSONValue {
    var members: [String: JSONValue] = [
        "attemptID": .string(attemptString),
        "capability": .string(zeroCapability),
        "leaseID": .string(leaseString),
        "profileID": .string(idString),
    ]
    for (key, value) in overrides { members[key] = value }
    if let removing { members[removing] = nil }
    return .object(members)
}

/// The helper's response frame for `result`.
private func responseFrame(_ operation: PrivilegedIPCOperation, _ result: JSONValue) throws -> Data {
    WireEnvelopeCodec.encodeResponseFrame(
        requestID: try #require(RequestID(rawValue: requestIDString)),
        protocolVersion: 2,
        operation: operation,
        body: .success(result)
    )
}

/// The result tree the client reads back out of a response frame.
private func clientResult(_ data: Data) throws -> JSONValue {
    let frame = try WireEnvelopeCodec.decodeResponseFrame(data)
    guard case .success(let result) = frame.body else {
        Issue.record("expected a success body")
        return .null
    }
    return result
}

private func literal(_ raw: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: raw)) }
private func prefix(_ raw: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: raw)) }
private func domain(_ raw: String) throws -> DNSDomain { try #require(DNSDomain(rawValue: raw)) }

/// A dual-stack record with one entry in every list.
func sampleMetadata() throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: literal("198.51.100.2"), netmask: literal("255.255.255.0")),
        ipv6: IPv6Assignment(address: literal("2001:db8::2"), prefixLength: 64),
        mtu: 1_400,
        dnsServers: [literal("198.51.100.53")],
        defaultDomain: domain("example.com"),
        splitDNSDomains: [domain("corp.example.com")],
        ipv4SplitInclude: [prefix("192.0.2.0/24")],
        ipv4SplitExclude: [prefix("198.51.100.0/25")],
        ipv6SplitInclude: [prefix("2001:db8::/32")],
        ipv6SplitExclude: [prefix("2001:db8:1::/48")],
        gatewayAddress: literal("203.0.113.1"),
        overflow: []
    )
}

private let sampleMetadataJSON = """
{"defaultDomain":"example.com","dnsServers":["198.51.100.53"],"gatewayAddress":"203.0.113.1",\
"ipv4":{"address":"198.51.100.2","netmask":"255.255.255.0"},"ipv4SplitExclude":["198.51.100.0/25"],\
"ipv4SplitInclude":["192.0.2.0/24"],"ipv6":{"address":"2001:db8::2","prefixLength":64},\
"ipv6SplitExclude":["2001:db8:1::/48"],"ipv6SplitInclude":["2001:db8::/32"],"mtu":1400,"overflow":false,\
"splitDNSDomains":["corp.example.com"]}
"""

@Suite("Codec: engine status and stop request payloads")
struct EngineRequestPayloadTests {
    @Test
    func statusAndStopDecodeTheLeaseTupleAndAttempt() throws {
        // Distinct values per field, so a swapped field is caught (A4 item 1, S4/S5).
        let capability = Base64URLCodec.encode((0..<32).map { UInt8($0) })
        let payload = tuplePayload(["capability": .string(capability)])
        let status = try RequestPayloadDecoders.decodeEngineStatus(payload)
        #expect(status.profileID.rawValue == idString)
        #expect(status.leaseID.rawValue == leaseString)
        #expect(status.attemptID.rawValue == attemptString)
        #expect(status.withCapabilityBytes { Array($0) } == (0..<32).map { UInt8($0) })
        let stop = try RequestPayloadDecoders.decodeEngineStop(payload)
        #expect(stop.profileID.rawValue == idString)
        #expect(stop.leaseID.rawValue == leaseString)
        #expect(stop.attemptID.rawValue == attemptString)
        #expect(stop.withCapabilityBytes { Array($0) } == (0..<32).map { UInt8($0) })
    }

    @Test(arguments: [PrivilegedIPCOperation.engineStatus, .engineStop, .engineReconnect])
    func keySetAndTypeErrorsAreInvalidRequest(_ operation: PrivilegedIPCOperation) {
        let decode: (JSONValue) throws -> Void = { payload in
            if operation == .engineStatus {
                _ = try RequestPayloadDecoders.decodeEngineStatus(payload)
            } else if operation == .engineReconnect {
                _ = try RequestPayloadDecoders.decodeEngineReconnect(payload)
            } else {
                _ = try RequestPayloadDecoders.decodeEngineStop(payload)
            }
        }
        #expect(throws: CodecSemanticError(.invalidRequest)) { try decode(tuplePayload(removing: "attemptID")) }
        #expect(throws: CodecSemanticError(.invalidRequest)) { try decode(tuplePayload(["extra": .null])) }
        #expect(throws: CodecSemanticError(.invalidRequest)) { try decode(tuplePayload(["capability": .number("1")])) }
        #expect(throws: CodecSemanticError(.invalidRequest)) { try decode(.array([])) }
        // A secret key is never part of these payloads.
        #expect(throws: CodecSemanticError(.invalidRequest)) { try decode(tuplePayload(["cookie": .string("x")])) }
    }

    @Test(arguments: [PrivilegedIPCOperation.engineStatus, .engineStop, .engineReconnect])
    func valueErrorsAreInvalidArgument(_ operation: PrivilegedIPCOperation) {
        let decode: (JSONValue) throws -> Void = { payload in
            if operation == .engineStatus {
                _ = try RequestPayloadDecoders.decodeEngineStatus(payload)
            } else if operation == .engineReconnect {
                _ = try RequestPayloadDecoders.decodeEngineReconnect(payload)
            } else {
                _ = try RequestPayloadDecoders.decodeEngineStop(payload)
            }
        }
        #expect(throws: CodecSemanticError(.invalidArgument)) { try decode(tuplePayload(["attemptID": .string("not-a-uuid")])) }
        #expect(throws: CodecSemanticError(.invalidArgument)) {
            try decode(tuplePayload(["attemptID": .string(attemptString.uppercased())]))
        }
        #expect(throws: CodecSemanticError(.invalidArgument)) { try decode(tuplePayload(["profileID": .string("x")])) }
        #expect(throws: CodecSemanticError(.invalidArgument)) { try decode(tuplePayload(["leaseID": .string("x")])) }
        // The 43rd character carries non-zero trailing bits.
        #expect(throws: CodecSemanticError(.invalidArgument)) {
            try decode(tuplePayload(["capability": .string(String(repeating: "A", count: 42) + "B")]))
        }
    }
}

@Suite("Codec: engine result payloads")
struct EngineResultPayloadTests {
    @Test
    func startResultGoldenBytes() throws {
        let payload = PayloadEncoders.engineStartResultPayload(try EngineStartResult(engineState: .starting))
        let data = try responseFrame(.engineStart, payload)
        #expect(text(data) == """
        {"operation":"engine.start","payload":{"error":null,"result":{"engineState":"starting"},"status":"ok"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        #expect(try ResultPayloadDecoders.decodeEngineStart(try clientResult(data)) == EngineStartResult(engineState: .starting))
    }

    @Test(arguments: [EngineState.stopping, .exited])
    func stopResultGoldenBytes(_ state: EngineState) throws {
        let payload = PayloadEncoders.engineStopResultPayload(try EngineStopResult(engineState: state))
        let data = try responseFrame(.engineStop, payload)
        #expect(text(data) == """
        {"operation":"engine.stop","payload":{"error":null,"result":{"engineState":"\(state.rawValue)"},"status":"ok"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        #expect(try ResultPayloadDecoders.decodeEngineStop(try clientResult(data)) == EngineStopResult(engineState: state))
    }

    @Test
    func reconnectResultsRoundTripAndNothingElseDecodes() throws {
        for result in EngineReconnectResult.allCases {
            let payload = PayloadEncoders.engineReconnectResultPayload(result)
            #expect(payload == .object(["outcome": .string(result.rawValue)]))
            #expect(try ResultPayloadDecoders.decodeEngineReconnect(payload) == result)
        }
        for bad: JSONValue in [.object([:]), .object(["outcome": .string("done")]), .object(["outcome": .null]),
                               .object(["outcome": .string("requested"), "extra": .null]), .array([])] {
            #expect(throws: ResponseDecodeError.malformed) { _ = try ResultPayloadDecoders.decodeEngineReconnect(bad) }
        }
    }

    @Test
    func statusResultStartingGoldenBytes() throws {
        let result = try EngineStatusResult(engineState: .starting, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: [])
        let data = try responseFrame(.engineStatus, PayloadEncoders.engineStatusResultPayload(result))
        #expect(text(data) == """
        {"operation":"engine.status","payload":{"error":null,"result":{"diagnostics":[],"engineState":"starting","exitReason":null,"interfaceName":null,"metadata":null},"status":"ok"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        #expect(try ResultPayloadDecoders.decodeEngineStatus(try clientResult(data)) == result)
    }

    @Test
    func statusResultUpGoldenBytes() throws {
        let line = try #require(EngineDiagnosticLine(rawValue: "tunnel up"))
        let result = try EngineStatusResult(
            engineState: .up,
            interfaceName: #require(TunnelInterfaceName(rawValue: "utun256")),
            metadata: sampleMetadata(),
            exitReason: nil,
            diagnostics: [line]
        )
        let data = try responseFrame(.engineStatus, PayloadEncoders.engineStatusResultPayload(result))
        #expect(text(data) == """
        {"operation":"engine.status","payload":{"error":null,"result":{"diagnostics":["tunnel up"],"engineState":"up","exitReason":null,"interfaceName":"utun256","metadata":\(sampleMetadataJSON)},"status":"ok"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        #expect(try ResultPayloadDecoders.decodeEngineStatus(try clientResult(data)) == result)
    }

    @Test
    func statusResultExitedGoldenBytes() throws {
        let result = try EngineStatusResult(
            engineState: .exited,
            interfaceName: nil,
            metadata: nil,
            exitReason: .pinMismatch,
            diagnostics: []
        )
        let data = try responseFrame(.engineStatus, PayloadEncoders.engineStatusResultPayload(result))
        #expect(text(data) == """
        {"operation":"engine.status","payload":{"error":null,"result":{"diagnostics":[],"engineState":"exited","exitReason":"pinMismatch","interfaceName":null,"metadata":null},"status":"ok"},"protocolVersion":2,"requestID":"\(requestIDString)","wireEnvelopeVersion":1}
        """)
        #expect(try ResultPayloadDecoders.decodeEngineStatus(try clientResult(data)) == result)
    }

    @Test
    func everyStateAndExitReasonRoundTrips() throws {
        for state in EngineState.allCases {
            let result = try EngineStatusResult(engineState: state, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: [])
            #expect(try ResultPayloadDecoders.decodeEngineStatus(PayloadEncoders.engineStatusResultPayload(result)) == result)
        }
        for reason in EngineExitReason.allCases {
            let result = try EngineStatusResult(engineState: .exited, interfaceName: nil, metadata: nil, exitReason: reason, diagnostics: [])
            #expect(try ResultPayloadDecoders.decodeEngineStatus(PayloadEncoders.engineStatusResultPayload(result)) == result)
            // Only a session with OpenVPN says whether the cleanup is proven,
            // and there it must.
            for isProven in [false, true] {
                let ended = try EngineStatusResult(
                    engineState: .exited, interfaceName: nil, metadata: nil, exitReason: reason, diagnostics: [], cleanupComplete: isProven)
                let payload = PayloadEncoders.engineStatusResultPayload(ended, routeSlice: true, openVPN: true)
                #expect(try ResultPayloadDecoders.decodeEngineStatus(payload, routeSlice: true, openVPN: true) == ended)
                #expect(throws: (any Error).self) { try ResultPayloadDecoders.decodeEngineStatus(payload, routeSlice: true) }
            }
            let without = PayloadEncoders.engineStatusResultPayload(result, routeSlice: true)
            #expect(throws: (any Error).self) { try ResultPayloadDecoders.decodeEngineStatus(without, routeSlice: true, openVPN: true) }
        }
    }

    @Test
    func startAndStopResultsRejectEveryOtherShape() {
        let malformed = ResponseDecodeError.malformed
        for state in EngineState.allCases where state != .starting {
            #expect(throws: malformed) { _ = try ResultPayloadDecoders.decodeEngineStart(.object(["engineState": .string(state.rawValue)])) }
        }
        for state in [EngineState.starting, .up, .reconnecting] {
            #expect(throws: malformed) { _ = try ResultPayloadDecoders.decodeEngineStop(.object(["engineState": .string(state.rawValue)])) }
        }
        #expect(throws: malformed) { _ = try ResultPayloadDecoders.decodeEngineStart(.object([:])) }
        #expect(throws: malformed) {
            _ = try ResultPayloadDecoders.decodeEngineStart(.object(["engineState": .string("starting"), "extra": .null]))
        }
        #expect(throws: malformed) { _ = try ResultPayloadDecoders.decodeEngineStart(.object(["engineState": .string("Starting")])) }
        #expect(throws: malformed) { _ = try ResultPayloadDecoders.decodeEngineStop(.object(["engineState": .null])) }
        #expect(throws: malformed) {
            _ = try ResultPayloadDecoders.decodeEngineStop(.object(["engineState": .string("stopping"), "extra": .null]))
        }
        #expect(throws: malformed) { _ = try ResultPayloadDecoders.decodeEngineStop(.null) }
    }

    @Test
    func statusResultRejectsBadMembers() throws {
        let base: [String: JSONValue] = [
            "diagnostics": .array([]),
            "engineState": .string("up"),
            "exitReason": .null,
            "interfaceName": .null,
            "metadata": .null,
        ]
        func decode(_ overrides: [String: JSONValue], removing: String? = nil) throws {
            var members = base
            for (key, value) in overrides { members[key] = value }
            if let removing { members[removing] = nil }
            _ = try ResultPayloadDecoders.decodeEngineStatus(.object(members))
        }
        // Positive control.
        #expect(throws: Never.self) { try decode([:]) }
        let malformed = ResponseDecodeError.malformed
        #expect(throws: malformed) { try decode([:], removing: "diagnostics") }
        #expect(throws: malformed) { try decode(["extra": .null]) }
        #expect(throws: malformed) { try decode(["interfaceName": .string("utun255")]) }
        #expect(throws: malformed) { try decode(["interfaceName": .string("utun0256")]) }
        #expect(throws: malformed) { try decode(["interfaceName": .number("256")]) }
        #expect(throws: malformed) { try decode(["exitReason": .string("bogus")]) }
        // An exit reason requires `exited`; metadata is absent while `starting`.
        #expect(throws: malformed) { try decode(["exitReason": .string("engineCrashed")]) }
        let metadata = EngineMetadataCodec.payload(try sampleMetadata(), overflow: .aggregate)
        #expect(throws: malformed) { try decode(["engineState": .string("starting"), "metadata": metadata]) }
        #expect(throws: Never.self) { try decode(["metadata": metadata]) }
        #expect(throws: malformed) { try decode(["metadata": .object([:])]) }
        // Extra keys in the assignments, through the status result (A4 item 1, S14/S15).
        guard case .object(var withExtra) = metadata else { return }
        withExtra["ipv4"] = .object(["address": .string("198.51.100.2"), "netmask": .string("255.255.255.0"), "extra": .null])
        #expect(throws: malformed) { try decode(["metadata": .object(withExtra)]) }
        guard case .object(var withExtraV6) = metadata else { return }
        withExtraV6["ipv6"] = .object(["address": .string("2001:db8::2"), "prefixLength": .number("64"), "extra": .null])
        #expect(throws: malformed) { try decode(["metadata": .object(withExtraV6)]) }
        #expect(throws: malformed) { try decode(["diagnostics": .string("x")]) }
        #expect(throws: malformed) { try decode(["diagnostics": .array([.string("")])]) }
        #expect(throws: malformed) { try decode(["diagnostics": .array([.string("tab\there")])]) }
        let sixteen = JSONValue.array(Array(repeating: .string("line"), count: 16))
        let seventeen = JSONValue.array(Array(repeating: .string("line"), count: 17))
        #expect(throws: Never.self) { try decode(["diagnostics": sixteen]) }
        #expect(throws: malformed) { try decode(["diagnostics": seventeen]) }
    }
}

@Suite("Codec: engine network metadata wire form")
struct EngineMetadataCodecTests {
    private func members() throws -> [String: JSONValue] {
        guard case .object(let members) = EngineMetadataCodec.payload(try sampleMetadata(), overflow: .aggregate) else {
            Issue.record("expected an object")
            return [:]
        }
        return members
    }

    private func decodes(_ overrides: [String: JSONValue], removing: String? = nil) throws -> Bool {
        var members = try members()
        for (key, value) in overrides { members[key] = value }
        if let removing { members[removing] = nil }
        return EngineMetadataCodec.decode(.object(members), overflow: .aggregate) != nil
    }

    @Test
    func roundTripsWithEveryKeyPresent() throws {
        let metadata = try sampleMetadata()
        let payload = EngineMetadataCodec.payload(metadata, overflow: .aggregate)
        #expect(payload.objectKeys == Set(EngineNetworkMetadata.plainWireKeys))
        #expect(EngineMetadataCodec.decode(payload, overflow: .aggregate) == metadata)
        #expect(text(CanonicalJSONWriter.data(from: payload)) == sampleMetadataJSON)

        let ipv4Only = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: literal("198.51.100.2"), netmask: literal("255.255.255.255")),
            ipv6: nil, mtu: 576, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
            ipv4SplitInclude: [prefix("0.0.0.0/0")], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: literal("2001:db8::1"), overflow: .routePrefixes
        )
        let ipv4Payload = EngineMetadataCodec.payload(ipv4Only, overflow: .aggregate)
        #expect(ipv4Payload.member("ipv6") == .null)
        #expect(ipv4Payload.member("defaultDomain") == .null)
        #expect(EngineMetadataCodec.decode(ipv4Payload, overflow: .aggregate) == ipv4Only)
    }

    /// Two entries per list keep their order on the wire and back (A4 item 2).
    @Test
    func listsKeepTheirOrder() throws {
        let metadata = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: literal("198.51.100.2"), netmask: literal("255.255.255.0")),
            ipv6: IPv6Assignment(address: literal("2001:db8::2"), prefixLength: 64),
            mtu: 1_400,
            dnsServers: [literal("198.51.100.54"), literal("198.51.100.53")],
            defaultDomain: nil,
            splitDNSDomains: [domain("zeta.example.com"), domain("alpha.example.com")],
            ipv4SplitInclude: [prefix("198.51.100.0/25"), prefix("192.0.2.0/24")],
            ipv4SplitExclude: [prefix("198.51.100.128/25"), prefix("203.0.113.0/25")],
            ipv6SplitInclude: [prefix("2001:db8:2::/48"), prefix("2001:db8:1::/48")],
            ipv6SplitExclude: [prefix("2001:db8:2:2::/64"), prefix("2001:db8:1:1::/64")],
            gatewayAddress: literal("203.0.113.1"),
            overflow: []
        )
        let payload = EngineMetadataCodec.payload(metadata, overflow: .aggregate)
        let wire = text(CanonicalJSONWriter.data(from: payload))
        #expect(wire.contains(#""dnsServers":["198.51.100.54","198.51.100.53"]"#))
        #expect(wire.contains(#""splitDNSDomains":["zeta.example.com","alpha.example.com"]"#))
        #expect(wire.contains(#""ipv4SplitInclude":["198.51.100.0/25","192.0.2.0/24"]"#))
        #expect(wire.contains(#""ipv4SplitExclude":["198.51.100.128/25","203.0.113.0/25"]"#))
        #expect(wire.contains(#""ipv6SplitInclude":["2001:db8:2::/48","2001:db8:1::/48"]"#))
        #expect(wire.contains(#""ipv6SplitExclude":["2001:db8:2:2::/64","2001:db8:1:1::/64"]"#))
        #expect(EngineMetadataCodec.decode(payload, overflow: .aggregate) == metadata)

        let lines = try ["second line", "first line"].map { try #require(EngineDiagnosticLine(rawValue: $0)) }
        let status = try EngineStatusResult(engineState: .up, interfaceName: nil, metadata: metadata, exitReason: nil, diagnostics: lines)
        let statusPayload = PayloadEncoders.engineStatusResultPayload(status)
        #expect(text(CanonicalJSONWriter.data(from: statusPayload)).hasPrefix(#"{"diagnostics":["second line","first line"]"#))
        #expect(try ResultPayloadDecoders.decodeEngineStatus(statusPayload) == status)
    }

    @Test
    func rejectsKeySetAndTypeErrors() throws {
        #expect(try decodes([:]))
        #expect(!(try decodes([:], removing: "overflow")))
        #expect(!(try decodes(["extra": .null])))
        #expect(!(try decodes(["overflow": .string("false")])))
        #expect(!(try decodes(["mtu": .string("1400")])))
        #expect(!(try decodes(["dnsServers": .string("198.51.100.53")])))
        #expect(!(try decodes(["dnsServers": .null])))
        #expect(!(try decodes(["ipv4": .object(["address": .string("198.51.100.2")])])))
        #expect(!(try decodes(["ipv4": .object(["address": .string("198.51.100.2"), "netmask": .string("255.255.255.0"), "extra": .null])])))
        #expect(!(try decodes(["ipv6": .object(["address": .string("2001:db8::2"), "prefixLength": .number("64"), "extra": .null])])))
        // Positive controls for the two shapes above.
        #expect(try decodes(["ipv4": .object(["address": .string("198.51.100.2"), "netmask": .string("255.255.255.0")])]))
        #expect(try decodes(["ipv6": .object(["address": .string("2001:db8::2"), "prefixLength": .number("64")])]))
        #expect(!(try decodes(["ipv6": .object(["address": .string("2001:db8::2"), "prefixLength": .string("64")])])))
        #expect(!(try decodes(["gatewayAddress": .null])))
        #expect(EngineMetadataCodec.decode(.array([]), overflow: .aggregate) == nil)
    }

    private func sample(overflow: EngineNetworkOverflow) throws -> EngineNetworkMetadata {
        let base = try sampleMetadata()
        return try EngineNetworkMetadata(
            ipv4: base.ipv4, ipv6: base.ipv6, mtu: base.mtu, dnsServers: base.dnsServers, defaultDomain: base.defaultDomain,
            splitDNSDomains: base.splitDNSDomains, ipv4SplitInclude: base.ipv4SplitInclude, ipv4SplitExclude: base.ipv4SplitExclude,
            ipv6SplitInclude: base.ipv6SplitInclude, ipv6SplitExclude: base.ipv6SplitExclude, gatewayAddress: base.gatewayAddress,
            overflow: overflow)
    }

    /// Runner frames and a status with routes name the kinds; a plain v2
    /// status keeps the Boolean every app version reads, and a Boolean true never decodes as harmless.
    @Test
    func overflowFormPerBoundary() throws {
        let kinds: [EngineNetworkOverflow] = [[], .dnsServers, .splitDNSDomains, .routePrefixes, .searchDomains,
                                              [.dnsServers, .routePrefixes, .searchDomains, .splitDNSDomains]]
        for overflow in kinds {
            let metadata = try sample(overflow: overflow)
            let typed = EngineMetadataCodec.payload(metadata, overflow: .kinds)
            #expect(typed.member("overflow") == .array(overflow.tokens.map { .string($0) }))
            #expect(EngineMetadataCodec.decode(typed, overflow: .kinds) == metadata)
            let aggregate = EngineMetadataCodec.payload(metadata, overflow: .aggregate)
            #expect(aggregate.member("overflow") == .bool(!overflow.isEmpty))
            let decoded = try #require(EngineMetadataCodec.decode(aggregate, overflow: .aggregate))
            #expect(decoded.overflow == (overflow.isEmpty ? [] : .routePrefixes))
            // Neither boundary reads the other's form.
            #expect(EngineMetadataCodec.decode(aggregate, overflow: .kinds) == nil)
            #expect(EngineMetadataCodec.decode(typed, overflow: .aggregate) == nil)
        }
        guard case .object(var members) = EngineMetadataCodec.payload(try sampleMetadata(), overflow: .kinds) else { return }
        for bad: [String] in [["routePrefixes", "dnsServers"], ["dnsServers", "dnsServers"], ["unknown"],
                              ["dnsServers", "routePrefixes", "searchDomains", "splitDNSDomains", "zzz"]] {
            members["overflow"] = .array(bad.map { .string($0) })
            #expect(EngineMetadataCodec.decode(.object(members), overflow: .kinds) == nil)
        }
        members["overflow"] = .array([.number("1")])
        #expect(EngineMetadataCodec.decode(.object(members), overflow: .kinds) == nil)
    }

    /// From the helper's encoder to the app's decoder, in a session with
    /// routes, without and with OpenVPN.
    @Test
    func statusWithRoutesNamesEveryKindAndTheUnusedNames() throws {
        let names = try [domain("z.example.com"), domain("a.example.com")]
        let all = EngineNetworkOverflow.wireTokens.map(\.kind) + [[], .known]
        for openVPN in [false, true] {
            for overflow in all {
                let base = try sample(overflow: overflow)
                let metadata = try EngineNetworkMetadata(
                    ipv4: base.ipv4, ipv6: base.ipv6, mtu: base.mtu, dnsServers: base.dnsServers, defaultDomain: base.defaultDomain,
                    splitDNSDomains: base.splitDNSDomains, ipv4SplitInclude: base.ipv4SplitInclude, ipv4SplitExclude: base.ipv4SplitExclude,
                    ipv6SplitInclude: base.ipv6SplitInclude, ipv6SplitExclude: base.ipv6SplitExclude, gatewayAddress: base.gatewayAddress,
                    overflow: overflow, unusedSearchDomains: names,
                    allTrafficIPv4: overflow.contains(.routePrefixes) ? .unclear : .explicit, allTrafficIPv6: .none)
                let status = try EngineStatusResult(engineState: .up, interfaceName: nil, metadata: metadata, exitReason: nil, diagnostics: [])
                let payload = PayloadEncoders.engineStatusResultPayload(status, routeSlice: true, openVPN: openVPN)
                let read = try ResultPayloadDecoders.decodeEngineStatus(payload, routeSlice: true, openVPN: openVPN)
                #expect(read.metadata == metadata && read.metadata?.overflow == overflow && read.metadata?.unusedSearchDomains == names)
                // A plain session keeps its old keys and never has the names.
                let plain = PayloadEncoders.engineStatusResultPayload(status)
                #expect(plain.member("metadata")?.objectKeys == Set(EngineNetworkMetadata.plainWireKeys))
            }
        }
        guard case .object(var members) = EngineMetadataCodec.payload(try sampleMetadata(), overflow: .kinds) else { return }
        #expect(Set(members.keys) == Set(EngineNetworkMetadata.wireKeys))
        func refuses(_ key: String, _ value: JSONValue?) {
            let before = members[key]
            members[key] = value
            #expect(EngineMetadataCodec.decode(.object(members), overflow: .kinds) == nil, "\(key)")
            members[key] = before
        }
        for key in ["allTrafficIPv4", "allTrafficIPv6"] {
            refuses(key, nil)
            refuses(key, .null)
            refuses(key, .bool(true))
            refuses(key, .string("Explicit"))
        }
        refuses("unusedSearchDomains", nil)
        refuses("moreUnusedSearchDomains", nil)
        refuses("moreUnusedSearchDomains", .bool(true))
        refuses("moreUnusedSearchDomains", .null)
        refuses("unusedSearchDomains", .null)
        refuses("unusedSearchDomains", .array([.string("a.example"), .string("a.example")]))
        refuses("unusedSearchDomains", .array([.string("bad name")]))
        refuses("unusedSearchDomains", .array((0..<33).map { .string("n\($0).example") }))
        #expect(EngineMetadataCodec.decode(.object(members), overflow: .kinds) != nil)
    }

    /// A new helper's engine.status reply, carrying metadata whose overflow
    /// names a kind, is byte-identical to the Boolean form the app already
    /// decodes on plain v2.
    @Test
    func engineStatusKeepsTheBooleanOverflowOnTheCurrentVersion() throws {
        let metadata = try sample(overflow: .searchDomains)
        let status = try EngineStatusResult(engineState: .up, interfaceName: nil, metadata: metadata, exitReason: nil, diagnostics: [])
        let payload = PayloadEncoders.engineStatusResultPayload(status)
        let wire = text(CanonicalJSONWriter.data(from: payload))
        #expect(wire.contains(sampleMetadataJSON.replacingOccurrences(of: #""overflow":false"#, with: #""overflow":true"#)))
        let read = try ResultPayloadDecoders.decodeEngineStatus(payload)
        #expect(read.metadata?.overflow == .routePrefixes)
        let none = try EngineStatusResult(engineState: .up, interfaceName: nil, metadata: try sampleMetadata(), exitReason: nil, diagnostics: [])
        #expect(text(CanonicalJSONWriter.data(from: PayloadEncoders.engineStatusResultPayload(none))).contains(sampleMetadataJSON))
    }

    @Test
    func rejectsGrammarAndStructuralErrors() throws {
        #expect(!(try decodes(["mtu": .number("575")])))
        #expect(!(try decodes(["mtu": .number("9001")])))
        // An IPv6 assignment needs an MTU of at least 1,280.
        #expect(!(try decodes(["mtu": .number("1279")])))
        #expect(try decodes(["mtu": .number("1280")]))
        #expect(!(try decodes(["mtu": .number("65536")])))
        #expect(!(try decodes(["ipv6": .object(["address": .string("2001:db8::2"), "prefixLength": .number("0")])])))
        #expect(!(try decodes(["ipv6": .object(["address": .string("2001:db8::2"), "prefixLength": .number("129")])])))
        #expect(!(try decodes(["ipv6": .object(["address": .string("2001:db8::2"), "prefixLength": .number("256")])])))
        #expect(!(try decodes(["ipv4": .object(["address": .string("198.51.100.2"), "netmask": .string("255.0.255.0")])])))
        #expect(!(try decodes(["ipv4": .object(["address": .string("224.0.0.1"), "netmask": .string("255.0.0.0")])])))
        #expect(!(try decodes(["gatewayAddress": .string("198.51.100.2")])))
        #expect(!(try decodes(["gatewayAddress": .string("0198.51.100.2")])))
        #expect(!(try decodes(["dnsServers": .array([.string("224.0.0.1")])])))
        #expect(!(try decodes(["dnsServers": .array(Array(repeating: .string("198.51.100.53"), count: 4))])))
        #expect(!(try decodes(["ipv4SplitInclude": .array([.string("2001:db8::/32")])])))
        #expect(!(try decodes(["ipv4SplitInclude": .array([.string("192.0.2.1/24")])])))
        #expect(!(try decodes(["ipv4SplitInclude": .array(Array(repeating: .string("192.0.2.0/24"), count: 65))])))
        #expect(try decodes(["ipv4SplitInclude": .array(Array(repeating: .string("192.0.2.0/24"), count: 64))]))
        #expect(!(try decodes(["splitDNSDomains": .array([.string("Corp.example.com")])])))
        #expect(!(try decodes(["defaultDomain": .string("example.com.")])))
        #expect(!(try decodes(["ipv4": .null, "ipv6": .null])))
    }
}
