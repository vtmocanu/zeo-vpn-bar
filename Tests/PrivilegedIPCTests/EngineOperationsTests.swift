import Foundation
import Testing
import VPNCore
@testable import PrivilegedIPC

// Sentinel values only: no real cookie, certificate, or passphrase.

private let pin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!
private let url = EngineConnectURL(rawValue: "https://vpn.example.com")!
private let gateway = IPAddressLiteral(rawValue: "203.0.113.1")!

private func capability() throws -> LeaseCapability {
    try LeaseCapability(copying: [UInt8](repeating: 0xC1, count: LeaseCapability.byteCount))
}

private func startRequest(
    engineProtocol: OpenConnectProtocol = .anyConnect,
    cookie: [UInt8] = Array("sentinel-cookie".utf8),
    identity: consuming EngineClientIdentity? = nil,
    excludedRoutes: [IPPrefix] = [],
    includedRoutes: [IPPrefix] = [],
    extraDomains: [DNSDomain] = [],
    dnsServers: [IPAddressLiteral] = [],
    gateways: ProfileGateways? = nil
) throws -> EngineStartRequest {
    try EngineStartRequest(
        profileID: ProfileID(),
        leaseID: LeaseID(),
        capability: capability(),
        attemptID: AttemptID(),
        engineProtocol: engineProtocol,
        connectURL: url,
        gatewayAddress: gateway,
        serverPin: pin,
        cookie: SecretBytes(copying: cookie),
        clientIdentity: identity,
        excludedRoutes: excludedRoutes,
        includedRoutes: includedRoutes,
        extraDomains: extraDomains,
        dnsServers: dnsServers,
        gateways: gateways
    )
}

@Test
func engineOperationKeyListsAreExact() {
    #expect(PrivilegedIPCOperation.engineStart.requestPayloadKeys == [
        "attemptID", "capability", "certificatePassphrase", "connectURL", "cookie", "gatewayAddress",
        "leaseID", "pkcs12Chunks", "profileID", "protocol", "serverPin",
    ])
    #expect(PrivilegedIPCOperation.engineStatus.requestPayloadKeys == ["attemptID", "capability", "leaseID", "profileID"])
    #expect(PrivilegedIPCOperation.engineStop.requestPayloadKeys == ["attemptID", "capability", "leaseID", "profileID"])
    #expect(PrivilegedIPCOperation.engineReconnect.requestPayloadKeys == ["attemptID", "capability", "leaseID", "profileID"])
    #expect(PrivilegedIPCOperation.engineReconnect.successResultKeys == ["outcome"])
    #expect(PrivilegedIPCOperation.engineInternet.requestPayloadKeys == ["action", "attemptID", "capability", "leaseID", "number", "preparation", "profileID", "testAddress"])
    #expect(PrivilegedIPCOperation.engineInternet.successResultKeys == ["outcome", "reason"])
    #expect(PrivilegedIPCOperation.dnsApprove.requestPayloadKeys == ["attemptID", "capability", "digest", "leaseID", "profileID", "questionVersion"])
    #expect(PrivilegedIPCOperation.dnsApproval.requestPayloadKeys == ["profileID"])
    #expect(PrivilegedIPCOperation.dnsWithdraw.requestPayloadKeys == ["profileID"])
    #expect(PrivilegedIPCOperation.dnsApproval.successResultKeys == ["approvals", "proposal"])
    #expect(PrivilegedIPCOperation.dnsApprove.successResultKeys == ["outcome"] && PrivilegedIPCOperation.dnsWithdraw.successResultKeys == ["outcome"])
    #expect(PrivilegedIPCOperation.engineStartOpenVPN.requestPayloadKeys == [
        "attemptID", "capability", "dnsServers", "excludedRoutes", "extraDomains", "gatewayAddress", "gateways", "host", "includedRoutes",
        "leaseID", "port", "profileID", "transport", "trustDigest", "usesGatewayNames", "usesGatewayRoutes",
    ])
    #expect(PrivilegedIPCOperation.engineStartOpenVPN.successResultKeys == ["engineState", "number"])
    #expect(PrivilegedIPCOperation.engineStart.successResultKeys == ["engineState"])
    #expect(PrivilegedIPCOperation.engineStop.successResultKeys == ["engineState"])
    #expect(PrivilegedIPCOperation.engineStatus.successResultKeys == [
        "diagnostics", "engineState", "exitReason", "interfaceName", "metadata",
    ])
}

@Test("engine.reconnect, engine.internet and the approval of names exist only in a route-slice session, engine.startOpenVPN only in one with OpenVPN; every other operation is as its version says")
func routeSliceOnlyOperations() {
    let only: Set<PrivilegedIPCOperation> = [.engineReconnect, .engineInternet, .engineStartOpenVPN, .dnsApproval, .dnsApprove, .dnsWithdraw]
    let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
    for operation in PrivilegedIPCOperation.allCases {
        #expect(operation.isAvailable(in: PrivilegedIPCWireContract.openVPNProtocolVersion))
        #expect(operation.isAvailable(in: slice) == (operation != .engineStartOpenVPN))
        #expect(operation.isAvailable(in: 2) == !only.contains(operation))
        #expect(operation.isAvailable(in: 1) == (operation.introducedInProtocolVersion == 1))
    }
}

@Test("only engine.start on a route-slice session has the user's routes, names and DNS servers")
func routeSliceRequestKeys() {
    let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
    for operation in PrivilegedIPCOperation.allCases {
        #expect(operation.requestPayloadKeys(protocolVersion: 2) == operation.requestPayloadKeys)
        let added = Set(operation.requestPayloadKeys(protocolVersion: slice) ?? []).subtracting(operation.requestPayloadKeys ?? [])
        #expect(added == (operation == .engineStart ? ["dnsServers", "excludedRoutes", "extraDomains", "gateways", "includedRoutes",
                                                     "usesGatewayNames", "usesGatewayRoutes"] : []))
        // A session with OpenVPN has the base's schemas, and one more key.
        let openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
        #expect(operation.requestPayloadKeys(protocolVersion: openVPN) == operation.requestPayloadKeys(protocolVersion: slice))
        let more = Set(operation.successResultKeys(protocolVersion: openVPN) ?? [])
            .symmetricDifference(operation.successResultKeys(protocolVersion: slice) ?? [])
        #expect(more == (operation == .engineStatus ? ["cleanupComplete"] : []))
    }
}

@Test("a start request orders the ranges left out and refuses a list no profile can hold")
func excludedRoutes() throws {
    func routes(_ texts: [String]) throws -> [IPPrefix] { try texts.map { try #require(IPPrefix(rawValue: $0)) } }
    let request = try startRequest(excludedRoutes: routes(["198.51.100.0/24", "192.0.2.0/24"]))
    #expect(try request.excludedRoutes == routes(["192.0.2.0/24", "198.51.100.0/24"]))
    for bad in [["192.0.2.0/24", "192.0.2.0/24"], (0..<65).map { "198.51.100.\($0)/32" }, ["0.0.0.0/0"]] {
        #expect(throws: EngineRequestError.invalidExcludedRoutes) { _ = try startRequest(excludedRoutes: routes(bad)) }
        #expect(throws: EngineRequestError.invalidIncludedRoutes) { _ = try startRequest(includedRoutes: routes(bad)) }
    }
    #expect(try startRequest(includedRoutes: routes(["198.51.100.0/24", "192.0.2.0/24"])).includedRoutes == routes(["192.0.2.0/24", "198.51.100.0/24"]))
    #expect(throws: EngineRequestError.invalidIncludedRoutes) {
        _ = try startRequest(excludedRoutes: routes(["192.0.2.0/24"]), includedRoutes: routes(["192.0.2.0/24"]))
    }
}

@Test("a start request names all servers and keys of the profile, its own among them")
func gateways() throws {
    let alone = try startRequest()
    let own = try #require(alone.connectURL.endpoint), key = alone.serverPin
    #expect(alone.gateways == nil)
    let backup = try VPNEndpoint(host: "backup.example.com", port: 8443), otherKey = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A="))
    let all = try #require(ProfileGateways(endpoints: [backup, own], keys: [otherKey, key]))
    #expect(try startRequest(gateways: all).gateways == all)
    // Another port of a listed host is the profile's too; another host or key is not.
    let port = try #require(ProfileGateways(endpoints: [VPNEndpoint(host: own.host, port: 4443)], keys: [key]))
    #expect(try startRequest(gateways: port).gateways == port)
    for bad in [ProfileGateways(endpoints: [backup], keys: [key]), ProfileGateways(endpoints: [own], keys: [otherKey])] {
        #expect(throws: EngineRequestError.invalidGateways) { _ = try startRequest(gateways: #require(bad)) }
    }
    let long = try (0..<6).map { try VPNEndpoint(host: "\(Array(repeating: String(repeating: "a", count: 60), count: 4).joined(separator: ".")).x\($0)", port: 443) }
    #expect(ProfileGateways(endpoints: Array(long.dropLast()), keys: [key]) != nil && ProfileGateways(endpoints: long, keys: [key]) == nil)
    #expect(ProfileGateways(endpoints: [], keys: [key]) == nil && ProfileGateways(endpoints: [own, own], keys: [key]) == nil && ProfileGateways(endpoints: [own], keys: []) == nil)
}

@Test("a start request orders the added names, keeps the order of the DNS servers, and refuses a list no profile can hold")
func extraDomains() throws {
    func names(_ texts: [String]) throws -> [DNSDomain] { try texts.map { try #require(DNSDomain(rawValue: $0)) } }
    #expect(try startRequest(extraDomains: names(["b.example", "a.example"])).extraDomains == names(["a.example", "b.example"]))
    for bad in [["a.example", "a.example"], ["corp"], ["printer.local"], (0...NetworkPolicy.maximumExtraDomains).map { "d\($0).example" }] {
        #expect(throws: EngineRequestError.invalidExtraDomains) { _ = try startRequest(extraDomains: names(bad)) }
    }
    func servers(_ texts: [String]) throws -> [IPAddressLiteral] { try texts.map { try #require(IPAddressLiteral(rawValue: $0)) } }
    #expect(try startRequest(dnsServers: servers(["198.51.100.54", "198.51.100.53"])).dnsServers == servers(["198.51.100.54", "198.51.100.53"]))
    for bad in [["2001:db8::53"], ["198.51.100.53", "198.51.100.53"], (1...4).map { "198.51.100.\($0)" }] {
        #expect(throws: EngineRequestError.invalidDNSServers) { _ = try startRequest(dnsServers: servers(bad)) }
    }
}

@Test("a server is known by its key or by an OpenVPN profile's rules, and one list never has both")
func serverChecks() throws {
    let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
    let digest = try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32)))
    let other = try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0b", count: 32)))
    for check in [ServerCheck.pin(pin), .openVPNTrust(digest)] { #expect(ServerCheck(rawValue: check.rawValue) == check) }
    for bad in ["", "openvpn-trust-1:", "openvpn-trust-2:" + String(repeating: "0a", count: 32), pin.rawValue + " ", digest.rawValue.uppercased()] {
        #expect(ServerCheck(rawValue: bad) == nil, "\(bad)")
    }
    let server = try VPNEndpoint(host: "vpn.example.com", port: 443)
    let byRules = try #require(ProfileGateways(endpoints: [server], checks: [.openVPNTrust(digest)]))
    #expect(byRules.covers(server, .openVPNTrust(digest)) && !byRules.covers(server, .pin(pin)) && !byRules.covers(server, .openVPNTrust(other)))
    let byKey = try #require(ProfileGateways(endpoints: [server], keys: [pin]))
    #expect(byKey.covers(server, .pin(pin)) && !byKey.covers(server, .openVPNTrust(digest)) && !byKey.admits(server, .openVPNTrust(digest)))
    #expect(ProfileGateways(endpoints: [server], checks: [.pin(pin), .openVPNTrust(digest)]) == nil)
    #expect(ProfileGateways(endpoints: [server], checks: [.openVPNTrust(digest), .openVPNTrust(other)]) == nil)
    #expect(byKey.narrowed(to: byRules) == nil && byRules.narrowed(to: byKey) == nil)
}

@Test("an OpenVPN start names all servers of the profile with the rules it gives, its own among them")
func openVPNGateways() throws {
    func digest(_ pair: String) throws -> OpenVPNTrustDigest { try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: pair, count: 32))) }
    let own = try VPNEndpoint(host: "vpn.example.com", port: 1_194), backup = try VPNEndpoint(host: "backup.example.com", port: 1_194)
    func start(_ gateways: ProfileGateways?) throws -> ProfileGateways? {
        try EngineStartOpenVPNRequest(
            profileID: ProfileID(), leaseID: LeaseID(), capability: LeaseCapability(copying: [UInt8](repeating: 1, count: 32)),
            attemptID: AttemptID(), server: own, transport: .udp, gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
            trustDigest: digest("0a"), excludedRoutes: [], gateways: gateways).gateways
    }
    let all = try #require(ProfileGateways(endpoints: [backup, own], checks: [.openVPNTrust(digest("0a"))]))
    #expect(try start(all) == all && start(nil) == nil)
    let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
    // Another port of a listed host is no server of the profile: nothing sends this client on.
    for bad in [ProfileGateways(endpoints: [backup], checks: [.openVPNTrust(try digest("0a"))]), ProfileGateways(endpoints: [own], checks: [.openVPNTrust(try digest("0b"))]),
                ProfileGateways(endpoints: [own], keys: [pin]), ProfileGateways(endpoints: [try VPNEndpoint(host: own.host, port: 443)], checks: [.openVPNTrust(try digest("0a"))])] {
        #expect(throws: EngineRequestError.invalidGateways) { _ = try start(#require(bad)) }
    }
}

@Test("an OpenVPN start takes an IPv4 server and the profile's left-out ranges, and its answer is one number of 32 bytes")
func openVPNStart() throws {
    func start(gateway: String, excluded: [String] = []) throws {
        _ = try EngineStartOpenVPNRequest(
            profileID: ProfileID(), leaseID: LeaseID(), capability: LeaseCapability(copying: [UInt8](repeating: 1, count: 32)),
            attemptID: AttemptID(), server: VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: .udp,
            gatewayAddress: #require(IPAddressLiteral(rawValue: gateway)),
            trustDigest: #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32))),
            excludedRoutes: excluded.map { try #require(IPPrefix(rawValue: $0)) })
    }
    try start(gateway: "203.0.113.1", excluded: ["192.0.2.0/24"])
    #expect(throws: EngineRequestError.unsupportedGateway) { try start(gateway: "2001:db8::1") }
    #expect(throws: EngineRequestError.invalidExcludedRoutes) { try start(gateway: "203.0.113.1", excluded: ["0.0.0.0/0"]) }

    let number = [UInt8](repeating: 7, count: 32)
    #expect(try EngineStartOpenVPNResult(engineState: .starting, number: number).number == number)
    #expect(throws: EngineResultError.invalidNumber) { _ = try EngineStartOpenVPNResult(engineState: .starting, number: number + [7]) }
    #expect(throws: EngineResultError.invalidEngineState) { _ = try EngineStartOpenVPNResult(engineState: .up, number: number) }
}

@Test("engine.internet is refused in every session of an older number")
func internetNeedsItsOwnNumber() {
    let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion, openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
    #expect((0...UInt16.max).filter(PrivilegedIPCOperation.engineInternet.isAvailable) == [slice, openVPN])
    #expect(slice == 0x7F12)
}

@Test
func eachOperationRecordsItsIntroducingVersion() {
    for operation in PrivilegedIPCOperation.allCases {
        let expected: UInt16 = [.engineStart, .engineStartOpenVPN, .engineStatus, .engineStop, .engineReconnect, .engineInternet, .dnsApproval, .dnsApprove, .dnsWithdraw].contains(operation) ? 2 : 1
        #expect(operation.introducedInProtocolVersion == expected, "\(operation.rawValue)")
    }
    #expect(PrivilegedIPCOperation.allCases.allSatisfy {
        PrivilegedIPCWireContract.supportedProtocolVersions.contains($0.introducedInProtocolVersion)
    })
}

@Test
func engineStateAndExitAllowlistsAreExact() {
    #expect(EngineState.allCases.map(\.rawValue) == ["starting", "up", "reconnecting", "stopping", "exited"])
    #expect(EngineExitReason.allCases.map(\.rawValue) == [
        "runnerUntrusted", "interfaceUnavailable", "identityUnavailable", "identityFileFailed", "launchFailed",
        "pinMismatch", "gatewayUnreachable", "gatewayRouteUnusable", "sessionRejected",
        "invalidMetadata", "ipChangedOnReconnect", "engineCrashed", "engineExited", "helperStopped",
    ] + routeSliceOnlyExitReasons)
    #expect(EngineWireLimits.cookieMaximumBytes == 4_096)
    #expect(EngineWireLimits.certificatePassphraseMaximumBytes == 1_024)
    #expect(EngineWireLimits.pkcs12MaximumBytes == 30_720)
    #expect(EngineWireLimits.pkcs12ChunkCharacters == 4_096)
    #expect(EngineWireLimits.pkcs12MaximumChunks == 10)
    #expect(EngineWireLimits.diagnosticsMaximumLines == 16)
}

/// Exit reasons for sessions with routes, after the frozen set.
private let routeSliceOnlyExitReasons = ["networkApplyFailed"]

@Test
func tunnelInterfaceNameGrammar() {
    #expect(TunnelInterfaceName(rawValue: "utun256") != nil)
    #expect(TunnelInterfaceName(rawValue: "utun1023") != nil)
    for bad in ["utun255", "utun1024", "utun0256", "utun", "utun25a", "tun256", "UTUN256"] {
        #expect(TunnelInterfaceName(rawValue: bad) == nil, "\(bad)")
    }
}

@Test
func engineStartRequestGrammar() throws {
    let request = try startRequest()
    #expect(request.withCookieBytes { Array($0) } == Array("sentinel-cookie".utf8))
    #expect(request.withCapabilityBytes { $0.count } == LeaseCapability.byteCount)
    #expect(request.withClientIdentity { _ in true } == nil)
    #expect(EngineStartRequest.operation == .engineStart)

    for bad in [[UInt8](), [0x20], [0x22], [0x5C], [0x7F], [UInt8](repeating: 0x41, count: 4_097)] {
        #expect(throws: EngineRequestError.invalidCookie) { _ = try startRequest(cookie: bad) }
    }
    #expect(throws: Never.self) { _ = try startRequest(cookie: [UInt8](repeating: 0x41, count: 4_096)) }

    let identity = try EngineClientIdentity(passphrase: SecretBytes(copying: [1]), pkcs12: SecretBytes(copying: [2, 3]))
    let withIdentity = try startRequest(identity: identity)
    #expect(withIdentity.withClientIdentity { $0.withPKCS12Bytes { Array($0) } } == [2, 3])

    #expect(throws: EngineRequestError.clientIdentityNotAllowed) {
        let second = try EngineClientIdentity(passphrase: SecretBytes(copying: [1]), pkcs12: SecretBytes(copying: [2]))
        _ = try startRequest(engineProtocol: .globalProtect, identity: second)
    }
}

@Test
func engineClientIdentityGrammar() throws {
    #expect(throws: EngineRequestError.invalidCertificatePassphrase) {
        _ = try EngineClientIdentity(passphrase: SecretBytes(copying: []), pkcs12: SecretBytes(copying: [1]))
    }
    #expect(throws: EngineRequestError.invalidCertificatePassphrase) {
        _ = try EngineClientIdentity(
            passphrase: SecretBytes(copying: [UInt8](repeating: 1, count: 1_025)),
            pkcs12: SecretBytes(copying: [1])
        )
    }
    #expect(throws: EngineRequestError.invalidPKCS12) {
        _ = try EngineClientIdentity(passphrase: SecretBytes(copying: [1]), pkcs12: SecretBytes(copying: []))
    }
    #expect(throws: EngineRequestError.invalidPKCS12) {
        _ = try EngineClientIdentity(
            passphrase: SecretBytes(copying: [1]),
            pkcs12: SecretBytes(copying: [UInt8](repeating: 1, count: 30_721))
        )
    }
    let identity = try EngineClientIdentity(
        passphrase: SecretBytes(copying: [UInt8](repeating: 1, count: 1_024)),
        pkcs12: SecretBytes(copying: [UInt8](repeating: 2, count: 30_720))
    )
    #expect(identity.withPassphraseBytes { $0.count } == 1_024)
    #expect(identity.withPKCS12Bytes { $0.count } == 30_720)
}

@Test
func engineResultGrammar() throws {
    #expect(try EngineStartResult(engineState: .starting).engineState == .starting)
    #expect(throws: EngineResultError.invalidEngineState) { try EngineStartResult(engineState: .up) }
    #expect(try EngineStopResult(engineState: .stopping).engineState == .stopping)
    #expect(try EngineStopResult(engineState: .exited).engineState == .exited)
    #expect(throws: EngineResultError.invalidEngineState) { try EngineStopResult(engineState: .starting) }

    #expect(throws: EngineResultError.inconsistentStatus) {
        try EngineStatusResult(engineState: .up, interfaceName: nil, metadata: nil, exitReason: .engineCrashed, diagnostics: [])
    }
    #expect(throws: EngineResultError.inconsistentStatus) {
        try EngineStatusResult(
            engineState: .stopping, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: [], cleanupComplete: true)
    }
    let metadata = try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "198.51.100.7")!, netmask: IPAddressLiteral(rawValue: "255.255.255.255")!),
        ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
        ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
        gatewayAddress: gateway, overflow: []
    )
    #expect(throws: EngineResultError.inconsistentStatus) {
        try EngineStatusResult(engineState: .starting, interfaceName: nil, metadata: metadata, exitReason: nil, diagnostics: [])
    }
    let lines = (0..<17).map { EngineDiagnosticLine(rawValue: "line \($0)")! }
    #expect(throws: EngineResultError.tooManyDiagnostics) {
        try EngineStatusResult(engineState: .up, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: lines)
    }
    // The lines are the last ones of the count, which has a highest value.
    func counted(_ kept: Int, of count: UInt64) throws -> UInt64? {
        try EngineStatusResult(engineState: .up, interfaceName: nil, metadata: nil, exitReason: nil,
                               diagnostics: Array(lines.prefix(kept)), diagnosticsAppended: count).diagnosticsAppended
    }
    for (kept, count) in [(0, 0), (3, 3), (16, 16), (16, 17), (16, EngineWireLimits.diagnosticsMaximumCount)] as [(Int, UInt64)] {
        #expect(try counted(kept, of: count) == count)
    }
    for (kept, count) in [(0, 1), (3, 2), (3, 4), (15, 17), (16, 15), (16, EngineWireLimits.diagnosticsMaximumCount + 1)] as [(Int, UInt64)] {
        #expect(throws: EngineResultError.inconsistentDiagnosticsCount) { try counted(kept, of: count) }
    }
    let exited = try EngineStatusResult(
        engineState: .exited,
        interfaceName: TunnelInterfaceName(rawValue: "utun300"),
        metadata: metadata,
        exitReason: .sessionRejected,
        diagnostics: Array(lines.prefix(16))
    )
    #expect(exited.exitReason == .sessionRejected)
}

@Test
func statusAndStopRequestsCarryTheLeaseTuple() throws {
    let profileID = ProfileID()
    let leaseID = LeaseID()
    let attemptID = AttemptID()
    let status = EngineStatusRequest(profileID: profileID, leaseID: leaseID, capability: try capability(), attemptID: attemptID)
    #expect(status.attemptID == attemptID)
    #expect(status.withCapabilityBytes { Array($0) } == [UInt8](repeating: 0xC1, count: 32))
    let stop = EngineStopRequest(profileID: profileID, leaseID: leaseID, capability: try capability(), attemptID: attemptID)
    #expect(stop.leaseID == leaseID)
    #expect(EngineStatusRequest.operation == .engineStatus)
    #expect(EngineStopRequest.operation == .engineStop)
}

@Test
func capabilityDuplicateIsAnIndependentCopy() throws {
    let original = try capability()
    let copy = original.duplicate()
    #expect(copy.withUnsafeBytes { Array($0) } == original.withUnsafeBytes { Array($0) })
    let first = original.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
    let second = copy.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
    #expect(first != second)
}
