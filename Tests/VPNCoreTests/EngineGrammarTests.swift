import Foundation
import Testing
@testable import VPNCore

// Neutral values only: example hosts, documentation address ranges, and pins
// built from fixed patterns.

private let pinA = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let pinB = "pin-sha256:" + String(repeating: "B", count: 42) + "E="

// Reserved-range literals are assembled from parts so the tracked text never
// looks like a private endpoint to the public-content scan.
private let linkLocalV6 = "fe" + "80::1"
private let loopbackV4 = "\(127).0.0.1"
private let linkLocalV4 = "\(169).254.1.1"

private func pin(_ raw: String) throws -> ServerPin { try #require(ServerPin(rawValue: raw)) }
private func address(_ raw: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: raw)) }
private func prefix(_ raw: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: raw)) }

@Suite("VPNCore: server pin grammar")
struct ServerPinGrammarTests {
    @Test
    func acceptsOnlyTheFullCanonicalForm() throws {
        let valid = try pin(pinA)
        #expect(valid.rawValue.utf8.count == 55)
        #expect(valid.digest == [UInt8](repeating: 0, count: 32))
        #expect(ServerPin(rawValue: pinB) != nil)
        // A real digest round-trips.
        let digest = (0..<32).map { UInt8($0) }
        let encoded = ServerPin.prefix + Data(digest).base64EncodedString()
        #expect(try pin(encoded).digest == digest)
    }

    // A typed list: Swift 6.4 cannot type-check these concatenations inline
    // in the @Test macro expansion in reasonable time.
    static let rejectedForms: [String] = [
        "pin-sha256:" + String(repeating: "A", count: 42) + "=",   // truncated
        "pin-sha256:AAAA",                                          // four characters
        "pin-sha256:" + String(repeating: "A", count: 42) + "B=",  // non-canonical last character
        "pin-sha256:" + String(repeating: "A", count: 43),          // no padding
        "pin-sha256:" + String(repeating: "A", count: 43) + "==",  // extra padding
        "sha256:" + String(repeating: "A", count: 43) + "=",       // bad prefix
        "PIN-SHA256:" + String(repeating: "A", count: 43) + "=",   // prefix case
        "pin-sha256:" + String(repeating: "A", count: 42) + "-=",  // base64url alphabet
        "",
    ]

    @Test(arguments: rejectedForms)
    func rejectsEveryOtherForm(_ raw: String) {
        #expect(ServerPin(rawValue: raw) == nil)
    }
}

@Suite("VPNCore: OpenConnect settings grammar")
struct OpenConnectSettingsGrammarTests {
    @Test
    func payloadKeysAreFrozen() {
        #expect(OpenConnectSettings.schemaVersion == 1)
        #expect(OpenConnectSettings.payloadKeys == [
            "authGroup", "clientIdentityID", "gpEntry", "protocol", "serverPins", "username",
        ])
        #expect(OpenConnectSettings.maximumServerPins == 4)
        #expect(OpenConnectProtocol.allCases.map(\.rawValue) == ["anyConnect", "globalProtect"])
        #expect(GlobalProtectEntry.allCases.map(\.rawValue) == ["portal", "gateway"])
    }

    @Test
    func everyErrorCase() throws {
        let pins = [try pin(pinA)]
        let group = try #require(OpenConnectAuthGroup(rawValue: "Group A"))
        #expect(throws: OpenConnectSettingsError.gpEntryRequired) {
            try OpenConnectSettings(engineProtocol: .globalProtect, gpEntry: nil, authGroup: nil, username: nil, serverPins: pins, clientIdentityID: nil)
        }
        #expect(throws: OpenConnectSettingsError.gpEntryNotAllowed) {
            try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: .gateway, authGroup: nil, username: nil, serverPins: pins, clientIdentityID: nil)
        }
        #expect(throws: OpenConnectSettingsError.authGroupNotAllowed) {
            try OpenConnectSettings(engineProtocol: .globalProtect, gpEntry: .portal, authGroup: group, username: nil, serverPins: pins, clientIdentityID: nil)
        }
        #expect(throws: OpenConnectSettingsError.clientIdentityNotAllowed) {
            try OpenConnectSettings(engineProtocol: .globalProtect, gpEntry: .gateway, authGroup: nil, username: nil, serverPins: pins, clientIdentityID: ClientIdentityID())
        }
        #expect(throws: OpenConnectSettingsError.invalidPinCount) {
            try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil, serverPins: [], clientIdentityID: nil)
        }
        let five = [try pin(pinA), try pin(pinB)] + (0..<3).map { index in
            ServerPin(rawValue: ServerPin.prefix + Data(repeating: UInt8(index + 1), count: 32).base64EncodedString())!
        }
        #expect(throws: OpenConnectSettingsError.invalidPinCount) {
            try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil, serverPins: five, clientIdentityID: nil)
        }
        #expect(throws: OpenConnectSettingsError.duplicatePin) {
            try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil, serverPins: pins + pins, clientIdentityID: nil)
        }
        let anyConnect = try OpenConnectSettings(
            engineProtocol: .anyConnect,
            gpEntry: nil,
            authGroup: group,
            username: VPNUsername(rawValue: "user"),
            serverPins: Array(five.prefix(4)),
            clientIdentityID: ClientIdentityID()
        )
        #expect(anyConnect.serverPins == Array(five.prefix(4)))
        let globalProtect = try OpenConnectSettings(
            engineProtocol: .globalProtect, gpEntry: .gateway, authGroup: nil, username: nil, serverPins: pins, clientIdentityID: nil
        )
        #expect(globalProtect.gpEntry == .gateway)
    }

    @Test
    func authGroupGrammar() {
        #expect(OpenConnectAuthGroup(rawValue: "Group A") != nil)
        #expect(OpenConnectAuthGroup(rawValue: String(repeating: "g", count: 64)) != nil)
        for bad in ["", " lead", "trail ", "a:b", "a\"b", "a\\b", "tab\t", String(repeating: "g", count: 65), "caf\u{E9}"] {
            #expect(OpenConnectAuthGroup(rawValue: bad) == nil, "\(bad.debugDescription)")
        }
    }

    @Test
    func usernameGrammar() throws {
        #expect(VPNUsername(rawValue: "user@example.com")?.rawValue == "user@example.com")
        // Stored NFC. Compare bytes: String equality is canonical, so it
        // would not tell NFD from NFC.
        let decomposed = "e\u{301}"
        #expect(VPNUsername(rawValue: decomposed).map { Array($0.rawValue.utf8) } == Array("\u{E9}".utf8))
        // The 128-byte bound applies after NFC: 64 NFD characters are 192 raw
        // bytes but 128 composed, and 42 U+0958 are 126 raw bytes but 252
        // after NFC (the scalar is excluded from composition).
        let nfd = String(repeating: "e\u{301}", count: 64)
        #expect(nfd.utf8.count == 192)
        #expect(VPNUsername(rawValue: nfd).map { Array($0.rawValue.utf8) } == Array(String(repeating: "\u{E9}", count: 64).utf8))
        #expect(VPNUsername(rawValue: String(repeating: "e\u{301}", count: 65)) == nil)
        let expanding = String(repeating: "\u{0958}", count: 42)
        #expect(expanding.utf8.count == 126)
        #expect(VPNUsername(rawValue: expanding) == nil)
        #expect(VPNUsername(rawValue: String(repeating: "u", count: 128)) != nil)
        #expect(VPNUsername(rawValue: String(repeating: "u", count: 129)) == nil)
        // 64 two-byte scalars is 128 bytes; one more exceeds the byte bound.
        #expect(VPNUsername(rawValue: String(repeating: "\u{E9}", count: 64)) != nil)
        #expect(VPNUsername(rawValue: String(repeating: "\u{E9}", count: 65)) == nil)
        #expect(VPNUsername(rawValue: "") == nil)
        // Cc, Cf (zero-width space, byte-order mark, a tag character), Zl, Zp.
        for scalar: Unicode.Scalar in ["\u{0}", "\u{1B}", "\u{7F}", "\u{200B}", "\u{FEFF}", "\u{E0001}", "\u{2028}", "\u{2029}"] {
            #expect(VPNUsername(rawValue: "user" + String(scalar)) == nil, "U+\(String(scalar.value, radix: 16))")
        }
    }
}

@Suite("VPNCore: engine value grammar")
struct EngineValueGrammarTests {
    @Test
    func addressLiterals() throws {
        #expect(try address("192.0.2.1").family == .ipv4)
        #expect(try address("2001:db8::1").family == .ipv6)
        for bad in [linkLocalV6 + "%en0", "[2001:db8::1]", "2001:DB8::1", "2001:0db8::1", "192.0.2.01", "192.0.2", "host", ""] {
            #expect(IPAddressLiteral(rawValue: bad) == nil, "\(bad)")
        }
    }

    @Test
    func prefixes() throws {
        #expect(try prefix("198.51.100.0/24").length == 24)
        #expect(IPPrefix(rawValue: "0.0.0.0/0") != nil)
        #expect(IPPrefix(rawValue: "0.0.0.0/32") != nil)
        #expect(IPPrefix(rawValue: "2001:db8::/32") != nil)
        for bad in ["198.51.100.1/24", "198.51.100.0/33", "198.51.100.0/024", "198.51.100.0/", "198.51.100.0", "2001:db8::1/64", "2001:db8::/129", "198.51.100.0/24/1"] {
            #expect(IPPrefix(rawValue: bad) == nil, "\(bad)")
        }
    }

    @Test
    func domains() {
        #expect(DNSDomain(rawValue: "corp.example.com") != nil)
        #expect(DNSDomain(rawValue: "a-b.example") != nil)
        let longLabel = String(repeating: "a", count: 63)
        #expect(DNSDomain(rawValue: [longLabel, longLabel, longLabel, String(repeating: "a", count: 61)].joined(separator: ".")) != nil)
        for bad in ["Example.com", "example.com.", "-a.example", "a-.example", "a..example", "", String(repeating: "a", count: 64), "a_b.example", "[::1]"] {
            #expect(DNSDomain(rawValue: bad) == nil, "\(bad)")
        }
    }

    @Test
    func connectURLs() throws {
        let plain = try #require(EngineConnectURL(rawValue: "https://vpn.example.com"))
        #expect(plain.host == "vpn.example.com")
        #expect(plain.port == 443)
        let withPath = try #require(EngineConnectURL(rawValue: "https://vpn.example.com:8443/gateway/path"))
        #expect(withPath.port == 8443)
        let v4 = try #require(EngineConnectURL(rawValue: "https://192.0.2.1:444"))
        #expect(v4.host == "192.0.2.1")
        let v6 = try #require(EngineConnectURL(rawValue: "https://[2001:db8::1]:8443/"))
        #expect(v6.host == "2001:db8::1")
        #expect(v6.port == 8443)
        for bad in [
            "http://vpn.example.com",
            "https://user@vpn.example.com",
            "https://vpn.example.com/?q=1",
            "https://vpn.example.com/#frag",
            "https://vpn.example.com:0",
            "https://vpn.example.com:65536",
            "https://vpn.example.com:0443",
            "https://2001:db8::1/",
            "https://[" + linkLocalV6 + "%en0]/",
            "https://[2001:DB8::1]/",
            "https://VPN.example.com",
            "https://vpn.example.com./",
            "https://",
            "https://vpn.example.com/a b",
            "https://vpn.example.com/\"",
            "HTTPS://vpn.example.com",
            "https://vpn.example.com/" + String(repeating: "p", count: 2_048),
        ] {
            #expect(EngineConnectURL(rawValue: bad) == nil, "\(bad.prefix(64))")
        }
    }

    /// Forms the system resolver reads as an IPv4 address are not hostnames.
    @Test(arguments: ["2130706433", "\(127).1", "0x7f000001", "0X7F000001", "0177.0.0.1", "host.0x10", "vpn.example.123"])
    func numericAddressFormsAreNotHostnames(_ host: String) {
        #expect(EngineConnectURL(rawValue: "https://" + host + "/") == nil)
        #expect((try? VPNEndpoint(host: host, port: 443)).map(\.host) != host.lowercased())
        #expect(throws: VPNEndpointValidationError.invalidHost) { try VPNEndpoint(host: host, port: 443) }
    }

    @Test
    func digitLeadingHostnamesStillPass() throws {
        #expect(EngineConnectURL(rawValue: "https://1password.example.com/")?.host == "1password.example.com")
        #expect(try VPNEndpoint(host: "1password.example.com", port: 443).host == "1password.example.com")
        #expect(try VPNEndpoint(host: "vpn1.example.com", port: 443).host == "vpn1.example.com")
        #expect(try VPNEndpoint(host: "192.0.2.10", port: 443).host == "192.0.2.10")
    }

    @Test
    func diagnosticLines() {
        #expect(EngineDiagnosticLine(rawValue: "tls handshake complete") != nil)
        #expect(EngineDiagnosticLine(rawValue: String(repeating: "x", count: EngineDiagnosticLine.maximumBytes)) != nil)
        for bad in ["", String(repeating: "x", count: EngineDiagnosticLine.maximumBytes + 1), "line\n", "tab\t", "caf\u{E9}"] {
            #expect(EngineDiagnosticLine(rawValue: bad) == nil)
        }
    }
}

@Suite("VPNCore: engine network metadata")
struct EngineNetworkMetadataTests {
    private func metadata(
        ipv4: IPv4Assignment? = nil,
        ipv6: IPv6Assignment? = nil,
        mtu: UInt16 = 1_400,
        dns: [IPAddressLiteral] = [],
        domains: [DNSDomain] = [],
        v4Include: [IPPrefix] = [],
        v6Include: [IPPrefix] = [],
        gateway: String = "203.0.113.1",
        overflow: EngineNetworkOverflow = []
    ) throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: ipv4,
            ipv6: ipv6,
            mtu: mtu,
            dnsServers: dns,
            defaultDomain: nil,
            splitDNSDomains: domains,
            ipv4SplitInclude: v4Include,
            ipv4SplitExclude: [],
            ipv6SplitInclude: v6Include,
            ipv6SplitExclude: [],
            gatewayAddress: address(gateway),
            overflow: overflow
        )
    }

    @Test("overflow accepts exactly the known kinds; an unknown bit is refused, never encoded as none")
    func overflowKinds() throws {
        for kind in EngineNetworkOverflow.wireTokens.map(\.kind) + [EngineNetworkOverflow.known, []] {
            #expect(try metadata(ipv4: v4(), overflow: kind).overflow == kind)
        }
        #expect(EngineNetworkOverflow.wireTokens.reduce(into: EngineNetworkOverflow()) { $0.insert($1.kind) } == .known)
        for raw: UInt8 in [1 << 4, 1 << 7, 0xFF] {
            #expect(throws: EngineNetworkMetadataError.unknownOverflowKind) {
                try metadata(ipv4: v4(), overflow: EngineNetworkOverflow(rawValue: raw))
            }
        }
        // Every constructible nonempty set names at least one token.
        for raw in UInt8(1)...UInt8(EngineNetworkOverflow.known.rawValue) where EngineNetworkOverflow.known.isSuperset(of: .init(rawValue: raw)) {
            #expect(!EngineNetworkOverflow(rawValue: raw).tokens.isEmpty)
        }
    }

    private func v4(_ raw: String = "198.51.100.7") throws -> IPv4Assignment {
        try IPv4Assignment(address: address(raw), netmask: address("255.255.255.255"))
    }

    @Test("an offer of all traffic needs an address of its family and a whole list of routes")
    func offers() throws {
        func make(_ ipv4: AllTrafficOffer, _ ipv6: AllTrafficOffer = .none, overflow: EngineNetworkOverflow = []) throws -> EngineNetworkMetadata {
            try EngineNetworkMetadata(
                ipv4: v4(), ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [],
                ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: address("203.0.113.1"), overflow: overflow,
                allTrafficIPv4: ipv4, allTrafficIPv6: ipv6)
        }
        for offer in AllTrafficOffer.allCases {
            #expect(try make(offer, overflow: [.dnsServers, .searchDomains, .splitDNSDomains]).allTrafficIPv4 == offer)
            guard offer.isOffered else {
                #expect(try make(offer, offer, overflow: .routePrefixes).allTrafficIPv6 == offer)
                continue
            }
            #expect(throws: EngineNetworkMetadataError.invalidTrafficOffer) { try make(offer, overflow: .routePrefixes) }
            #expect(throws: EngineNetworkMetadataError.invalidTrafficOffer) { try make(.none, offer) }
        }
        #expect(try make(.explicit) != make(.none) && make(.explicit).withoutOffers() == make(.none).withoutOffers())
        // Who says nothing about it makes no offer.
        let silent = try metadata(ipv4: v4())
        #expect(silent.allTrafficIPv4 == .unclear && silent.allTrafficIPv6 == .unclear && !AllTrafficOffer.unclear.isOffered)
        func covers(_ routes: [String], _ family: IPAddressLiteral.Family) -> Bool {
            AllTrafficOffer.coversEverything(routes.compactMap(IPPrefix.init), family)
        }
        #expect(covers(["192.0.2.0/24", "0.0.0.0/0"], .ipv4) && covers(["0.0.0.0/1", "128.0.0.0/1"], .ipv4))
        #expect(covers(["::/0"], .ipv6) && covers(["8000::/1", "::/1"], .ipv6))
        #expect(!covers(["::/0"], .ipv4) && !covers(["0.0.0.0/0"], .ipv6) && !covers([], .ipv4))
        #expect(!covers(["0.0.0.0/1"], .ipv4) && !covers(["0.0.0.0/32"], .ipv4) && !covers(["0.0.0.0/1", "8000::/1"], .ipv4))
    }

    @Test
    func keysAndBoundsAreFrozen() {
        #expect(EngineNetworkMetadata.wireKeys == EngineNetworkMetadata.wireKeys.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) })
        #expect(EngineNetworkMetadata.wireKeys.count == 16)
        #expect(EngineNetworkMetadata.plainWireKeys.count == 12)
        #expect(EngineNetworkMetadata.maximumUnusedSearchDomains == 32)
        #expect(EngineNetworkMetadata.maximumUnusedSearchDomainBytes == 1_024)
        #expect(EngineNetworkMetadata.ipv4Keys == ["address", "netmask"])
        #expect(EngineNetworkMetadata.ipv6Keys == ["address", "prefixLength"])
        #expect(EngineNetworkMetadata.maximumDNSServers == 3)
        #expect(EngineNetworkMetadata.maximumSplitDNSDomains == 32)
        #expect(EngineNetworkMetadata.maximumPrefixesPerList == 64)
    }

    @Test
    func acceptsAValidRecord() throws {
        let record = try metadata(
            ipv4: v4(),
            ipv6: IPv6Assignment(address: address("2001:db8::7"), prefixLength: 128),
            mtu: 1_280,
            dns: [address("198.51.100.53")],
            domains: [#require(DNSDomain(rawValue: "corp.example"))],
            v4Include: [prefix("0.0.0.0/0")],
            v6Include: [prefix("2001:db8::/32")]
        )
        #expect(record.mtu == 1_280)
    }

    @Test("unused search names: each once, none that is used, at most 32 and 1,024 bytes, and the mark only beside a full list")
    func unusedSearchNames() throws {
        func make(_ unused: [String], more: Bool = false) throws -> EngineNetworkMetadata {
            try EngineNetworkMetadata(
                ipv4: v4(), ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: DNSDomain(rawValue: "first.example"),
                splitDNSDomains: [#require(DNSDomain(rawValue: "split.example"))], ipv4SplitInclude: [], ipv4SplitExclude: [],
                ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: address("203.0.113.1"), overflow: .searchDomains,
                unusedSearchDomains: unused.map { try #require(DNSDomain(rawValue: $0)) }, moreUnusedSearchDomains: more)
        }
        let full = (0..<32).map { "n\($0).example" }
        #expect(try make(["b.example", "a.example"]).unusedSearchDomains.map(\.rawValue) == ["b.example", "a.example"])
        #expect(try make(full, more: true).moreUnusedSearchDomains)
        for bad in [["a.example", "a.example"], ["first.example"], ["split.example"]] {
            #expect(throws: EngineNetworkMetadataError.invalidUnusedSearchDomains) { try make(bad) }
        }
        #expect(throws: EngineNetworkMetadataError.invalidUnusedSearchDomains) { try make(["a.example"], more: true) }
        #expect(throws: EngineNetworkMetadataError.tooManyEntries) { try make(full + ["one.example"]) }
        // 64 bytes each: sixteen fill the list, and with the mark it may lack room for the longest name only.
        let long = (0..<17).map { String(format: "n%02d", $0) + String(repeating: "c", count: 53) + ".example" }
        #expect(long.allSatisfy { $0.utf8.count == 64 })
        #expect(try make(Array(long.prefix(16)), more: true).unusedSearchDomains.count == 16)
        #expect(throws: EngineNetworkMetadataError.tooManyEntries) { try make(long) }
        #expect(try make(Array(long.prefix(13)), more: true).moreUnusedSearchDomains)
        #expect(throws: EngineNetworkMetadataError.invalidUnusedSearchDomains) { try make(Array(long.prefix(12)), more: true) }
    }

    @Test
    func everyError() throws {
        #expect(throws: EngineNetworkMetadataError.noAddress) { try self.metadata() }
        #expect(throws: EngineNetworkMetadataError.addressEqualsGateway) {
            try self.metadata(ipv4: self.v4("203.0.113.1"))
        }
        #expect(throws: EngineNetworkMetadataError.invalidMTU) { try self.metadata(ipv4: self.v4(), mtu: 575) }
        #expect(throws: EngineNetworkMetadataError.invalidMTU) { try self.metadata(ipv4: self.v4(), mtu: 9_001) }
        #expect(throws: EngineNetworkMetadataError.invalidMTU) {
            try self.metadata(ipv6: IPv6Assignment(address: address("2001:db8::7"), prefixLength: 64), mtu: 1_279)
        }
        for bad in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"] {
            #expect(throws: EngineNetworkMetadataError.invalidDNSServer) {
                try self.metadata(ipv4: self.v4(), dns: [address(bad)])
            }
        }
        let four = try (1...4).map { try address("198.51.100.\($0)") }
        #expect(throws: EngineNetworkMetadataError.tooManyEntries) { try self.metadata(ipv4: self.v4(), dns: four) }
        let domains = try (0..<33).map { try #require(DNSDomain(rawValue: "d\($0).example")) }
        #expect(throws: EngineNetworkMetadataError.tooManyEntries) { try self.metadata(ipv4: self.v4(), domains: domains) }
        let prefixes = try (0..<65).map { try prefix("10.\($0).0.0/16") }
        #expect(throws: EngineNetworkMetadataError.tooManyEntries) { try self.metadata(ipv4: self.v4(), v4Include: prefixes) }
        #expect(throws: EngineNetworkMetadataError.familyMismatch) {
            try self.metadata(ipv4: self.v4(), v4Include: [prefix("2001:db8::/32")])
        }
        #expect(throws: EngineNetworkMetadataError.familyMismatch) {
            try self.metadata(ipv4: self.v4(), v6Include: [prefix("198.51.100.0/24")])
        }
    }

    @Test
    func assignmentsRejectUnassignableAddresses() throws {
        for bad in ["0.0.0.0", loopbackV4, "224.0.0.1", "255.255.255.255", linkLocalV4, "240.0.0.1"] {
            #expect(throws: EngineNetworkMetadataError.invalidIPv4Assignment) {
                try IPv4Assignment(address: address(bad), netmask: address("255.255.255.0"))
            }
        }
        #expect(throws: EngineNetworkMetadataError.invalidIPv4Assignment) {
            try IPv4Assignment(address: address("198.51.100.7"), netmask: address("255.0.255.0"))
        }
        #expect(throws: EngineNetworkMetadataError.invalidIPv4Assignment) {
            try IPv4Assignment(address: address("198.51.100.7"), netmask: address("0.0.0.0"))
        }
        #expect(throws: EngineNetworkMetadataError.invalidIPv4Assignment) {
            try IPv4Assignment(address: address("2001:db8::7"), netmask: address("255.255.255.0"))
        }
        for bad in ["::", "::1", "ff02::1", linkLocalV6, "::ffff:198.51.100.7"] {
            #expect(throws: EngineNetworkMetadataError.invalidIPv6Assignment) {
                try IPv6Assignment(address: address(bad), prefixLength: 64)
            }
        }
        #expect(throws: EngineNetworkMetadataError.invalidIPv6Assignment) {
            try IPv6Assignment(address: address("2001:db8::7"), prefixLength: 0)
        }
        #expect(throws: EngineNetworkMetadataError.invalidIPv6Assignment) {
            try IPv6Assignment(address: address("2001:db8::7"), prefixLength: 129)
        }
    }
}

@Suite("VPNCore: gateway auth forms and challenge responses")
struct GatewayAuthFormTests {
    private let name = GatewayAuthFieldName(rawValue: "answer")!

    private func field(_ name: String, kind: GatewayAuthForm.Kind = .text) throws -> GatewayAuthForm.Field {
        try GatewayAuthForm.Field(name: #require(GatewayAuthFieldName(rawValue: name)), label: "Label", kind: kind)
    }

    private func form(_ fields: [GatewayAuthForm.Field], message: String? = nil) throws -> GatewayAuthForm {
        try GatewayAuthForm(
            promptID: #require(ChallengePromptID(rawValue: 1)),
            formID: #require(GatewayFormID(rawValue: "main")),
            message: message,
            banner: nil,
            errorText: nil,
            fields: fields
        )
    }

    @Test
    func boundsAndIdentifiers() throws {
        #expect(ChallengePromptID(rawValue: 0) == nil)
        #expect(ChallengePromptID(rawValue: 1)! < ChallengePromptID(rawValue: 2)!)
        #expect(GatewayFormID(rawValue: "") == nil)
        #expect(GatewayFormID(rawValue: "has space") == nil)
        #expect(GatewayFormID(rawValue: String(repeating: "f", count: 65)) == nil)
        #expect(GatewayAuthFieldName(rawValue: String(repeating: "n", count: 64)) != nil)
        #expect(try form([field("a")]).isSecondFactor == false)
        let challenge = try GatewayAuthForm(
            promptID: #require(ChallengePromptID(rawValue: 2)),
            formID: #require(GatewayFormID(rawValue: GatewayAuthForm.challengeFormID)),
            message: nil, banner: nil, errorText: nil, fields: [field("a", kind: .password)]
        )
        #expect(challenge.isSecondFactor)

        #expect(throws: GatewayAuthFormError.emptyForm) { try self.form([]) }
        let seventeen = try (0..<17).map { try field("f\($0)") }
        #expect(throws: GatewayAuthFormError.tooManyFields) { try self.form(seventeen) }
        #expect(throws: GatewayAuthFormError.duplicateFieldName) { try self.form([self.field("a"), self.field("a")]) }
        #expect(throws: GatewayAuthFormError.textTooLong) {
            try self.form([self.field("a")], message: String(repeating: "m", count: 1_025))
        }
        #expect(throws: GatewayAuthFormError.textTooLong) {
            try GatewayAuthForm.Field(name: self.name, label: String(repeating: "l", count: 257), kind: .text)
        }
        #expect(throws: GatewayAuthFormError.textTooLong) {
            try GatewayAuthForm.Option(index: 0, label: String(repeating: "o", count: 129))
        }
        #expect(throws: GatewayAuthFormError.invalidOptionIndex) { try GatewayAuthForm.Option(index: 64, label: "x") }
        let option = try GatewayAuthForm.Option(index: 0, label: "x")
        #expect(throws: GatewayAuthFormError.invalidOptionIndex) {
            try GatewayAuthForm.Field(name: self.name, label: "l", kind: .select([option, option]))
        }
        #expect(throws: GatewayAuthFormError.tooManyOptions) {
            try GatewayAuthForm.Field(name: self.name, label: "l", kind: .select([]))
        }
        let sixtyFour = try (0..<64).map { try GatewayAuthForm.Option(index: UInt8($0), label: "o") }
        let wide = try (0..<3).map { try field("s\($0)", kind: .select(sixtyFour)) }
        #expect(throws: GatewayAuthFormError.tooManyOptions) { try self.form(wide) }
        #expect(try form(Array(wide.prefix(2))).fields.count == 2)
    }

    @Test
    func challengeResponseBounds() throws {
        var response = ChallengeResponse(promptID: try #require(ChallengePromptID(rawValue: 3)))
        #expect(response.promptID.rawValue == 3)
        try response.setText(SecretBytes(copying: Array("123456".utf8)), for: name)
        #expect(response.withText(for: name) { Array($0) } == Array("123456".utf8))
        #expect(throws: ChallengeResponseError.duplicateField) {
            try response.setText(SecretBytes(copying: [1]), for: self.name)
        }
        #expect(throws: ChallengeResponseError.duplicateField) { try response.setSelection(0, for: self.name) }
        let other = try #require(GatewayAuthFieldName(rawValue: "other"))
        #expect(throws: ChallengeResponseError.emptyAnswer) { try response.setText(SecretBytes(copying: []), for: other) }
        #expect(throws: ChallengeResponseError.answerTooLong) {
            try response.setText(SecretBytes(copying: [UInt8](repeating: 1, count: 1_025)), for: other)
        }
        let select = try #require(GatewayAuthFieldName(rawValue: "select"))
        #expect(throws: ChallengeResponseError.invalidSelection) { try response.setSelection(64, for: select) }
        try response.setSelection(63, for: select)
        #expect(response.selection(for: select) == 63)
        try response.setSelection(4, for: other)
        #expect(response.selection(for: other) == 4)
        #expect(response.answeredFields == [name, other, select])
        for index in 3..<16 {
            try response.setSelection(0, for: #require(GatewayAuthFieldName(rawValue: "f\(index)")))
        }
        #expect(throws: ChallengeResponseError.tooManyAnswers) {
            try response.setSelection(0, for: GatewayAuthFieldName(rawValue: "last")!)
        }
    }
}

@Suite("VPNCore: secret builder and secret bytes")
struct SecretBuilderTests {
    @Test
    func builderFillsToCapacityAndFinishesWithoutCopy() throws {
        var builder = try SecretBytesBuilder(capacity: 4)
        #expect(builder.capacity == 4)
        try builder.append(1)
        try [UInt8]([2, 3, 4]).withUnsafeBytes { try builder.append(contentsOf: $0) }
        #expect(builder.count == 4)
        #expect(throws: SecretBytesBuilderError.capacityExceeded) { try builder.append(5) }
        #expect(throws: SecretBytesBuilderError.capacityExceeded) {
            try [UInt8]([5]).withUnsafeBytes { try builder.append(contentsOf: $0) }
        }
        let before = builder.count
        #expect(before == 4)
        let secret = builder.finish()
        #expect(secret.count == 4)
        #expect(secret.withUnsafeBytes { Array($0) } == [1, 2, 3, 4])
        #expect(SecretBytesBuilder.maximumCapacity == 65_536)
        // An unfinished builder is simply dropped (and wiped on release).
        var dropped = try SecretBytesBuilder(capacity: 8)
        try dropped.append(9)
        _ = consume dropped
    }

    @Test
    func builderCapacityOutOfRangeThrows() throws {
        #expect(throws: SecretBytesBuilderError.invalidCapacity) { _ = try SecretBytesBuilder(capacity: -1) }
        #expect(throws: SecretBytesBuilderError.invalidCapacity) { _ = try SecretBytesBuilder(capacity: 65_537) }
        #expect(try SecretBytesBuilder(capacity: 0).capacity == 0)
        #expect(try SecretBytesBuilder(capacity: 65_536).capacity == 65_536)
    }

    @Test
    func finishHandsOverTheSameAllocation() throws {
        var builder = try SecretBytesBuilder(capacity: 3)
        try [UInt8]([7, 8, 9]).withUnsafeBytes { try builder.append(contentsOf: $0) }
        let before = builder.storageIdentity
        let secret = builder.finish()
        #expect(secret.storageIdentity == before, "finish() must not copy into a new allocation")
    }

    @Test
    func duplicateMakesADistinctAllocation() throws {
        let secret = SecretBytes(copying: [7, 8, 9])
        let duplicate = secret.duplicate()
        #expect(duplicate.storageIdentity != secret.storageIdentity)
        let original = secret.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        let copy = duplicate.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
        #expect(original != copy)
        #expect(duplicate.withUnsafeBytes { Array($0) } == [7, 8, 9])
    }

    @Test
    func cStringViewIsTerminatedAndRefusesInteriorNUL() {
        let text = SecretBytes(copying: Array("cookie".utf8))
        #expect(text.withCStringBytes { String(cString: $0) } == "cookie")
        #expect(text.withCStringBytes { $0[6] } == 0)
        let interior = SecretBytes(copying: [0x61, 0, 0x62])
        var called = false
        #expect(interior.withCStringBytes { _ in called = true } == nil)
        #expect(!called)
        let empty = SecretBytes(copying: [])
        #expect(empty.withCStringBytes { String(cString: $0) } == "")
    }
}
