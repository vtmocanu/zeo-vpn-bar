import Testing
import VPNCore

/// PRD #48: what a check may be, and which observation meets which expectation.
@Suite("Check definition")
struct CheckDefinitionTests {
    typealias Check = CheckDefinition

    static func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }

    // MARK: Typed text

    @Test("a port is one to five digits from 1 to 65535", arguments: ["1", "443", "65535"])
    func ports(text: String) throws {
        #expect(try Check.endpoint(host: "example.org", port: text).port == UInt16(text))
    }

    @Test("any other port is refused", arguments: ["", "0", "65536", "-1", "+1", " 443", "4 43", "443a", "000443", "٤٤٣"])
    func badPorts(text: String) {
        #expect(throws: CheckValidationError.invalidPort) { try Check.endpoint(host: "example.org", port: text) }
    }

    @Test("a bad host is refused as a host", arguments: ["", "a b", "-a.example", "a..example", "2130706433", "127.1", "[::1]"])
    func badHosts(text: String) {
        #expect(throws: CheckValidationError.invalidHost) { try Check.endpoint(host: text, port: "443") }
    }

    @Test("a name is a host name, never an address")
    func names() throws {
        #expect(try Check.name("Git.Work.Example.com.").rawValue == "git.work.example.com")
        let longest = Array(repeating: String(repeating: "a", count: 62), count: 4).joined(separator: ".")
        #expect(longest.utf8.count == 251)
        #expect(try Check.name(longest).rawValue == longest)
        for text in ["", "192.0.2.1", "2001:db8::1", "::1", "a_b.example", longest + ".aaa", "127.1"] {
            #expect(throws: CheckValidationError.invalidName) { try Check.name(text) }
        }
    }

    @Test("no check can be made for a name that is an address in some form", arguments: ["192.0.2.1", "127.1", "0x7f.example"])
    func addressAsName(text: String) throws {
        let name = try #require(DNSDomain(rawValue: text))
        #expect(throws: CheckValidationError.invalidName) { try Check(kind: .systemLookup(name: name, expect: nil)) }
        #expect(throws: CheckValidationError.invalidName) {
            try Check(kind: .resolverQuery(resolver: try Self.address("192.0.2.53"), name: name, expect: nil))
        }
    }

    @Test("resolvers and prefixes are canonical addresses")
    func addresses() throws {
        #expect(try Check.resolver("198.51.100.53").rawValue == "198.51.100.53")
        #expect(try Check.prefix("198.51.100.0/24").length == 24)
        #expect(throws: CheckValidationError.invalidResolver) { try Check.resolver("resolver.example") }
        for text in ["198.51.100.1/24", "198.51.100.0", "198.51.100.0/33", "198.51.100.0/024"] {
            #expect(throws: CheckValidationError.invalidPrefix) { try Check.prefix(text) }
        }
    }

    // MARK: Destinations

    @Test("a single host is an allowed destination", arguments: [
        "192.0.2.1", "\(127).0.0.1", "\(169).254.1.1", "223.255.255.255", "::1", "2001:db8::1", "\("fd")00::1", "::ffff:192.0.2.1",
    ])
    func allowed(text: String) throws {
        #expect(CheckDestination.isAllowed(try Self.address(text)))
    }

    @Test("anything else is not, also as IPv4 written as IPv6", arguments: [
        "0.0.0.0", "0.1.2.3", "224.0.0.251", "240.0.0.1", "255.255.255.255", "::", "ff02::fb", "\("fe")80::1", "\("fe")bf::1",
        "::ffff:0.0.0.0", "::ffff:224.0.0.1", "::ffff:255.255.255.255", "::192.0.2.1",
    ])
    func refused(text: String) throws {
        let address = try Self.address(text)
        #expect(!CheckDestination.isAllowed(address))
        #expect(throws: CheckValidationError.destinationNotAllowed) {
            try Check(kind: .tcpConnect(try VPNEndpoint(host: text, port: 443), expect: nil))
        }
        #expect(throws: CheckValidationError.destinationNotAllowed) {
            try Check(kind: .resolverQuery(resolver: address, name: try Check.name("example.org"), expect: nil))
        }
    }

    @Test("only a check with a schedule and an expected result can notify")
    func notifies() throws {
        let endpoint = try VPNEndpoint(host: "example.org", port: 443)
        #expect(try Check(kind: .tcpConnect(endpoint, expect: .connects), schedule: .five, notifiesWhenFailing: true).notifiesWhenFailing)
        #expect(try !Check(kind: .tcpConnect(endpoint, expect: .connects), schedule: .five).notifiesWhenFailing)
        #expect(throws: CheckValidationError.cannotNotify) {
            try Check(kind: .tcpConnect(endpoint, expect: .connects), notifiesWhenFailing: true)
        }
        #expect(throws: CheckValidationError.cannotNotify) {
            try Check(kind: .tcpConnect(endpoint, expect: nil), schedule: .five, notifiesWhenFailing: true)
        }
        #expect(throws: CheckValidationError.cannotNotify) {
            try Check(kind: .systemLookup(name: try Check.name("example.org"), expect: nil), schedule: .five, notifiesWhenFailing: true)
        }
    }

    @Test("an address and its bytes are the same thing")
    func addressBytes() throws {
        for text in ["192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"] {
            let address = try Self.address(text)
            #expect(IPAddressLiteral(bytes: address.bytes) == address)
        }
        #expect(IPAddressLiteral(bytes: []) == nil)
        #expect(IPAddressLiteral(bytes: [1, 2, 3, 4, 5]) == nil)
    }

    @Test("a prefix holds exactly its own addresses", arguments: [
        ("198.51.100.0/24", "198.51.100.255", true), ("198.51.100.0/24", "198.51.101.0", false),
        ("198.51.100.128/25", "198.51.100.128", true), ("198.51.100.128/25", "198.51.100.127", false),
        ("192.0.2.7/32", "192.0.2.7", true), ("192.0.2.7/32", "192.0.2.6", false),
        ("0.0.0.0/0", "203.0.113.9", true), ("0.0.0.0/0", "2001:db8::1", false),
        ("2001:db8::/33", "2001:db8:7fff::1", true), ("2001:db8::/33", "2001:db8:8000::1", false),
        ("::/0", "192.0.2.1", false),
    ])
    func prefixes(prefix: String, address: String, inside: Bool) throws {
        #expect(try Check.prefix(prefix).contains(try Self.address(address)) == inside)
    }

    // MARK: Verdicts

    static func everyObservation() throws -> [CheckObservation] {
        [
            .connected(try address("192.0.2.1")), .refused(candidates: 2), .notConnected, .incomplete,
            .addresses([try address("192.0.2.1"), try address("198.51.100.7")]), .addresses([try address("192.0.2.1")]),
            .noAddress, .nameNotFound, .lookupFailed, .malformedAnswer, .truncatedAnswer, .serverFailure,
            .noMatchingReply, .queryRefused, .notSent, .timedOut,
        ]
    }

    static func passing(_ kind: Check.Kind) throws -> [CheckObservation] {
        let check = try Check(kind: kind)
        return try everyObservation().filter { check.verdict(for: $0) == .pass }
    }

    @Test("only a connection passes 'connects', and only refusal by all passes 'is refused'")
    func connectVerdicts() throws {
        let endpoint = try VPNEndpoint(host: "example.org", port: 443)
        #expect(try Self.passing(.tcpConnect(endpoint, expect: .connects)) == [.connected(try Self.address("192.0.2.1"))])
        #expect(try Self.passing(.tcpConnect(endpoint, expect: .isRefused)) == [.refused(candidates: 2)])
        let check = try Check(kind: .tcpConnect(endpoint, expect: .isRefused))
        #expect(check.verdict(for: .refused(candidates: 0)) == .failed)
    }

    @Test("only an address passes a lookup, and one inside the prefix is enough")
    func lookupVerdicts() throws {
        let name = try Check.name("git.work.example.com")
        let resolver = try Self.address("198.51.100.53")
        let both = CheckObservation.addresses([try Self.address("192.0.2.1"), try Self.address("198.51.100.7")])
        let outside = CheckObservation.addresses([try Self.address("192.0.2.1")])
        let within = Check.LookupExpectation.addressWithin(try Check.prefix("198.51.100.0/24"))
        #expect(try Self.passing(.systemLookup(name: name, expect: .anyAddress)) == [both, outside])
        #expect(try Self.passing(.systemLookup(name: name, expect: within)) == [both])
        #expect(try Self.passing(.resolverQuery(resolver: resolver, name: name, expect: .anyAddress)) == [both, outside])
        #expect(try Self.passing(.resolverQuery(resolver: resolver, name: name, expect: within)) == [both])
        #expect(try Check(kind: .systemLookup(name: name, expect: .anyAddress)).verdict(for: .addresses([])) == .failed)
    }

    @Test("without an expectation there is no verdict")
    func noExpectation() throws {
        let name = try Check.name("example.org")
        for kind: Check.Kind in [
            .tcpConnect(try VPNEndpoint(host: "example.org", port: 443), expect: nil), .systemLookup(name: name, expect: nil),
            .resolverQuery(resolver: try Self.address("192.0.2.53"), name: name, expect: nil),
        ] {
            let check = try Check(kind: kind)
            for observation in try Self.everyObservation() { #expect(check.verdict(for: observation) == nil) }
        }
    }

    @Test("each save is a revision of its own, also with the same content")
    func revisions() throws {
        let kind = Check.Kind.systemLookup(name: try Check.name("example.org"), expect: nil)
        let first = try Check(kind: kind)
        let second = try Check(id: first.id, kind: kind)
        #expect(first.id == second.id && first.revision != second.revision && first != second)
    }
}
