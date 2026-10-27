import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: local DNS candidates, not usable resolvers")
struct DNSCandidateSelectionTests {
    @Test
    func candidatesNeedNoClaimOfAnEffectiveTunnelRoute() throws {
        let servers = ["192.0.2.53", "2001:db8::53", "192.0.2.53"]
        let result = try select(servers)
        #expect(result.candidates == [try address(servers[0]), try address(servers[1])])
        #expect(result.rejected.isEmpty)
    }

    @Test
    func unsupportedFamiliesAreRejectedBeforeLocalChecks() throws {
        let result = try select(["192.0.2.53", "2001:db8::53"], ipv4: true, ipv6: false)
        #expect(result.candidates == [try address("192.0.2.53")])
        #expect(result.rejected == [.init(server: try address("2001:db8::53"), reason: .familyUnavailable)])
        let neither = try select(["192.0.2.53", "2001:db8::53"], ipv4: false, ipv6: false)
        #expect(neither.candidates.isEmpty)
        #expect(neither.rejected.allSatisfy { $0.reason == .familyUnavailable })
    }

    @Test(arguments: ["169.254.1.53", "169.254.255.53", "fe80::53", "febf::53"])
    func linkLocalServersAreNotCandidates(server: String) throws {
        let result = try select([server])
        #expect(result.candidates.isEmpty)
        #expect(result.rejected == [.init(server: try address(server), reason: .linkLocal)])
    }

    @Test
    func systemResolversAreComparedExactly() throws {
        let result = try select(["192.0.2.53", "2001:db8::53", "198.51.100.53"],
            system: ["192.0.2.53", "2001:db8::53"])
        #expect(result.candidates == [try address("198.51.100.53")])
        #expect(result.rejected.map(\.reason) == [.systemResolver, .systemResolver])
        #expect(result.rejected.map(\.server) == [try address("192.0.2.53"), try address("2001:db8::53")])
    }

    @Test
    func excludedAndLocalPrefixesRejectCandidatesWithoutRouteLookups() throws {
        let result = try select(["192.0.2.53", "2001:db8::53", "198.51.100.53"],
            excludes: ["192.0.2.0/24"], lans: ["2001:db8::/64"])
        #expect(result.candidates == [try address("198.51.100.53")])
        #expect(result.rejected.map(\.reason) == [.excluded, .localNetwork])
        let signal = try select(["192.0.2.53"], excludes: ["0.0.0.0/32"])
        #expect(signal.candidates == [try address("192.0.2.53")])
    }

    @Test(arguments: ["0.0.0.0", "255.255.255.255", "224.0.0.53", "239.255.255.255", "::", "ff02::53"])
    func invalidServerLiteralsAreErrorsNotSilentlyDropped(server: String) throws {
        #expect(throws: DNSCandidateSelection.Failure.invalidServerAddress) {
            try select(["192.0.2.53", server])
        }
    }

    @Test(arguments: ["127.0.0.53", "::1", "0.1.2.53", "240.0.0.53", "::ffff:192.0.2.53"])
    func specialRouteDestinationsAreNotDNSCandidates(server: String) throws {
        let result = try select([server])
        #expect(result.candidates.isEmpty)
        #expect(result.rejected == [.init(server: try address(server), reason: .specialPurpose)])
    }

    @Test
    func overlappingReasonsHaveExplicitLocalPrecedence() throws {
        #expect(try select(["169.254.1.53"], system: ["169.254.1.53"], excludes: ["169.254.0.0/16"]).rejected.map(\.reason) == [.linkLocal])
        #expect(try select(["127.0.0.53"], system: ["127.0.0.53"]).rejected.map(\.reason) == [.specialPurpose])
        #expect(try select(["192.0.2.53"], system: ["192.0.2.53"], lans: ["192.0.2.0/24"]).rejected.map(\.reason) == [.systemResolver])
        #expect(try select(["192.0.2.53"], excludes: ["192.0.2.0/24"], lans: ["192.0.2.0/24"]).rejected.map(\.reason) == [.excluded])
    }

    @Test
    func countsAndContextSizesFailInsteadOfTruncating() throws {
        #expect(try select([], limit: 0) == .init(candidates: [], rejected: []))
        #expect(throws: DNSCandidateSelection.Failure.invalidInputLimit) { try select([], limit: -1) }
        #expect(throws: DNSCandidateSelection.Failure.tooManyServers) {
            try select(["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"])
        }
        #expect(throws: DNSCandidateSelection.Failure.tooManyServers) {
            try select([String](repeating: "192.0.2.53", count: 4))
        }
        // One chosen server and one item in each supplied context list.
        #expect(try select(["192.0.2.53"], system: ["198.51.100.53"], excludes: ["198.51.100.0/24"], lans: ["2001:db8::/64"], limit: 4).candidates.count == 1)
        #expect(throws: DNSCandidateSelection.Failure.inputLimitExceeded) {
            try select(["192.0.2.53"], system: ["198.51.100.53"], excludes: ["198.51.100.0/24"], lans: ["2001:db8::/64"], limit: 3)
        }
    }

    private func select(
        _ servers: [String], system: [String] = [], excludes: [String] = [], lans: [String] = [],
        ipv4: Bool = true, ipv6: Bool = true, limit: Int = 100_000
    ) throws -> DNSCandidateSelection.Result {
        try DNSCandidateSelection.select(servers: servers.map(address), families: .init(ipv4: ipv4, ipv6: ipv6),
            systemResolvers: system.map(address), excludes: excludes.map { try #require(IPPrefix(rawValue: $0)) },
            localNetworks: lans.map { try #require(IPPrefix(rawValue: $0)) }, inputLimit: limit)
    }

    private func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }
}
