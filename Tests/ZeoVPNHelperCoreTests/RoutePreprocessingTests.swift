import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: offline route preprocessing")
struct RoutePreprocessingTests {
    @Test(arguments: ["0.0.0.0/0", "198.0.0.0/7", "::/0", "2000::/15", "fe80::/10", "ff00::/8"])
    func originalBroadIncludesAreSkipped(include: String) throws {
        let result = try run([include], excludes: [include])
        #expect(result == [try skipped(include, .requiresFullTunnel)])
    }

    @Test
    func exclusionsCannotRescueBroadIncludes() throws {
        let result = try run(["198.0.0.0/7", "2000::/15"], excludes: ["199.0.0.0/8", "2000::/16"])
        #expect(result == [try skipped("198.0.0.0/7", .requiresFullTunnel), try skipped("2000::/15", .requiresFullTunnel)])
        let boundary = try run(["198.0.0.0/8", "2001::/16"])
        #expect(boundary.map(\.routes) == [try [prefix("198.0.0.0/8")], try [prefix("2001::/16")]])
    }

    @Test(arguments: [
        "0.0.0.0/8", "0.0.0.1/32", "127.0.0.0/8", "127.0.0.1/32",
        "169.254.0.0/16", "169.254.1.0/24", "224.0.0.0/8", "239.0.0.0/8",
        "240.0.0.0/8", "255.255.255.255/32", "::/128", "::1/128", "fe80::/16",
        "febf::/16", "ff00::/16", "ffff::/16", "::ffff:0.0.0.0/96", "::ffff:192.0.2.0/120",
    ])
    func containedSpecialPrefixesAreSkipped(include: String) throws {
        #expect(try run([include]) == [skipped(include, .specialPurpose)])
    }

    @Test
    func enclosingSpecialPrefixesKeepTheirRemainder() throws {
        let result = try run(["169.254.0.0/15", "::fffe:0:0/95"])
        #expect(result[0].routes == [try prefix("169.255.0.0/16")])
        #expect(result[1].routes == [try prefix("::fffe:0:0/96")])
        #expect(result.allSatisfy { $0.skipped.isEmpty })
        let outside = try run(["169.253.0.0/16", "169.255.0.0/16", "fe40::/16", "fec0::/16"])
        #expect(outside.allSatisfy { $0.routes == [$0.include] && $0.skipped.isEmpty })
    }

    @Test
    func unspecifiedIPv6ExclusionDoesNotExcludeTheWholeFamily() throws {
        #expect(try run(["::/128"]) == [skipped("::/128", .specialPurpose)])
        // Both hosts in ::/127 are special, but neighboring ::2 and ::3 remain.
        #expect(try run(["::/127"]) == [skipped("::/127", .specialPurpose)])
        #expect(try run(["::/126"], limit: 2)[0].routes == [prefix("::2/127")])
        #expect(try run(["2001:db8::/32"], limit: 1)[0].routes == [prefix("2001:db8::/32")])
    }

    @Test
    func specialSubtractionPrecedesUserExclusions() throws {
        let result = try run(["169.254.0.0/15"], excludes: ["169.255.0.0/16"])
        #expect(result == [try skipped("169.254.0.0/15", .excluded)])
        #expect(try run(["127.0.0.0/8"], excludes: ["127.0.0.0/8"]) == [skipped("127.0.0.0/8", .specialPurpose)])
    }

    @Test
    func partialExclusionsDoNotReportFullRemoval() throws {
        let result = try run(["192.0.2.0/24"], excludes: ["192.0.2.64/26"])
        #expect(result[0].routes.map(\.rawValue) == ["192.0.2.0/26", "192.0.2.128/25"])
        #expect(result[0].skipped.isEmpty)
        #expect(try run(["192.0.2.0/24"], excludes: ["192.0.0.0/16"]) == [skipped("192.0.2.0/24", .excluded)])
    }

    @Test
    func lanContainmentSkipsButAnEnclosingRouteStaysWhole() throws {
        let result = try run(["192.0.2.0/24", "192.0.2.128/25", "192.0.0.0/16", "192.0.3.0/24"], lans: ["192.0.2.0/24"])
        #expect(result[0] == (try skipped("192.0.2.0/24", .localNetwork)))
        #expect(result[1] == (try skipped("192.0.2.128/25", .localNetwork)))
        #expect(result[2].routes == [try prefix("192.0.0.0/16")])
        #expect(result[3].routes == [try prefix("192.0.3.0/24")])
        let ipv6 = try run(["2001:db8:1::/64", "2001:db8::/32"], lans: ["2001:db8:1::/64"])
        #expect(ipv6[0] == (try skipped("2001:db8:1::/64", .localNetwork)))
        #expect(ipv6[1].routes == [try prefix("2001:db8::/32")])
    }

    @Test
    func lanFilteringFollowsExclusionSubtraction() throws {
        let result = try run(["192.0.2.0/24"], excludes: ["192.0.2.128/25"], lans: ["192.0.2.0/25"])
        #expect(result[0].routes.isEmpty)
        #expect(result[0].skipped == [.init(prefix: try prefix("192.0.2.0/25"), reason: .localNetwork)])
    }

    @Test
    func exactHostsFromAllTunnelsAreSkippedButEnclosingRoutesRemain() throws {
        let result = try run(["192.0.2.10/32", "2001:db8::10/128", "192.0.2.0/24", "2001:db8::/32"],
            hosts: ["192.0.2.10", "2001:db8::10"])
        #expect(result[0] == (try skipped("192.0.2.10/32", .specialPurpose)))
        #expect(result[1] == (try skipped("2001:db8::10/128", .specialPurpose)))
        #expect(result[2].routes == [try prefix("192.0.2.0/24")])
        #expect(result[3].routes == [try prefix("2001:db8::/32")])
        let generatedHost = try run(["192.0.2.0/31"], excludes: ["192.0.2.1/32"], hosts: ["192.0.2.0"])
        #expect(generatedHost[0].routes.isEmpty)
        #expect(generatedHost[0].skipped == [.init(prefix: try prefix("192.0.2.0/32"), reason: .specialPurpose)])
    }

    @Test
    func familyRejectionAndReasonPrecedenceAreExplicit() throws {
        let includes = ["192.0.2.0/24", "2001:db8::/32"]
        let ipv4 = try run(includes, ipv4: true, ipv6: false)
        #expect(ipv4[0].routes == [try prefix(includes[0])])
        #expect(ipv4[1] == (try skipped(includes[1], .familyUnavailable)))
        let ipv6 = try run(includes, ipv4: false, ipv6: true)
        #expect(ipv6[0] == (try skipped(includes[0], .familyUnavailable)))
        #expect(ipv6[1].routes == [try prefix(includes[1])])
        #expect(try run(["::/0"], ipv4: false, ipv6: false) == [skipped("::/0", .familyUnavailable)])
        #expect(try run(["::1/128"], ipv4: false, ipv6: false) == [skipped("::1/128", .familyUnavailable)])
        #expect(try run([includes[0]], excludes: [includes[0]], ipv4: false, ipv6: false) == [skipped(includes[0], .familyUnavailable)])
        #expect(try run([includes[0]], lans: [includes[0]], ipv4: false, ipv6: false) == [skipped(includes[0], .familyUnavailable)])
        #expect(try run(["192.0.2.10/32"], hosts: ["192.0.2.10"], lans: [includes[0]], ipv4: false, ipv6: false)
            == [skipped("192.0.2.10/32", .familyUnavailable)])
        // This would expand around special ranges if family rejection were late.
        #expect(try run(["::/16"], ipv4: true, ipv6: false, limit: 1) == [skipped("::/16", .familyUnavailable)])
        #expect(try run(["192.0.2.10/32"], hosts: ["192.0.2.10"], lans: [includes[0]])
            == [skipped("192.0.2.10/32", .specialPurpose)])
    }

    @Test
    func dedupePreservesFirstIncludeOrderWithoutMergingNestedPrefixes() throws {
        let result = try run(["2001:db8::/32", "192.0.2.0/24", "2001:db8::/32", "192.0.2.0/25"],
            excludes: ["192.0.2.64/26", "192.0.2.64/26"])
        #expect(result.map { $0.include.rawValue } == ["2001:db8::/32", "192.0.2.0/24", "192.0.2.0/25"])
        #expect(result[1].routes.map(\.rawValue) == ["192.0.2.0/26", "192.0.2.128/25"])
        #expect(result[2].routes.map(\.rawValue) == ["192.0.2.0/26"])
    }

    @Test
    func ignoredLanSignalIsNotAnExclusionStage() throws {
        // Two raw inputs; the unchanged include is reused, not recreated.
        #expect(try run(["192.0.2.0/24"], excludes: ["0.0.0.0/32"], limit: 2)[0].routes == [prefix("192.0.2.0/24")])
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try run(["192.0.2.0/24"], excludes: ["0.0.0.0/32"], limit: 1)
        }
    }

    @Test
    func budgetIsSharedAcrossSpecialAndUserSubtraction() throws {
        // Two raw inputs, one actual special-stage split and one exclude split.
        #expect(try run(["169.254.0.0/15"], excludes: ["169.255.0.0/17"], limit: 4)[0].routes == [prefix("169.255.128.0/17")])
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try run(["169.254.0.0/15"], excludes: ["169.255.0.0/17"], limit: 3)
        }
        // A pass-through special stage adds no extra charge.
        #expect(try run(["192.0.2.0/24"], excludes: ["192.0.2.64/26"], limit: 4)[0].routes.count == 2)
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try run(["192.0.2.0/24"], excludes: ["192.0.2.64/26"], limit: 3)
        }
        // One raw input and eight new fragments around the special /16.
        #expect(try run(["169.0.0.0/8"], limit: 9)[0].routes.count == 8)
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try run(["169.0.0.0/8"], limit: 8)
        }
    }

    @Test
    func contextAndDuplicateInputsStillReserveWork() throws {
        // Duplicate includes are deduped in decisions, not free to process.
        #expect(try run(["192.0.2.0/24", "192.0.2.0/24"], limit: 2).count == 1)
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try run(["192.0.2.0/24", "192.0.2.0/24"], limit: 1)
        }
        #expect(try run(["192.0.2.0/24"], hosts: ["198.51.100.1"], lans: ["198.51.100.0/24"], limit: 3)[0].routes.count == 1)
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try run(["192.0.2.0/24"], hosts: ["198.51.100.1"], lans: ["198.51.100.0/24"], limit: 2)
        }
        var budget = try RoutePrefixArithmetic.WorkBudget(limit: 2)
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) { try budget.consume(-1) }
        #expect(budget.remaining == 2)
    }

    @Test
    func untouchedPrefixesPassThroughWithoutAdditionalWork() throws {
        #expect(try run(["192.0.2.0/24"], limit: 1)[0].routes == [prefix("192.0.2.0/24")])
        #expect(try run(["192.0.2.0/24"], excludes: ["198.51.100.0/24"], limit: 2)[0].routes == [prefix("192.0.2.0/24")])
        // A user exclude wholly inside the already-removed special range has
        // no effect and must not recreate the surviving /16.
        #expect(try run(["169.254.0.0/15"], excludes: ["169.254.0.0/16"], limit: 3)[0].routes == [prefix("169.255.0.0/16")])
    }

    @Test
    func emptyInputsAndInvalidBudgetFailClosed() throws {
        #expect(try run([], limit: 0).isEmpty)
        #expect(throws: RoutePrefixArithmetic.Failure.invalidWorkLimit) { try run([], limit: -1) }
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) { try run([], hosts: ["192.0.2.1"], limit: 0) }
    }

    private func run(
        _ includes: [String], excludes: [String] = [], hosts: [String] = [], lans: [String] = [],
        ipv4: Bool = true, ipv6: Bool = true, limit: Int = 100_000
    ) throws -> [RoutePreprocessing.Decision] {
        try RoutePreprocessing.preprocess(includes: includes.map(prefix), excludes: excludes.map(prefix),
            families: .init(ipv4: ipv4, ipv6: ipv6),
            tunnelHosts: hosts.map { try #require(IPAddressLiteral(rawValue: $0)) },
            localNetworks: lans.map(prefix), workLimit: limit)
    }

    private func skipped(_ text: String, _ reason: RoutePreprocessing.SkipReason) throws -> RoutePreprocessing.Decision {
        let value = try prefix(text)
        return .init(include: value, routes: [], skipped: [.init(prefix: value, reason: reason)])
    }

    private func prefix(_ text: String) throws -> IPPrefix {
        try #require(IPPrefix(rawValue: text))
    }
}
