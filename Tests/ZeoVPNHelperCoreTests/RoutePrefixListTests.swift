import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: bounded prefix-list arithmetic")
struct RoutePrefixListTests {
    @Test
    func emptyAndInvalidBudgets() throws {
        #expect(try RoutePrefixArithmetic.subtract(includes: [], excluding: [], workLimit: 0).isEmpty)
        #expect(throws: RoutePrefixArithmetic.Failure.invalidWorkLimit) {
            try RoutePrefixArithmetic.subtract(includes: [], excluding: [], workLimit: -1)
        }
        let include = try prefix("192.0.2.0/24")
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try RoutePrefixArithmetic.subtract(includes: [], excluding: [include], workLimit: 0)
        }
        #expect(try RoutePrefixArithmetic.subtract(includes: [include], excluding: [], workLimit: 2)
            == [.init(include: include, fragments: [include])])
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try RoutePrefixArithmetic.subtract(includes: [include], excluding: [], workLimit: 1)
        }
    }

    @Test(arguments: [
        ("192.0.2.0/24", "192.0.2.0/24", 2),
        ("192.0.2.0/24", "192.0.2.64/26", 4),
        ("192.0.2.0/24", "198.51.100.0/24", 3),
        ("192.0.2.0/24", "2001:db8::/64", 3),
        ("2001:db8::/126", "2001:db8::1/128", 4),
    ])
    func exactWorkThreshold(include: String, exclude: String, limit: Int) throws {
        let include = try prefix(include)
        let exclude = try prefix(exclude)
        let result = try RoutePrefixArithmetic.subtract(includes: [include], excluding: [exclude], workLimit: limit)
        #expect(result == [.init(include: include, fragments: try RoutePrefixArithmetic.subtract(include, excluding: exclude))])
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try RoutePrefixArithmetic.subtract(includes: [include], excluding: [exclude], workLimit: limit - 1)
        }
    }

    @Test
    func provenanceDuplicatesAndNestedIncludesRemainSeparate() throws {
        let includes = try ["192.0.2.0/28", "192.0.2.0/30", "192.0.2.0/28"].map(prefix)
        let excludes = try ["192.0.2.1/32"].map(prefix)
        let result = try RoutePrefixArithmetic.subtract(includes: includes, excluding: excludes, workLimit: 14)
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try RoutePrefixArithmetic.subtract(includes: includes, excluding: excludes, workLimit: 13)
        }
        #expect(result.map(\.include) == includes)
        #expect(result[0] == result[2])
        #expect(result[1].fragments.map(\.rawValue) == ["192.0.2.0/32", "192.0.2.2/31"])
        #expect(result[0].fragments.count == 4)
    }

    @Test
    func effectiveExcludesIgnoreRedundancyWithoutAggregatingSiblings() throws {
        let include = try prefix("192.0.2.0/24")
        let minimal = try ["192.0.2.0/25"].map(prefix)
        let redundant = try ["192.0.2.64/26", "192.0.2.0/25", "192.0.2.0/25"].map(prefix)
        let first = try RoutePrefixArithmetic.subtract(includes: [include], excluding: minimal, workLimit: 100)
        let second = try RoutePrefixArithmetic.subtract(includes: [include], excluding: redundant, workLimit: 100)
        #expect(first == second)
        let siblings = try ["192.0.2.0/25", "192.0.2.128/25"].map(prefix)
        let unchanged = try RoutePrefixArithmetic.subtract(includes: siblings, excluding: [], workLimit: 4)
        #expect(unchanged.count == 2)
        #expect(unchanged.map(\.fragments) == siblings.map { [$0] })
    }

    @Test
    func mixedFamiliesAreIndependent() throws {
        let includes = try ["192.0.2.0/30", "2001:db8::/126"].map(prefix)
        let excludes = try ["2001:db8::1/128", "192.0.2.1/32"].map(prefix)
        let result = try RoutePrefixArithmetic.subtract(includes: includes, excluding: excludes, workLimit: 100)
        #expect(result[0].fragments.map(\.rawValue) == ["192.0.2.0/32", "192.0.2.2/31"])
        #expect(result[1].fragments.map(\.rawValue) == ["2001:db8::/128", "2001:db8::2/127"])
    }

    @Test
    func sixtyFourBySixtyFourIsCountBounded() throws {
        let includes = try (0..<64).map { try prefix("192.0.2.\($0)/32") }
        let excludes = try (0..<64).map { try prefix("198.51.100.\($0)/32") }
        // 128 raw inputs and 64 unchanged output fragments, not 4,096 scans.
        let result = try RoutePrefixArithmetic.subtract(includes: includes, excluding: excludes, workLimit: 192)
        #expect(result.map(\.include) == includes)
        #expect(result.map(\.fragments) == includes.map { [$0] })
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try RoutePrefixArithmetic.subtract(includes: includes, excluding: excludes, workLimit: 191)
        }
    }

    @Test
    func permutationInvariantExactThreshold() throws {
        let include = try prefix("192.0.2.0/28")
        let excludes = try ["192.0.2.1/32", "192.0.2.7/32", "192.0.2.13/32"].map(prefix)
        let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]]
        var expected: [RoutePrefixArithmetic.Difference]?
        for order in orders {
            let shuffled = order.map { excludes[$0] }
            let result = try RoutePrefixArithmetic.subtract(includes: [include], excluding: shuffled, workLimit: 11)
            #expect(result[0].fragments.count == 7)
            if let expected { #expect(result == expected) } else { expected = result }
            #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
                try RoutePrefixArithmetic.subtract(includes: [include], excluding: shuffled, workLimit: 10)
            }
        }
    }

    @Test
    func deepIPv6DifferenceHasAnExactPrefixBudget() throws {
        let include = try prefix("2001:db8::/64")
        let excludes = try (0..<64).map { slot -> IPPrefix in
            let address = slot == 0 ? "2001:db8::" : "2001:db8:0:0:" + String(slot * 0x400, radix: 16) + "::"
            return try prefix(address + "/128")
        }
        // Each /70 slot loses its all-zero host, leaving 128 - 70 = 58
        // fragments. 64 * 58 outputs + 65 inputs = 3,777 prefix units.
        let result = try RoutePrefixArithmetic.subtract(includes: [include], excluding: excludes, workLimit: 3_777)
        #expect(result[0].fragments.count == 3_712)
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try RoutePrefixArithmetic.subtract(includes: [include], excluding: excludes, workLimit: 3_776)
        }
        #expect(try RoutePrefixArithmetic.subtract(includes: [include], excluding: Array(excludes.reversed()), workLimit: 3_777) == result)
        #expect(throws: RoutePrefixArithmetic.Failure.workLimitExceeded) {
            try RoutePrefixArithmetic.subtract(includes: [include], excluding: Array(excludes.reversed()), workLimit: 3_776)
        }
    }

    @Test(arguments: [(false, 32), (true, 128), (true, 66)])
    func listDifferencesMatchIndependentSlotSets(ipv6: Bool, leafLength: Int) throws {
        let nodes = try RoutePrefixTestWindow.nodes(ipv6: ipv6, leafLength: leafLength)
        let membership = Dictionary(uniqueKeysWithValues: nodes.map { ($0.prefix, $0.members) })
        // Every singleton pair, plus deterministic 1-3 include / 0-3 exclude
        // lists, including duplicates and nested prefixes. No random seed or IO.
        for first in nodes.indices {
            for second in nodes.indices {
                try check(includes: [nodes[first].prefix], excludes: [nodes[second].prefix], membership: membership)
            }
            for includeCount in 1...3 {
                for excludeCount in 0...3 {
                    let includes = (0..<includeCount).map { nodes[(first + $0 * 7) % nodes.count].prefix }
                    let excludes = (0..<excludeCount).map { nodes[(first * 3 + $0 * 11) % nodes.count].prefix }
                    try check(includes: includes, excludes: excludes, membership: membership)
                    let forward = try RoutePrefixArithmetic.subtract(includes: includes, excluding: excludes, workLimit: 10_000)
                    let reverse = try RoutePrefixArithmetic.subtract(includes: includes, excluding: Array(excludes.reversed()), workLimit: 10_000)
                    #expect(forward == reverse)
                }
            }
        }
    }

    private func check(includes: [IPPrefix], excludes: [IPPrefix], membership: [IPPrefix: Set<Int>]) throws {
        let result = try RoutePrefixArithmetic.subtract(includes: includes, excluding: excludes, workLimit: 10_000)
        #expect(result.map(\.include) == includes)
        let excluded = excludes.reduce(into: Set<Int>()) { $0.formUnion(membership[$1]!) }
        var actualUnion: Set<Int> = []
        for difference in result {
            var actual: Set<Int> = []
            let original = try #require(membership[difference.include])
            for fragment in difference.fragments {
                let members = try #require(membership[fragment])
                #expect(members.isSubset(of: original))
                #expect(actual.isDisjoint(with: members))
                actual.formUnion(members)
            }
            #expect(actual == original.subtracting(excluded))
            #expect(difference.fragments.map { $0.address.bytes } == difference.fragments.map { $0.address.bytes }.sorted { $0.lexicographicallyPrecedes($1) })
            actualUnion.formUnion(actual)
        }
        let included = includes.reduce(into: Set<Int>()) { $0.formUnion(membership[$1]!) }
        #expect(actualUnion == included.subtracting(excluded))
    }

    private func prefix(_ text: String) throws -> IPPrefix {
        try #require(IPPrefix(rawValue: text))
    }
}
