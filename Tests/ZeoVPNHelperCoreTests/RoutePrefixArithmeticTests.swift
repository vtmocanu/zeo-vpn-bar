import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: pure route prefix arithmetic")
struct RoutePrefixArithmeticTests {
    @Test(arguments: [
        ("192.0.2.0/24", "192.0.2.0/25", true),
        ("192.0.2.0/25", "192.0.2.0/24", false),
        ("192.0.2.0/25", "192.0.2.128/25", false),
        ("192.0.2.128/25", "192.0.2.255/32", true),
        ("0.0.0.0/0", "255.255.255.255/32", true),
        ("192.0.2.1/32", "192.0.2.1/32", true),
        ("2001:db8::/64", "2001:db8:0:0:8000::/65", true),
        ("2001:db8::/65", "2001:db8:0:0:8000::/65", false),
        ("2001:db8::/127", "2001:db8::1/128", true),
        ("::/0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", true),
        ("0.0.0.0/0", "::/0", false),
        ("::/0", "192.0.2.0/24", false),
    ])
    func prefixContainment(container: String, candidate: String, expected: Bool) throws {
        let container = try prefix(container)
        let candidate = try prefix(candidate)
        #expect(RoutePrefixArithmetic.contains(container, prefix: candidate) == expected)
    }

    @Test(arguments: [
        ("192.0.2.128/25", "192.0.2.127", false),
        ("192.0.2.128/25", "192.0.2.128", true),
        ("192.0.2.128/25", "192.0.2.255", true),
        ("192.0.2.1/32", "192.0.2.0", false),
        ("2001:db8::/65", "2001:db8::7fff:ffff:ffff:ffff", true),
        ("2001:db8::/65", "2001:db8:0:0:8000::", false),
        ("2001:db8::/127", "2001:db8::2", false),
        ("::1/128", "::1", true),
        ("0.0.0.0/0", "::ffff:192.0.2.1", false),
        ("::/0", "192.0.2.1", false),
    ])
    func addressContainment(container: String, candidate: String, expected: Bool) throws {
        let container = try prefix(container)
        let candidate = try #require(IPAddressLiteral(rawValue: candidate))
        #expect(RoutePrefixArithmetic.contains(container, address: candidate) == expected)
    }

    @Test(arguments: [
        ("192.0.2.0/24", "192.0.2.64/26", true),
        ("192.0.2.0/25", "192.0.2.128/25", false),
        ("2001:db8::/64", "2001:db8::/128", true),
        ("2001:db8::/127", "2001:db8::2/127", false),
        ("0.0.0.0/0", "::/0", false),
    ])
    func symmetricOverlap(first: String, second: String, expected: Bool) throws {
        let first = try prefix(first)
        let second = try prefix(second)
        #expect(RoutePrefixArithmetic.overlaps(first, second) == expected)
        #expect(RoutePrefixArithmetic.overlaps(second, first) == expected)
    }

    @Test(arguments: [
        ("192.0.2.0/24", "192.0.2.0/24", [String]()),
        ("192.0.2.0/24", "0.0.0.0/0", []),
        ("192.0.2.0/24", "198.51.100.0/24", ["192.0.2.0/24"]),
        ("192.0.2.0/24", "::/0", ["192.0.2.0/24"]),
        ("192.0.2.0/24", "192.0.2.64/26", ["192.0.2.0/26", "192.0.2.128/25"]),
        ("192.0.2.0/30", "192.0.2.1/32", ["192.0.2.0/32", "192.0.2.2/31"]),
        ("192.0.2.254/31", "192.0.2.255/32", ["192.0.2.254/32"]),
        ("2001:db8::/126", "2001:db8::1/128", ["2001:db8::/128", "2001:db8::2/127"]),
        ("2001:db8::/127", "2001:db8::/128", ["2001:db8::1/128"]),
        ("2001:db8::/128", "::/0", []),
        ("2001:db8::/64", "0.0.0.0/0", ["2001:db8::/64"]),
        ("2001:db8::/64", "2001:db8:0:1::/64", ["2001:db8::/64"]),
        ("::ffff:192.0.2.0/120", "::ffff:192.0.2.64/122", ["::ffff:192.0.2.0/122", "::ffff:192.0.2.128/121"]),
    ])
    func subtraction(include: String, exclude: String, expected: [String]) throws {
        let result = try RoutePrefixArithmetic.subtract(prefix(include), excluding: prefix(exclude))
        #expect(result.map(\.rawValue) == expected)
        for value in result { #expect(IPPrefix(rawValue: value.rawValue) == value) }
    }

    @Test(arguments: [
        ("0.0.0.0/0", "0.0.0.0/32", 32),
        ("0.0.0.0/0", "255.255.255.255/32", 32),
        ("0.0.0.0/0", "192.0.2.129/32", 32),
        ("::/0", "::/128", 128),
        ("::/0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", 128),
        ("::/0", "2001:db8:1234:5678:9abc:def0:1234:5678/128", 128),
    ])
    func fullWidthSubtractionIsBounded(include: String, exclude: String, width: Int) throws {
        let include = try prefix(include)
        let exclude = try prefix(exclude)
        let result = try RoutePrefixArithmetic.subtract(include, excluding: exclude)
        #expect(result.count == width)
        #expect(Set(result.map { Int($0.length) }) == Set(1...width))
        #expect(result.allSatisfy { !RoutePrefixArithmetic.overlaps($0, exclude) })
        #expect(result.allSatisfy { RoutePrefixArithmetic.contains(include, prefix: $0) })
        for first in result.indices {
            for second in result.indices where first < second {
                #expect(!RoutePrefixArithmetic.overlaps(result[first], result[second]))
            }
        }
        #expect(result.map { $0.address.bytes } == result.map { $0.address.bytes }.sorted { $0.lexicographicallyPrecedes($1) })
    }

    @Test(arguments: [(false, 32), (true, 128), (true, 66)])
    func exhaustiveSmallSubnetsUseIndependentAddressSets(ipv6: Bool, leafLength: Int) throws {
        let width = ipv6 ? 128 : 32
        let nodes = try RoutePrefixTestWindow.nodes(ipv6: ipv6, leafLength: leafLength)
        let membership = Dictionary(uniqueKeysWithValues: nodes.map { ($0.prefix, $0.members) })
        for include in nodes {
            for exclude in nodes {
                #expect(RoutePrefixArithmetic.contains(include.prefix, prefix: exclude.prefix) == exclude.members.isSubset(of: include.members))
                #expect(RoutePrefixArithmetic.overlaps(include.prefix, exclude.prefix) == !include.members.isDisjoint(with: exclude.members))
                let fragments = try RoutePrefixArithmetic.subtract(include.prefix, excluding: exclude.prefix)
                var actual: Set<Int> = []
                for fragment in fragments {
                    let members = try #require(membership[fragment])
                    #expect(actual.isDisjoint(with: members))
                    actual.formUnion(members)
                }
                let expected = include.members.subtracting(exclude.members)
                let expectedCount = expected.isEmpty ? 0 : include.members.isDisjoint(with: exclude.members)
                    ? 1 : Int(exclude.prefix.length) - Int(include.prefix.length)
                #expect(actual == expected)
                #expect(fragments.count == expectedCount)
                #expect(Set(fragments).count == fragments.count)
                #expect(fragments.count <= width)
            }
        }
    }

    @Test
    func byteConstructionRejectsInvalidShapes() throws {
        for bytes: [UInt8] in [[], [192, 0, 2], [192, 0, 2, 0, 0]] {
            #expect(throws: RoutePrefixArithmetic.Failure.invalidPrefix) {
                try RoutePrefixArithmetic.prefix(bytes: bytes, length: 24, family: .ipv4)
            }
        }
        for count in [15, 17] {
            #expect(throws: RoutePrefixArithmetic.Failure.invalidPrefix) {
                try RoutePrefixArithmetic.prefix(bytes: [UInt8](repeating: 0, count: count), length: 64, family: .ipv6)
            }
        }
        for length in [-1, 33] {
            #expect(throws: RoutePrefixArithmetic.Failure.invalidPrefix) {
                try RoutePrefixArithmetic.prefix(bytes: [192, 0, 2, 0], length: length, family: .ipv4)
            }
        }
        #expect(throws: RoutePrefixArithmetic.Failure.invalidPrefix) {
            try RoutePrefixArithmetic.prefix(bytes: [UInt8](repeating: 0, count: 16), length: 129, family: .ipv6)
        }
        #expect(throws: RoutePrefixArithmetic.Failure.invalidPrefix) {
            try RoutePrefixArithmetic.prefix(bytes: [192, 0, 2, 1], length: 24, family: .ipv4)
        }
    }

    @Test
    func preparedIntervalsAgreeWithCanonicalContainment() throws {
        var prefixes: [IPPrefix] = []
        for length in 28...32 {
            for suffix in stride(from: 0, to: 16, by: 1 << (32 - length)) {
                prefixes.append(try prefix("192.0.2.\(suffix)/\(length)"))
            }
        }
        for length in 124...128 {
            for suffix in stride(from: 0, to: 16, by: 1 << (128 - length)) {
                let bytes: [UInt8] = [0x20, 1, 0x0D, 0xB8] + Array(repeating: 0, count: 11) + [UInt8(suffix)]
                prefixes.append(try RoutePrefixArithmetic.prefix(bytes: bytes, length: length, family: .ipv6))
            }
        }
        for first in prefixes {
            for second in prefixes {
                #expect(RoutePrefixArithmetic.PreparedPrefix(first).contains(.init(second))
                    == RoutePrefixArithmetic.contains(first, prefix: second))
            }
        }
    }

    private func prefix(_ text: String) throws -> IPPrefix {
        try #require(IPPrefix(rawValue: text))
    }
}
