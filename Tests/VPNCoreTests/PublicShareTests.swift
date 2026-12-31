import Testing
import VPNCore

@Suite("The share of all public addresses")
struct PublicShareTests {
    /// Built from numbers, so that no text here is an address of someone.
    private static func net(_ bytes: [Int], _ length: Int) -> IPPrefix {
        IPPrefix(rawValue: (bytes + [0, 0, 0]).prefix(4).map(String.init).joined(separator: ".") + "/\(length)")!
    }
    /// Ranges of a 256th of IPv4 that are public as a whole.
    private static func wide(_ count: Int, from first: Int = 11) -> [IPPrefix] { (first..<first + count).map { net([$0], 8) } }

    @Test("the border lies between 11 and 12 of the widest routes")
    func border() {
        #expect(PublicShare.percent(of: Self.wide(11)) == 4)
        #expect(PublicShare.percent(of: Self.wide(12)) == PublicShare.warningPercent)
        // 28 of them are 12.69 percent: rounded down.
        #expect(PublicShare.percent(of: Self.wide(28)) == 12)
        #expect(PublicShare.percent(of: []) == 0)
    }

    @Test("repeated and overlapping routes count once, in any order")
    func once() {
        let routes = Self.wide(12), inside = routes.map { Self.net([Int($0.address.bytes[0]), 128], 9) }
        #expect(PublicShare.percent(of: routes + routes + inside) == 5)
        #expect(PublicShare.percent(of: (inside + routes).reversed()) == 5)
        #expect(PublicShare.percent(of: inside) == 2)
    }

    @Test("everything public is 100 percent, and what is not public counts nothing")
    func all() {
        let all = (0..<256).map { Self.net([$0], 8) }
        #expect(PublicShare.percent(of: all) == 100)
        let own = [Self.net([10], 8), Self.net([100, 64], 10), Self.net([172, 16], 12), Self.net([192, 168], 16), Self.net([198, 51, 100], 24)]
            + [0, 127].map { Self.net([$0], 8) } + (224..<256).map { Self.net([$0], 8) }
        #expect(PublicShare.percent(of: own) == 0)
        // The private one beside 11 others would make it 5.
        #expect(PublicShare.percent(of: Self.wide(11) + own) == 4)
    }

    @Test("a route that is partly private counts only with its public part")
    func partlyPrivate() {
        // The upper half is private. With all of the public half it is 5.01
        // percent, with a half of that 4.999, and 5.03 if the private one counted.
        let route = Self.net([172], 11)
        #expect(PublicShare.percent(of: Self.wide(11) + [route]) == 5)
        #expect(PublicShare.percent(of: Self.wide(11) + [route], excluding: [Self.net([172], 13)]) == 4)
    }

    @Test("exclusions count out, also wide ones and those that overlap; one beside the routes changes nothing")
    func exclusions() {
        let routes = Self.wide(12)
        #expect(PublicShare.percent(of: routes, excluding: [Self.net([11], 8)]) == 4)
        #expect(PublicShare.percent(of: routes, excluding: [Self.net([11], 8), Self.net([11, 128], 9)]) == 4)
        #expect(PublicShare.percent(of: routes, excluding: [Self.net([0], 0)]) == 0)
        #expect(PublicShare.percent(of: routes, excluding: [Self.net([50], 8), Self.net([10], 8)]) == 5)
    }

    @Test("routes that are too wide to be applied, and IPv6, count nothing")
    func notApplied() throws {
        let everything = [Self.net([0], 0), Self.net([0], 1), Self.net([128], 1), Self.net([12], 7)]
        #expect(PublicShare.percent(of: everything) == 0)
        #expect(PublicShare.percent(of: everything + Self.wide(12)) == 5)
        #expect(PublicShare.percent(of: [try #require(IPPrefix(rawValue: "2001:db8::/32"))], excluding: [try #require(IPPrefix(rawValue: "2001:db8::/48"))]) == 0)
    }
}
