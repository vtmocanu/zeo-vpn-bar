import Testing
import VPNCore
@testable import OpenVPNRunnerCore

@Suite struct NetworkCollectorTests {
    private let gateway = IPAddressLiteral(rawValue: "192.0.2.1")!

    private func collector() -> NetworkCollector {
        var value = NetworkCollector(gateway: gateway)
        do {
            let taken = value.address("198.51.100.6", prefix: 24, isIPv6: false)
            #expect(taken)
        }
        return value
    }

    @Test func theTunnelsOwnNetworkIsARoute() throws {
        var value = collector()
        let report = try value.report()
        #expect(report.metadata.ipv4SplitInclude.map(\.rawValue) == ["198.51.100.0/24"])
        #expect(report.metadata.ipv4?.netmask.rawValue == "255.255.255.0")
        #expect(report.metadata.mtu == 1_500)
        #expect(!report.hasWideRoute)
    }

    @Test(arguments: [("0.0.0.0", 0, false), ("0.0.0.0", 1, false), ("128.0.0.0", 1, false), ("2000::", 3, true)])
    func aRouteToMostOfTheInternetIsReportedAndNotApplied(network: String, prefix: Int, isIPv6: Bool) throws {
        var value = collector()
        do {
            let taken = value.route(network, prefix: prefix, isIPv6: isIPv6, isExcluded: false)
            #expect(taken)
        }
        let report = try value.report()
        #expect(report.hasWideRoute)
        #expect(report.metadata.ipv4SplitInclude.map(\.rawValue) == ["198.51.100.0/24"])
        #expect(report.metadata.ipv6SplitInclude.isEmpty)
    }

    private typealias Route = (network: String, prefix: Int, isExcluded: Bool)

    private func offers(
        ipv6: Bool = false, redirects: (ipv4: Bool, ipv6: Bool)? = nil, _ routes: [Route] = [], unreadable: Bool = false
    ) throws -> [AllTrafficOffer] {
        var value = collector()
        if ipv6 {
            let taken = value.address("2001:db8:ffff::2", prefix: 64, isIPv6: true)
            try #require(taken)
        }
        if let redirects { value.defaultRoute(ipv4: redirects.ipv4, ipv6: redirects.ipv6) }
        for route in routes {
            let taken = value.route(route.network, prefix: route.prefix, isIPv6: route.network.contains(":"), isExcluded: route.isExcluded)
            try #require(taken)
        }
        if unreadable { value.unreadRoute("a.example.com", mask: "", isIPv6: false, isExcluded: false) }
        let metadata = try value.report().metadata
        return [metadata.allTrafficIPv4, metadata.allTrafficIPv6]
    }

    @Test func anOfferIsToldForEachFamily() throws {
        #expect(try offers() == [.none, .none])
        #expect(try offers(ipv6: true, [("203.0.113.0", 24, false)]) == [.none, .none])
        #expect(try offers(ipv6: true, redirects: (true, false)) == [.explicit, .none])
        #expect(try offers(ipv6: true, redirects: (false, true)) == [.none, .explicit])
        #expect(try offers(ipv6: true, [("0.0.0.0", 0, false), ("::", 0, false)]) == [.explicit, .explicit])
        #expect(try offers(ipv6: true, [("0.0.0.0", 1, false), ("128.0.0.0", 1, false), ("::", 1, false), ("8000::", 1, false)])
            == [.explicit, .explicit])
        // Half of the addresses, and other wide routes, are no offer of everything.
        #expect(try offers(ipv6: true, [("0.0.0.0", 1, false), ("2000::", 3, false)]) == [.none, .none])
        // Without an address of the family there is none.
        #expect(try offers([("0.0.0.0", 0, false), ("::", 0, false)]) == [.explicit, .none])
    }

    /// What is lost could be an exception of the offer.
    @Test func anOfferWithALostRouteIsUnclear() throws {
        #expect(try offers(redirects: (true, false), unreadable: true) == [.unclear, .none])
        #expect(try offers(redirects: (true, false), [("64.0.0.0", 2, true)]) == [.unclear, .none])
        #expect(try offers(redirects: (true, false), (0..<65).map { ("203.0.113.\($0)", 32, false) }) == [.unclear, .none])
        // In no route that is applied, so the metadata does not name it.
        #expect(try offers(redirects: (true, false), [("203.0.113.0", 24, true)]) == [.unclear, .none])
        #expect(try offers(redirects: (true, false), [("203.0.113.0", 24, false), ("203.0.113.128", 25, true)]) == [.explicit, .none])
        // The server's own address stays outside anyway.
        #expect(try offers(redirects: (true, false), [("192.0.2.1", 32, true)]) == [.explicit, .none])
        #expect(try offers(ipv6: true, redirects: (true, true), [("203.0.113.0", 24, true)]) == [.unclear, .explicit])
    }

    /// An IPv6 route and one that was not readable count, too.
    @Test func onlyOwnNetworksMeansThatNoOtherRouteIsUsed() throws {
        var alone = collector()
        do {
            let taken = alone.address("2001:db8:ffff::2", prefix: 64, isIPv6: true)
            let same = alone.route("198.51.100.0", prefix: 24, isIPv6: false, isExcluded: false)
            #expect(taken && same)
        }
        // Too wide to be applied, so it is no route that is used.
        alone.defaultRoute(ipv4: true, ipv6: false)
        do {
            let wide = alone.route("192.0.0.0", prefix: 6, isIPv6: false, isExcluded: false)
            #expect(wide)
        }
        let aloneReport = try alone.report()
        #expect(aloneReport.hasWideRoute)
        #expect(aloneReport.hasOnlyOwnNetworks)

        var other = collector()
        do {
            let taken = other.route("2001:db8::", prefix: 32, isIPv6: true, isExcluded: false)
            #expect(taken)
        }
        let otherReport = try other.report()
        #expect(!otherReport.hasOnlyOwnNetworks)

        var unreadable = collector()
        unreadable.unreadRoute("a.example.com", mask: "", isIPv6: false, isExcluded: false)
        let unreadableReport = try unreadable.report()
        #expect(!unreadableReport.hasOnlyOwnNetworks)
    }

    /// The narrower route wins in OpenVPN; the helper lets an exclusion win.
    @Test(arguments: [
        // Inside no included range: no effect.
        ([], ["203.0.113.0/24"], []), (["203.0.113.128/25"], ["203.0.113.0/24"], []),
        // Inside a wider one, or the same: kept.
        (["203.0.0.0/16"], ["203.0.113.0/24"], ["203.0.113.0/24"]), (["203.0.113.0/24"], ["203.0.113.0/24"], ["203.0.113.0/24"]),
        // With a narrower one inside: split around it.
        (["203.0.0.0/16", "203.0.113.64/26"], ["203.0.113.0/24"], ["203.0.113.0/26", "203.0.113.128/25"]),
        // The tunnel's own network, too.
        (["198.51.0.0/16"], ["198.51.100.0/23"], ["198.51.101.0/24"]),
        // An exclusion inside the hole stays.
        (["203.0.0.0/16", "203.0.113.128/25"], ["203.0.113.0/24", "203.0.113.192/26"], ["203.0.113.0/25", "203.0.113.192/26"]),
    ] as [([String], [String], [String])])
    func anExclusionKeepsItsMeaning(included: [String], excluded: [String], expected: [String]) throws {
        var value = collector()
        for (list, isExcluded) in [(included, false), (excluded, true)] {
            for text in list {
                let range = try #require(IPPrefix(rawValue: text))
                do {
                    let taken = value.route(range.address.rawValue, prefix: Int(range.length), isIPv6: false, isExcluded: isExcluded)
                    #expect(taken)
                }
            }
        }
        let report = try value.report()
        #expect(report.metadata.ipv4SplitExclude.map(\.rawValue) == expected)
        #expect(report.metadata.overflow.isEmpty)
    }

    @Test func anIPv6ExclusionIsSplitToo() throws {
        var value = collector()
        do {
            let taken = value.address("2001:db8:ffff::2", prefix: 64, isIPv6: true)
            #expect(taken)
        }
        do {
            let taken = value.route("2001:db8::", prefix: 32, isIPv6: true, isExcluded: false)
            #expect(taken)
        }
        do {
            let taken = value.route("2001:db8:0:4000::", prefix: 50, isIPv6: true, isExcluded: false)
            #expect(taken)
        }
        do {
            let taken = value.route("2001:db8::", prefix: 48, isIPv6: true, isExcluded: true)
            #expect(taken)
        }
        let report = try value.report()
        #expect(report.metadata.ipv6SplitExclude.map(\.rawValue) == ["2001:db8::/50", "2001:db8:0:8000::/49"])
    }

    @Test func tooManyPartsAreMarked() throws {
        var value = collector()
        do {
            let taken = value.route("203.0.0.0", prefix: 16, isIPv6: false, isExcluded: false)
            #expect(taken)
        }
        do {
            let taken = value.route("203.0.0.0", prefix: 17, isIPv6: false, isExcluded: true)
            #expect(taken)
        }
        for index in 0..<20 {
            let taken = value.route("203.0.\(index * 4).1", prefix: 32, isIPv6: false, isExcluded: false)
            #expect(taken)
        }
        let report = try value.report()
        #expect(report.metadata.ipv4SplitExclude.count == EngineNetworkMetadata.maximumPrefixesPerList)
        #expect(report.metadata.overflow == .routePrefixes)
    }

    @Test func anUnreadableRouteDoesNotDropTheOthers() throws {
        var value = collector()
        value.unreadRoute("a.example.com", mask: "255.255.255.255", isIPv6: false, isExcluded: false)
        do {
            let taken = value.route("203.0.113.0", prefix: 24, isIPv6: false, isExcluded: false)
            #expect(taken)
        }
        let report = try value.report()
        #expect(report.unreadableRoutes == 1 && value.unreadableExclusion == nil)
        #expect(report.metadata.ipv4SplitInclude.map(\.rawValue) == ["203.0.113.0/24", "198.51.100.0/24"])
        #expect(report.metadata.overflow.isEmpty)
    }

    /// However many there are of the other kind.
    @Test func eachKindOfUnreadableExclusionCounts() {
        var value = collector()
        for index in 0...EngineNetworkMetadata.maximumPrefixesPerList {
            value.unreadRoute("a\(index).example.com", mask: "", isIPv6: true, isExcluded: true)
        }
        value.unreadRoute("b.example.com", mask: "", isIPv6: false, isExcluded: true)
        #expect(value.unreadableExclusion == nil)
        do {
            let taken = value.route("203.0.113.0", prefix: 24, isIPv6: false, isExcluded: false)
            #expect(taken)
        }
        #expect(value.unreadableExclusion == "b.example.com")
    }

    /// The server's own address counts only when nothing else can be meant.
    @Test func anUnclearExclusionOfTheServerEndsTheConnection() {
        for isPlain in [true, false] {
            var value = collector()
            value.unreadRoute(gateway.rawValue, mask: "255.255.255.255", isIPv6: false, isExcluded: true, isPlain: isPlain)
            do {
                let taken = value.route("203.0.113.0", prefix: 24, isIPv6: false, isExcluded: false)
                #expect(taken)
            }
            #expect(value.unreadableExclusion == (isPlain ? nil : gateway.rawValue))
        }
    }

    /// Only where the server has a route of the same family that is applied.
    /// Without one it is counted for the warning. The runner does not know the
    /// user's own routes, so it stays a warning with one of those, too.
    @Test(arguments: [
        ("a.example.com", "255.255.255.255", "a.example.com"), ("a.example.com", "", "a.example.com"),
        ("a.example.com", "255.255.255.0", "a.example.com 255.255.255.0"), ("203.0.113.9", "bad", "203.0.113.9 bad"),
        // The server of this attempt, whose way the helper keeps outside.
        ("VPN.example.com", "255.255.255.255", nil), ("vpn.example.com", "default", nil), ("192.0.2.1", "255.255.255.255", nil),
        // More than the server itself.
        ("vpn.example.com", "255.255.255.0", "vpn.example.com 255.255.255.0"),
        ("other.vpn.example.com", "", "other.vpn.example.com"),
    ] as [(String, String, String?)])
    func anUnreadableExclusionEndsOnlyWhereItMatters(address: String, mask: String, expected: String?) throws {
        for (route, matters) in [("203.0.113.0", true), ("2001:db8::", false), (nil, false)] as [(String?, Bool)] {
            var value = NetworkCollector(gateway: gateway, host: "vpn.example.com")
            do {
                let taken = value.address("198.51.100.6", prefix: 24, isIPv6: false)
                #expect(taken)
            }
            value.unreadRoute(address, mask: mask, isIPv6: false, isExcluded: true)
            // Not applied, so it does not count.
            value.defaultRoute(ipv4: true, ipv6: false)
            if let route {
                let isIPv6 = route.contains(":")
                let taken = value.route(route, prefix: isIPv6 ? 32 : 24, isIPv6: isIPv6, isExcluded: false)
                #expect(taken)
            }
            #expect(value.unreadableExclusion == (matters ? expected : nil))
            let report = try value.report()
            #expect(report.unreadableRoutes == 1)
        }
    }

    @Test func routesOverTheLimitAreMarked() throws {
        var value = collector()
        for index in 0...EngineNetworkMetadata.maximumPrefixesPerList {
            do {
                let taken = value.route("203.0.113.\(index)", prefix: 32, isIPv6: false, isExcluded: false)
                #expect(taken)
            }
        }
        let report = try value.report()
        #expect(report.metadata.ipv4SplitInclude.count == EngineNetworkMetadata.maximumPrefixesPerList)
        #expect(report.metadata.overflow == .routePrefixes)
    }

    @Test func invalidValuesRefuseTheSet() {
        var value = collector()
        var accepted: [Bool] = []
        accepted.append(value.address("198.51.100.7", prefix: 24, isIPv6: false))
        accepted.append(value.route("203.0.113.1", prefix: 24, isIPv6: false, isExcluded: false))
        accepted.append(value.route("203.0.113.0", prefix: 24, isIPv6: true, isExcluded: false))
        accepted.append(value.dnsServer("name.example"))
        accepted.append(value.setMTU(100))
        accepted.append(value.setMTU(-1))
        #expect(accepted == Array(repeating: false, count: 6))
        #expect(!value.isServer("192.0.2.2"))
    }

    @Test func namesAreNormalisedAndBadOnesMarked() throws {
        var value = collector()
        value.dnsDomain("Corp.Example.com.")
        value.dnsDomain("corp.example.com")
        value.dnsDomain("bad_name")
        let report = try value.report()
        #expect(report.metadata.splitDNSDomains.map(\.rawValue) == ["corp.example.com"])
        #expect(report.metadata.overflow == .splitDNSDomains)
    }

    @Test func withoutAnAddressThereIsNoReport() {
        var value = NetworkCollector(gateway: gateway)
        #expect(throws: EngineNetworkMetadataError.noAddress) { try value.report() }
    }

    @Test func theProtectionInUseIsCheckedAgain() {
        func check(_ cipher: String, _ digest: String, _ compression: String, old: Bool) -> Bool {
            OpenVPNConnection.protection(
                cipher: cipher, digest: digest, compression: compression, allowsCBC: old, allowsCompression: old) != nil
        }
        #expect(check("AES-256-GCM", "", "", old: false))
        #expect(!check("AES-128-CBC", "SHA1", "", old: false))
        #expect(check("AES-128-CBC", "SHA1", "LZO", old: true))
        #expect(!check("AES-128-CBC", "", "", old: true))
        #expect(!check("AES-128-CBC", "MD5", "", old: true))
        #expect(!check("BF-CBC", "SHA1", "", old: true))
        #expect(!check("AES-256-GCM", "", "LZ4", old: false))
        #expect(!check("AES-256-GCM", "", "SNAPPY", old: true))
        #expect(!check("", "", "", old: true))
    }
}
