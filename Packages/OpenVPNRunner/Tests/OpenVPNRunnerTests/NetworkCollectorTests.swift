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
        #expect(!report.wantsAllTraffic)
    }

    @Test(arguments: [("0.0.0.0", 0, false), ("0.0.0.0", 1, false), ("128.0.0.0", 1, false), ("2000::", 3, true)])
    func aRouteToMostOfTheInternetIsReportedAndNotApplied(network: String, prefix: Int, isIPv6: Bool) throws {
        var value = collector()
        do {
            let taken = value.route(network, prefix: prefix, isIPv6: isIPv6, isExcluded: false)
            #expect(taken)
        }
        let report = try value.report()
        #expect(report.wantsAllTraffic)
        #expect(report.metadata.ipv4SplitInclude.map(\.rawValue) == ["198.51.100.0/24"])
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
        alone.defaultRoute()
        do {
            let wide = alone.route("192.0.0.0", prefix: 6, isIPv6: false, isExcluded: false)
            #expect(wide)
        }
        let aloneReport = try alone.report()
        #expect(aloneReport.wantsAllTraffic)
        #expect(aloneReport.hasOnlyOwnNetworks)

        var other = collector()
        do {
            let taken = other.route("2001:db8::", prefix: 32, isIPv6: true, isExcluded: false)
            #expect(taken)
        }
        let otherReport = try other.report()
        #expect(!otherReport.hasOnlyOwnNetworks)

        var unreadable = collector()
        unreadable.omittedRoute()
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
        value.omittedRoute()
        let report = try value.report()
        #expect(report.unreadableRoutes == 1)
        #expect(report.metadata.overflow.isEmpty)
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
