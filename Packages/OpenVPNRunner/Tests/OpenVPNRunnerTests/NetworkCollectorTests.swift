import Testing
import VPNCore
@testable import OpenVPNRunnerCore

@Suite struct NetworkCollectorTests {
    private let gateway = IPAddressLiteral(rawValue: "192.0.2.1")!

    private func collector() -> NetworkCollector {
        var value = NetworkCollector(gateway: gateway)
        #expect(value.address("198.51.100.6", prefix: 24, isIPv6: false))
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
        #expect(value.route(network, prefix: prefix, isIPv6: isIPv6, isExcluded: false))
        let report = try value.report()
        #expect(report.wantsAllTraffic)
        #expect(report.metadata.ipv4SplitInclude.map(\.rawValue) == ["198.51.100.0/24"])
    }

    @Test func routesOverTheLimitAreMarked() throws {
        var value = collector()
        for index in 0...EngineNetworkMetadata.maximumPrefixesPerList {
            #expect(value.route("203.0.113.\(index)", prefix: 32, isIPv6: false, isExcluded: false))
        }
        let report = try value.report()
        #expect(report.metadata.ipv4SplitInclude.count == EngineNetworkMetadata.maximumPrefixesPerList)
        #expect(report.metadata.overflow == .routePrefixes)
    }

    @Test func invalidValuesRefuseTheSet() {
        var value = collector()
        #expect(!value.address("198.51.100.7", prefix: 24, isIPv6: false))
        #expect(!value.route("203.0.113.1", prefix: 24, isIPv6: false, isExcluded: false))
        #expect(!value.route("203.0.113.0", prefix: 24, isIPv6: true, isExcluded: false))
        #expect(!value.dnsServer("name.example"))
        #expect(!value.setMTU(100))
        #expect(!value.setMTU(-1))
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
