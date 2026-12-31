#if ZEOVPN_ROUTE_SLICE
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// Which connections are watched, and what the user reads about them.
@MainActor
@Suite("The health of a connection in the app")
struct ConnectionHealthTests {
    private static func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
    private static func domain(_ text: String) -> DNSDomain { DNSDomain(rawValue: text)! }

    private func details(
        _ attemptID: AttemptID = AttemptID(), dns: EngineNetworkReport.DNSState = .configured, servers: [String] = ["192.0.2.53"],
        published: String? = "corp.example"
    ) throws -> RuntimeConnectionDetails {
        var details = RuntimeConnectionDetails(attemptID: attemptID)
        details.interfaceName = TunnelInterfaceName(rawValue: "utun256")
        details.metadata = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: Self.address("192.0.2.2"), netmask: Self.address("255.255.255.255")),
            ipv6: nil, mtu: 1_400, dnsServers: servers.map(Self.address), defaultDomain: nil, splitDNSDomains: [Self.domain("home.arpa"), Self.domain("corp.example")],
            ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: Self.address("192.0.2.1"), overflow: [])
        details.network = try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: [],
            skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, dns: dns,
            dnsPlan: dns == .configured
                ? .init(servers: servers.map(Self.address), matchDomainCount: 1, firstMatchDomain: published.map(Self.domain), skippedServers: []) : nil,
            dnsSkippedDomains: [.init(domain: Self.domain("home.arpa"), reason: .specialPurpose)])
        return details
    }

    @Test("asked are the servers in use, with a name that the helper published, also one the VPN did not send")
    func subject() throws {
        let attempt = AttemptID()
        let subject = try #require(AppModel.healthSubject(
            details(attempt, published: "added.example")))
        #expect(subject == .init(
            attemptID: attempt, interfaceName: TunnelInterfaceName(rawValue: "utun256")!, servers: [Self.address("192.0.2.53")],
            domain: Self.domain("added.example")))
        // What the VPN sent does not say which names are in use.
        #expect(AppModel.healthSubject(try details(published: nil)) == nil)
        #expect(AppModel.healthNote(try details()) == nil)
    }

    @Test("without DNS in use a connection is not watched, and its details say so")
    func notWatched() throws {
        for state in EngineNetworkReport.DNSState.allCases where state != .configured {
            let details = try details(dns: state)
            #expect(AppModel.healthSubject(details) == nil)
            #expect(AppModel.healthNote(details) == AppModel.cannotNoticeFreeze)
            #expect(ConnectionDetailsDisplay(details).healthNote == AppModel.cannotNoticeFreeze)
        }
        // Nothing before the helper has reported, nor during a repair.
        var early = try details()
        early.network = nil
        #expect(AppModel.healthSubject(early) == nil && AppModel.healthNote(early) == nil)
        var repairing = try details(dns: .failed)
        repairing.isReconnecting = true
        #expect(AppModel.healthNote(repairing) == nil)
    }

    @Test("a warning is a line of the status card")
    func card() {
        let card = StatusCardDisplay(state: .connected(AttemptID()), control: .disconnect, warning: AppModel.silentServers)
        #expect(card.notices == [.init(kind: .warning, text: AppModel.silentServers)])
        #expect(StatusCardDisplay(state: .connected(AttemptID()), control: .disconnect).notices.isEmpty)
    }
}
#endif
