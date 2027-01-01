import OpenVPNChannel
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// What the runner says about the routes of its server, where the user sees it
/// without opening the details.
@Suite("OpenVPN: notices of a connection", .timeLimit(.minutes(1)))
@MainActor
struct OpenVPNNoticeTests {
    private let attempt = AttemptID()

    /// The server's words are shown as text, cleaned and cut.
    @Test func anExclusionThatCannotBeReadIsNamed() {
        let copy = FailureCopy(.exclusionUnreadable(range: "a.example.com\u{202E}\n255.255.255.0"))
        #expect(copy.explanation.contains("a.example.com") && copy.explanation.contains("outside the VPN"))
        #expect(!copy.explanation.contains("\u{202E}") && !copy.explanation.contains("\n"))
        #expect(copy.nextStep?.contains("address") == true)
        #expect(FailureCopy(.exclusionUnreadable(range: String(repeating: "a", count: 600))).explanation.count < 300)
        for range in [nil, "", "\u{202E}"] { #expect(!FailureCopy(.exclusionUnreadable(range: range)).explanation.contains("“")) }
        #expect(!RuntimeText.failure(.exclusionUnreadable(range: "a.example.com")).contains("a.example.com"))
    }

    private func details(_ notes: [OpenVPNNote], offer: AllTrafficOffer = .none, ipv6Offer: AllTrafficOffer? = nil, attempt: AttemptID? = nil) throws -> RuntimeConnectionDetails {
        var value = RuntimeConnectionDetails(attemptID: attempt ?? self.attempt)
        value.diagnostics = try notes.map { try #require(EngineDiagnosticLine(rawValue: $0.rawValue)) }
        value.metadata = try Self.metadata(offer, ipv6Offer)
        return value
    }

    /// Without an offer for IPv6 the tunnel has no such address.
    private static func metadata(_ offer: AllTrafficOffer, _ ipv6Offer: AllTrafficOffer?) throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: #require(IPAddressLiteral(rawValue: "192.0.2.10")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.0"))),
            ipv6: ipv6Offer.map { _ in try IPv6Assignment(address: #require(IPAddressLiteral(rawValue: "2001:db8::10")), prefixLength: 64) }, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
            ipv4SplitInclude: [#require(IPPrefix(rawValue: "192.0.2.0/24"))], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")), overflow: [], allTrafficIPv4: offer, allTrafficIPv6: ipv6Offer ?? .none)
    }

    @Test func everyNoteIsAValidDiagnosticLine() {
        for note in OpenVPNNote.allCases { #expect(EngineDiagnosticLine(rawValue: note.rawValue) != nil, "\(note)") }
    }

    @Test func theCardAndThePopoverShowThem() throws {
        let details = try details([.wideRoute, .unreadableRoute, .oldCipher], offer: .explicit)
        let state = ProfileRuntimeState.connected(attempt)
        let notices = AppModel.openVPNNotices(state: state, details: details)
        #expect(notices.count == 2)
        #expect(notices[0].text == "This server wants to carry all your IPv4 traffic. Zeo does not do that yet.")
        #expect(notices[1].text == "A route of the server could not be read.")
        let card = StatusCardDisplay(state: state, control: .disconnect, details: details, connectionNotices: notices)
        #expect(card.notices == notices)
        let row = PopoverRowDisplay(
            id: ProfileID(), name: "Work VPN", state: state, details: details, control: .disconnect, canRetryCleanup: true,
            connectionNotes: notices.map(\.text))
        #expect(notices.allSatisfy { row.notes.contains($0.text) })
    }

    /// The runner says so. The app does not guess it from the addresses.
    @Test func aServerWithoutOtherRoutesIsSaid() throws {
        let notices = AppModel.openVPNNotices(state: .connected(attempt), details: try details([.wideRoute, .noOtherRoute], offer: .explicit))
        #expect(notices.map(\.text) == [
            "This server wants to carry all your IPv4 traffic. Zeo does not do that yet. Besides the VPN's own network, it sends no route that Zeo can use.",
        ])
    }

    @Test(arguments: [
        (AllTrafficOffer.explicit, AllTrafficOffer.explicit, "all your traffic"), (.explicit, .none, "all your IPv4 traffic"),
        (.explicit, .unclear, "all your IPv4 traffic"), (.none, .explicit, "all your IPv6 traffic"),
    ])
    func anOfferForOneFamilyIsNamed(ipv4: AllTrafficOffer, ipv6: AllTrafficOffer, text: String) throws {
        let notices = AppModel.openVPNNotices(state: .connected(attempt), details: try details([.wideRoute], offer: ipv4, ipv6Offer: ipv6))
        #expect(notices.map(\.text) == ["This server wants to carry \(text). Zeo does not do that yet."])
    }

    /// Half of the addresses, or an offer of which something is lost.
    @Test func aWideRouteWithoutAnOfferIsSaidAsThat() throws {
        for offer in [AllTrafficOffer.none, .unclear] {
            let notices = AppModel.openVPNNotices(state: .connected(attempt), details: try details([.wideRoute, .noOtherRoute], offer: offer))
            #expect(notices.map(\.text) == [
                "This server sends a very wide route. Zeo does not use it yet. Besides the VPN's own network, it sends no route that Zeo can use.",
            ])
            #expect(AppModel.openVPNNotices(state: .connected(attempt), details: try details([], offer: offer)).isEmpty)
        }
    }

    @Test func theWishToBlockOtherTrafficIsSaidOnce() throws {
        let notices = AppModel.openVPNNotices(state: .connected(attempt), details: try details([.blockingLeftOut]))
        #expect(notices.map(\.text) == ["This server asks to block IPv4, IPv6 or DNS outside the VPN. Zeo does not do that."])
    }

    @Test func onlyAConnectionThatIsUpAndItsOwnLinesCount() throws {
        #expect(AppModel.openVPNNotices(state: .connecting(attempt), details: try details([.unreadableRoute])).isEmpty)
        #expect(AppModel.openVPNNotices(state: .disconnected, details: try details([.unreadableRoute])).isEmpty)
        #expect(AppModel.openVPNNotices(
            state: .connected(attempt), details: try details([.unreadableRoute], attempt: AttemptID())).isEmpty)
        #expect(AppModel.openVPNNotices(state: .connected(attempt), details: try details([.oldCipher, .compression])).isEmpty)
    }
}
