import AppKit
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// The search names that a gateway sends and Zeo does not use.
@Suite("Unused gateway names", .timeLimit(.minutes(1)))
@MainActor
struct UnusedNamesTests {
    private typealias Report = EngineNetworkReport

    private static func names(_ texts: [String]) throws -> [DNSDomain] { try texts.map { try #require(DNSDomain(rawValue: $0)) } }

    /// A gateway with several search names, nine ranges and no split names.
    private static func metadata(_ unused: [String] = ["second.example", "third.example"], more: Bool = false, split: [String] = [], overflow: EngineNetworkOverflow = .searchDomains) throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: #require(IPAddressLiteral(rawValue: "192.0.2.20")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.255"))),
            ipv6: nil, mtu: 1_400, dnsServers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))],
            defaultDomain: DNSDomain(rawValue: "first.example"), splitDNSDomains: names(split),
            ipv4SplitInclude: [#require(IPPrefix(rawValue: "198.51.100.0/24"))] + (0..<8).map { try #require(IPPrefix(rawValue: "203.0.113.\($0 * 8)/29")) },
            ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.200")),
            overflow: overflow, unusedSearchDomains: names(unused), moreUnusedSearchDomains: more)
    }

    private static func report(added: [String] = [], isUp: Bool = false, hold: Report.DNSHold? = nil, skipped: [String] = [],
                               reason: Report.DNSDomainSkipReason = .requiresVPNWideDNS, usesNames: Bool = true, changed: Bool = false) throws -> Report {
        try Report(installedRouteCount: 9, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: [], skippedOverflow: 0,
                   dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, dns: isUp ? .configured : hold == nil ? nil : .publicationHeld,
                   dnsPlan: isUp ? .init(servers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))], matchDomainCount: 1, skippedServers: []) : nil,
                   dnsSkippedDomains: names(skipped).map { .init(domain: $0, reason: reason) }, dnsHold: hold, dnsChangedSinceConnect: changed,
                   addedDomains: names(added), usesGatewayNames: usesNames)
    }

    /// As the helper sends it and the app reads it.
    private static func sent(_ metadata: EngineNetworkMetadata, _ report: Report) throws -> EngineStatusResult {
        let status = try EngineStatusResult(engineState: .up, interfaceName: TunnelInterfaceName(rawValue: "utun300"), metadata: metadata,
                                            exitReason: nil, diagnostics: [], network: report)
        return try ResultPayloadDecoders.decodeEngineStatus(PayloadEncoders.engineStatusResultPayload(status, routeSlice: true), routeSlice: true)
    }

    @Test("a second search name is a DNS matter: no sentence about ranges, and the addresses of two VPNs are compared")
    func fromTheHelperToThePage() throws {
        let read = try Self.sent(Self.metadata(), Self.report())
        let (metadata, report) = (try #require(read.metadata), try #require(read.network))
        let cards = RouteCardsDisplay(report, metadata: metadata, shared: [], profileNames: [:])
        #expect(!cards.routes.notes.contains("The gateway sent more ranges than the app keeps."))
        // The list says what is not used; the sentence is for what was dropped.
        #expect(cards.names.notes.isEmpty)
        for dropped in [EngineNetworkOverflow.dnsServers, .splitDNSDomains] {
            let more = try #require(try Self.sent(Self.metadata(overflow: [.searchDomains, dropped]), Self.report()).metadata)
            let notes = RouteCardsDisplay(report, metadata: more, shared: [], profileNames: [:]).names.notes
            #expect(notes == ["The gateway sent more DNS settings than the app keeps."])
        }
        #expect(cards.names.unused?.rows.map(\.name.rawValue) == ["second.example", "third.example"])
        #expect(cards.routes.unused == nil)
        let one = RouteOverlap.VPN(id: ProfileID(), metadata: metadata, report: report), two = RouteOverlap.VPN(id: ProfileID(), metadata: metadata, report: report)
        #expect(!RouteOverlap.find([one, two]).isEmpty)
    }

    @Test("each name says what it is, and only one that can be added has the button")
    func notes() throws {
        func note(_ name: String, saved: [String] = [], split: [String] = [], asks: Bool = true, _ report: Report) throws -> String? {
            let display = try #require(UnusedNamesDisplay(Self.metadata([name], split: split), report: report, saved: Self.names(saved), asksGateway: asks))
            let row = try #require(display.rows.first)
            #expect(row.canAdd == (row.note == nil))
            return row.note
        }
        #expect(try note("second.example", Self.report()) == nil)
        #expect(try note("second.example", saved: ["second.example"], Self.report(added: ["second.example"])) == "Added by you.")
        for hold in [Report.DNSHold.notApproved, .approvalExpired, .approvalChanged] {
            #expect(try note("second.example", saved: ["second.example"], Self.report(added: ["second.example"], hold: hold)) == "Added by you. It waits for your approval.")
        }
        // The others work, and this one alone waits.
        #expect(try note("second.example", saved: ["second.example"], Self.report(added: ["second.example"], isUp: true, skipped: ["second.example"], reason: .notApproved))
            == "Added by you. It waits for your approval.")
        #expect(try note("second.example", saved: ["second.example"], Self.report(added: ["second.example"], isUp: true)) == "Added by you.")
        #expect(try note("second.example", saved: ["second.example"], Self.report(added: ["second.example"], hold: .namesHeld)) == "Added by you.")
        #expect(try note("second.example", saved: ["second.example"], Self.report()) == "Added by you. The next connection asks for it.")
        // Taken out of the profile while the connection still has it.
        #expect(try note("second.example", Self.report(added: ["second.example"])) == nil)
        // Below a name that is in use, one of the gateway's or the user's.
        #expect(try note("vpn.first.example", Self.report(isUp: true)) == "Already covered by first.example.")
        #expect(try note("a.split.example", split: ["split.example"], Self.report(isUp: true)) == "Already covered by split.example.")
        #expect(try note("a.own.example", saved: ["own.example"], Self.report(added: ["own.example"], isUp: true)) == "Already covered by own.example.")
        // Nothing is called covered while the names are not in place, or while that one waits.
        for report in [try Self.report(), try Self.report(isUp: true, changed: true), try Self.report(hold: .notApproved), try Self.report(hold: .namesHeld),
                       try Self.report(isUp: true, skipped: ["first.example"], reason: .notApproved)] {
            #expect(try note("vpn.first.example", report) == "Below first.example, which the gateway sent as a name to use.")
        }
        #expect(try note("a.own.example", saved: ["own.example"], Self.report(isUp: true)) == "Below own.example, which you added.")
        #expect(try note("notfirst.example", Self.report()) == nil)
        // Not when that name is not used.
        #expect(try note("vpn.first.example", Self.report(usesNames: false)) == nil)
        #expect(try note("vpn.first.example", Self.report(isUp: true, skipped: ["first.example"])) == nil)
        // Switched off and saved since this connect: the next one covers nothing with them.
        #expect(try note("vpn.first.example", asks: false, Self.report(isUp: true)) == nil)
        // No button that the editor would refuse, also not for a last label of digits.
        #expect(try note("service.123", Self.report()) == "Zeo cannot add this name.")
        let full = (0..<32).map { "n\($0).test" }
        #expect(try note("second.example", saved: full, Self.report()) == "This VPN already has 32 names that you added, the most it can have.")
        #expect(try note("second.example", saved: Array(full.dropLast()), Self.report()) == nil)
        for name in ["corp", "2.0.192.in-addr.arpa", "printer.local"] { #expect(try note(name, Self.report()) == "Zeo cannot add this name.") }
    }

    @Test("no names, no part; more than the app keeps is said")
    func limits() throws {
        #expect(UnusedNamesDisplay(try Self.metadata([]), report: try Self.report(), saved: [], asksGateway: true) == nil)
        let many = try Self.metadata((0..<32).map { "n\($0).test" }, more: true)
        let display = try #require(UnusedNamesDisplay(many, report: try Self.report(), saved: [], asksGateway: true))
        #expect(display.rows.count == 32 && display.notes == [UnusedNamesDisplay.more])
    }

    @Test("the button opens the editor with the name added and nothing saved, and a name that is refused stays in its field")
    func editor() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let name = try #require(DNSDomain(rawValue: "second.example"))
        let editor = try #require(h.model.editor(for: profile.id, adding: name))
        #expect(editor.opensAt == .routes && editor.addedNames.map(\.rawValue) == ["second.example"] && editor.typedDomain.isEmpty)
        #expect(editor.hasUnsavedChanges)
        #expect(h.model.profiles.first?.networkPolicyExtension?.extraDomains.isEmpty ?? true)
        let short = try #require(DNSDomain(rawValue: "corp"))
        let refused = try #require(h.model.editor(for: profile.id, adding: short))
        #expect(refused.addedNames.isEmpty && refused.typedDomain == "corp" && refused.fieldErrors[.newName] == .unsupportedName)
        #expect(h.model.editor(for: profile.id)?.opensAt == .general)
    }
}
