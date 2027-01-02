import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// The gateway's unused search names in the editor, each with a tick.
@Suite("Offered gateway names", .timeLimit(.minutes(1)))
@MainActor
struct OfferedNamesTests {
    private typealias Display = OfferedNamesDisplay

    private static func name(_ text: String) throws -> DNSDomain { try #require(DNSDomain(rawValue: text)) }

    static func metadata(_ unused: [String], first: String = "first.example", split: [String] = [], more: Bool = false) throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: #require(IPAddressLiteral(rawValue: "192.0.2.20")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.255"))),
            ipv6: nil, mtu: 1_400, dnsServers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))],
            defaultDomain: name(first), splitDNSDomains: split.map(name), ipv4SplitInclude: [#require(IPPrefix(rawValue: "198.51.100.0/24"))],
            ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.200")),
            overflow: unused.isEmpty ? [] : .searchDomains, unusedSearchDomains: unused.map(name), moreUnusedSearchDomains: more)
    }

    private static func display(_ unused: [String], own: [String] = [], split: [String] = [], usesNames: Bool = true, others: [Display.OtherVPN] = []) throws -> Display {
        try #require(Display(metadata(unused, split: split), own: Set(own.map(name)), usesGatewayNames: usesNames, others: others))
    }

    @Test("nothing is ticked beforehand; all without a warning can be selected, in the gateway's order")
    func offered() throws {
        let shown = try Self.display(["z.example", "a.example"])
        #expect(shown.rows.map(\.name.rawValue) == ["z.example", "a.example"] && !shown.isCut)
        #expect(shown.rows.allSatisfy { !$0.isChosen && $0.canChange && $0.warnings.isEmpty })
        #expect(shown.selectable.map(\.rawValue) == ["z.example", "a.example"])
        #expect(Display(try Self.metadata([]), own: [], usesGatewayNames: true, others: []) == nil)
        let full = try #require(Display(try Self.metadata((0..<32).map { "n\($0).test" }, more: true), own: [], usesGatewayNames: true, others: []))
        #expect(full.isCut && full.selectable.count == 32)
    }

    @Test("a name that the next connection has anyway, or that cannot be added, has the reason and no tick")
    func reasons() throws {
        func note(_ name: String, own: [String] = [], split: [String] = [], usesNames: Bool = true) throws -> String? {
            let shown = try Self.display([name], own: own, split: split, usesNames: usesNames)
            let row = try #require(shown.rows.first)
            #expect(row.canChange == (row.note == nil) && shown.selectable.isEmpty == (row.note != nil) && !row.isChosen)
            return row.note
        }
        #expect(try note("vpn.first.example") == "Below first.example, which the gateway sent as a name to use.")
        #expect(try note("a.split.example", split: ["split.example"]) == "Below split.example, which the gateway sent as a name to use.")
        #expect(try note("a.own.example", own: ["own.example"]) == "Below own.example, which you added.")
        // The draft leaves the gateway's names out.
        #expect(try note("vpn.first.example", usesNames: false) == nil)
        // A single label of the gateway is never used, so it covers nothing.
        #expect(try note("a.single", split: ["single"]) == nil)
        #expect(try note("notfirst.example") == nil)
        for name in ["corp", "2.0.192.in-addr.arpa", "printer.local", "192.0.2.1"] { #expect(try note(name) == Display.notAdded) }
    }

    @Test("no more can be ticked than there is room for, and a ticked one can always go")
    func room() throws {
        let own = (0..<30).map { "n\($0).test" }
        let shown = try Self.display(["a.example", "b.example", "c.example"], own: own)
        #expect(shown.selectable.map(\.rawValue) == ["a.example", "b.example"])
        let full = try Self.display(["a.example", "b.example", "c.example"], own: own + ["a.example", "b.example"])
        #expect(full.rows.map(\.isChosen) == [true, true, false] && full.rows.map(\.canChange) == [true, true, false] && full.selectable.isEmpty)
        #expect(full.rows[2].note == "This VPN already has 32 names that you added, the most it can have.")
    }

    @Test("Select All takes the upper of two offered names, not also the one below it")
    func oneOfTwo() throws {
        let names = ["a.wide.example", "wide.example", "b.example"]
        let shown = try Self.display(names)
        #expect(shown.selectable.map(\.rawValue) == ["wide.example", "b.example"])
        // Each can still be ticked alone.
        #expect(shown.rows.allSatisfy { $0.canChange })
        let one = try Self.display(names, own: (0..<31).map { "n\($0).test" })
        #expect(one.selectable.map(\.rawValue) == ["wide.example"])
    }

    @Test("a name that another VPN has, or that lies above or below one, and one above its server: a warning, a tick, and not in Select All")
    func otherVPNs() throws {
        let other = Display.OtherVPN(name: "Lab", names: [try Self.name("lab.example")], gatewayHosts: ["gw.gate.example"])
        func warnings(_ name: String) throws -> [String] {
            let shown = try Self.display([name], others: [other]), row = try #require(shown.rows.first)
            #expect(row.canChange && shown.selectable.isEmpty == !row.warnings.isEmpty)
            return row.warnings
        }
        let later = " While both are connected, the VPN that connected later might not use all of its names."
        #expect(try warnings("lab.example") == ["Lab has this name too." + later])
        #expect(try warnings("a.lab.example") == ["Lab has lab.example, which is above this name." + later])
        #expect(try Self.display(["sub.example"], others: [.init(name: "Lab", names: [Self.name("a.sub.example")], gatewayHosts: [])]).rows.first?.warnings
            == ["Lab has a.sub.example, which is below this name." + later])
        #expect(try warnings("gate.example") == ["The server of Lab is under this name. Its address could then be looked up through this VPN."])
        #expect(try warnings("gw.gate.example").count == 1)
        #expect(try warnings("other.gw.gate.example").isEmpty && warnings("collab.example").isEmpty)
    }

    @Test("an ending that many organizations can share has a warning; it is only a hint", arguments: [
        ("co.uk", true), ("com.au", true), ("example.co.uk", false), ("example.uk", false), ("co.example", false), ("co.com", false),
    ])
    func sharedEndings(name: String, isShared: Bool) throws {
        let shown = try Self.display([name])
        #expect(shown.rows.first?.warnings == (isShared ? [Display.sharedEnding] : []) && shown.selectable.isEmpty == isShared)
        #expect(shown.rows.first?.canChange == true)
    }

    @Test("in the editor: offered only while connected, a tick is one of the user's names in the draft, and nothing is saved by it")
    func editor() async throws {
        let (a, b) = (try UIFixtures.profile("Profile A"), try UIFixtures.profile("Profile B"))
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let editor = try #require(h.model.editorForNames(of: a.id))
        #expect(editor.opensAt == .routes && editor.opensAtNames && editor.offeredNames == nil && !editor.hasUnsavedChanges)
        #expect(h.model.editor(for: a.id)?.opensAt == .general)
        func connect(_ id: ProfileID, _ metadata: EngineNetworkMetadata) {
            let attempt = AttemptID()
            var details = RuntimeConnectionDetails(attemptID: attempt)
            details.metadata = metadata
            h.model.runtimeStates[id] = .connected(attempt)
            h.model.connectionDetails[id] = details
        }
        connect(a.id, try Self.metadata(["second.example", "third.example", "other.example", "corp"]))
        #expect(editor.offeredNames?.rows.count == 4 && editor.addedNames.isEmpty)
        // What the gateway of another connected VPN sent counts too.
        connect(b.id, try Self.metadata([], first: "other.example"))
        #expect(editor.offeredNames?.rows.map(\.warnings.count) == [0, 0, 1, 0])
        editor.selectAllOffered()
        #expect(editor.addedNames.map(\.rawValue) == ["second.example", "third.example"] && editor.hasUnsavedChanges && editor.hasNewNames)
        // Shown once: in the list with the ticks.
        #expect(editor.namesBesideOffered(editor.offeredNames).isEmpty)
        editor.setOffered(true, try Self.name("other.example"))
        editor.setOffered(true, try Self.name("corp"))
        editor.setOffered(true, try Self.name("never.example"))
        editor.setOffered(false, try Self.name("third.example"))
        #expect(editor.addedNames.map(\.rawValue) == ["other.example", "second.example"])
        editor.typedDomain = "typed.example"
        editor.addTypedDomain()
        #expect(editor.namesBesideOffered(editor.offeredNames).map(\.rawValue) == ["typed.example"])
        // The connection ends: the ticked ones stay, now in the user's own list.
        h.model.runtimeStates[a.id] = .disconnected
        #expect(editor.offeredNames == nil)
        #expect(editor.namesBesideOffered(nil).map(\.rawValue) == ["other.example", "second.example", "typed.example"])
        #expect(h.model.profiles.first { $0.id == a.id }?.networkPolicyExtension?.extraDomains.isEmpty ?? true)
    }

    @Test("another VPN's names count as long as its connection has them, also when the saved profile no longer asks for them", arguments: [true, false])
    func savedChangeElsewhere(connectionUsesThem: Bool) async throws {
        let a = try UIFixtures.profile("Profile A"), plain = try UIFixtures.profile("Profile B")
        let b = try VPNProfile(displayName: plain.displayName, backend: plain.backend, endpoints: plain.endpoints, backendExtension: plain.backendExtension,
                               networkPolicyExtension: NetworkPolicy(excludedRoutes: [], extraDomains: [Self.name("saved.example")], usesGatewayNames: false))
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        func connect(_ id: ProfileID, _ metadata: EngineNetworkMetadata, _ report: EngineNetworkReport?) {
            let attempt = AttemptID()
            var details = RuntimeConnectionDetails(attemptID: attempt)
            details.metadata = metadata
            details.network = report
            h.model.runtimeStates[id] = .connected(attempt)
            h.model.connectionDetails[id] = details
        }
        connect(a.id, try Self.metadata(["sent.example", "added.example", "saved.example", "free.example"]), nil)
        connect(b.id, try Self.metadata([], first: "sent.example"), try EngineNetworkReport(
            installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: [], skippedOverflow: 0,
            dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, addedDomains: [Self.name("added.example")], usesGatewayNames: connectionUsesThem))
        let rows = try #require(h.model.editorForNames(of: a.id)?.offeredNames?.rows)
        #expect(rows.map(\.warnings.isEmpty) == [!connectionUsesThem, false, false, true])
    }

    @Test("the approval shows each of 32 added names in full, also the longest")
    func approvalShowsAll() throws {
        let label = String(repeating: "a", count: 63)
        let names = try (0..<32).map { try Self.name("n\($0 + 10)\(String(repeating: "c", count: 60)).\(label).\(label).\(String(repeating: "e", count: 56)).test") }
        let lines = ApprovedNamesList.lines(names, new: Set(names), text: \.rawValue)
        #expect(lines.map(\.text) == names.map(\.rawValue) && lines.allSatisfy { $0.isNew && $0.text.utf8.count == 253 })
    }
}
