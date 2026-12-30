import AppKit
import Foundation
import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

// The editor's Routes tab. Documentation addresses only.

private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private func routes(_ texts: String...) -> Set<IPPrefix> { Set(texts.map(prefix)) }

@Suite("Routes switched off in the editor", .timeLimit(.minutes(1)))
@MainActor
struct LeftOutRoutesTests {
    private let reported = ReportedNetwork(
        routes: ["203.0.113.0/24", "198.51.100.0/24", "198.51.100.64/26", "2001:db8:1::/64"].map(prefix),
        dnsServers: [IPAddressLiteral(rawValue: "198.51.100.65")!])

    @Test("one row per reported route in address order; a wider or smaller route that is off is named")
    func rows() {
        let all = LeftOutRoutesDisplay(reported: reported, shown: [], leftOut: [], isAvailable: true)
        #expect(all.rows.map(\.id) == ["198.51.100.0/24", "198.51.100.64/26", "203.0.113.0/24", "2001:db8:1::/64"])
        #expect(all.rows.allSatisfy { $0.isOn && $0.note == nil } && all.warnings.isEmpty)

        let wide = LeftOutRoutesDisplay(reported: reported, shown: [], leftOut: routes("198.51.100.0/24"), isAvailable: true)
        #expect(wide.rows.map(\.isOn) == [false, true, true, true])
        #expect(wide.rows[1].note == "Left out too: it lies inside 198.51.100.0/24, which is off")
        let narrow = LeftOutRoutesDisplay(reported: reported, shown: [], leftOut: routes("198.51.100.64/26"), isAvailable: true)
        #expect(narrow.rows.map(\.isOn) == [true, false, true, true])
        #expect(narrow.rows[0].note == "Allowed without the smaller routes inside it that are off")
    }

    @Test("default and nearly default routes, and system ranges, get no switch")
    func notSwitchable() {
        let network = ReportedNetwork(
            routes: ["0.0.0.0/0", "0.0.0.0/1", "::/0", "224.0.0.0/8", "fe80::/64", "203.0.0.0/8"].map(prefix), dnsServers: [])
        #expect(network.switchable == [prefix("203.0.0.0/8")])
    }

    @Test("an entry that is not reported now stays and says so; without a report nothing is claimed about it")
    func notReported() {
        let gone = LeftOutRoutesDisplay(reported: reported, shown: routes("192.0.2.0/24"), leftOut: routes("192.0.2.0/24"), isAvailable: true)
        #expect(gone.rows.first?.id == "192.0.2.0/24" && gone.rows.first?.note == "Not reported at the last connection")
        let unknown = LeftOutRoutesDisplay(reported: nil, shown: routes("192.0.2.0/24"), leftOut: [], isAvailable: true)
        #expect(unknown.rows.map(\.isOn) == [true] && unknown.rows[0].note == nil)
        #expect(unknown.source.hasPrefix("Connect once"))
    }

    @Test("warnings: a DNS server in or beside a route that is off, and every route off")
    func warnings() {
        func warnings(_ off: Set<IPPrefix>, available: Bool = true) -> [String] {
            LeftOutRoutesDisplay(reported: reported, shown: [], leftOut: off, isAvailable: available).warnings
        }
        let server = "The DNS server 198.51.100.65 needs a route that is off. Names of this VPN may then not be found."
        #expect(warnings(routes("198.51.100.64/26")) == [server])
        // Only the address beside the server.
        #expect(warnings(routes("198.51.100.64/32")) == [server])
        #expect(warnings(routes("203.0.113.0/24")).isEmpty)
        #expect(warnings(routes("198.51.100.0/24", "203.0.113.0/24", "2001:db8:1::/64")) == ["All routes shown here are excluded.", server])
        // A reported range without a switch is not shown, so nothing is said about it.
        let wide = ReportedNetwork(routes: ["224.0.0.0/3", "203.0.113.0/24"].map(prefix), dnsServers: [])
        let display = LeftOutRoutesDisplay(reported: wide, shown: [], leftOut: routes("203.0.113.0/24"), isAvailable: true)
        #expect(display.rows.map(\.id) == ["203.0.113.0/24"] && display.warnings == ["All routes shown here are excluded."])
        #expect(warnings(routes("198.51.100.64/26"), available: false).isEmpty)
    }

    @Test("switching a route off and on again saves it, then restores the profile exactly as it was")
    func saving() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(!editor.hasUnsavedChanges)
        editor.setCarried(false, prefix("203.0.113.0/24"))
        #expect(editor.hasUnsavedChanges)
        #expect(await editor.save())
        #expect(h.model.profiles.first?.networkPolicyExtension?.excludedRoutes == [prefix("203.0.113.0/24")])

        let again = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(again.tabs.contains(.routes) && again.routesDisplay.rows.map(\.isOn) == [false])
        again.setCarried(true, prefix("203.0.113.0/24"))
        // The row stays until the editor closes, so it can be switched off again.
        #expect(again.routesDisplay.rows.map(\.isOn) == [true])
        #expect(await again.save())
        #expect(h.model.profiles == [profile])
    }

    @Test("65 routes off are refused on the Routes tab and the draft is kept")
    func tooMany() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        for n in 0..<65 { editor.setCarried(false, prefix("198.51.100.\(n)/32")) }
        #expect(editor.fieldErrors == [.leftOutRoutes: .tooManyLeftOutRoutes])
        #expect(await editor.save() == false)
        #expect(editor.draft.leftOutRoutes.count == 65 && h.model.profiles == [profile])
        editor.setCarried(true, prefix("198.51.100.0/32"))
        #expect(editor.fieldErrors.isEmpty)
    }

    @Test("the tab: not for a new profile, always in a build that can leave routes out, else only for a profile that has some off")
    func tabs() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(!ProfileEditor(model: h.model, mode: .create).tabs.contains(.routes))
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(editor.tabs.contains(.routes) == LeftOutRoutesDisplay.isAvailable)
        editor.setCarried(false, prefix("203.0.113.0/24"))
        #expect(editor.tabs.contains(.routes))
        let host = NSHostingView(rootView: ProfileEditorView(editor: editor, tab: .routes))
        host.frame = NSRect(x: 0, y: 0, width: 720, height: 680)
        host.layoutSubtreeIfNeeded()
    }

    @Test("what a VPN reported is kept after it disconnects, and replaced by the next report")
    func lastReport() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        var details = RuntimeConnectionDetails(attemptID: AttemptID())
        details.metadata = try ConnectionDetailsUITests.metadata()
        h.model.connectionDetails[profile.id] = details
        let expected = ReportedNetwork(routes: ["198.51.100.0/24", "2001:db8:1::/64"].map(prefix),
                                       dnsServers: ["192.0.2.53", "2001:db8::53"].map { IPAddressLiteral(rawValue: $0)! })
        #expect(h.model.reportedNetworks[profile.id] == expected)
        h.model.connectionDetails[profile.id] = .empty
        #expect(h.model.reportedNetworks[profile.id] == expected)
        #expect(ProfileEditor(model: h.model, mode: .edit(profile.id)).routesDisplay.rows.map(\.id) == ["198.51.100.0/24", "2001:db8:1::/64"])
    }
}
