import AppKit
import Foundation
import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

// The editor's Routes and DNS tab. Documentation addresses only.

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
        let all = routes("198.51.100.0/24", "203.0.113.0/24", "2001:db8:1::/64")
        #expect(warnings(all) == [server])
        func allOff(_ off: Set<IPPrefix>, shown: Set<IPPrefix> = [], added: Set<IPPrefix> = []) -> String? {
            LeftOutRoutesDisplay(reported: reported, shown: shown, leftOut: off, added: added, isAvailable: true).allOff
        }
        let each = all.union(routes("198.51.100.64/26"))
        #expect(allOff(each) == "All of these routes are off." && allOff(routes("203.0.113.0/24")) == nil)
        #expect(allOff(all, added: routes("192.0.2.0/24")) == nil)
        // A route that is on in the list: inside a wider one that is off, or not reported now.
        for (off, shown) in [(all, routes()), (each, routes("192.0.2.0/24"))] {
            #expect(allOff(off, shown: shown) == "Every reported route shown here is off or left out.")
        }
        // A reported range without a switch is not shown, so nothing is said about it.
        let wide = ReportedNetwork(routes: ["224.0.0.0/3", "203.0.113.0/24"].map(prefix), dnsServers: [])
        let display = LeftOutRoutesDisplay(reported: wide, shown: [], leftOut: routes("203.0.113.0/24"), isAvailable: true)
        #expect(display.rows.map(\.id) == ["203.0.113.0/24"] && display.allOff == "All of these routes are off." && display.warnings.isEmpty)
        #expect(warnings(routes("198.51.100.64/26"), available: false).isEmpty)
    }

    @Test("without the VPN's routes only the ones that are off are listed, and a missing route is said")
    func gatewayRoutesOff() {
        func display(_ added: Set<IPPrefix>, off: Set<IPPrefix> = [], usesDNS: Bool = true) -> LeftOutRoutesDisplay {
            LeftOutRoutesDisplay(reported: reported, shown: routes("192.0.2.0/24"), leftOut: off, added: added,
                                 usesGatewayRoutes: false, usesDNS: usesDNS, isAvailable: true)
        }
        let none = display([], off: routes("203.0.113.0/24"))
        #expect(none.rows.map(\.id) == ["192.0.2.0/24", "203.0.113.0/24"] && none.warnings == [LeftOutRoutesDisplay.noRoute])
        #expect(none.rows.map(\.note) == ["Not asked for: the routes this VPN reports are not used", "Also left out of the routes you add"])
        #expect(display(routes("203.0.113.0/24"), off: routes("203.0.113.0/24")).warnings == [LeftOutRoutesDisplay.noRoute])
        let server = "No route you added leads to the DNS server 198.51.100.65 and the address beside it. Names of this VPN may then not be found."
        #expect(display(routes("203.0.113.0/24")).warnings == [server] && display(routes("198.51.100.65/32")).warnings == [server])
        #expect(display(routes("203.0.113.0/24"), usesDNS: false).warnings.isEmpty)
        // The same where the VPN's routes are used and the server's own is off.
        for usesDNS in [true, false] {
            let off = LeftOutRoutesDisplay(reported: reported, shown: [], leftOut: routes("198.51.100.64/32"), usesDNS: usesDNS, isAvailable: true)
            #expect(off.warnings.contains { $0.hasPrefix("The DNS server 198.51.100.65 needs a route") } == usesDNS)
        }
        let reaches = display(routes("198.51.100.64/26"))
        #expect(reaches.warnings.isEmpty && reaches.added.map(\.note) == [nil])
    }

    @Test("where the traffic of a switched-off route can go stands beside its switch, and added routes are beside the VPN's only when those are used")
    func meanings() {
        func display(_ reported: ReportedNetwork?, off: Set<IPPrefix> = [], uses: Bool = true) -> LeftOutRoutesDisplay {
            LeftOutRoutesDisplay(reported: reported, shown: off, leftOut: off, usesGatewayRoutes: uses, isAvailable: true)
        }
        let one = routes("198.51.100.0/24")
        let off = "Off: its traffic may use another VPN or your normal network."
        #expect(display(reported).rows.allSatisfy { $0.isOn && $0.offMeaning == nil })
        for shown in [display(reported, off: one), display(nil, off: one)] {
            #expect(shown.rows.contains { !$0.isOn } && shown.rows.allSatisfy { $0.offMeaning == ($0.isOn ? nil : off) })
        }
        // One that is off still has a row, and its note says what that means.
        let alone = display(reported, off: one, uses: false)
        #expect(alone.rows.map(\.offMeaning) == [off])
        #expect(alone.source == "Addresses you do not add may use another VPN or your normal network.")
        // Switched on again, with a smaller one inside it still off: not asked for either.
        let nested = LeftOutRoutesDisplay(reported: reported, shown: one, leftOut: routes("198.51.100.64/26"), usesGatewayRoutes: false, isAvailable: true)
        #expect(nested.rows.map(\.isOn) == [true, false])
        #expect(nested.rows.map(\.note) == ["Not asked for: the routes this VPN reports are not used", "Also left out of the routes you add"])
        #expect(alone.addedMeaning == "Only added routes are requested." && alone.routesInfo == [LeftOutRoutesDisplay.gatewayRoutesOff, LeftOutRoutesDisplay.localNetworks])
        #expect(display(reported).addedMeaning == "Routes to use beside the ones the VPN reports." && display(reported).routesInfo == [LeftOutRoutesDisplay.meaning, LeftOutRoutesDisplay.localNetworks])
    }

    @Test("the user's own DNS servers are known without a connection, and routes that are off count together")
    func ownServersWithoutAReport() async throws {
        let own = [IPAddressLiteral(rawValue: "192.0.2.53")!]
        let server = "No route you added leads to the DNS server 192.0.2.53 and the address beside it. Names of this VPN may then not be found."
        for reported in [nil, reported] {
            let display = LeftOutRoutesDisplay(reported: reported, shown: [], leftOut: [], added: routes("203.0.113.0/24"), servers: own,
                                               usesGatewayRoutes: false, isAvailable: true)
            #expect(display.warnings == [server])
            let off = LeftOutRoutesDisplay(reported: reported, shown: [], leftOut: routes("192.0.2.0/24"), servers: own, isAvailable: true)
            #expect(off.warnings == ["The DNS server 192.0.2.53 needs a route that is off. Names of this VPN may then not be found."])
            #expect(off.source.hasPrefix("Connect once") == (reported == nil))
        }
        // Two halves together are only counted in builds with routes.
        let halves = LeftOutRoutesDisplay(reported: nil, shown: [], leftOut: routes("198.51.100.0/25", "198.51.100.128/25"),
                                          added: routes("198.51.100.0/24"), usesGatewayRoutes: false, isAvailable: true)
        #expect(halves.warnings == [LeftOutRoutesDisplay.noRoute])

        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.usesGatewayRoutes = false
        editor.typedRoute = "203.0.113.0/24"
        editor.addTypedRoute()
        editor.typedServer = "192.0.2.53"
        editor.addTypedServer()
        #expect(editor.fieldErrors.isEmpty && editor.routesDisplay.warnings == (LeftOutRoutesDisplay.isAvailable ? [server] : []))
    }

    @Test("both switches are saved, stay visible, and switching them on again restores the profile exactly as it was")
    func gatewaySwitches() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(editor.usesGatewayRoutes && editor.usesGatewayNames && editor.showsGatewaySwitch(isOn: true) == LeftOutRoutesDisplay.isAvailable)
        editor.usesGatewayRoutes = false
        editor.usesGatewayNames = false
        #expect(editor.hasUnsavedChanges)
        #expect(await editor.save())
        let saved = try #require(h.model.profiles.first)
        #expect(saved.networkPolicyExtension?.usesGatewayRoutes == false && saved.networkPolicyExtension?.usesGatewayNames == false)
        // Said on the page and in the popover, and only of the next connection.
        #expect(AppModel.noRoute.contains("at its next connection") && LeftOutRoutesDisplay.noRoute.contains("at its next connection"))
        #expect((h.model.noRouteWarning(for: saved) == AppModel.noRoute) == LeftOutRoutesDisplay.isAvailable)
        #expect((h.model.rowWarning(for: saved)?.contains(AppModel.noRoute) == true) == LeftOutRoutesDisplay.isAvailable)

        let again = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(again.tabs.contains(.routes) && again.showsGatewaySwitch(isOn: false))
        let host = NSHostingView(rootView: ProfileEditorView(editor: again, tab: .routes))
        host.frame = NSRect(x: 0, y: 0, width: 720, height: 680)
        host.layoutSubtreeIfNeeded()
        again.usesGatewayRoutes = true
        again.usesGatewayNames = true
        #expect(again.tabs.contains(.routes))
        #expect(await again.save())
        #expect(h.model.profiles == [profile] && h.model.noRouteWarning(for: profile) == nil)
    }

    @Test("an OpenVPN profile that gets no route says so in a build with its engine only", arguments: [true, false])
    func openVPNWithoutARoute(hasEngine: Bool) async throws {
        let plain = try UIFixtures.profile(UIFixtures.nameA)
        let profile = try VPNProfile(
            id: plain.id, displayName: plain.displayName, backend: .openVPN, endpoints: plain.endpoints,
            networkPolicyExtension: NetworkPolicy(excludedRoutes: [], usesGatewayRoutes: false))
        let h = try await UIHarness.make(profiles: [], openVPN: hasEngine)
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect((h.model.noRouteWarning(for: profile) == AppModel.noRoute) == (hasEngine && LeftOutRoutesDisplay.isAvailable))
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

    @Test("65 routes off are refused on the Routes and DNS tab and the draft is kept")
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

    @Test("an OpenVPN profile has the tab in a build that has OpenVPN, and what is set there is saved", arguments: [false, true])
    func openVPN(hasOpenVPN: Bool) async throws {
        let profile = try VPNProfile(
            displayName: "Profile A", backend: .openVPN, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 1_194)])
        let h = try await UIHarness.make(profiles: [profile], openVPN: hasOpenVPN)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(editor.tabs.contains(.routes) == (hasOpenVPN && LeftOutRoutesDisplay.isAvailable))
        editor.setCarried(false, prefix("203.0.113.0/24"))
        #expect(await editor.save())
        #expect(h.model.profiles.first?.networkPolicyExtension?.excludedRoutes == [prefix("203.0.113.0/24")])
    }

    @Test("the tab always says when a change counts, except where routes have no effect")
    func applies() {
        let idle = LeftOutRoutesDisplay.applies(whileConnected: false, isAvailable: true)
        let connected = LeftOutRoutesDisplay.applies(whileConnected: true, isAvailable: true)
        #expect(idle == "Changes apply the next time this VPN connects.")
        #expect(connected == "Changes apply the next time this VPN connects. To apply them now, save, then disconnect and connect again.")
        #expect(LeftOutRoutesDisplay.applies(whileConnected: true, isAvailable: false) == nil)
    }

    @Test("which note says when a change counts: always the one about routes on the Routes and DNS tab, the general one elsewhere during a connection")
    func appliesNote() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(ProfileEditorView.appliesNote(on: .routes, of: editor) == LeftOutRoutesDisplay.applies(whileConnected: false))
        #expect(ProfileEditorView.appliesNote(on: .general, of: editor) == nil)
        h.model.runtimeStates[profile.id] = .connected(AttemptID())
        #expect(ProfileEditorView.appliesNote(on: .routes, of: editor) == LeftOutRoutesDisplay.applies(whileConnected: true))
        #expect(ProfileEditorView.appliesNote(on: .signInAndTrust, of: editor)?.contains("client certificate") == true)
    }

    @Test("a typed route is added, saved and removed again; the profile is then exactly as it was")
    func adding() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.typedRoute = " 198.51.100.7 "
        // Saving would lose it, so it is refused first.
        #expect(editor.hasUnsavedChanges)
        #expect(await editor.save() == false)
        #expect(editor.fieldErrors == [.newRoute: .routeNotAdded])
        editor.addTypedRoute()
        #expect(editor.typedRoute.isEmpty && editor.fieldErrors.isEmpty && editor.draft.addedRoutes == routes("198.51.100.7/32"))
        #expect(await editor.save())
        #expect(h.model.profiles.first?.networkPolicyExtension?.includedRoutes == [prefix("198.51.100.7/32")])

        let again = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(again.tabs.contains(.routes) && again.routesDisplay.added.map(\.id) == ["198.51.100.7/32"] && again.routesDisplay.rows.isEmpty)
        let host = NSHostingView(rootView: ProfileEditorView(editor: again, tab: .routes))
        host.frame = NSRect(x: 0, y: 0, width: 720, height: 680)
        host.layoutSubtreeIfNeeded()
        again.removeAddedRoute(prefix("198.51.100.7/32"))
        #expect(await again.save())
        #expect(h.model.profiles == [profile])
    }

    @Test("a route that cannot be added says why and stays in the field")
    func notAdded() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.draft.addedRoutes = routes("192.0.2.0/24")
        editor.setCarried(false, prefix("203.0.113.0/24"))
        for (text, error) in [
            ("vpn.example.com", ProfileFieldError.invalidRoute), ("", .invalidRoute), ("0.0.0.0/0", .unsupportedRoute), ("fe80::/64", .unsupportedRoute),
            ("198.51.100.7/24", .routeHasHostBits(prefix("198.51.100.0/24"))), ("192.0.2.0/24", .routeAlreadyAdded), ("203.0.113.0/24", .routeIsOff),
        ] {
            editor.typedRoute = text
            #expect(editor.fieldErrors.isEmpty)
            editor.addTypedRoute()
            #expect(editor.fieldErrors == [.newRoute: error] && editor.typedRoute == text)
        }
        editor.draft.addedRoutes = Set((0..<64).map { prefix("198.51.100.\($0)/32") })
        editor.typedRoute = "192.0.2.0/24"
        editor.addTypedRoute()
        #expect(editor.fieldErrors == [.newRoute: .tooManyAddedRoutes] && editor.draft.addedRoutes.count == 64)
        // Switching the same route off takes the added one away.
        editor.setCarried(false, prefix("198.51.100.0/32"))
        #expect(editor.draft.addedRoutes.count == 63)
    }

    @Test("a typed name is added in its plain form, saved and removed again; the profile is then exactly as it was")
    func addingNames() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.typedDomain = " *.Lab.Example. "
        #expect(editor.hasUnsavedChanges)
        #expect(await editor.save() == false)
        #expect(editor.fieldErrors == [.newName: .nameNotAdded] && ProfileEditorTab(showing: .newName) == .routes)
        editor.addTypedDomain()
        editor.typedDomain = "b.example"
        editor.addTypedDomain()
        #expect(editor.typedDomain.isEmpty && editor.fieldErrors.isEmpty && editor.addedNames.map(\.rawValue) == ["b.example", "lab.example"])
        #expect(await editor.save())
        #expect(h.model.profiles.first?.networkPolicyExtension?.extraDomains.map(\.rawValue) == ["b.example", "lab.example"])

        let again = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(again.tabs.contains(.routes) && again.addedNames == editor.addedNames)
        for name in again.addedNames { again.removeAddedName(name) }
        #expect(await again.save())
        #expect(h.model.profiles == [profile])
    }

    @Test("a name that cannot be added says why and stays in the field")
    func namesNotAdded() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.draft.addedNames = [try #require(DNSDomain(rawValue: "corp.example"))]
        for (text, error) in [
            ("", ProfileFieldError.invalidName), ("https://corp.example", .invalidName), ("a b.example", .invalidName), ("a..example", .invalidName), ("\u{212A}.lab.example", .invalidName),
            ("198.51.100.7", .invalidName), ("*.", .invalidName), ("corp", .unsupportedName), ("printer.local", .unsupportedName),
            ("2.0.192.in-addr.arpa", .unsupportedName), ("CORP.example", .nameAlreadyAdded),
        ] {
            editor.typedDomain = text
            #expect(editor.fieldErrors.isEmpty)
            editor.addTypedDomain()
            #expect(editor.fieldErrors == [.newName: error] && editor.typedDomain == text, "\(text)")
        }
        editor.draft.addedNames = Set((0..<NetworkPolicy.maximumExtraDomains).compactMap { DNSDomain(rawValue: "d\($0).example") })
        editor.typedDomain = "one.more.example"
        editor.addTypedDomain()
        #expect(editor.fieldErrors == [.newName: .tooManyAddedNames] && editor.addedNames.count == NetworkPolicy.maximumExtraDomains)
    }

    @Test("the hints about a DNS approval come with a change since the last save that it may not cover, and go with it")
    func approvalHints() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let first = try #require(IPAddressLiteral(rawValue: "198.51.100.53")), second = try #require(IPAddressLiteral(rawValue: "198.51.100.54"))
        let name = try #require(DNSDomain(rawValue: "lab.example")), other = try #require(DNSDomain(rawValue: "b.example"))
        let setup = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(!setup.hasNewNames && !setup.hasChangedServers && !setup.leavesOutNamesNewly)
        setup.draft.addedNames = [name]
        setup.draft.dnsServers = [first, second]
        #expect(setup.hasNewNames && setup.hasChangedServers)
        #expect(await setup.save())

        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(!editor.hasNewNames && !editor.hasChangedServers)
        editor.removeAddedName(name)
        #expect(!editor.hasNewNames)
        editor.draft.addedNames = [name, other]
        #expect(editor.hasNewNames)
        editor.removeAddedName(other)
        // An approval does not know an order of servers.
        editor.draft.dnsServers = [second, first]
        #expect(!editor.hasNewNames && !editor.hasChangedServers)
        // Without own servers the VPN's count again, which may need a yes too.
        editor.removeServer(first)
        editor.removeServer(second)
        #expect(editor.draft.dnsServers.isEmpty && editor.hasChangedServers)
        editor.usesGatewayNames = false
        #expect(editor.leavesOutNamesNewly)
        editor.removeAddedName(name)
        // Without any name there is nothing to approve.
        #expect(!editor.leavesOutNamesNewly && !editor.hasChangedServers)
    }

    @Test("DNS servers of the user's own keep their order, are saved, and one that cannot be used says why")
    func ownServers() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.typedServer = " 198.51.100.54 "
        #expect(await editor.save() == false)
        #expect(editor.fieldErrors == [.newServer: .serverNotAdded] && ProfileEditorTab(showing: .newServer) == .routes)
        editor.addTypedServer()
        for (text, error) in [
            ("", ProfileFieldError.invalidServer), ("dns.example", .invalidServer), ("198.51.100.53/32", .invalidServer), ("198.51.100.053", .invalidServer),
            ("198.51.100.5 3", .invalidServer), ("2001:db8::53", .unsupportedServer), ("0.0.0.0", .unsupportedServer), ("198.51.100.54", .serverAlreadyAdded),
        ] {
            editor.typedServer = text
            editor.addTypedServer()
            #expect(editor.fieldErrors == [.newServer: error] && editor.typedServer == text, "\(text)")
        }
        for text in ["198.51.100.53", "198.51.100.52", "198.51.100.51"] {
            editor.typedServer = text
            editor.addTypedServer()
        }
        #expect(editor.fieldErrors == [.newServer: .tooManyServers])
        #expect(editor.draft.dnsServers.map(\.rawValue) == ["198.51.100.54", "198.51.100.53", "198.51.100.52"])
        editor.typedServer = ""
        #expect(await editor.save())
        #expect(h.model.profiles.first?.networkPolicyExtension?.dnsServers == editor.draft.dnsServers)

        let again = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(again.tabs.contains(.routes))
        for server in again.draft.dnsServers { again.removeServer(server) }
        #expect(await again.save())
        #expect(h.model.profiles == [profile])
    }

    @Test("an added route names what is off around it or inside it, and one the VPN reports too")
    func addedNotes() {
        let display = LeftOutRoutesDisplay(
            reported: reported, shown: [], leftOut: routes("192.0.2.0/24", "198.51.100.64/26"),
            added: routes("192.0.2.0/25", "198.51.100.0/24", "203.0.113.0/24", "2001:db8:5::/48"), isAvailable: true)
        #expect(display.added.map(\.note) == [
            "Left out: it lies inside 192.0.2.0/24, which is off", "Asked for without the smaller routes inside it that are off",
            "The VPN reports this route too", nil,
        ])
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
