import AppKit
import Foundation
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import LocalChecks
@testable import ZeoVPNBarUI

/// Gives each kind of check a result of its own, without a network.
struct SampleTransport: CheckTransport {
    func ask(for site: WebsiteAddress, at address: IPAddressLiteral) async -> AttemptOutcome { .observed(.answered(status: 302, redirect: .host("login.example.com"))) }

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        port == 443 ? .connected : port == 22 ? .refused : .failed
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation { .noAddress }
    func lookUp(_ name: String) -> any HostLookup { SampleLookup() }
}

/// The same inside a VPN's tunnel, with one network that the VPN does not route.
struct SampleTunnel: CheckSockets {
    private static func isRouted(_ address: IPAddressLiteral) -> Bool { !address.rawValue.hasPrefix("203.0.113.") }

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        Self.isRouted(address) ? await SampleTransport().connect(to: address, port: port) : .notSent
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation {
        .addresses(["198.51.100.14"].compactMap(IPAddressLiteral.init(rawValue:)))
    }
}

struct SampleLookup: HostLookup {
    private var progress: LookupProgress {
        LookupProgress(addresses: ["198.51.100.14", "2001:db8::14"].compactMap(IPAddressLiteral.init(rawValue:)), state: .settled)
    }

    func progress(beyond count: Int) async -> LookupProgress { progress }
    func finish() async -> LookupProgress { progress }
}

/// PRD #48: writes the Checks page and its form as images, for the comparison
/// with the design mock. Runs only when asked, like ``PopoverRenderTests``.
@Suite("Checks images", .enabled(if: renderDirectory != nil))
@MainActor
struct ChecksRenderTests {
    private static func write(_ view: some View, _ name: String, size: NSSize) async throws {
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSAppearance(named: appearance)
            window.contentView = host
            window.setContentSize(size)
            defer { window.close() }
            host.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(500))
            host.layoutSubtreeIfNeeded()
            let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: bitmap)
            let data = try #require(bitmap.representation(using: .png, properties: [:]))
            let suffix = appearance == .darkAqua ? "dark" : "light"
            try data.write(to: URL(fileURLWithPath: try #require(renderDirectory)).appendingPathComponent("\(name)-\(suffix).png"))
        }
    }

    private static func model(_ paths: ProfileStorePaths = ProfileStorePaths(baseDirectory: UIFixtures.makeBase())) -> ChecksModel {
        ChecksModel(store: CheckStore(paths: paths), runner: CheckRunner(transport: SampleTransport(), clock: ContinuousClock()))
    }

    @Test("the page with results, empty and damaged")
    func page() async throws {
        let model = Self.model()
        await model.start()
        let size = NSSize(width: 720, height: 760)
        try await Self.write(ScrollView { ChecksPageView(model: model) { _ in }.padding() }, "checks-empty", size: size)
        var forms: [CheckForm] = []
        var form = CheckForm()
        (form.subject, form.name, form.lookupChoice, form.prefix) = (.systemLookup, "git.work.example.com", .within, "198.51.100.0/24")
        form.schedule = .fifteen
        forms.append(form)
        (form.subject, form.resolver, form.name, form.lookupChoice) = (.resolver, "198.51.100.53", "intranet.work.example.com", .anyAddress)
        form.schedule = nil
        forms.append(form)
        form.subject = .connection
        for (host, port, expect) in [
            ("192.0.2.10", "443", .connects), ("192.0.2.10", "22", .isRefused), ("192.0.2.10", "8443", .connects), ("192.0.2.10", "443", nil),
        ] as [(String, String, CheckDefinition.ConnectExpectation?)] {
            (form.host, form.port, form.connectExpectation) = (host, port, expect)
            forms.append(form)
        }
        form.subject = .website
        (form.website, form.websiteExpectation) = ("https://example.org/status", .successOrRedirect)
        forms.append(form)
        for form in forms { #expect(await model.save(try form.definition()) == nil) }
        await model.runAll()
        try await Self.write(ScrollView { ChecksPageView(model: model) { _ in }.padding() }, "checks-results", size: size)

        let h = try await UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.base) }
        try await Self.write(ChecksSheetContent(app: h.model, model: model), "checks-sheet", size: NSSize(width: 620, height: 520))

        let paths = ProfileStorePaths(baseDirectory: UIFixtures.makeBase())
        try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
        try Data("broken".utf8).write(to: paths.storeDirectory.appendingPathComponent("checks.json"))
        let damaged = Self.model(paths)
        await damaged.start()
        try await Self.write(ScrollView { ChecksPageView(model: damaged) { _ in }.padding() }, "checks-damaged", size: NSSize(width: 720, height: 300))
    }

    /// Two VPNs with checks, the first one connected, and one check of this Mac.
    private static func withVPNs() async throws -> (UIHarness, ChecksModel, VPNProfile, VPNProfile) {
        let work = try UIFixtures.profile("Work VPN"), portal = try UIFixtures.profile("Client Portal")
        let h = try await UIHarness.make(profiles: [work, portal, try UIFixtures.profile("Lab")])
        let model = try #require(h.model.checks)
        func add(_ scope: CheckDefinition.Scope, _ fill: (inout CheckForm) -> Void) async throws {
            var form = CheckForm(scope: scope)
            fill(&form)
            #expect(await model.save(try form.definition()) == nil)
        }
        let resolver = "198.51.100.53"
        try await add(.profile(work.id)) {
            ($0.subject, $0.resolver, $0.name, $0.schedule) = (.resolver, resolver, "intranet.work.example.com", .five)
        }
        try await add(.profile(work.id)) {
            ($0.subject, $0.resolver, $0.name) = (.resolver, resolver, "git.work.example.com")
            ($0.lookupChoice, $0.prefix, $0.schedule) = (.within, "198.51.100.0/24", .fifteen)
        }
        try await add(.profile(work.id)) { ($0.host, $0.port, $0.schedule) = ("198.51.100.14", "8443", .five) }
        try await add(.profile(work.id)) { $0.host = "203.0.113.200" }
        try await add(.profile(portal.id)) { ($0.host, $0.schedule) = ("198.51.100.20", .five) }
        try await add(.thisMac) { ($0.subject, $0.name) = (.systemLookup, "example.org") }
        // A stand-in: the sample tunnel uses no interface.
        model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: work.id)
        model.use(.unavailable(.notConnected), for: portal.id)
        await model.runAll()
        #expect(await eventually { model.running.isEmpty && model.lastRuns.count == 4 })
        return (h, model, work, portal)
    }

    /// PRD #53, beside `window-health.html` and `editor-checks.html`.
    @Test("the checks of two VPNs: page, window, the VPN's page and its editor")
    func vpns() async throws {
        let (h, model, work, portal) = try await Self.withVPNs()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let vpns = h.model.profiles.map { ChecksPageView.VPN(id: $0.id, name: $0.displayName) }
        try await Self.write(
            ScrollView { ChecksPageView(model: model, vpns: vpns) { _ in }.padding() }, "checks-vpns", size: NSSize(width: 720, height: 1100))
        let long = "Work VPN of the Example Company, second site, for the people on call"
        let renamed = vpns.map { $0.id == work.id ? ChecksPageView.VPN(id: $0.id, name: long) : $0 }
        try await Self.write(
            ScrollView { ChecksPageView(model: model, vpns: renamed) { _ in }.padding() }, "checks-vpns-long", size: NSSize(width: 560, height: 700))
        let window = NSSize(width: 960, height: 1000)
        try await MainWindowRenderTests.writeWindow(MainWindowView(model: h.model), "window-checks", size: window) {
            h.model.requestWindow(.checks)
        } until: { h.model.windowRequest == nil }
        try await MainWindowRenderTests.writeWindow(h.model, "window-vpn-checks", size: window, select: work.id)
        try await MainWindowRenderTests.writeWindow(h.model, "window-vpn-checks-skipped", size: window, select: portal.id)
        let editor = NSSize(width: 720, height: 760)
        for (mode, name) in [(ProfileEditorMode.edit(work.id), "editor-checks"), (.create, "editor-checks-new")] {
            try await Self.write(ProfileEditorView(editor: ProfileEditor(model: h.model, mode: mode), tab: .checks), name, size: editor)
        }
        let form = CheckFormView(model: model, check: model.checks(of: .profile(work.id)).first, scope: .profile(work.id), vpn: "Work VPN")
        try await Self.write(form, "check-form-vpn", size: NSSize(width: 560, height: 560))
        let titled = CheckFormView(model: model, check: nil, scope: .profile(work.id), vpn: long)
        try await Self.write(titled, "check-form-vpn-long", size: NSSize(width: 520, height: 420))
        #expect(model.lastRuns.count == 4)
    }

    @Test("the form for each kind of check")
    func forms() async throws {
        let model = Self.model()
        await model.start()
        let size = NSSize(width: 560, height: 560)
        try await Self.write(CheckFormView(model: model, check: nil), "check-form-new", size: size)
        var form = CheckForm()
        (form.subject, form.resolver, form.name, form.lookupChoice, form.prefix) =
            (.resolver, "198.51.100.53", "git.work.example.com", .within, "198.51.100.0/24")
        try await Self.write(CheckFormView(model: model, check: try form.definition()), "check-form-resolver", size: size)
        form.subject = .systemLookup
        try await Self.write(CheckFormView(model: model, check: try form.definition()), "check-form-lookup", size: size)
        form.subject = .website
        (form.website, form.websiteExpectation) = ("https://example.org/status", .successOrRedirect)
        for size in [size, NSSize(width: 520, height: 420)] {
            try await Self.write(CheckFormView(model: model, check: try form.definition()), "check-form-website-\(Int(size.width))", size: size)
        }
    }
}
