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
    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        port == 443 ? .connected : port == 22 ? .refused : .failed
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation { .noAddress }
    func lookUp(_ name: String) -> any HostLookup { SampleLookup() }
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
    }
}
