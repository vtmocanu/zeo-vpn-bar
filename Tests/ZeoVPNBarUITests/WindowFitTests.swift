import AppKit
import HelperClient
import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// Text that keeps its full height is very tall when it is measured at no
/// width. If that reached the window, the content would be drawn out of view.
@Suite("Main window content stays in the window", .timeLimit(.minutes(2)))
@MainActor
struct WindowFitTests {
    nonisolated enum Damage: String, CaseIterable, Sendable {
        case none, cleanup, profiles, both

        var files: [String] {
            switch self {
            case .none: return []
            case .cleanup: return ["cleanup-manifest.json"]
            case .profiles: return ["profiles.json"]
            case .both: return ["profiles.json", "cleanup-manifest.json"]
            }
        }
    }

    /// The smallest window, and a larger one: the app names no default size.
    nonisolated static let sizes = [NSSize(width: 680, height: 440), NSSize(width: 960, height: 640)]

    nonisolated struct Case: Sendable, CustomTestStringConvertible {
        let damage: Damage
        let helperBlocks: Bool
        let size: NSSize
        var testDescription: String { "\(damage.rawValue)-\(helperBlocks ? "blocked" : "ready")-\(Int(size.width))" }
    }

    nonisolated static let cases = Damage.allCases.flatMap { damage in
        [false, true].flatMap { blocks in sizes.map { Case(damage: damage, helperBlocks: blocks, size: $0) } }
    }

    @Test("with the helper line, damaged cleanup records and damaged profiles", arguments: cases)
    func fits(_ test: Case) async throws {
        let profile = try UIFixtures.profile("Work VPN")
        let h = try await UIHarness.make(
            profiles: [profile],
            helperObservation: test.helperBlocks ? HelperObservation(registration: .requiresApproval, probe: nil) : FixedHelperStatusSource.ready,
            beforeLoad: { directory in
                for file in test.damage.files { try Data("{".utf8).write(to: directory.appendingPathComponent(file)) }
            }
        )
        // Without a readable list there is no page to choose.
        let opens = [.none, .cleanup].contains(test.damage)
        let host = NSHostingView(rootView: MainWindowView(model: h.model))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: test.size), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        window.setContentSize(test.size)
        defer { window.close() }
        if opens { h.model.requestWindow(.profile(profile.id)) }
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return !opens || h.model.windowRequest == nil })
        try await Task.sleep(for: .milliseconds(300))
        host.layoutSubtreeIfNeeded()

        let outer = try #require(Self.outermost(in: host), "no split view and no scroll view")
        let frame = outer.convert(outer.bounds, to: host)
        #expect(host.bounds.insetBy(dx: -1, dy: -1).contains(frame), "\(frame) in \(host.bounds)")
        // The window must be able to be as small as its content says.
        #expect(host.fittingSize.height <= 440 + 40, "\(host.fittingSize)")

        if renderDirectory != nil {
            try await MainWindowRenderTests.writeWindow(h.model, "fit-" + test.testDescription, size: test.size, select: opens ? profile.id : nil)
        }
    }

    @Test("every block and the page below can be scrolled to in the smallest window")
    func stackedBlocks() async throws {
        let profile = try UIFixtures.profile("Work VPN")
        let h = try await UIHarness.make(
            profiles: [profile], helperObservation: HelperObservation(registration: .requiresApproval, probe: nil),
            beforeLoad: { try Data("{".utf8).write(to: $0.appendingPathComponent("cleanup-manifest.json")) }
        )
        let model = h.model
        model.retainedProfilesCopy = true
        model.cleanupResumeMessage = .unexpected
        model.storeMessage = .unexpected
        model.helperMessage = .unexpected
        for _ in 0..<3 { model.identityCleanupFailures[ClientIdentityID()] = .unexpected }

        let size = Self.sizes[0]
        let host = NSHostingView(rootView: MainWindowView(model: model))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        window.setContentSize(size)
        defer { window.close() }
        model.requestWindow(.profile(profile.id))
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return model.windowRequest == nil })
        try await Task.sleep(for: .milliseconds(300))
        host.layoutSubtreeIfNeeded()
        #expect(host.fittingSize.height <= 440 + 40, "\(host.fittingSize)")

        // The sidebar's list is a scroll view too; it holds a table.
        let areas = Self.scrollViews(in: host).filter { !($0.documentView is NSTableView) }
        #expect(areas.count == 1, "the blocks and the page share one scroll area")
        let area = try #require(areas.first)
        let document = try #require(area.documentView)
        // The area may reach below the sidebar, with an inset for it.
        let insets = area.contentInsets
        let width = area.contentView.bounds.width - insets.left - insets.right - 32
        #expect(width > 300 && width < 500, "\(width)")
        func height(_ view: some View) -> CGFloat {
            NSHostingView(rootView: view.frame(width: width).fixedSize(horizontal: false, vertical: true)).fittingSize.height
        }
        let blocks = height(VStack(alignment: .leading, spacing: 12) { StatusBanners(model: model) })
        let page = height(ProfileDetailView(model: model, profile: profile) {})
        #expect(blocks > size.height, "the blocks alone must not fit, or this proves nothing: \(blocks)")
        #expect(page > 100)
        #expect(document.frame.height >= blocks + page, "\(document.frame.height) for \(blocks) and \(page)")
        #expect(area.convert(area.bounds, to: host).height <= host.bounds.height + 1)

        if renderDirectory != nil {
            document.scroll(NSPoint(x: 0, y: document.isFlipped ? document.frame.height : 0))
            try await Task.sleep(for: .milliseconds(300))
            let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: bitmap)
            try #require(bitmap.representation(using: .png, properties: [:]))
                .write(to: URL(fileURLWithPath: try #require(renderDirectory)).appendingPathComponent("fit-stacked-end.png"))
            try await MainWindowRenderTests.writeWindow(model, "fit-stacked-top", size: size, select: profile.id)
        }
    }

    @Test("the Settings page below a warning can be scrolled to in the smallest window")
    func settingsPage() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")], beforeLoad: {
            try Data("{".utf8).write(to: $0.appendingPathComponent("cleanup-manifest.json"))
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let size = Self.sizes[0]
        let host = NSHostingView(rootView: ProfilesView(model: h.model, selection: .settings).frame(minWidth: 680, minHeight: 440))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        window.setContentSize(size)
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(300))
        host.layoutSubtreeIfNeeded()
        #expect(host.fittingSize.height <= 440 + 40, "\(host.fittingSize)")
        let areas = Self.scrollViews(in: host).filter { !($0.documentView is NSTableView) }
        #expect(areas.count == 1)
        let area = try #require(areas.first)
        let document = try #require(area.documentView)
        #expect(Self.scrollViews(in: document).isEmpty, "the page has no scroll area of its own")
        // The whole page, down to its last group, is in the area that scrolls.
        let width = area.contentView.bounds.width - area.contentInsets.left - area.contentInsets.right - 32
        let page = NSHostingController(rootView: SettingsPageView(model: h.model)).sizeThatFits(in: NSSize(width: width, height: 10_000)).height
        let warning = NSHostingController(rootView: StatusBanners(model: h.model)).sizeThatFits(in: NSSize(width: width, height: 10_000)).height
        #expect(warning > 40 && page > size.height, "\(warning) and \(page)")
        #expect(document.frame.height >= warning + page)
        if renderDirectory != nil {
            try await MainWindowRenderTests.writeWindow(ProfilesView(model: h.model, selection: .settings), "window-settings", size: Self.sizes[1])
            try await MainWindowRenderTests.writeWindow(ProfilesView(model: h.model, selection: .settings), "fit-settings", size: size)
        }
    }

    @Test("the longest Checks page below a warning can be scrolled to in the smallest window")
    func checksPage() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")], beforeLoad: {
            try Data("{".utf8).write(to: $0.appendingPathComponent("cleanup-manifest.json"))
        })
        let checks = try #require(h.model.checks)
        for number in 1...CheckStore.maximumChecks {
            var form = CheckForm()
            (form.host, form.port) = ("192.0.2.\(number)", number % 2 == 0 ? "443" : "8443")
            #expect(await checks.save(try form.definition()) == nil)
        }
        await checks.runAll()
        #expect(checks.lastRuns.count == CheckStore.maximumChecks)

        let size = Self.sizes[0]
        let host = NSHostingView(rootView: ProfilesView(model: h.model, selection: .checks).frame(minWidth: 680, minHeight: 440))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        window.setContentSize(size)
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(300))
        host.layoutSubtreeIfNeeded()
        #expect(host.fittingSize.height <= 440 + 40, "\(host.fittingSize)")
        let areas = Self.scrollViews(in: host).filter { !($0.documentView is NSTableView) }
        #expect(areas.count == 1)
        let area = try #require(areas.first)
        let width = area.contentView.bounds.width - area.contentInsets.left - area.contentInsets.right - 32
        func height(_ view: some View) -> CGFloat {
            NSHostingView(rootView: view.frame(width: width).fixedSize(horizontal: false, vertical: true)).fittingSize.height
        }
        let blocks = height(VStack(alignment: .leading, spacing: 12) { StatusBanners(model: h.model) })
        let page = height(ChecksPageView(model: checks) { _ in })
        #expect(blocks > 40 && page > size.height, "\(blocks) and \(page)")
        #expect(try #require(area.documentView).frame.height >= blocks + page)

        if renderDirectory != nil {
            try await MainWindowRenderTests.writeWindow(
                ProfilesView(model: h.model, selection: .checks), "fit-checks", size: size
            )
        }
    }

    private static func scrollViews(in view: NSView) -> [NSScrollView] {
        view.subviews.flatMap { ($0 as? NSScrollView).map { [$0] } ?? scrollViews(in: $0) }
    }

    private static func outermost(in view: NSView) -> NSView? {
        var level = view.subviews
        while !level.isEmpty {
            if let found = level.first(where: { $0 is NSSplitView || $0 is NSScrollView }) { return found }
            level = level.flatMap(\.subviews)
        }
        return nil
    }
}
