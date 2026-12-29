import AppKit
import SwiftUI
import Testing
import VPNCore
@testable import ZeoVPNBarUI

@Suite("Selecting another profile", .timeLimit(.minutes(1)))
@MainActor
struct SelectionIdentityTests {
    /// The detail's scroll view; the sidebar's holds a table.
    private static func detailScroll(_ view: NSView) -> NSScrollView? {
        if let scroll = view as? NSScrollView, !(scroll.documentView is NSTableView) { return scroll }
        return view.subviews.lazy.compactMap(detailScroll).first
    }

    /// A delete confirmation is view state. If the detail view were reused for
    /// the next profile, an open confirmation would then delete that one.
    @Test("another selected profile gets a detail view of its own, and the same one keeps it")
    func detailIsNotReused() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await UIHarness.make(profiles: [a, b])
        // Never shown.
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600), styleMask: [.titled],
                              backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        let hosting = NSHostingView(rootView: ProfilesView(model: h.model))
        window.contentView = hosting
        defer { window.close() }

        func select(_ profile: VPNProfile) async throws -> NSScrollView {
            h.model.requestWindow(.profile(profile.id))
            #expect(await eventually { hosting.layoutSubtreeIfNeeded(); return h.model.windowRequest == nil })
            // Lets SwiftUI apply the selection to its AppKit views.
            try await Task.sleep(for: .milliseconds(300))
            hosting.layoutSubtreeIfNeeded()
            return try #require(Self.detailScroll(hosting))
        }
        let first = try await select(a)
        #expect(try await select(a) === first)
        #expect(try await select(b) !== first)
    }
}
