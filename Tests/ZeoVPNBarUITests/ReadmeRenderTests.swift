import AppKit
import Foundation
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// The pictures of the README, from invented data: `readme-menu` and
/// `readme-window`. Runs only when asked, like ``PopoverRenderTests``. After a
/// change of the look, copy them to `docs/img` once somebody looked at them.
@Suite("README images", .enabled(if: renderDirectory != nil))
@MainActor
struct ReadmeRenderTests {
    /// Draws its controls as the window in front does. It is never shown.
    /// Without the four `@objc` answers a switch that is on comes out grey.
    private final class FrontWindow: NSWindow {
        override var isKeyWindow: Bool { true }
        override var isMainWindow: Bool { true }
        @objc(hasKeyAppearance) var drawsAsKey: Bool { true }
        @objc(hasMainAppearance) var drawsAsMain: Bool { true }
        @objc(_hasActiveAppearance) var drawsAsActive: Bool { true }
        @objc(_hasActiveControls) var drawsActiveControls: Bool { true }
    }

    @Test("the popover below its icon, and the main window, with profiles in different states")
    func pictures() async throws {
        typealias T = PopoverDisplayTests
        let profiles = try ["Work VPN", "Client Portal", "Staging", "Lab"].map { try UIFixtures.profile($0) }
        let h = try await UIHarness.make(profiles: profiles)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let states: [ProfileRuntimeState] = [
            .connected(T.attempt), .waitingForAuthentication(T.attempt, .engineChallenge(try GatewayChallengeUITests.form())),
            // Not `.disconnected`: its grey ring comes out white in the sidebar.
            .failed(.gatewayUnreachable), .connecting(T.attempt),
        ]
        for (profile, state) in zip(profiles, states) { h.model.runtimeStates[profile.id] = state }
        h.model.connectionDetails[profiles[0].id] = try T.details()

        let menu = VStack(alignment: .leading, spacing: 8) {
            Image(nsImage: MenuBarIcon.image(h.model.menuBarIcon)).padding(.leading, 16)
            PopoverView(model: h.model)
                .background(Color(nsColor: .controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator))
        }.padding(20)
        let window = MainWindowView(model: h.model).frame(width: 960, height: 440)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try await Self.write(menu, "readme-menu", appearance)
            try await Self.write(window, "readme-window", appearance) {
                h.model.requestWindow(.profile(profiles[0].id))
            } until: { h.model.windowRequest == nil }
        }
    }

    private static func write(
        _ view: some View, _ name: String, _ appearance: NSAppearance.Name,
        prepare: () -> Void = {}, until ready: @escaping @MainActor () -> Bool = { true }
    ) async throws {
        // The sidebar's own text colours need the screen behind them and come out
        // black or white here, so the plain ones take their place.
        let plain = view.foregroundStyle(
            Color(nsColor: .labelColor), Color(nsColor: .secondaryLabelColor), Color(nsColor: .tertiaryLabelColor)
        )
        let host = NSHostingView(rootView: plain.background(Color(nsColor: .windowBackgroundColor)).environment(\.controlActiveState, .key))
        let window = FrontWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: appearance)
        window.contentView = host
        window.setContentSize(host.fittingSize)
        defer { window.close() }
        prepare()
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return ready() })
        try await Task.sleep(for: .milliseconds(500))
        // The selected row's own background comes out black outside a screen.
        // A plain one in the same colour takes its place.
        for table in tables(in: host) where table.selectedRow >= 0 {
            let row = table.selectedRow
            table.selectionHighlightStyle = .none
            guard let view = table.rowView(atRow: row, makeIfNecessary: false) else { continue }
            let box = NSBox(frame: view.bounds.insetBy(dx: 10, dy: 0))
            box.boxType = .custom
            box.borderWidth = 0
            box.cornerRadius = 8
            box.fillColor = .unemphasizedSelectedContentBackgroundColor
            view.addSubview(box, positioned: .below, relativeTo: nil)
        }
        host.layoutSubtreeIfNeeded()
        let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: bitmap)
        let data = try #require(bitmap.representation(using: .png, properties: [:]))
        let suffix = appearance == .darkAqua ? "dark" : "light"
        try data.write(to: URL(fileURLWithPath: try #require(renderDirectory)).appendingPathComponent("\(name)-\(suffix).png"))
    }

    private static func tables(in view: NSView) -> [NSTableView] {
        (view as? NSTableView).map { [$0] } ?? view.subviews.flatMap(tables)
    }
}
