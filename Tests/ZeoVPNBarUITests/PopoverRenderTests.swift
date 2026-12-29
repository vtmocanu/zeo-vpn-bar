import AppKit
import Foundation
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

private let renderDirectory = ProcessInfo.processInfo.environment["ZEOVPN_RENDER_DIR"]

/// Writes the popover and the menu bar icon as images, for the side-by-side
/// comparison with the design mock. Runs only when asked, with
/// `ZEOVPN_RENDER_DIR` naming an existing directory. It launches no app and
/// reads no real store; focus, dismissal and the real status item are not
/// covered here.
@Suite("Popover images", .enabled(if: renderDirectory != nil))
@MainActor
struct PopoverRenderTests {
    private static func write(_ view: some View, _ name: String, _ appearance: NSAppearance.Name) throws {
        let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
        host.appearance = NSAppearance(named: appearance)
        host.frame = NSRect(origin: .zero, size: host.fittingSize)
        let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = host.appearance
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: bitmap)
        let data = try #require(bitmap.representation(using: .png, properties: [:]))
        let suffix = appearance == .darkAqua ? "dark" : "light"
        try data.write(to: URL(fileURLWithPath: try #require(renderDirectory)).appendingPathComponent("\(name)-\(suffix).png"))
    }

    private static func popover(_ content: PopoverDisplay.Content, rows: [PopoverRowDisplay] = []) -> some View {
        PopoverContentView(
            display: PopoverDisplay(
                header: MenuBarIconDisplay(storeStatus: .ready, rows: rows).header, content: content, pendingDeletions: nil,
                helper: HelperStatus.ready(activeLeaseCount: 0).title, version: AppVersion.current, canAddProfile: true
            ),
            refusal: { _ in nil }, perform: { _, _ in }, open: { _ in }, quit: {}
        )
    }

    @Test("popover contents and row states")
    func popovers() throws {
        typealias T = PopoverDisplayTests
        let form = try GatewayChallengeUITests.form()
        let mock = [
            T.row(.connected(T.attempt), .disconnect, details: try T.details(), name: "Work VPN"),
            T.row(.waitingForAuthentication(T.attempt, .engineChallenge(form)), .cancel, name: "Client Portal"),
            T.row(.failed(.pinMismatch), .connect, name: "Staging"),
            T.row(.disconnected, .notInstalled(.openVPN), name: "Lab"),
        ]
        let live: [PopoverRowDisplay] = [
            T.row(.disconnected, .connect, name: "Disconnected"),
            T.row(.connecting(T.attempt), .cancel, name: "Connecting"),
            T.row(.waitingForAuthentication(T.attempt, .credentials([T.slot])), .cancel, name: "Credentials"),
            T.row(.waitingForCredentialAccess(T.attempt), .cancel, name: "Keychain"),
            T.row(.connectedWithPersistenceWarning(T.attempt, slots: [T.slot]), .disconnect, details: try T.details(), name: "Not saved"),
            T.row(.connected(T.attempt), .disconnect, details: try T.details(reconnecting: true), name: "Reconnecting"),
        ]
        let ended: [PopoverRowDisplay] = [
            T.row(.disconnecting(T.attempt), .unavailable(.busy), name: "Disconnecting"),
            T.row(.cleanupPending(T.lease), .connect, name: "Cleanup owed"),
            T.row(.failed(.userCancelled), .connect, name: "Cancelled"),
            T.row(.failed(.authenticationRejected), .connect, name: "Failed"),
            T.row(.disconnected, .unavailable(.helperNotReady), name: "Unavailable"),
        ]
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(Self.popover(.rows(mock), rows: mock), "popover", appearance)
            try Self.write(Self.popover(.rows(live), rows: live), "popover-states-1", appearance)
            try Self.write(Self.popover(.rows(ended), rows: ended), "popover-states-2", appearance)
            try Self.write(Self.popover(.rows(mock + live + ended), rows: mock + live + ended), "popover-scrolling", appearance)
        }
    }

    @Test("the popover over real models with temporary stores: profiles, none, and damaged storage")
    func modelBacked() async throws {
        let h = try await UIHarness.make(profiles: [UIFixtures.profile(UIFixtures.nameA), UIFixtures.profile(UIFixtures.nameB)])
        let empty = try await UIHarness.make()
        let damaged = try await UIHarness.make(beforeLoad: { directory in
            try Data("{".utf8).write(to: directory.appendingPathComponent("profiles.json"))
        })
        #expect(damaged.model.popoverDisplay.content == .storageNeedsAttention)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try Self.write(PopoverView(model: h.model), "popover-model", appearance)
            try Self.write(PopoverView(model: empty.model), "popover-empty", appearance)
            try Self.write(PopoverView(model: damaged.model), "popover-storage", appearance)
        }
    }

    @Test("menu bar icon kinds")
    func icons() throws {
        let strip = HStack(spacing: 24) {
            ForEach(MenuBarIconDisplay.Kind.allCases, id: \.self) { Image(nsImage: MenuBarIcon.image($0)) }
        }.padding(12)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] { try Self.write(strip, "menubar-icons", appearance) }
    }
}
