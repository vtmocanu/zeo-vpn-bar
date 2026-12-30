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
        // The window's smallest height, cut after the card "Connection details".
        let window = MainWindowView(model: h.model).frame(width: 960, height: 440).frame(height: 396, alignment: .top).clipped()
        try await PictureWindow.write(menu, "readme-menu")
        try await PictureWindow.write(window, "readme-window") {
            h.model.requestWindow(.profile(profiles[0].id))
        } until: { h.model.windowRequest == nil }
    }
}
