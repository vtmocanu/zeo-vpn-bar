import AppKit
import Foundation
import OpenConnectEngine
import SwiftUI
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #118: Return belongs to Cancel in both questions about a key, also when
/// the approval is switched on. The sheets themselves are for the screen check.
@Suite("Server key keyboard", .timeLimit(.minutes(1)))
@MainActor
struct ServerKeyKeyboardTests {
    nonisolated private static func report(_ endpoint: VPNEndpoint, _ opinion: ServerKeyReport.SystemOpinion) -> ServerKeyReport {
        ServerKeyReport(endpoint: endpoint, pin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A=")!,
                        subject: "vpn.example.com", issuer: "Example Issuing CA", notBefore: Date(timeIntervalSince1970: 1_790_000_000),
                        notAfter: Date(timeIntervalSince1970: 1_820_000_000), opinion: opinion)
    }

    /// Shows a view in a window that is never on the screen, and closes it after `body`.
    private static func inWindow(_ view: some View, _ body: (NSWindow) async throws -> Void) async throws {
        let host = NSHostingView(rootView: view)
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(50))
        try await body(window)
    }

    /// True when a button of the window took the key.
    private static func pressReturn(in window: NSWindow) throws -> Bool {
        let event = try #require(NSEvent.keyEvent(
            with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: window.windowNumber, context: nil,
            characters: "\r", charactersIgnoringModifiers: "\r", isARepeat: false, keyCode: 36
        ))
        return window.performKeyEquivalent(with: event)
    }

    @Test("Return refuses a new key, trusted or compared by the user",
          arguments: [ServerKeyReport.SystemOpinion.trusted, .notTrusted, .notChecked])
    func question(opinion: ServerKeyReport.SystemOpinion) async throws {
        final class Answers { var all: [Bool] = [] }
        let answers = Answers()
        let question = ServerKeyQuestion(report: Self.report(try VPNEndpoint(host: "vpn.example.com", port: 443), opinion), purpose: .connect)
        try await Self.inWindow(ServerKeyQuestionView(question: question, compared: true) { answers.all.append($0) }) { window in
            let tookReturn = try Self.pressReturn(in: window)
            #expect(tookReturn)
            #expect(await eventually { !answers.all.isEmpty })
            #expect(answers.all == [false])
        }
    }

    @Test("Return cancels the review of a changed key that could be approved, and the saved pin stays")
    func review() async throws {
        let saved = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "C", count: 42) + "A="))
        let profile = try VPNProfile(
            displayName: "Work VPN", backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectSettings(
                engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil, serverPins: [saved], clientIdentityID: nil)))
        let h = try await UIHarness.make(profiles: [profile], lookAtServerKey: { .success(Self.report($0, .trusted)) })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let review = try #require(ServerKeyReview(model: h.model, profile: profile))
        review.start()
        try #require(await eventually { review.canApprove })
        final class Closed { var phases: [ServerKeyReview.Phase] = [] }
        let closed = Closed()
        let shown = review.phase
        try await Self.inWindow(ServerKeyReviewView(review: review, onClose: { closed.phases.append(review.phase) }, editProfile: {})) { window in
            let tookReturn = try Self.pressReturn(in: window)
            #expect(tookReturn)
            #expect(await eventually { !closed.phases.isEmpty })
            // An approval leaves this phase before it closes the window.
            #expect(closed.phases == [shown] && review.phase == shown)
            let stored = try await h.model.profileStore.profile(id: profile.id)
            #expect(stored == profile)
        }
    }
}
