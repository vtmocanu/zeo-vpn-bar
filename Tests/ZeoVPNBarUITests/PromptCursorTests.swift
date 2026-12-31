import AppKit
import Observation
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// A window that is there before a prompt appears, with its cursor in a field
/// outside the tested view: AppKit's own choice of a first field cannot pass
/// for the app's.
@MainActor
final class CursorWindow {
    let window: NSWindow
    private let hosting: NSView
    private let elsewhere = NSTextField(frame: NSRect(x: 0, y: 600, width: 200, height: 24))

    init(_ view: some View) {
        hosting = NSHostingView(rootView: view)
        hosting.frame = NSRect(x: 0, y: 0, width: 800, height: 600)
        let content = NSView(frame: NSRect(x: 0, y: 0, width: 800, height: 640))
        content.addSubview(hosting)
        content.addSubview(elsewhere)
        window = NSWindow(contentRect: content.frame, styleMask: [.titled], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView = content
    }

    /// The fields of the tested view that a person can type in, from the top as
    /// they are seen: the order of the subviews can be another one.
    private var fields: [NSTextField] {
        func find(_ view: NSView) -> [NSTextField] {
            (view as? NSTextField).map { $0.isEditable ? [$0] : [] } ?? view.subviews.flatMap(find)
        }
        hosting.layoutSubtreeIfNeeded()
        // The window's coordinates start at the bottom.
        return find(hosting).sorted { $0.convert($0.bounds, to: nil).midY > $1.convert($1.bounds, to: nil).midY }
    }

    private func hasCursor(_ field: NSTextField) -> Bool {
        field.currentEditor().map { $0 === window.firstResponder } == true
    }

    /// Checks the start: no field in the view, and the cursor outside it.
    func startsElsewhere() -> Bool {
        fields.isEmpty && window.makeFirstResponder(elsewhere) && hasCursor(elsewhere)
    }

    /// Waits until the prompt has `count` fields, one below the other, and the
    /// cursor is in the top one.
    func movesToFirst(of count: Int) async -> Bool {
        await eventually {
            let now = fields
            let heights = Set(now.map { $0.convert($0.bounds, to: nil).midY.rounded() })
            return now.count == count && heights.count == count && now.first.map(hasCursor) == true
        } && !hasCursor(elsewhere)
    }
}

/// The password prompt of the main window has its own test in
/// ``WindowPromptTests``, the certificate's in ``ClientCertificateDetailsTests``.
@Suite("Cursor in a prompt that appears", .timeLimit(.minutes(1)))
@MainActor
struct PromptCursorTests {
    @Observable
    final class Showing { var prompt = false }

    private struct Switched<Prompt: View>: View {
        let showing: Showing
        @ViewBuilder let prompt: () -> Prompt
        var body: some View {
            VStack { if showing.prompt { prompt() } else { Text(verbatim: "Nothing is asked") } }
        }
    }

    @Test("the server's question in the main window takes the cursor")
    func serverQuestion() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.storeDirectory.deletingLastPathComponent()) }
        let view = CursorWindow(ProfileDetailView(model: h.model, profile: profile) {})
        defer { view.window.close() }
        #expect(view.startsElsewhere())

        await h.model.connect(profile.id)
        let attempt = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil })
        let form = try GatewayChallengeUITests.form()
        try #require(h.engine.session(attempt)).emit(.authenticationChallenge(form))
        #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(form))))
        // A text and a password field; the list to choose from has none.
        #expect(await view.movesToFirst(of: 2))
        await h.model.coordinator.disconnect(profileID: profile.id)
    }

    @Test("the password prompt in the popover takes the cursor")
    func popover() async throws {
        let session = PromptSession(surface: .popover) {}
        session.show(.credentials(ProfileID(), AttemptID()))
        let key = try #require(session.key)
        let slots = try ["first", "second"].map {
            try CredentialSlotDescriptor(id: #require(CredentialSlotID(rawValue: $0)), kind: .password, persistencePolicy: .allowed, label: "Password")
        }
        let showing = Showing()
        let view = CursorWindow(Switched(showing: showing) {
            PopoverPromptView(name: "Profile A", slots: slots, explanations: [:], serverChanged: false, remembered: [],
                              session: session, promptKey: key, submit: { _, _ in }, cancel: {}, back: {})
                .frame(width: PopoverContentView.width)
        })
        defer { view.window.close() }
        #expect(view.startsElsewhere())
        showing.prompt = true
        #expect(await view.movesToFirst(of: slots.count))
    }
}
