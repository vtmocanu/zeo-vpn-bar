import AppKit
import SwiftUI
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// Brief D12: each top-level view builds and lays out over a real model.
@Suite("View construction", .timeLimit(.minutes(1)))
@MainActor
struct ViewSmokeTests {
    private static func host(_ view: some View) {
        let hosting = NSHostingView(rootView: view)
        hosting.frame = NSRect(x: 0, y: 0, width: 800, height: 600)
        hosting.layoutSubtreeIfNeeded()
    }

    @Test("popover, window, detail, editor, and prompt views build")
    func readyStateViews() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        Self.host(PopoverView(model: h.model))
        Self.host(MainWindowView(model: h.model))
        Self.host(ProfileDetailView(model: h.model, profile: a) {})
        Self.host(ProfileEditorView(editor: ProfileEditor(model: h.model, mode: .create)))
        Self.host(StatusBanners(model: h.model))
        Self.host(HelperPageView(model: h.model))

        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let attemptID = try #require(h.state(a.id)?.attemptID)
        Self.host(CredentialPromptView(model: h.model, profileID: a.id, attemptID: attemptID))
        Self.host(ProfileDetailView(model: h.model, profile: a) {})
    }

    @Test("recovery and pending deletion views build")
    func recoveryViews() async throws {
        let h = try await UIHarness.make(beforeLoad: { directory in
            try Data("{".utf8).write(to: directory.appendingPathComponent("profiles.json"))
            try Data("{".utf8).write(to: directory.appendingPathComponent("cleanup-manifest.json"))
        })
        guard case .recovery(let report) = h.model.storeStatus else {
            Issue.record("not in recovery")
            return
        }
        Self.host(MainWindowView(model: h.model))
        Self.host(RecoveryView(model: h.model, report: report))
        Self.host(CleanupRecordsBanner(model: h.model))
        Self.host(PendingDeletionView(model: h.model, row: PendingDeletion(
            id: ProfileID(),
            name: nil,
            steps: [PendingCleanupStep(kind: .helperLease, status: .failed(retryable: false, code: 6))]
        )))
        Self.host(UnreadableStoreView(model: h.model, message: .profileStore(.ioFailure(code: 13))))
    }
}
