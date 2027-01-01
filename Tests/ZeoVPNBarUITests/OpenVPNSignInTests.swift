import CredentialStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// What the app says about an OpenVPN sign-in. The slots depend on the import,
/// which can change or be damaged while a password is saved or asked for.
@Suite("OpenVPN: saved entries and the question", .timeLimit(.minutes(1)))
@MainActor
struct OpenVPNSignInTests {
    private static let login = FakeEngineAdapter.loginPassword

    private func world() async throws -> (UIHarness, VPNProfile) {
        let profile = try UIFixtures.profile(UIFixtures.nameA, backend: .openVPN)
        return (try await UIHarness.make(profiles: [profile], engine: FakeEngineAdapter(backend: .openVPN)), profile)
    }

    /// Another user name or file: neither is a server or a pin.
    @Test func theWarningNamesWhatCanHaveChanged() async throws {
        let (h, profile) = try await world()
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: Self.login)
        let other = CredentialBinding(profile: try VPNProfile(
            displayName: "Other", backend: .openVPN, endpoints: [VPNEndpoint(host: "b.example.com", port: 1_194)]))
        h.engine.answerSignIn(EngineSignIn(slots: h.engine.credentialSlots(for: profile), binding: other))
        await h.model.refreshCredentialStates(profile.id)
        let display = h.model.slotDisplay(profile.id, Self.login)
        #expect(display == .savedForOtherSettings && display.offersForget && display.forgetTitle == "Forget")

        await h.model.connect(profile.id)
        #expect(await h.awaitState(profile.id) { $0.isPrompting })
        let attempt = try #require(h.state(profile.id)?.attemptID)
        let slot = try #require(h.model.promptedSlots(profile.id).first { $0.id == Self.login })
        let text = try #require(h.model.promptExplanation(profile.id, of: attempt, slot))
        #expect(text.hasPrefix("The username or the file of this VPN changed after this password was saved."))
        #expect(h.model.promptChangeWarning(profile.id, of: attempt)
            == "The username or the file of this VPN changed. If you did not change it, cancel.")
    }

    @Test func aSavedPasswordCanBeForgottenWithoutUsableSettings() async throws {
        let (h, profile) = try await world()
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: Self.login)
        h.engine.answerSignIn(nil)
        await h.model.reloadCredentialSlots()
        // Only what is saved: nothing is asked for now. What it was saved for
        // cannot be compared, so the text does not say that it changed.
        #expect(h.model.credentialSlots[profile.id] == [])
        #expect(h.model.unaskedSlots[profile.id]?.map(\.id) == [Self.login])
        let display = h.model.slotDisplay(profile.id, Self.login)
        #expect(display == .savedAndNotAskedFor && display.offersForget && display.forgetTitle == "Forget")
        await h.model.forget(profile.id, Self.login)
        #expect(h.model.unaskedSlots[profile.id] == [])
    }

    /// The new file asks for nothing, but this attempt still does.
    @Test func anOpenQuestionKeepsItsFields() async throws {
        let (h, profile) = try await world()
        await h.model.connect(profile.id)
        #expect(await h.awaitState(profile.id) { $0.isPrompting })
        let before = h.model.promptedSlots(profile.id)
        #expect(before.count == 3)
        h.engine.answerSignIn(EngineSignIn(slots: [], binding: CredentialBinding(profile: profile)))
        await h.model.reloadCredentialSlots()
        #expect(h.model.credentialSlots[profile.id] == [])
        #expect(h.model.promptedSlots(profile.id) == before)
    }

    /// The key was opened before the server judged the sign-in.
    @Test func afterARejectedSignInOnlyThePasswordIsReplaced() async throws {
        let (h, profile) = try await world()
        for slot in [Self.login, FakeEngineAdapter.privateKeyPassphrase] {
            try await h.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
        }
        await h.model.refreshCredentialStates(profile.id)
        h.model.runtimeStates[profile.id] = .failed(.authenticationRejected)
        #expect(h.model.replaceableSlots(profile.id) == [Self.login])
        h.model.runtimeStates[profile.id] = .failed(.keyPassphrase)
        #expect(h.model.replaceableSlots(profile.id) == [FakeEngineAdapter.privateKeyPassphrase])
        // The next attempt would not ask for it.
        h.engine.answerSignIn(EngineSignIn(slots: [], binding: CredentialBinding(profile: profile)))
        await h.model.reloadCredentialSlots()
        #expect(h.model.unaskedSlots[profile.id]?.count == 2)
        #expect(h.model.replaceableSlots(profile.id).isEmpty)
    }

    /// Edit does not help there.
    @Test func anIncompleteImportPointsToItsPage() async throws {
        let (h, profile) = try await world()
        h.model.profileReadiness[profile.id] = .incomplete
        #expect(h.model.connectControl(for: profile) == .unavailable(.importIncomplete))
        #expect(!ConnectUnavailableReason.importIncomplete.text.contains("Edit"))
    }
}
