import CredentialStore
import Foundation
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("Credential question: why it comes and where the password goes", .timeLimit(.minutes(1)))
@MainActor
struct CredentialPromptTextTests {
    private static let login = FakeEngineAdapter.loginPassword

    private static func slot(_ kind: CredentialSlotKind) throws -> CredentialSlotDescriptor {
        try CredentialSlotDescriptor(id: login, kind: kind, persistencePolicy: .allowed, label: "Secret")
    }

    private static func context(_ reason: CredentialPromptContext.Reason?) throws -> CredentialPromptContext {
        CredentialPromptContext(
            endpoints: try [VPNEndpoint(host: "vpn.example.com", port: 443), VPNEndpoint(host: "2001:db8::1", port: 8443)],
            reasons: reason.map { [login: $0] } ?? [:])
    }

    @Test("the text names all servers, and the reason when a saved password was not used")
    func passwordTexts() throws {
        let servers = "You sign in at: vpn.example.com:443, [2001:db8::1]:8443."
        let slot = try Self.slot(.password)
        #expect(try CredentialPromptText.explanation(Self.context(nil), slot) == servers)
        #expect(try CredentialPromptText.explanation(Self.context(.savedForOtherServer), slot)
            == "The server of this VPN, or its pin, changed after this password was saved. If you did not change it, cancel. " + servers)
        #expect(try CredentialPromptText.explanation(Self.context(.savedWithoutServer), slot)
            == "This password was saved without its server, so please enter it once more and tick Remember to save it again. " + servers)
    }

    @Test("a certificate passphrase does not claim to go to a server")
    func passphraseText() throws {
        #expect(try CredentialPromptText.explanation(Self.context(nil), Self.slot(.passphrase))
            == "It unlocks the certificate for vpn.example.com:443, [2001:db8::1]:8443.")
    }

    @Test("after a server change the question explains itself, Remember is not ticked, and Forget is offered")
    func changedServer() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: Self.login)
        let changed = try VPNProfile(
            id: a.id, displayName: a.displayName, backend: a.backend, endpoints: [VPNEndpoint(host: "vpn.example.net", port: 443)])
        try await h.model.profileStore.upsert(changed)
        await h.model.reloadLists()
        await h.model.reloadCredentialSlots()

        let display = h.model.slotDisplay(a.id, Self.login)
        #expect(display == .state(.savedForOtherServer))
        #expect(display.text == "Saved for other server settings. You will be asked again.")
        #expect(display.offersForget && display.forgetTitle == "Forget")

        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let attempt = try #require(h.state(a.id)?.attemptID)
        let slot = try #require(h.model.promptedSlots(a.id).first { $0.id == Self.login })
        #expect(h.model.promptExplanation(a.id, of: attempt, slot)
            == "The server of this VPN, or its pin, changed after this password was saved. If you did not change it, cancel. "
            + "You sign in at: vpn.example.net:443.")
        #expect(!h.model.remembersByDefault(attempt, slot))
        #expect(h.model.promptExplanation(a.id, of: AttemptID(), slot) == nil, "only for the attempt that asks")
    }

    @Test("an item without its server says so")
    func itemWithoutServer() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: Self.login)
        h.backend.setFingerprint(nil, for: CredentialItemKey(profileID: a.id, slotID: Self.login))
        await h.model.refreshCredentialStates(a.id)
        let display = h.model.slotDisplay(a.id, Self.login)
        #expect(display.text == "Saved without its server. You will be asked once more.")
        #expect(display.offersForget && display.forgetTitle == "Forget")
    }
}
