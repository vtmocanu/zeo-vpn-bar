import CredentialStore
import Foundation
import OpenConnectRunnerTestSupport
import Security
import Testing
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine
@testable import ZeoVPNBarUI

/// PRD #118 from the press to the tunnel: the real look, the real sign-in and
/// one TLS gateway that shows both the same key. Only the pressed buttons and
/// the list of trusted issuers are the test's own.
@Suite("Integration: a server's key from the look to the tunnel", .serialized,
       .timeLimit(.minutes(EngineJourneyBudget.testMinutes)))
@MainActor
struct ServerKeyEndToEndTests {
    /// Asks macOS as the app does, but with `issuer` as the only trusted one.
    /// Without it with everything this Mac trusts. Nothing is added to this Mac.
    private static func looker(trusting issuer: Data?) -> (AuthRunnerLauncher) -> ServerKeyLooker {
        { launcher in
            ServerKeyLooker(launcher: launcher, timeLimit: .seconds(60)) { endpoint, sighting in
                guard let issuer else { return ServerKeyReport(endpoint: endpoint, sighting: sighting) }
                return SecCertificateCreateWithData(nil, issuer as CFData).flatMap {
                    ServerKeyReport(endpoint: endpoint, sighting: sighting, anchors: [$0])
                }
            }
        }
    }

    private static func pins(_ profile: VPNProfile?) -> [ServerPin]? {
        guard case .openConnect(let settings)? = profile?.backendExtension else { return nil }
        return settings.serverPins
    }

    /// The attempt that waits for the password, and the password's slot.
    private static func passwordQuestion(_ world: OpenConnectRuntimeStack, _ id: ProfileID) async throws -> (AttemptID, CredentialSlotID) {
        try #require(await eventually {
            if case .waitingForAuthentication(_, .credentials) = await world.coordinator.state(of: id) { true } else { false }
        }, "the password was not asked for")
        guard case .waitingForAuthentication(let attempt, .credentials(let slots)) = await world.coordinator.state(of: id) else {
            throw CocoaError(.featureUnsupported)
        }
        #expect(slots.count == 1)
        return (attempt, try #require(slots.first))
    }

    /// Answers the password question and waits for the tunnel.
    private static func signIn(_ world: OpenConnectRuntimeStack, _ id: ProfileID, at gateway: EngineGateway) async throws {
        let (attempt, slot) = try await passwordQuestion(world, id)
        // The gateway has not seen the password before the approval.
        #expect(!gateway.sawPassword)
        gateway.start()
        try await world.coordinator.submitCredential(
            profileID: id, attemptID: attempt, slotID: slot,
            secret: SecretBytes(copying: Array(gateway.loginSecret.utf8)), remember: true)
        let connected = await eventually { await world.coordinator.state(of: id) == .connected(attempt) }
        let state = await world.coordinator.state(of: id)
        try #require(connected, "Runtime state: \(state)")
        #expect(gateway.sawPassword && gateway.sawCookie)
    }

    @Test("a new VPN without a pin: look, question, approval, password, tunnel", arguments: [true, false])
    func firstKey(isTrusted: Bool) async throws {
        let unused = try EngineGateway(), gateway = try EngineGateway(profile: .b)
        let world = try await OpenConnectRuntimeStack.make(
            gateway: unused, makeLooker: Self.looker(trusting: isTrusted ? gateway.issuer() : nil))
        defer { world.processes.cleanUp() }
        let editor = ProfileEditor(model: world.model, mode: .create)
        editor.draft = ProfileDraft(displayName: "New VPN", endpoints: [.init(host: gateway.endpoint.host, port: "\(gateway.endpoint.port)")])
        var settings = OpenConnectDraft()
        settings.username = "fixture-user"
        editor.draft.openConnect = settings

        let lookEnded = gateway.expectNoRequest()
        let save = Task { await editor.saveAndConnect(passphrase: { nil }) }
        try #require(await eventually { await MainActor.run { editor.serverKeyQuestion != nil || !editor.saving && editor.formMessage != nil } })
        let question = try #require(editor.serverKeyQuestion, "\(String(describing: editor.formMessage))")
        try lookEnded()
        #expect(question.report.pin == gateway.pin)
        #expect(question.report.opinion == (isTrusted ? .trusted : .notTrusted))
        #expect(question.needsComparison == !isTrusted)
        #expect(try await world.profileStore.profiles().map(\.id) == [world.profileID])
        #expect(!world.sandbox.wire.exchanges.contains { $0.operation == .engineStart })

        editor.answerServerKeyQuestion(true)
        let saved = try #require(await save.value)
        world.sentinels.profiles[saved.profileID] = .init(
            login: Data(gateway.loginSecret.utf8), passphrase: Data(gateway.certificateSecret.utf8),
            cookie: Data(gateway.cookieSecret.utf8), answer: Data(gateway.answerSecret.utf8), usesIdentity: false)
        guard case .started? = await saved.start.value else { Issue.record("no attempt was started"); return }
        #expect(Self.pins(try await world.profileStore.profile(id: saved.profileID)) == [gateway.pin])
        try await Self.signIn(world, saved.profileID, at: gateway)
        try await OpenConnectEndToEndTests.clean(world, id: saved.profileID)
        try await world.auditSentinels()
        try gateway.finish()
    }

    /// A profile with the pin of an earlier key, after its refused attempt.
    private static func refused(_ gateway: EngineGateway, trusting issuer: Data?) async throws -> (OpenConnectRuntimeStack, VPNProfile) {
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway, makeLooker: looker(trusting: issuer))
        let earlier = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        try #require(earlier != gateway.pin)
        try await world.addProfile(gateway: gateway, id: world.profileID, pins: [earlier])
        let profile = try #require(try await world.profileStore.profile(id: world.profileID))
        let attemptEnded = gateway.expectNoRequest()
        _ = try await world.coordinator.connect(profileID: world.profileID)
        try #require(await eventually { await world.coordinator.state(of: world.profileID) == .failed(.pinMismatch) })
        try attemptEnded()
        // The page offers the review once the app's own copy has followed.
        try #require(await eventually { await MainActor.run { world.model.offersKeyReview(profile) } })
        return (world, profile)
    }

    private static func review(_ world: OpenConnectRuntimeStack, _ profile: VPNProfile, at gateway: EngineGateway) async throws -> ServerKeyReview {
        let review = try #require(ServerKeyReview(model: world.model, profile: profile))
        let lookEnded = gateway.expectNoRequest()
        review.start()
        try #require(await eventually { await MainActor.run { review.phase != .looking } })
        guard case .changed(let report) = review.phase else {
            Issue.record("phase: \(review.phase)")
            throw CocoaError(.featureUnsupported)
        }
        try lookEnded()
        #expect(report.pin == gateway.pin && [review.savedPin] == pins(profile))
        #expect(try await world.profileStore.profile(id: profile.id) == profile)
        return review
    }

    @Test("a changed key: refused, reviewed, approved, the saved password asked for again, tunnel")
    func changedKey() async throws {
        let gateway = try EngineGateway()
        let (world, profile) = try await Self.refused(gateway, trusting: gateway.issuer())
        defer { world.processes.cleanUp() }
        let review = try await Self.review(world, profile, at: gateway)
        #expect(review.canApprove)
        #expect(await review.approve().value)
        #expect(try await world.profileStore.profile(id: profile.id) == profile.replacingServerPins([gateway.pin]))
        let (_, slot) = try await Self.passwordQuestion(world, profile.id)
        #expect(await world.coordinator.connectionDetails(profileID: profile.id).credentialPrompt?.reasons == [slot: .savedForOtherServer])
        try await Self.signIn(world, profile.id, at: gateway)
        try await OpenConnectEndToEndTests.clean(world)
        try await world.auditSentinels()
        try gateway.finish()
    }

    @Test("a changed key that this Mac does not trust is shown, and cannot be approved")
    func changedUntrustedKey() async throws {
        let gateway = try EngineGateway()
        let (world, profile) = try await Self.refused(gateway, trusting: nil)
        defer { world.processes.cleanUp() }
        let review = try await Self.review(world, profile, at: gateway)
        #expect(!review.canApprove)
        #expect(await review.approve().value == false)
        #expect(try await world.profileStore.profile(id: profile.id) == profile)
        #expect(!gateway.sawPassword)
        #expect(!world.sandbox.wire.exchanges.contains { $0.operation == .engineStart })
        try await world.auditSentinels()
        await world.coordinator.disconnect(profileID: profile.id)
    }
}
