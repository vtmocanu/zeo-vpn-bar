import AppKit
import Foundation
import OpenConnectEngine
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #118: a changed key replaces the saved pin only after a review.
@Suite("Server key review", .timeLimit(.minutes(1)))
@MainActor
struct ServerKeyReviewTests {
    nonisolated private static func pin(_ letter: String) -> ServerPin {
        ServerPin(rawValue: "pin-sha256:" + String(repeating: letter, count: 42) + "A=")!
    }

    private static func profile(
        pins: [ServerPin] = [pin("B")], hosts: [String] = ["vpn.example.com"], portal: Bool = false, user: String = "user.a",
        leavingOut routes: [IPPrefix] = [], id: ProfileID = ProfileID()
    ) throws -> VPNProfile {
        try VPNProfile(
            id: id, displayName: "Work VPN", backend: .openConnect, endpoints: hosts.map { try VPNEndpoint(host: $0, port: 443) },
            backendExtension: .openConnect(OpenConnectSettings(
                engineProtocol: portal ? .globalProtect : .anyConnect, gpEntry: portal ? .portal : nil, authGroup: nil,
                username: VPNUsername(rawValue: user), serverPins: pins, clientIdentityID: nil
            )),
            networkPolicyExtension: NetworkPolicy.leavingOut(routes, adding: [], names: [], servers: [])
        )
    }

    private static func harness(
        _ profile: VPNProfile, shows pin: ServerPin, _ opinion: ServerKeyReport.SystemOpinion = .trusted
    ) async throws -> UIHarness {
        try await UIHarness.make(profiles: [profile], lookAtServerKey: { endpoint in
            .success(ServerKeyReport(endpoint: endpoint, pin: pin, subject: "vpn.example.com", issuer: "Example Issuing CA",
                                     notBefore: Date(timeIntervalSince1970: 1_790_000_000),
                                     notAfter: Date(timeIntervalSince1970: 1_820_000_000), opinion: opinion))
        })
    }

    private static func finishedLook(_ h: UIHarness, _ profile: VPNProfile) async throws -> ServerKeyReview {
        let review = try #require(ServerKeyReview(model: h.model, profile: profile))
        review.start()
        try #require(await eventually { review.phase != .looking })
        return review
    }

    @Test("an approval replaces the pin and nothing else, once, and connects")
    func approval() async throws {
        let old = try Self.profile(leavingOut: [#require(IPPrefix(rawValue: "198.51.100.0/24"))])
        let h = try await Self.harness(old, shows: Self.pin("C"))
        defer { try? FileManager.default.removeItem(at: h.base) }
        let review = try await Self.finishedLook(h, old)
        #expect(review.savedPin == Self.pin("B") && review.canApprove)
        #expect(try await h.model.profileStore.profile(id: old.id) == old)
        let saving = review.approve()
        // Before anything else can run.
        #expect(review.phase == .saving && h.model.serverKeyApprovals == 1)
        #expect(await saving.value)
        #expect(h.model.serverKeyApprovals == 0)
        #expect(try await h.model.profileStore.profile(id: old.id) == old.replacingServerPins([Self.pin("C")]))
        #expect(await review.approve().value == false)
        #expect(await h.awaitState(old.id) { $0.attemptID != nil })
        await h.model.disconnect(old.id)
    }

    @Test("a key that macOS does not trust, or could not check, cannot be approved",
          arguments: [ServerKeyReport.SystemOpinion.notTrusted, .notChecked])
    func untrusted(opinion: ServerKeyReport.SystemOpinion) async throws {
        let old = try Self.profile()
        let h = try await Self.harness(old, shows: Self.pin("C"), opinion)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let review = try await Self.finishedLook(h, old)
        #expect(!review.canApprove)
        #expect(await review.approve().value == false)
        #expect(try await h.model.profileStore.profile(id: old.id) == old)
    }

    @Test("the saved key seen again changes nothing")
    func sameKey() async throws {
        let old = try Self.profile()
        let h = try await Self.harness(old, shows: Self.pin("B"))
        defer { try? FileManager.default.removeItem(at: h.base) }
        let review = try await Self.finishedLook(h, old)
        #expect(review.phase == .sameKey)
        #expect(await review.approve().value == false)
        #expect(try await h.model.profileStore.profile(id: old.id) == old)
    }

    @Test("a profile that changed meanwhile is not overwritten, and nothing connects", arguments: [false, true])
    func changedMeanwhile(onlyRoutes: Bool) async throws {
        let old = try Self.profile()
        let h = try await Self.harness(old, shows: Self.pin("C"))
        defer { try? FileManager.default.removeItem(at: h.base) }
        let review = try await Self.finishedLook(h, old)
        let newer = onlyRoutes
            ? try Self.profile(leavingOut: [#require(IPPrefix(rawValue: "198.51.100.0/24"))], id: old.id)
            : try Self.profile(user: "user.b", id: old.id)
        try await h.model.profileStore.upsert(newer)
        #expect(await review.approve().value == false)
        #expect(review.phase == .refused(.profileStore(.profileChanged)) && h.model.serverKeyApprovals == 0)
        #expect(try await h.model.profileStore.profile(id: old.id) == newer)
        #expect(h.state(old.id)?.attemptID == nil)
    }

    @Test("offered only for one server, one pin and no portal, after a refused key")
    func offer() async throws {
        let h = try await Self.harness(try Self.profile(), shows: Self.pin("C"))
        defer { try? FileManager.default.removeItem(at: h.base) }
        let profile = try #require(h.model.profiles.first)
        try #require(await eventually { h.model.connectControl(for: profile) == .connect })
        #expect(!h.model.offersKeyReview(profile))
        h.model.runtimeStates[profile.id] = .failed(.gatewayUnreachable)
        #expect(!h.model.offersKeyReview(profile))
        h.model.runtimeStates[profile.id] = .failed(.pinMismatch)
        #expect(h.model.offersKeyReview(profile))
        for other in [
            try Self.profile(pins: [Self.pin("B"), Self.pin("C")]),
            try Self.profile(hosts: ["vpn.example.com", "backup.example.com"]), try Self.profile(portal: true),
            try UIFixtures.profile("Lab"),
        ] { #expect(ServerKeyReview(model: h.model, profile: other) == nil) }
    }

    /// Reconnect, the command line and everything else have no way to a look.
    @Test("only the editor's save and the review on the profile's page look at a server")
    func whatStartsALook() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let sources = root.appendingPathComponent("Sources")
        var users: [String: Set<String>] = [:]
        let files = try #require(FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil))
        for case let file as URL in files where file.pathExtension == "swift" {
            let text = try String(contentsOf: file, encoding: .utf8)
            for call in [".lookAtServerKey(", "ServerKeyLooker()", " ServerKeyReview(", ".save(passphrase: ", ".saveAndConnect(passphrase: "] where text.contains(call) {
                users[call, default: []].insert(file.lastPathComponent)
            }
        }
        #expect(users[".lookAtServerKey("] == ["ProfileEditor.swift", "ServerKeyReview.swift"])
        #expect(users["ServerKeyLooker()"] == ["AppComposition.swift"])
        #expect(users[" ServerKeyReview("] == ["ProfileDetailView.swift"])
        #expect(users[".save(passphrase: "] == ["ProfileEditorView.swift"])
        #expect(users[".saveAndConnect(passphrase: "] == ["ProfileEditorView.swift"])
    }

    @Test("the command line's text points to the app, and only for a refused key")
    func commandLineText() {
        #expect(AppModel.controlStateText(.failed(.pinMismatch)).hasSuffix("; review the server's trust in the app"))
        #expect(AppModel.controlStateText(.failed(.gatewayUnreachable)) == RuntimeText.state(.failed(.gatewayUnreachable)))
    }

    @Test("pictures of the review", .enabled(if: renderDirectory != nil))
    func pictures() async throws {
        let old = try Self.profile()
        for (name, shown, opinion) in [("trusted", "C", ServerKeyReport.SystemOpinion.trusted), ("not-trusted", "C", .notTrusted), ("same", "B", .trusted)] {
            let h = try await Self.harness(old, shows: Self.pin(shown), opinion)
            defer { try? FileManager.default.removeItem(at: h.base) }
            let review = try await Self.finishedLook(h, old)
            for appearance in [NSAppearance.Name.aqua, .darkAqua] {
                try PopoverRenderTests.write(ServerKeyReviewView(review: review, onClose: {}, editProfile: {}), "server-key-review-\(name)", appearance)
            }
        }
    }
}
