import AppControl
import CredentialStore
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #19: `zeovpn profile show` answers from the editor's own draft with
/// exactly the fields `profile add` takes, and nothing that says whether a
/// secret is saved.
@Suite("App control: profile show", .timeLimit(.minutes(1)))
@MainActor
struct AppControlShowProfileTests {
    static func settings(_ answer: ControlAnswer) -> ControlProfileSettings? {
        guard case .profileSettings(let settings)? = answer.frames.first, answer.frames.count == 1 else { return nil }
        return settings
    }

    static func refusal(_ answer: ControlAnswer) -> ControlError? {
        guard case .error(let error)? = answer.frames.first, answer.frames.count == 1 else { return nil }
        return error
    }

    @Test("a created profile reads back with exactly the fields profile add sent")
    func readsBackWhatWasCreated() async throws {
        let h = try await M8UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let spec = AppControlCreateTests.spec(
            "Profile C", engineProtocol: "anyConnect", gpEntry: nil, authGroup: "Staff", username: "test",
            endpoints: [.init(host: "192.0.2.1", port: "443"), .init(host: "vpn.example.com", port: "8443")]
        )
        let created = try #require(AppControlCreateTests.created(await h.model.controlCreateProfile(spec)))
        let shown = try #require(Self.settings(h.model.controlAnswer(ControlRequest(operation: .showProfile, profile: created.id))))
        #expect(shown == ControlProfileSettings(
            id: created.id, name: "Profile C", engineProtocol: "anyConnect", gpEntry: nil, authGroup: "Staff",
            username: "test", endpoints: spec.endpoints, serverPins: [AppControlCreateTests.pinA]
        ))
        let byName = try #require(Self.settings(h.model.controlAnswer(ControlRequest(operation: .showProfile, profile: "Profile C"))))
        #expect(byName == shown)
    }

    @Test("a GlobalProtect profile reports its entry; an unconfigured one has no protocol")
    func globalProtectAndUnconfigured() async throws {
        let h = try await M8UIHarness.make(profiles: [try UIFixtures.profile("Profile A")])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let created = try #require(AppControlCreateTests.created(await h.model.controlCreateProfile(AppControlCreateTests.spec())))
        let gp = try #require(Self.settings(h.model.controlAnswer(ControlRequest(operation: .showProfile, profile: created.id))))
        #expect(gp.engineProtocol == "globalProtect")
        #expect(gp.gpEntry == "gateway")
        let bare = try #require(Self.settings(h.model.controlAnswer(ControlRequest(operation: .showProfile, profile: "Profile A"))))
        #expect(bare.engineProtocol == nil)
        #expect(bare.serverPins.isEmpty)
        #expect(bare.endpoints == [.init(host: "vpn.example.com", port: "443")])
    }

    @Test("a saved password changes nothing in the answer")
    func noSecretIndicator() async throws {
        let h = try await M8UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let created = try #require(AppControlCreateTests.created(await h.model.controlCreateProfile(
            AppControlCreateTests.spec(engineProtocol: "anyConnect", gpEntry: nil)
        )))
        let request = ControlRequest(operation: .showProfile, profile: created.id)
        let before = try ControlCodec.encode(try #require(h.model.controlAnswer(request).frames.first))
        let id = try #require(ProfileID(rawValue: created.id))
        let slot = try #require(CredentialSlotID(rawValue: "login-password"))
        h.model.credentialStates[CredentialKey(profileID: id, slotID: slot)] = .saved
        let after = try ControlCodec.encode(try #require(h.model.controlAnswer(request).frames.first))
        #expect(before == after)
    }

    @Test("an unknown selector and a shared name are refused, the shared name with both IDs")
    func unknownAndAmbiguous() async throws {
        let first = try UIFixtures.profile("Same")
        let second = try UIFixtures.profile("Same")
        let h = try await M8UIHarness.make(profiles: [first, second])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let unknown = try #require(Self.refusal(h.model.controlAnswer(ControlRequest(operation: .showProfile, profile: "Nope"))))
        #expect(unknown.code == .unknownProfile)
        let ambiguous = try #require(Self.refusal(h.model.controlAnswer(ControlRequest(operation: .showProfile, profile: "Same"))))
        #expect(ambiguous.code == .ambiguousProfile)
        #expect(Set(ambiguous.candidates) == [first.id.rawValue, second.id.rawValue])
    }

    @Test("over the real socket and client")
    func overTheSocket() async throws {
        let h = try await M8UIHarness.make(profiles: [try UIFixtures.profile("Profile A")])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        let endpoint = try AppControlEndpoint.open(model: h.model, location: location).get()
        defer { endpoint.stop() }
        let shown: Result<ControlProfileSettings, ControlClientError> = await onOwnThread {
            do throws(ControlClientError) {
                return .success(try ControlSocketClient(location: location, answerTimeoutSeconds: 30).showProfile("Profile A"))
            } catch {
                return .failure(error)
            }
        }
        #expect((try? shown.get())?.name == "Profile A")
    }
}
