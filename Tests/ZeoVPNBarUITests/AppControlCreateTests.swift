import AppControl
import Foundation
@testable import ProfileStore
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #14: `zeovpn profile add` creates a profile through the editor's own
/// validation and Save, against the real model and store.
@Suite("App control: profile creation", .timeLimit(.minutes(1)))
@MainActor
struct AppControlCreateTests {
    static let pinA = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    static func spec(
        _ name: String = "Profile C", engineProtocol: String = "globalProtect", gpEntry: String? = "gateway",
        authGroup: String? = nil, username: String? = "test",
        endpoints: [ControlProfileSpec.Endpoint] = [.init(host: "192.0.2.1", port: "443")],
        pins: [String] = [pinA]
    ) -> ControlProfileSpec {
        ControlProfileSpec(
            name: name, engineProtocol: engineProtocol, gpEntry: gpEntry, authGroup: authGroup,
            username: username, endpoints: endpoints, serverPins: pins
        )
    }

    /// What a separate store reads from disk now.
    static func persisted(_ h: M8UIHarness) async throws -> [VPNProfile] {
        let store = ProfileStore(paths: h.rig.paths)
        try await store.load()
        return try await store.profiles()
    }

    static func created(_ answer: ControlAnswer) -> ControlProfileCreated? {
        guard case .profileCreated(let created)? = answer.frames.first, answer.frames.count == 1 else { return nil }
        return created
    }

    static func refusal(_ answer: ControlAnswer) -> ControlError? {
        guard case .error(let error)? = answer.frames.first, answer.frames.count == 1 else { return nil }
        return error
    }

    @Test("a valid spec creates the same profile the editor's Save creates, listed and Disconnected")
    func createsLikeSave() async throws {
        let h = try await M8UIHarness.make(profiles: [try UIFixtures.profile("Profile A")])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let created = try #require(Self.created(await h.model.controlCreateProfile(Self.spec())))
        #expect(created.name == "Profile C")
        #expect(!created.nameShared)
        let profile = try #require(h.model.profiles.first { $0.id.rawValue == created.id })
        #expect(profile.endpoints == [try VPNEndpoint(host: "192.0.2.1", port: 443)])
        let expected = try OpenConnectSettings(
            engineProtocol: .globalProtect, gpEntry: .gateway, authGroup: nil,
            username: VPNUsername(rawValue: "test"), serverPins: [try #require(ServerPin(rawValue: Self.pinA))],
            clientIdentityID: nil
        )
        #expect(profile.backendExtension == .openConnect(expected))
        #expect(try await Self.persisted(h).contains(profile))
        #expect(h.model.runtimeStates[profile.id]?.attemptID == nil)
    }

    @Test("a profile at every domain limit the editor accepts is created")
    func maximumValid() async throws {
        let h = try await M8UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let label = String(repeating: "a", count: 63)
        let hosts = (0..<16).map { index -> String in
            let last = String(UnicodeScalar(UInt8(ascii: "a") + UInt8(index))) + String(repeating: "d", count: 60)
            return [label, label, label, last].joined(separator: ".")
        }
        let spec = ControlProfileSpec(
            name: String(repeating: "\u{1F600}", count: 64), engineProtocol: "anyConnect",
            authGroup: String(repeating: "g", count: 64), username: String(repeating: "u", count: 128),
            endpoints: hosts.map { .init(host: $0, port: "65535") },
            serverPins: (1...4).map { "pin-sha256:" + Data(repeating: UInt8($0), count: 32).base64EncodedString() }
        )
        let created = try #require(Self.created(await h.model.controlCreateProfile(spec)))
        #expect(created.name.utf8.count == 256)
        let profile = try #require(h.model.profiles.first { $0.id.rawValue == created.id })
        #expect(profile.endpoints.count == 16)
    }

    @Test("names that are valid only after trimming and NFC are accepted and saved normalized")
    func normalizedName() async throws {
        let h = try await M8UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        // "Cafe\u{301}" is NFD; the editor stores NFC.
        let created = try #require(Self.created(await h.model.controlCreateProfile(Self.spec("  Cafe\u{301}  "))))
        #expect(created.name == "Caf\u{E9}")
    }

    @Test("each invalid value maps to its field in the editor's wording, nothing is written, and no value is echoed")
    func fieldErrors() async throws {
        let h = try await M8UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let truncated = "pin-sha256:AAAA"
        let cases: [(ControlProfileSpec, ControlFieldError)] = [
            (Self.spec(pins: [truncated]), ControlFieldError(field: "serverPin", index: 0, message: ProfileFieldError.invalidServerPin.text)),
            (Self.spec(pins: [Self.pinA, Self.pinA]), ControlFieldError(field: "serverPin", index: 1, message: ProfileFieldError.duplicateServerPin.text)),
            (Self.spec(engineProtocol: "anyConnect"), ControlFieldError(field: "gpEntry", message: ProfileFieldError.gpEntryNotAllowed.text)),
            (Self.spec(endpoints: [.init(host: "192.0.2.1", port: "70000")]), ControlFieldError(field: "port", index: 0, message: ProfileFieldError.invalidPort.text)),
            (Self.spec(endpoints: (0..<17).map { .init(host: "192.0.2.\($0 + 1)", port: "443") }),
             ControlFieldError(field: "endpoints", message: ProfileFieldError.invalidEndpointCount.text)),
            (Self.spec(engineProtocol: "openVPN"), ControlFieldError(field: "protocol", message: "Choose AnyConnect or GlobalProtect.")),
            (Self.spec(gpEntry: "lobby"), ControlFieldError(field: "gpEntry", message: "Choose a GlobalProtect portal or gateway.")),
            (Self.spec(""), ControlFieldError(field: "name", message: ProfileFieldError.invalidDisplayName.text)),
        ]
        for (spec, expected) in cases {
            let error = try #require(Self.refusal(await h.model.controlCreateProfile(spec)))
            #expect(error.code == .invalidProfile)
            #expect(error.fieldErrors?.contains(expected) == true, "missing \(expected) in \(String(describing: error.fieldErrors))")
            let encoded = String(decoding: try ControlCodec.encode(.error(error)), as: UTF8.self)
            #expect(!encoded.contains(truncated) && !encoded.contains("70000") && !encoded.contains("lobby"))
        }
        #expect(h.model.profiles.isEmpty)
        #expect(try await Self.persisted(h).isEmpty)
    }

    @Test("a name another profile uses is created and flagged as shared")
    func sharedName() async throws {
        let h = try await M8UIHarness.make(profiles: [try UIFixtures.profile("Profile C")])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let created = try #require(Self.created(await h.model.controlCreateProfile(Self.spec())))
        #expect(created.nameShared)
        #expect(h.model.profiles.filter { $0.displayName == "Profile C" }.count == 2)
    }

    @Test("while editing is blocked the create is refused with the app's reason and nothing is written")
    func editingBlocked() async throws {
        let h = try await M8UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        h.model.manifestInRecovery = true
        let error = try #require(Self.refusal(await h.model.controlCreateProfile(Self.spec())))
        #expect(error == ControlError(.profileCreationRefused, message: ProfileEditingBlock.cleanupRecordsNeedRecovery.text))
        #expect(try await Self.persisted(h).isEmpty)
    }

    @Test("at the profile limit the create is refused and nothing is written")
    func profileLimit() async throws {
        let full = try (0..<VPNProfileContract.maximumProfiles).map { try UIFixtures.profile("Profile \($0)") }
        let h = try await M8UIHarness.make(profiles: full)
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let error = try #require(Self.refusal(await h.model.controlCreateProfile(Self.spec())))
        #expect(error.code == .profileCreationRefused)
        #expect(try await Self.persisted(h).count == VPNProfileContract.maximumProfiles)
    }

    @Test("a store failure during the write is reported as a save that may or may not have happened")
    func saveFailure() async throws {
        // One saved profile, so the store directory exists to be locked.
        let h = try await M8UIHarness.make(profiles: [try UIFixtures.profile("Profile A")])
        let directory = h.rig.paths.storeDirectory
        defer {
            try? FileManager.default.setAttributes([.immutable: false], ofItemAtPath: directory.path)
            try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory)
        }
        // The store resets its directory to 0700 before writing, so a permission
        // lock would not hold; the immutable flag makes creating its temp file fail.
        try FileManager.default.setAttributes([.immutable: true], ofItemAtPath: directory.path)
        let error = try #require(Self.refusal(await h.model.controlCreateProfile(Self.spec())))
        #expect(error.code == .profileSaveFailed)
        #expect(error.message?.isEmpty == false)
    }

    @Test("a request the connection abandoned creates nothing")
    func abandoned() async throws {
        let h = try await M8UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let answer = await h.model.controlCreateProfile(Self.spec(), stillWanted: { false })
        #expect(Self.refusal(answer) == ControlError(.timedOut))
        #expect(h.model.profiles.isEmpty)
    }

    // MARK: Over the socket

    @Test("over the real socket and client: a create, a validation refusal and a blocked create")
    func overTheSocket() async throws {
        let h = try await M8UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        // The app's own handler and model behind a server with generous answer
        // limits: under TSan a parallel main-actor suite can hold the actor past
        // the standard 5 s (the quit test does on purpose), and a create needs it.
        var limits = ControlServer.Limits.standard
        limits.requestTimeoutSeconds = 60
        let server = ControlServer(
            listener: try ControlListener(location: location), handler: AppControlHandler(model: h.model), limits: limits
        )
        try server.start()
        defer { _ = server.stop(timeout: 1, waitingFor: .followers) }
        let client = ControlSocketClient(location: location, answerTimeoutSeconds: 60)

        let specC = Self.spec(), specD = Self.spec("Profile D", pins: [Self.pinA, Self.pinA]), specE = Self.spec("Profile E")
        let created = try await Task.detached { try client.createProfile(specC) }.value
        #expect(h.model.profiles.contains { $0.id.rawValue == created.id })

        let invalid = await Task.detached { () -> ControlClientError? in
            do throws(ControlClientError) { _ = try client.createProfile(specD); return nil } catch { return error }
        }.value
        guard case .refused(let refusal)? = invalid else { Issue.record("expected a refusal, got \(String(describing: invalid))"); return }
        #expect(refusal.code == .invalidProfile)
        #expect(refusal.fieldErrors == [ControlFieldError(field: "serverPin", index: 1, message: ProfileFieldError.duplicateServerPin.text)])

        h.model.manifestInRecovery = true
        let blocked = await Task.detached { () -> ControlClientError? in
            do throws(ControlClientError) { _ = try client.createProfile(specE); return nil } catch { return error }
        }.value
        guard case .refused(let refusal)? = blocked else { Issue.record("expected a refusal, got \(String(describing: blocked))"); return }
        #expect(refusal.code == .profileCreationRefused)
        #expect(h.model.profiles.count == 1)
    }
}
