import Foundation
@testable import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("OpenConnect editor", .timeLimit(.minutes(1)))
@MainActor
struct OpenConnectEditorTests {
    static let pin = "pin-sha256:" + String(repeating: "A", count: 43) + "="

    static func settings(identity: ClientIdentityID? = nil) throws -> OpenConnectSettings {
        try OpenConnectSettings(
            engineProtocol: .anyConnect, gpEntry: nil,
            authGroup: OpenConnectAuthGroup(rawValue: "Group A"),
            username: VPNUsername(rawValue: "user"),
            serverPins: [try #require(ServerPin(rawValue: pin))], clientIdentityID: identity
        )
    }

    @Test("renaming a configured profile keeps its extension and referenced identity through the orphan sweep")
    func editPreservesIdentity() async throws {
        let identity = ClientIdentityID()
        let profile = try VPNProfile(
            displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(Self.settings(identity: identity))
        )
        let harness = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: harness.base) }
        try FileManager.default.createDirectory(at: harness.paths.identitiesDirectory, withIntermediateDirectories: true)
        let file = harness.paths.identityFile(identity)
        // Sweep ownership depends on the reference, not PKCS#12 decoding.
        let encryptedCopy = Data([1, 2, 3])
        try encryptedCopy.write(to: file)
        let editor = ProfileEditor(model: harness.model, mode: .edit(profile.id))
        editor.draft.displayName = "Profile B"
        #expect(await editor.save())
        let stored = try #require(await harness.model.profileStore.profile(id: profile.id))
        #expect(stored.backendExtension == profile.backendExtension)
        if case .openConnect(let storedSettings)? = stored.backendExtension {
            #expect(storedSettings.clientIdentityID == identity)
        } else {
            Issue.record("the configured extension was lost")
        }
        #expect(try await harness.model.profileStore.removeUnreferencedClientIdentities().isEmpty)
        #expect(FileManager.default.fileExists(atPath: file.path))
        if FileManager.default.fileExists(atPath: file.path) {
            #expect(try Data(contentsOf: file) == encryptedCopy)
        }
    }

    @Test("raw settings validate through the core and preserve typed entries")
    func grammarParity() throws {
        let valid = OpenConnectDraft(try Self.settings())
        var fixtures = [valid]
        for value in ["pin-sha256:", "pin-sha256:AAAA", String(Self.pin.dropLast()), Self.pin + " "] {
            var draft = valid
            draft.serverPins = [value]
            fixtures.append(draft)
        }
        for values in [[], [Self.pin, Self.pin], Array(repeating: Self.pin, count: 5)] {
            var draft = valid
            draft.serverPins = values
            fixtures.append(draft)
        }
        for value in [" Group", "Group ", "Group:Name", "Group\"Name", "Group\\Name", String(repeating: "a", count: 65)] {
            var draft = valid
            draft.authGroup = value
            fixtures.append(draft)
        }
        for value in ["e\u{301}", "\u{202E}user", "user\n", String(repeating: "a", count: 129)] {
            var draft = valid
            draft.username = value
            fixtures.append(draft)
        }
        var gp = valid
        gp.engineProtocol = .globalProtect
        gp.authGroup = ""
        fixtures.append(gp)
        gp.gpEntry = .portal
        fixtures.append(gp)
        gp.authGroup = "Group"
        fixtures.append(gp)
        gp.authGroup = ""
        gp.clientIdentityID = ClientIdentityID()
        fixtures.append(gp)
        var ac = valid
        ac.gpEntry = .gateway
        fixtures.append(ac)

        for raw in fixtures {
            let before = raw
            let pins = raw.serverPins.compactMap(ServerPin.init(rawValue:))
            let group = raw.authGroup.isEmpty ? nil : OpenConnectAuthGroup(rawValue: raw.authGroup)
            let user = raw.username.isEmpty ? nil : VPNUsername(rawValue: raw.username)
            let scalarsValid = pins.count == raw.serverPins.count
                && (raw.authGroup.isEmpty || group != nil) && (raw.username.isEmpty || user != nil)
            let core = try? OpenConnectSettings(
                engineProtocol: raw.engineProtocol, gpEntry: raw.gpEntry, authGroup: group,
                username: user, serverPins: pins, clientIdentityID: raw.clientIdentityID
            )
            let result = raw.validate()
            #expect(result.errors.isEmpty == (scalarsValid && core != nil))
            #expect((result.settings != nil) == (scalarsValid && core != nil))
            if scalarsValid { #expect(result.settings == core) }
            #expect(raw == before)
        }
        #expect(fixtures.contains { $0.validate().settings != nil && $0.engineProtocol == .globalProtect })
        var truncated = valid
        truncated.serverPins = ["pin-sha256:AAAA"]
        #expect(truncated.validate().errors[.serverPin(0)] == .invalidServerPin)
        #expect(ProfileFieldError.invalidServerPin.text.contains("truncated pins are refused"))
    }

    @Test("save uses edited settings, keeps the backend and ignores an engine section for OpenVPN")
    func settingsSave() async throws {
        let original = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(Self.settings()))
        let harness = try await UIHarness.make(profiles: [original])
        defer { try? FileManager.default.removeItem(at: harness.base) }
        let editor = ProfileEditor(model: harness.model, mode: .edit(original.id))
        editor.draft.openConnect?.username = "e\u{301}"
        editor.draft.backend = .openVPN
        #expect(await editor.save())
        let saved = try #require(await harness.model.profileStore.profile(id: original.id))
        #expect(saved.backend == .openConnect)
        if case .openConnect(let settings)? = saved.backendExtension {
            #expect(settings.username?.rawValue == "é")
        } else { Issue.record("settings were dropped") }

        var draft = ProfileDraft(displayName: "Profile B", backend: .openVPN,
            endpoints: [.init(host: "vpn.example.com", port: "443")])
        draft.openConnect = OpenConnectDraft()
        #expect(ProfileDraftValidator.validate(draft).isValid)
        #expect(await harness.model.save(draft, mode: .create) != .invalid)
        let created = try #require(harness.model.profiles.first { $0.backend == .openVPN })
        #expect(created.backendExtension == nil)
    }

    @Test("an identity-in-use save explains the refusal and preserves both profiles and copies")
    func identityRefusal() async throws {
        let identities = [ClientIdentityID(), ClientIdentityID()]
        let profiles = try identities.enumerated().map { index, identity in
            try VPNProfile(displayName: "Profile \(index)", backend: .openConnect,
                endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
                backendExtension: .openConnect(Self.settings(identity: identity)))
        }
        let harness = try await UIHarness.make(profiles: profiles)
        defer { try? FileManager.default.removeItem(at: harness.base) }
        try FileManager.default.createDirectory(at: harness.paths.identitiesDirectory, withIntermediateDirectories: true)
        for identity in identities { try Data([1]).write(to: harness.paths.identityFile(identity)) }
        let editor = ProfileEditor(model: harness.model, mode: .edit(profiles[1].id))
        editor.draft.openConnect?.clientIdentityID = identities[0]
        #expect(await editor.save() == false)
        #expect(editor.formMessage == .clientIdentity(.identityInUse))
        #expect(try await harness.model.profileStore.profiles() == profiles)
        #expect(try await harness.model.profileStore.removeUnreferencedClientIdentities().isEmpty)
        for identity in identities { #expect(try Data(contentsOf: harness.paths.identityFile(identity)) == Data([1])) }
        #expect(UIText.clientIdentity(.notPKCS12).contains("export format may be unsupported"))
        #expect(!UIText.clientIdentity(.notPKCS12).contains("passphrase"))
        #expect(UIText.clientIdentity(.wrongPassphrase).contains("or the client certificate file is damaged"))
    }

    @Test("missing or failed readiness fails closed while active attempts retain Cancel and Disconnect")
    func readinessControls() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let harness = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: harness.base) }
        #expect(harness.model.connectControl(for: profile) == .connect)
        harness.model.profileReadiness[profile.id] = nil
        #expect(harness.model.connectControl(for: profile) == .unavailable(.checkingSettings))
        await harness.model.connect(profile.id)
        #expect(harness.model.profileMessages[profile.id] == .connectUnavailable(.checkingSettings))
        #expect(await harness.model.coordinator.state(of: profile.id).attemptID == nil)
        harness.model.profileReadiness[profile.id] = .unavailable
        #expect(harness.model.connectControl(for: profile) == .unavailable(.settingsUnavailable))
        harness.model.profileReadiness[profile.id] = .incomplete
        #expect(harness.model.connectControl(for: profile) == .unavailable(.profileIncomplete))
        harness.model.profileReadiness[profile.id] = .notInstalled(.openConnect)
        #expect(harness.model.connectControl(for: profile) == .notInstalled(.openConnect))
        let attempt = AttemptID()
        harness.model.runtimeStates[profile.id] = .connecting(attempt)
        #expect(harness.model.connectControl(for: profile) == .cancel)
        harness.model.runtimeStates[profile.id] = .connected(attempt)
        #expect(harness.model.connectControl(for: profile) == .disconnect)
        harness.model.runtimeStates[profile.id] = .disconnected
        await harness.model.reloadReadiness()
        #expect(harness.model.profileReadiness[profile.id] == .ready)
    }

    @Test("an untouched settings draft preserves the existing configured extension")
    func unchangedSettingsFallback() async throws {
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(Self.settings()))
        let harness = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: harness.base) }
        let generation = harness.model.readinessGeneration
        let draft = ProfileDraft(displayName: "Profile B", backend: .openVPN,
            endpoints: [.init(host: "vpn.example.com", port: "443")])
        #expect(await harness.model.save(draft, mode: .edit(profile.id)) == .saved(profile.id))
        let saved = try #require(await harness.model.profileStore.profile(id: profile.id))
        #expect(saved.backend == .openConnect)
        #expect(saved.backendExtension == profile.backendExtension)
        #expect(harness.model.readinessGeneration > generation)
        #expect(harness.model.profileReadiness[profile.id] == .ready)
    }

    @Test("an older readiness query cannot publish into a newer query's checking state", .offCooperativePool)
    func readinessQueryOrdering() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let harness = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: harness.base) }
        let adapter = ReadinessProbeAdapter()
        let dependencies = harness.model.dependencies
        let model = AppModel(dependencies: AppDependencies(
            profileStore: dependencies.profileStore, credentialStore: dependencies.credentialStore,
            helperLeaseService: dependencies.helperLeaseService, helperStatusSource: dependencies.helperStatusSource,
            adapters: EngineAdapterRegistry(adapters: [adapter]), clock: dependencies.clock,
            timeouts: dependencies.timeouts
        ))
        await model.start()
        adapter.arm()
        defer { adapter.releaseAll() }
        async let old: Void = model.reloadReadiness()
        #expect(await eventually { adapter.waiting >= 1 })
        let generation = model.readinessGeneration
        async let newer: Void = model.reloadReadiness()
        #expect(await eventually { model.readinessGeneration > generation })
        adapter.release(1)
        await old
        #expect(await eventually { adapter.waiting >= 2 })
        #expect(model.profileReadiness[profile.id] == nil)
        #expect(model.connectControl(for: profile) == .unavailable(.checkingSettings))
        await model.connect(profile.id)
        #expect(model.profileMessages[profile.id] == .connectUnavailable(.checkingSettings))
        adapter.release(2)
        await newer
        #expect(model.profileReadiness[profile.id] == .ready)
        #expect(model.profileMessages[profile.id] == nil)
        #expect(await model.coordinator.state(of: profile.id).attemptID == nil)
        model.profileMessages[profile.id] = .runtime(.stalePrompt)
        adapter.release(3)
        await model.reloadReadiness()
        #expect(model.profileMessages[profile.id] == .runtime(.stalePrompt))
    }

    @Test("Save and connect never connects a version that another save wrote before its own finished", .offCooperativePool)
    func saveAndConnectReplacedMeanwhile() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let harness = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: harness.base) }
        let adapter = ReadinessProbeAdapter()
        let model = Self.probedModel(harness, adapter)
        await model.start()
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        editor.typedName = "Profile B"
        adapter.arm()
        async let saving = editor.saveAndConnect()
        // After the child task, so that a test that throws lets it go first.
        defer { adapter.releaseAll() }
        #expect(await eventually { adapter.waiting >= 1 })
        // Another server: a new name alone would not stop it.
        let replacement = try VPNProfile(id: profile.id, displayName: "Profile C", backend: profile.backend,
                                         endpoints: [VPNEndpoint(host: "other.example.com", port: 443)])
        try await model.profileStore.upsert(replacement)
        async let reload: Void = model.reloadLists()
        #expect(await eventually { model.profiles == [replacement] })
        adapter.releaseAll()
        let connection = await saving
        let saved = try #require(connection)
        #expect(await saved.start.value == nil)
        await reload
        #expect(model.connectControl(for: replacement) == .connect)
        #expect(await model.coordinator.state(of: profile.id).attemptID == nil)
    }

    private static func probedModel(_ harness: UIHarness, _ adapter: ReadinessProbeAdapter) -> AppModel {
        let dependencies = harness.model.dependencies
        return AppModel(dependencies: AppDependencies(
            profileStore: dependencies.profileStore, credentialStore: dependencies.credentialStore,
            helperLeaseService: dependencies.helperLeaseService, helperStatusSource: dependencies.helperStatusSource,
            adapters: EngineAdapterRegistry(adapters: [adapter]), clock: dependencies.clock,
            timeouts: dependencies.timeouts
        )).ignoringUnresponsiveHelper()
    }

    @Test("Save and connect waits for the newer settings check when its own was superseded, then connects once", .offCooperativePool)
    func saveAndConnectSupersededCheck() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let harness = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: harness.base) }
        let adapter = ReadinessProbeAdapter()
        let model = Self.probedModel(harness, adapter)
        await model.start()
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        editor.typedName = "Profile B"
        adapter.arm()
        async let saving = editor.saveAndConnect()
        #expect(await eventually { adapter.waiting >= 1 })
        let generation = model.readinessGeneration
        async let newer: Void = model.reloadReadiness()
        // After the child task, so that a test that throws lets it go first.
        defer { adapter.releaseAll() }
        #expect(await eventually { model.readinessGeneration > generation })
        adapter.release(1)
        let connection = await saving
        let saved = try #require(connection)
        #expect(saved.profileID == profile.id)
        #expect(await eventually { !model.readinessWaiters.isEmpty })
        #expect(model.profileReadiness[profile.id] == nil)
        #expect(model.runtimeStates[profile.id]?.attemptID == nil)
        adapter.releaseAll()
        await newer
        guard case .started(let attempt)? = await saved.start.value else {
            Issue.record("no attempt was started")
            return
        }
        #expect(await model.coordinator.state(of: profile.id).attemptID == attempt)
        await model.disconnect(profile.id)
    }
}

/// Only the synchronous adapter query is blocked, never the test's main actor.
private final class ReadinessProbeAdapter: EngineAdapter, @unchecked Sendable {
    let backend = VPNBackend.openConnect
    private let condition = NSCondition()
    private var armed = false
    private var arrived = 0
    private var released = 0
    private let engine = FakeEngineAdapter()

    var waiting: Int {
        condition.lock()
        defer { condition.unlock() }
        return arrived
    }

    func arm() {
        condition.lock()
        armed = true
        condition.unlock()
    }

    func release(_ ticket: Int) {
        condition.lock()
        released = max(released, ticket)
        condition.broadcast()
        condition.unlock()
    }

    func releaseAll() { release(Int.max) }

    func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
        condition.lock()
        defer { condition.unlock() }
        guard armed else { return .ready }
        arrived += 1
        let ticket = arrived
        // A test's time limit cannot end a blocked thread, so this ends itself.
        let limit = Date(timeIntervalSinceNow: 30)
        while released < ticket {
            guard condition.wait(until: limit) else {
                Issue.record("the settings check was never released")
                break
            }
        }
        return ticket == 1 ? .incomplete : .ready
    }

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { [] }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        engine.makeSession(profile: profile, attemptID: attemptID, lease: lease)
    }
}
