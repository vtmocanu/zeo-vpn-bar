import CredentialStore
import CredentialStoreTestSupport
import Foundation
import OpenConnectEngine
@testable import ProfileStore
import os
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("Client identity UI", .timeLimit(.minutes(1)))
@MainActor
struct ClientIdentityUITests {
    static func importFixture(_ editor: ProfileEditor, base: URL) async throws -> ClientIdentityID {
        let source = base.appendingPathComponent("source.p12")
        try M8IdentityFixture.data.write(to: source)
        var entry = M8IdentityFixture.passphrase
        guard let passphrase = SecretEntry.take(&entry, maximumBytes: ClientIdentityContract.maximumPassphraseBytes) else {
            throw ProbeFailure.missingSecret
        }
        #expect(entry.isEmpty)
        let submitted = editor.importClientIdentity(from: source, passphrase: passphrase)
        let task = try #require(submitted)
        await task.value
        #expect(editor.formMessage == nil)
        return try #require(editor.draft.openConnect?.clientIdentityID)
    }

    enum ProbeFailure: Error { case missingSecret }

    static func observedModel(paths: ProfileStorePaths, store: ProfileStore,
                              adapter: any EngineAdapter = M8EngineAdapter(),
                              notifications: FakeDelivery? = nil,
                              helper: (any HelperLeaseService)? = nil,
                              server: ServerKeyReport? = nil) -> (AccRig, AppModel) {
        let rig = AccRig.make(paths: paths)
        let dependencies = rig.dependencies
        var observed = AppDependencies(profileStore: store,
            credentialStore: dependencies.credentialStore, helperLeaseService: helper ?? dependencies.helperLeaseService,
            helperStatusSource: dependencies.helperStatusSource, adapters: EngineAdapterRegistry(adapters: [adapter]),
            clock: dependencies.clock, timeouts: dependencies.timeouts)
        if let notifications { observed.notifications = { notifications } }
        if let server { observed.lookAtServerKey = { _ in .success(server) } }
        let model = AppModel(dependencies: observed)
        if let notifications {
            // As the app does at launch.
            model.notificationSettle = {}
            model.notificationUntilShown = {
                while notifications.isLate, (try? await Task.sleep(for: .milliseconds(5))) != nil {}
            }
            model.notifications.activate { [weak model] in model?.openFromNotification($0) }
        }
        return (rig, model)
    }

    @Test("a real legacy RSA PKCS#12 import stays pinned until save or explicit editor discard")
    func importSaveAndCancel() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Profile A", endpoints: [.init(host: "vpn.example.com", port: "443")])
        editor.draft.openConnect = OpenConnectDraft(try OpenConnectEditorTests.settings())
        let identity = try await Self.importFixture(editor, base: h.base)
        #expect(editor.importedIdentities == [identity])
        #expect(try await h.model.profileStore.removeUnreferencedClientIdentities().isEmpty)
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(identity).path))
        #expect(await editor.save())
        #expect(editor.importedIdentities.isEmpty)
        await editor.discard()
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(identity).path))
        let persisted = try #require(h.model.profiles.first)
        let expected = try OpenConnectSettings(
            engineProtocol: .anyConnect, gpEntry: nil, authGroup: OpenConnectAuthGroup(rawValue: "Group A"),
            username: VPNUsername(rawValue: "user"), serverPins: [ServerPin(rawValue: OpenConnectEditorTests.pin)!],
            clientIdentityID: identity)
        #expect(persisted.backendExtension == .openConnect(expected))

        let cancelled = ProfileEditor(model: h.model, mode: .create)
        cancelled.draft.openConnect = OpenConnectDraft(try OpenConnectEditorTests.settings())
        let unsaved = try await Self.importFixture(cancelled, base: h.base)
        #expect(try await h.model.profileStore.removeUnreferencedClientIdentities().isEmpty)
        await cancelled.discard()
        #expect(!FileManager.default.fileExists(atPath: h.paths.identityFile(unsaved).path))
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(identity).path))
        #expect(h.model.identityCleanupFailures.isEmpty)
    }

    @Test("a new unsaved import replaces and removes only the editor's own temporary copy")
    func temporaryReplacement() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft.openConnect = OpenConnectDraft(try OpenConnectEditorTests.settings())
        let first = try await Self.importFixture(editor, base: h.base)
        let second = try await Self.importFixture(editor, base: h.base)
        #expect(first != second)
        #expect(!FileManager.default.fileExists(atPath: h.paths.identityFile(first).path))
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(second).path))
        #expect(editor.importedIdentities == [second])
        await editor.removeDraftIdentity()
        #expect(editor.draft.openConnect?.clientIdentityID == nil)
        #expect(editor.importedIdentities.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: h.paths.identityFile(second).path))
    }

    @Test("an idle saved profile replaces then removes its identity and old copies")
    func idleReplacementAndRemoval() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let create = ProfileEditor(model: h.model, mode: .create)
        create.draft = ProfileDraft(displayName: "Profile A", endpoints: [.init(host: "vpn.example.com", port: "443")])
        create.draft.openConnect = OpenConnectDraft(try OpenConnectEditorTests.settings())
        let old = try await Self.importFixture(create, base: h.base)
        #expect(await create.save())
        let profile = try #require(h.model.profiles.first)
        let edit = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let replacement = try await Self.importFixture(edit, base: h.base)
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(old).path))
        #expect(await edit.save())
        #expect(!FileManager.default.fileExists(atPath: h.paths.identityFile(old).path))
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(replacement).path))
        let remove = ProfileEditor(model: h.model, mode: .edit(profile.id))
        await remove.removeDraftIdentity()
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(replacement).path))
        #expect(await remove.save())
        #expect(!FileManager.default.fileExists(atPath: h.paths.identityFile(replacement).path))
        #expect(h.model.identitySaves.isEmpty)
    }

    @Test("macOS-14 store refusal happens before reading a missing source; format and passphrase errors keep distinct text")
    func availabilityAndErrors() async throws {
        let base = UIFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: base), migrators: [],
                                 writer: AtomicFileWriter(), identityValidator: UnavailableIdentityValidator())
        let rig = AccRig.make(paths: ProfileStorePaths(baseDirectory: base))
        let dependencies = rig.dependencies
        let model = AppModel(dependencies: AppDependencies(profileStore: store,
            credentialStore: dependencies.credentialStore, helperLeaseService: dependencies.helperLeaseService,
            helperStatusSource: dependencies.helperStatusSource, adapters: dependencies.adapters,
            clock: dependencies.clock, timeouts: dependencies.timeouts))
        await model.start()
        let editor = ProfileEditor(model: model, mode: .create)
        editor.configureOpenConnect()
        var entry = "fixture-passphrase"
        guard let secret = SecretEntry.take(&entry, maximumBytes: 1_024) else { throw ProbeFailure.missingSecret }
        let imported = editor.importClientIdentity(from: base.appendingPathComponent("missing.p12"), passphrase: secret)
        let task = try #require(imported)
        await task.value
        #expect(editor.formMessage == .clientIdentity(.importRequiresMacOS15))
        #expect(editor.draft.openConnect?.clientIdentityID == nil)
        #expect(!FileManager.default.fileExists(atPath: base.appendingPathComponent("missing.p12").path))
        #expect(UIText.clientIdentity(.notPKCS12) != UIText.clientIdentity(.wrongPassphrase))
    }

    @Test("failed copy removal keeps a visible retry obligation and releases it after the directory is repaired")
    func cleanupRetry() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.configureOpenConnect()
        let identity = try await Self.importFixture(editor, base: h.base)
        let directory = h.paths.identitiesDirectory
        let parked = h.base.appendingPathComponent("parked-identities")
        try FileManager.default.moveItem(at: directory, to: parked)
        try FileManager.default.createSymbolicLink(at: directory, withDestinationURL: parked)
        await editor.discard()
        #expect(h.model.identityCleanupFailures[identity] != nil)
        #expect(FileManager.default.fileExists(atPath: parked.appendingPathComponent(identity.rawValue).path))
        try FileManager.default.removeItem(at: directory)
        try FileManager.default.moveItem(at: parked, to: directory)
        await h.model.discardClientIdentity(identity)
        #expect(h.model.identityCleanupFailures.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: h.paths.identityFile(identity).path))
    }

    @Test("cancelling while validation is off-actor leaves no copy", .offCooperativePool)
    func cancellationDuringImport() async throws {
        let base = UIFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let paths = ProfileStorePaths(baseDirectory: base)
        let gate = M8IdentityGate()
        defer { gate.open() }
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(),
                                 identityValidator: GatedIdentityValidator(gate: gate))
        let (_, model) = Self.observedModel(paths: paths, store: store)
        await model.start()
        let editor = ProfileEditor(model: model, mode: .create)
        editor.configureOpenConnect()
        let source = base.appendingPathComponent("source.p12")
        try M8IdentityFixture.data.write(to: source)
        var entry = M8IdentityFixture.passphrase
        guard let secret = SecretEntry.take(&entry, maximumBytes: 1_024) else { throw ProbeFailure.missingSecret }
        let started = editor.importClientIdentity(from: source, passphrase: secret)
        let task = try #require(started)
        #expect(await eventually { gate.arrived })
        await editor.discard()
        gate.open()
        await task.value
        #expect(editor.draft.openConnect?.clientIdentityID == nil)
        #expect(editor.importedIdentities.isEmpty)
        #expect(editor.importing == false)
        #expect(model.identityCleanupFailures.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: paths.identitiesDirectory.path), "nothing was written")
    }

    @Test("cancelling the returned import task ends the check and writes nothing", .offCooperativePool)
    func cancellingTheTaskEndsTheCheck() async throws {
        let base = UIFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let paths = ProfileStorePaths(baseDirectory: base)
        let validator = CancellableIdentityValidator()
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(), identityValidator: validator)
        let (_, model) = Self.observedModel(paths: paths, store: store)
        await model.start()
        let editor = ProfileEditor(model: model, mode: .create)
        editor.configureOpenConnect()
        let source = base.appendingPathComponent("source.p12")
        try M8IdentityFixture.data.write(to: source)
        let started = editor.importClientIdentity(from: source, passphrase: SecretBytes(copying: [1]))
        let task = try #require(started)
        #expect(await eventually { validator.entered })
        task.cancel()
        await task.value
        #expect(validator.sawCancel)
        #expect(!editor.importing && editor.formMessage == nil && editor.importedIdentities.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: paths.identitiesDirectory.path))
    }

    /// Without the cancel this would wait for the check's own limit.
    @Test("Cancel ends a running certificate check, also one that a save started", .offCooperativePool, arguments: [false, true])
    func cancelEndsTheCheck(saves: Bool) async throws {
        let base = UIFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let paths = ProfileStorePaths(baseDirectory: base)
        let validator = CancellableIdentityValidator()
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(), identityValidator: validator)
        let (_, model) = Self.observedModel(paths: paths, store: store)
        await model.start()
        let editor = ProfileEditor(model: model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Profile A", endpoints: [.init(host: "vpn.example.com", port: "443")])
        editor.draft.openConnect = OpenConnectDraft(try OpenConnectEditorTests.settings())
        let source = base.appendingPathComponent("source.p12")
        try M8IdentityFixture.data.write(to: source)
        editor.chooseCertificateFile(source)
        let passphrase = { @MainActor in Optional(SecretBytes(copying: [1])) }
        let running = Task {
            if saves { return await editor.save(passphrase: passphrase) }
            return await editor.importPendingCertificate(passphrase: passphrase)?.value ?? true
        }
        #expect(await eventually { validator.entered })
        await editor.discard()
        #expect(await running.value == false)
        #expect(validator.sawCancel)
        #expect(!editor.importing && !editor.saving && editor.formMessage == nil)
        #expect(model.profiles.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: paths.identitiesDirectory.path))
    }

    @Test("identity edits are refused during credentials, gateway auth and connected phases; rename remains allowed",
          arguments: ["credentials", "auth", "connected"])
    func activeIdentityRefusal(stage: String) async throws {
        let old = ClientIdentityID()
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings(identity: old)))
        let slot = try CredentialSlotDescriptor(id: CredentialSlotID(rawValue: "certificate-passphrase")!,
            kind: .passphrase, persistencePolicy: .allowed, label: "Certificate passphrase")
        let h = try await M8UIHarness.make(profiles: [profile], slots: stage == "credentials" ? [slot] : [])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        try FileManager.default.createDirectory(at: h.rig.paths.identitiesDirectory, withIntermediateDirectories: true)
        try M8IdentityFixture.data.write(to: h.rig.paths.identityFile(old))
        await h.model.connect(profile.id)
        let attempt = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        if stage == "credentials" {
            #expect(await eventually { h.model.promptedSlots(profile.id).map(\.id) == [slot.id] })
        } else {
            #expect(await eventually { h.engine.session(attempt) != nil })
            let session = try #require(h.engine.session(attempt))
            if stage == "auth" {
                let form = try GatewayChallengeUITests.form()
                session.emit(.authenticationChallenge(form))
                #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(form))))
            } else {
                session.emit(.authenticated)
                session.emit(.connected)
                #expect(await h.wait(profile.id, for: .connected(attempt)))
            }
        }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let replacement = try await Self.importFixture(editor, base: h.rig.paths.baseDirectory)
        #expect(await editor.save() == false)
        #expect(editor.formMessage == .certificateNeedsIdle)
        #expect(editor.importedIdentities == [replacement])
        #expect(editor.draft.openConnect?.clientIdentityID == replacement)
        #expect(FileManager.default.fileExists(atPath: h.rig.paths.identityFile(old).path))
        #expect(FileManager.default.fileExists(atPath: h.rig.paths.identityFile(replacement).path))
        #expect(try await h.model.profileStore.profile(id: profile.id)?.backendExtension == profile.backendExtension)
        let rename = ProfileEditor(model: h.model, mode: .edit(profile.id))
        rename.draft.displayName = "Profile B"
        #expect(await rename.save())
        #expect(await h.model.coordinator.state(of: profile.id).attemptID == attempt)
        await h.model.disconnect(profile.id)
        let ended: ProfileRuntimeState = stage == "connected" ? .disconnected : .failed(.userCancelled)
        #expect(await h.wait(profile.id, for: ended))
        #expect(await editor.save())
        #expect(!FileManager.default.fileExists(atPath: h.rig.paths.identityFile(old).path))
        #expect(FileManager.default.fileExists(atPath: h.rig.paths.identityFile(replacement).path))
    }

    @Test("a connect suspended before its runtime state exists still prevents releasing its certificate", .offCooperativePool)
    func startInFlightRefusal() async throws {
        let identity = ClientIdentityID()
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings(identity: identity)))
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [profile])
        let store = ProfileStore(paths: paths)
        let adapter = GatedReadinessAdapter()
        let (_, model) = Self.observedModel(paths: paths, store: store, adapter: adapter)
        await model.start()
        try FileManager.default.createDirectory(at: paths.identitiesDirectory, withIntermediateDirectories: true)
        try M8IdentityFixture.data.write(to: paths.identityFile(identity))
        adapter.arm()
        defer { adapter.gate.open() }
        async let starting = model.connect(profile.id)
        #expect(await eventually { adapter.gate.arrived })
        #expect(model.connectionStarts[profile.id] == 1)
        #expect(model.runtimeStates[profile.id]?.attemptID == nil)
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        await editor.removeDraftIdentity()
        #expect(await editor.save() == false)
        #expect(editor.formMessage == .certificateNeedsIdle)
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(identity).path))
        adapter.gate.open()
        _ = await starting
        #expect(await model.coordinator.state(of: profile.id).attemptID != nil)
        await model.disconnect(profile.id)
    }

    @Test("an identity save marker survives a late ready mirror and dismissal cannot discard the copy being persisted", .offCooperativePool)
    func saveMarkerAndDismissal() async throws {
        let identity = ClientIdentityID()
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings(identity: identity)))
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [profile])
        let gate = M8IdentityGate()
        defer { gate.open() }
        let writer = AtomicFileWriter(failureHook: { phase in if phase == .beforeRename { gate.wait() } })
        let store = ProfileStore(paths: paths, migrators: [], writer: writer)
        let (_, model) = Self.observedModel(paths: paths, store: store)
        await model.start()
        try FileManager.default.createDirectory(at: paths.identitiesDirectory, withIntermediateDirectories: true)
        try M8IdentityFixture.data.write(to: paths.identityFile(identity))
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        let replacement = try await Self.importFixture(editor, base: paths.baseDirectory)
        async let saving = editor.save()
        #expect(await eventually { gate.arrived })
        #expect(model.identitySaves.contains(profile.id))
        // Simulate a readiness query that was already completing.
        model.profileReadiness[profile.id] = .ready
        #expect(model.connectControl(for: profile) == .unavailable(.profileSaveBusy))
        await model.connect(profile.id)
        #expect(await model.coordinator.state(of: profile.id).attemptID == nil)
        await editor.discard()
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(replacement).path))
        gate.open()
        let saved = await saving
        #expect(saved)
        #expect(model.identitySaves.isEmpty)
        #expect(editor.importedIdentities.isEmpty)
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(replacement).path))
        #expect(!FileManager.default.fileExists(atPath: paths.identityFile(identity).path))
        #expect(try await model.profileStore.profile(id: profile.id)?.clientIdentityID == replacement)
    }

    @Test("failed old-passphrase Forget remains replaceable after rejection, without a Connect gate")
    func failedForgetRecovery() async throws {
        let old = ClientIdentityID()
        let new = ClientIdentityID()
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings(identity: old)))
        let slot = try CredentialSlotDescriptor(id: CredentialSlotID(rawValue: "certificate-passphrase")!,
            kind: .passphrase, persistencePolicy: .allowed, label: "Certificate passphrase")
        let oldPassphrase = "sentinel-old-certificate-2a9c"
        let newPassphrase = "sentinel-new-certificate-0b71"
        let h = try await M8UIHarness.make(profiles: [profile], slots: [slot],
                                          expectedCredentials: [slot.id: Array(oldPassphrase.utf8)])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        try FileManager.default.createDirectory(at: h.rig.paths.identitiesDirectory, withIntermediateDirectories: true)
        for identity in [old, new] { try M8IdentityFixture.data.write(to: h.rig.paths.identityFile(identity)) }
        try await h.model.credentialStore.save(profileID: profile.id, descriptor: slot,
                                                    binding: CredentialBinding(profile: profile), secret: accSecret(oldPassphrase))
        h.rig.backend.setDeleteFailure(-25_293)
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.draft.openConnect?.clientIdentityID = new
        #expect(await editor.save())
        let saved = try #require(h.model.profiles.first)
        let key = CredentialKey(profileID: profile.id, slotID: slot.id)
        #expect(h.model.credentialStates[key] == .deletionPending)
        #expect(h.model.forgetFailures[key] == -25_293)
        #expect(h.model.connectControl(for: saved) == .connect)
        #expect(h.model.replaceableSlots(profile.id).isEmpty)
        await h.model.connect(profile.id)
        let first = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(first)?.startedCredentialMatches == [slot.id: true] })
        let rejected = try #require(h.engine.session(first))
        rejected.emit(.authenticationRejected)
        #expect(await h.wait(profile.id, for: .failed(.authenticationRejected)))
        #expect(await eventually { h.model.replaceableSlots(profile.id) == [slot.id] })
        #expect(h.model.offersReplacement(profile.id))
        h.engine.expectCredential(newPassphrase, for: slot.id)
        await h.model.replaceSavedCredential(profile.id)
        #expect(await eventually { h.model.promptedSlots(profile.id).map(\.id) == [slot.id] })
        let second = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        await h.model.answer(profile.id, slot: slot.id, secret: accSecret(newPassphrase), remember: false)
        #expect(await eventually { h.engine.session(second)?.startedCredentialMatches == [slot.id: true] })
        let accepted = try #require(h.engine.session(second))
        accepted.emit(.authenticated)
        accepted.emit(.connected)
        #expect(await h.wait(profile.id, for: .connected(second)))
        #expect(h.model.memoryOnly.contains(MemoryOnlyCredential(profileID: profile.id, attemptID: second, slotID: slot.id)))
        let stored = try await h.model.credentialStore.loadSecret(
            profileID: profile.id, slotID: slot.id, binding: CredentialBinding(profile: profile))
        switch consume stored {
        case .found(let secret): #expect(secret.withUnsafeBytes { $0.elementsEqual(oldPassphrase.utf8) })
        case .absent: Issue.record("failed Forget unexpectedly removed the saved value")
        case .savedForOtherServer:
            Issue.record("the servers did not change")
        case .savedWithoutServer:
            Issue.record("the servers did not change")
        case .waitingForCredentialAccess: Issue.record("the fake credential store unexpectedly locked")
        }
        await h.model.disconnect(profile.id)
        h.rig.backend.setDeleteFailure(nil)
        await h.model.forget(profile.id, slot.id)
        #expect(h.model.forgetFailures[key] == nil)
    }

    @Test("failed profile persistence retains the old identity and the editor's imported copy for retry")
    func failedSaveRetainsCopies() async throws {
        let old = ClientIdentityID()
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings(identity: old)))
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [profile])
        let failure = M8WriteFailure()
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            if phase == .beforeRename, failure.armed { throw ProfileStoreError.ioFailure(code: 5) }
        }))
        let (_, model) = Self.observedModel(paths: paths, store: store)
        await model.start()
        try FileManager.default.createDirectory(at: paths.identitiesDirectory, withIntermediateDirectories: true)
        try M8IdentityFixture.data.write(to: paths.identityFile(old))
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        let new = try await Self.importFixture(editor, base: paths.baseDirectory)
        failure.arm()
        #expect(await editor.save() == false)
        #expect(editor.formMessage == .profileStore(.ioFailure(code: 5)))
        #expect(editor.importedIdentities == [new])
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(old).path))
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(new).path))
        #expect(try await model.profileStore.profile(id: profile.id) == profile)
        #expect(model.identitySaves.isEmpty)
        await editor.discard()
        // The UI cannot tell a before-rename failure from an installed write.
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(new).path))
        #expect(try await model.profileStore.removeUnreferencedClientIdentities().isEmpty)
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(old).path))
    }

    @Test("dismissal during a save that is in place but not confirmed keeps both copies until the startup catalog decides", .offCooperativePool)
    func indeterminateSaveDismissal() async throws {
        let old = ClientIdentityID()
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings(identity: old)))
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [profile])
        let gate = M8IdentityGate()
        defer { gate.open() }
        // The app's start confirms the file as well; only the save is held here.
        let isSaving = OSAllocatedUnfairLock(initialState: false)
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            if phase == .directorySync, isSaving.withLock({ $0 }) { gate.wait(); throw ProfileStoreError.ioFailure(code: 5) }
        }))
        let (_, model) = Self.observedModel(paths: paths, store: store)
        await model.start()
        let slot = try CredentialSlotDescriptor(id: CredentialSlotID(rawValue: "certificate-passphrase")!,
            kind: .passphrase, persistencePolicy: .allowed, label: "Certificate passphrase")
        try await model.credentialStore.save(profileID: profile.id, descriptor: slot,
                                             binding: CredentialBinding(profile: profile), secret: accSecret("old-passphrase"))
        try FileManager.default.createDirectory(at: paths.identitiesDirectory, withIntermediateDirectories: true)
        try M8IdentityFixture.data.write(to: paths.identityFile(old))
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        let new = try await Self.importFixture(editor, base: paths.baseDirectory)
        isSaving.withLock { $0 = true }
        async let saving = editor.save()
        #expect(await eventually { gate.arrived })
        await editor.discard()
        gate.open()
        let saved = await saving
        #expect(!saved)
        #expect(editor.formMessage == .profileStore(.savedNotSynced))
        // The certificate in use now never gets the passphrase of the old one.
        let kept = try await model.credentialStore.loadSecret(profileID: profile.id, slotID: slot.id, binding: CredentialBinding(profile: profile))
        switch consume kept {
        case .absent: break
        default: Issue.record("the old certificate's passphrase is still saved")
        }
        #expect(model.identityCleanupFailures.isEmpty)
        #expect(try await store.profile(id: profile.id)?.clientIdentityID == new)
        await #expect(throws: ProfileStoreError.savedNotSynced) { try await store.removeUnreferencedClientIdentities() }
        for identity in [old, new] { #expect(FileManager.default.fileExists(atPath: paths.identityFile(identity).path)) }
        let restarted = ProfileStore(paths: paths)
        try await restarted.load()
        #expect(try await restarted.profile(id: profile.id)?.clientIdentityID == new)
        #expect(try await restarted.removeUnreferencedClientIdentities() == [old])
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(new).path))
    }

    @Test("dismissal during a pre-write busy, idle or validation refusal discards unused imports", .offCooperativePool, arguments: ["busy", "idle", "invalid"])
    func refusedSaveDismissal(_ refusal: String) async throws {
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings()))
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [profile])
        let gate = M8IdentityGate()
        defer { gate.open() }
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            if phase == .beforeRename { gate.wait() }
        }))
        let (_, model) = Self.observedModel(paths: paths, store: store)
        await model.start()
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        let new = try await Self.importFixture(editor, base: paths.baseDirectory)
        if refusal == "busy" { model.identitySaves.insert(profile.id) }
        if refusal == "idle" { model.connectionStarts[profile.id] = 1 }
        if refusal == "invalid" {
            editor.draft.backend = .openVPN
            editor.draft.openConnect?.serverPins = ["pin-sha256:AAAA"]
        }
        async let blocking: Void = store.upsert(profile)
        #expect(await eventually { gate.arrived })
        async let saving = editor.save()
        #expect(await eventually { editor.saving })
        await editor.discard()
        gate.open()
        try await blocking
        let saved = await saving
        #expect(!saved)
        if refusal == "busy" { #expect(editor.formMessage == .profileSaveBusy) }
        if refusal == "idle" { #expect(editor.formMessage == .certificateNeedsIdle) }
        // This programmatic backend mismatch reaches the second validation
        // in save; the visible draft still validates as OpenVPN.
        if refusal == "invalid" { #expect(editor.formMessage == nil) }
        #expect(editor.importedIdentities.isEmpty)
        #expect(model.identityCleanupFailures.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: paths.identityFile(new).path))
        #expect(try await store.profile(id: profile.id) == profile)
    }

    @Test("certificate entry limits use UTF-8 bytes, and every identity error has accurate bounded user text")
    func limitsAndErrorText() throws {
        let certificate = try CredentialSlotDescriptor(id: CredentialSlotID(rawValue: "certificate-passphrase")!,
            kind: .passphrase, persistencePolicy: .allowed, label: "Certificate passphrase")
        let login = try CredentialSlotDescriptor(id: CredentialSlotID(rawValue: "login-password")!,
            kind: .password, persistencePolicy: .allowed, label: "Login password")
        #expect(SecretEntry.maximumBytes(for: certificate) == 1_024)
        #expect(SecretEntry.maximumBytes(for: login) == 4_096)
        var accepted = String(repeating: "é", count: 512)
        let secret = SecretEntry.take(&accepted, maximumBytes: SecretEntry.maximumBytes(for: certificate))
        #expect(secret?.count == 1_024)
        #expect(accepted.isEmpty)
        var refused = String(repeating: "é", count: 513)
        let before = refused
        let rejected = SecretEntry.take(&refused, maximumBytes: SecretEntry.maximumBytes(for: certificate))
        switch consume rejected {
        case .some: Issue.record("oversized certificate entry was accepted")
        case .none: break
        }
        #expect(refused == before)
        SecretEntry.clear(&refused)
        let errors: [ClientIdentityError] = [.identityInUse, .importRequiresMacOS15, .fileNotFound, .notRegularFile,
            .fileTooLarge, .fileEmpty, .readFailed(code: 5), .passphraseTooLong, .passphraseNotUTF8, .wrongPassphrase,
            .notPKCS12, .noIdentity, .iterationCountTooHigh, .unsupportedProtection, .validationFailed(status: -1)]
        #expect(Set(errors.map(UIText.clientIdentity)).count == errors.count)
        #expect(errors.allSatisfy { !UIText.clientIdentity($0).isEmpty && UIText.clientIdentity($0).count < 256 })
        #expect(UIText.clientIdentity(.notPKCS12).contains("export format may be unsupported"))
        #expect(UIText.clientIdentity(.wrongPassphrase).contains("or the client certificate file is damaged"))
    }
}

private struct UnavailableIdentityValidator: ClientIdentityValidating {
    let isAvailable = false
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        throw ClientIdentityError.validationFailed(status: -1)
    }
}

final class M8IdentityGate: @unchecked Sendable {
    private let condition = NSCondition()
    private var reached = false
    private var released = false
    var arrived: Bool {
        condition.lock()
        defer { condition.unlock() }
        return reached
    }
    func wait() {
        condition.lock()
        defer { condition.unlock() }
        reached = true
        // A test's time limit cannot end a blocked thread, so this ends itself.
        let limit = Date(timeIntervalSinceNow: 30)
        while !released {
            guard condition.wait(until: limit) else { Issue.record("the gate was never opened"); return }
        }
    }
    func open() {
        condition.lock()
        released = true
        condition.broadcast()
        condition.unlock()
    }
}

/// Runs until its task is cancelled, like a check process that hangs.
final class CancellableIdentityValidator: ClientIdentityValidating, @unchecked Sendable {
    private let lock = NSLock()
    private var hasEntered = false
    private var wasCancelled = false
    let isAvailable = true

    var entered: Bool { lock.withLock { hasEntered } }
    var sawCancel: Bool { lock.withLock { wasCancelled } }

    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        lock.withLock { hasEntered = true }
        let deadline = ContinuousClock.now.advanced(by: .seconds(30))
        while !Task.isCancelled, ContinuousClock.now < deadline { usleep(5_000) }
        lock.withLock { wasCancelled = Task.isCancelled }
        try Task.checkCancellation()
        return nil
    }
}

struct GatedIdentityValidator: ClientIdentityValidating {
    let isAvailable = true
    let gate: M8IdentityGate
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        gate.wait()
        return nil
    }
}

private final class GatedReadinessAdapter: EngineAdapter, @unchecked Sendable {
    let backend = VPNBackend.openConnect
    let gate = M8IdentityGate()
    private let lock = NSLock()
    private var armed = false
    private let engine = M8EngineAdapter()
    func arm() { lock.withLock { armed = true } }
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { [] }
    func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
        if lock.withLock({ armed }) { gate.wait() }
        return .ready
    }
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        engine.makeSession(profile: profile, attemptID: attemptID, lease: lease)
    }
}

private final class M8WriteFailure: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var armed: Bool { lock.withLock { value } }
    func arm() { lock.withLock { value = true } }
}
