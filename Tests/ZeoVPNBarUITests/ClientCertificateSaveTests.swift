import Foundation
@testable import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #43 example 6: a chosen certificate file is never dropped by a save.
@Suite("Client certificate save", .timeLimit(.minutes(1)))
@MainActor
struct ClientCertificateSaveTests {
    enum Action: CaseIterable, Sendable { case save, saveAndConnect }

    /// Stands in for the secure field and counts how often it is read.
    @MainActor final class Field {
        var text: String
        private(set) var taken = 0
        init(_ text: String) { self.text = text }
        func take() -> SecretBytes? {
            taken += 1
            return SecretEntry.take(&text, maximumBytes: ClientIdentityContract.maximumPassphraseBytes)
        }
    }

    /// A saved AnyConnect profile that already has a certificate.
    private static func savedProfile(_ h: UIHarness) async throws -> (VPNProfile, ClientIdentityID) {
        let create = ProfileEditor(model: h.model, mode: .create)
        create.draft = ProfileDraft(displayName: "Profile A", endpoints: [.init(host: "vpn.example.com", port: "443")])
        create.draft.openConnect = OpenConnectDraft(try OpenConnectEditorTests.settings())
        let identity = try await ClientIdentityUITests.importFixture(create, base: h.base)
        #expect(await create.save())
        return (try #require(h.model.profiles.first), identity)
    }

    private static func file(_ h: UIHarness) throws -> URL {
        let file = h.base.appendingPathComponent("replacement.p12")
        try M8IdentityFixture.data.write(to: file)
        return file
    }

    /// Whether the action saved; a connection it started is stopped again.
    private static func perform(_ action: Action, _ editor: ProfileEditor, _ field: Field, _ h: UIHarness) async -> Bool {
        switch action {
        case .save: return await editor.save(passphrase: field.take)
        case .saveAndConnect:
            guard let saved = await editor.saveAndConnect(passphrase: field.take) else { return false }
            guard case .started? = await saved.start.value else {
                Issue.record("no attempt was started")
                return true
            }
            await h.model.disconnect(saved.profileID)
            return true
        }
    }

    @Test("either save imports the chosen file and stores it in place of the old certificate", arguments: Action.allCases)
    func goodImport(action: Action) async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (profile, old) = try await Self.savedProfile(h)
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let field = Field(M8IdentityFixture.passphrase)
        editor.chooseCertificateFile(try Self.file(h))
        #expect(await Self.perform(action, editor, field, h))
        #expect(field.text.isEmpty)
        #expect(editor.pendingCertificateFile == nil)
        #expect(editor.certificateStatus == .saved)
        let stored = try #require(try await h.model.profileStore.profile(id: profile.id)?.clientIdentityID)
        #expect(stored != old)
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(stored).path))
        #expect(!FileManager.default.fileExists(atPath: h.paths.identityFile(old).path))
    }

    @Test("a wrong passphrase saves nothing and keeps the file, so typing the right one is enough", arguments: Action.allCases)
    func wrongPassphrase(action: Action) async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (profile, old) = try await Self.savedProfile(h)
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let field = Field("not-the-passphrase")
        let file = try Self.file(h)
        editor.chooseCertificateFile(file)
        editor.typedName = "Profile B"
        #expect(await Self.perform(action, editor, field, h) == false)
        #expect(field.text.isEmpty)
        #expect(editor.formMessage == .clientIdentity(.wrongPassphrase))
        #expect(editor.pendingCertificateFile == file)
        #expect(editor.draft.openConnect?.clientIdentityID == old)
        #expect(!editor.saving && !editor.importing)
        #expect(try await h.model.profileStore.profile(id: profile.id) == profile)
        #expect(await h.model.coordinator.state(of: profile.id).attemptID == nil)

        field.text = M8IdentityFixture.passphrase
        #expect(await Self.perform(action, editor, field, h))
        #expect(h.model.profiles.first?.displayName == "Profile B")
        #expect(h.model.profiles.first?.clientIdentityID != old)
    }

    @Test("an unreadable file saves nothing and gives the reason", arguments: Action.allCases)
    func unreadableFile(action: Action) async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (profile, _) = try await Self.savedProfile(h)
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let field = Field(M8IdentityFixture.passphrase)
        let missing = h.base.appendingPathComponent("missing.p12")
        editor.chooseCertificateFile(missing)
        #expect(await Self.perform(action, editor, field, h) == false)
        #expect(editor.formMessage == .clientIdentity(.fileNotFound))
        #expect(editor.pendingCertificateFile == missing)
        #expect(try await h.model.profileStore.profile(id: profile.id) == profile)
        #expect(await h.model.coordinator.state(of: profile.id).attemptID == nil)
    }

    @Test("Return imports without saving while the passphrase field is showing, and otherwise triggers the primary button")
    func returnKey() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (profile, old) = try await Self.savedProfile(h)
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let field = Field(M8IdentityFixture.passphrase)
        #expect(ProfileEditorTab.allCases.allSatisfy { editor.returnAction(on: $0) == .saveAndConnect })
        editor.chooseCertificateFile(try Self.file(h))
        #expect(editor.returnAction(on: .signInAndTrust) == .importCertificate)
        #expect(editor.returnAction(on: .general) == .saveAndConnect)

        #expect(await editor.importPendingCertificate(passphrase: field.take)?.value == true)
        #expect(editor.certificateStatus == .imported)
        #expect(editor.returnAction(on: .signInAndTrust) == .saveAndConnect)
        #expect(try await h.model.profileStore.profile(id: profile.id)?.clientIdentityID == old)
        await editor.discard()
        #expect(FileManager.default.fileExists(atPath: h.paths.identityFile(old).path))
    }

    @Test("Cancel drops the chosen file without reading the passphrase, importing or saving")
    func cancel() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (profile, old) = try await Self.savedProfile(h)
        for cancelsEditor in [false, true] {
            let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
            let field = Field(M8IdentityFixture.passphrase)
            editor.chooseCertificateFile(try Self.file(h))
            if cancelsEditor { await editor.discard() } else { editor.cancelCertificateImport() }
            #expect(editor.pendingCertificateFile == nil)
            #expect(editor.certificateStatus == .saved)
            #expect(editor.importPendingCertificate(passphrase: field.take) == nil)
            #expect(field.taken == 0)
        }
        #expect(try await h.model.profileStore.profile(id: profile.id) == profile)
        let copies = try FileManager.default.contentsOfDirectory(atPath: h.paths.identitiesDirectory.path)
        #expect(copies == [old.rawValue])
    }

    @Test("a field error or an active attempt refuses the save before the passphrase is taken")
    func refusedBeforeImport() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (profile, old) = try await Self.savedProfile(h)
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let field = Field(M8IdentityFixture.passphrase)
        let file = try Self.file(h)
        editor.chooseCertificateFile(file)
        editor.typedName = ""
        #expect(await editor.save(passphrase: field.take) == false)
        #expect(editor.fieldErrors == [.displayName: .invalidDisplayName])
        editor.typedName = "Profile A"

        await h.model.connect(profile.id)
        #expect(await h.awaitState(profile.id) { $0.attemptID != nil })
        #expect(editor.returnAction(on: .general) == .save)
        #expect(await editor.save(passphrase: field.take) == false)
        #expect(editor.formMessage == .certificateNeedsIdle)
        #expect(field.taken == 0)
        #expect(editor.pendingCertificateFile == file)
        #expect(try await h.model.profileStore.profile(id: profile.id)?.clientIdentityID == old)
        await h.model.disconnect(profile.id)
    }

    @Test("the card names each state and never says a certificate is in use")
    func statusText() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (profile, _) = try await Self.savedProfile(h)
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let field = Field(M8IdentityFixture.passphrase)
        var seen = [editor.certificateStatus]
        editor.chooseCertificateFile(try Self.file(h))
        seen.append(editor.certificateStatus)
        #expect(await editor.importPendingCertificate(passphrase: field.take)?.value == true)
        seen.append(editor.certificateStatus)
        await editor.removeDraftIdentity()
        seen.append(editor.certificateStatus)
        #expect(seen == [.saved, .chosen(fileName: "replacement.p12", replacing: true), .imported, .removed])
        #expect(ProfileEditor(model: h.model, mode: .create).certificateStatus == .none)
        #expect(seen[1].text.contains("replacement.p12 is chosen but not imported yet"))
        #expect(seen[2].text.contains("once you save"))
        #expect((seen + [.none]).allSatisfy { !$0.text.contains("in use") })
        #expect(CertificateStatus.chosen(fileName: "a.p12", replacing: false).text.contains("current certificate") == false)
    }

    @Test("a second submit for the same key press does nothing, and the first error stays")
    func doubleSubmit() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.configureOpenConnect()
        let field = Field("not-the-passphrase")
        editor.chooseCertificateFile(h.base.appendingPathComponent("missing.p12"))
        let first = try #require(editor.importPendingCertificate(passphrase: field.take))
        #expect(editor.importPendingCertificate(passphrase: field.take) == nil)
        #expect(await first.value == false)
        #expect(field.taken == 1)
        #expect(editor.formMessage == .clientIdentity(.fileNotFound))
    }

    @Test("the type stays fixed while a chosen file waits, until it is imported or cancelled")
    func typeLock() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.configureOpenConnect()
        let field = Field(M8IdentityFixture.passphrase)
        #expect(!editor.typeIsLocked)
        editor.chooseCertificateFile(try Self.file(h))
        #expect(editor.typeIsLocked)
        editor.cancelCertificateImport()
        #expect(!editor.typeIsLocked)
        editor.chooseCertificateFile(try Self.file(h))
        #expect(await editor.importPendingCertificate(passphrase: field.take)?.value == true)
        #expect(!editor.typeIsLocked)
        await editor.discard()
    }

    enum Interruption: CaseIterable, Sendable { case dismissal, engineChange }

    @Test("a dismissal or an engine change during the import a save started saves nothing and leaves no copy",
          .offCooperativePool, arguments: Interruption.allCases)
    func interruptedSave(interruption: Interruption) async throws {
        let base = UIFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let paths = ProfileStorePaths(baseDirectory: base)
        let gate = M8IdentityGate()
        defer { gate.open() }
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(),
                                 identityValidator: GatedIdentityValidator(gate: gate))
        let (_, model) = ClientIdentityUITests.observedModel(paths: paths, store: store)
        await model.start()
        let editor = ProfileEditor(model: model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Profile A", endpoints: [.init(host: "vpn.example.com", port: "443")])
        editor.draft.openConnect = OpenConnectDraft(try OpenConnectEditorTests.settings())
        let field = Field(M8IdentityFixture.passphrase)
        let source = base.appendingPathComponent("source.p12")
        try M8IdentityFixture.data.write(to: source)
        editor.chooseCertificateFile(source)
        let saving = Task { await editor.save(passphrase: field.take) }
        #expect(await eventually { gate.arrived })
        #expect(editor.typeIsLocked)
        switch interruption {
        case .dismissal: await editor.discard()
        // The pickers are locked; this checks the model behind them.
        case .engineChange: editor.draft.backend = .openVPN
        }
        gate.open()
        #expect(await saving.value == false)
        #expect(model.profiles.isEmpty)
        #expect(editor.importedIdentities.isEmpty)
        #expect(!editor.saving && !editor.importing)
        let copies = try? FileManager.default.contentsOfDirectory(atPath: paths.identitiesDirectory.path)
        #expect(interruption == .dismissal ? copies == nil : copies == [])
    }
}

extension ProfileEditor {
    /// For drafts without a chosen certificate file: nothing may ask for a
    /// passphrase.
    func save() async -> Bool { await save(passphrase: Self.unexpectedPassphrase) }
    func saveAndConnect() async -> SavedConnection? { await saveAndConnect(passphrase: Self.unexpectedPassphrase) }

    private static func unexpectedPassphrase() -> SecretBytes? {
        Issue.record("a passphrase was asked for without a chosen file")
        return nil
    }
}
