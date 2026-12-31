import AppKit
import Foundation
@testable import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("Engine UI secret snapshots", .timeLimit(.minutes(1)))
@MainActor
struct EngineSecretSnapshotTests {
    static let sentinels = [UIFixtures.loginSentinel, UIFixtures.certificateSentinel,
                            GatewayChallengeUITests.textSentinel, GatewayChallengeUITests.passwordSentinel,
                            M8IdentityFixture.passphrase]

    static func leaks(_ snapshot: String, of sentinels: [String] = sentinels) -> [String] {
        let bytes = snapshot.split(separator: "\n").map { $0.drop { $0 == " " } }.joined(separator: "\n")
        return sentinels.filter { sentinel in
            snapshot.contains(sentinel) || bytes.contains(sentinel.utf8.map { "- \($0)" }.joined(separator: "\n"))
        }
    }

    private func snapshot(_ model: AppModel, _ editor: ProfileEditor, _ actions: PopoverActions? = nil) {
        let owned = SecretPathAcceptanceTests.uiOwnedDump(model)
        #expect(owned.labels.contains(where: { $0.contains("checks") }))
        #expect(Self.leaks(owned.text).isEmpty)
        // The editor's model reference leads into stores/test dependencies;
        // its own fields, including the entire draft, remain in scope.
        var labels: [String] = []
        var text = ""
        for child in Mirror(reflecting: editor).children {
            let label = child.label ?? "?"
            if label == "model" || label.contains("observationRegistrar") { continue }
            labels.append(label)
            text += label + "\n" + accDeepDump(child.value)
        }
        #expect(labels.contains(where: { $0.contains("draft") }))
        #expect(Self.leaks(text).isEmpty)
        #expect(Self.leaks(accDeepDump(editor.draft)).isEmpty)
        guard let actions else { return }
        var actionLabels: [String] = []
        for child in Mirror(reflecting: actions).children {
            let label = child.label ?? "?"
            if label == "model" || label.contains("observationRegistrar") { continue }
            actionLabels.append(label)
            #expect(Self.leaks(accDeepDump(child.value)).isEmpty)
        }
        #expect(actionLabels.contains(where: { $0.contains("refusals") }))
    }

    @Test("login, certificate passphrase and both challenge kinds reach their sinks without entering observable state")
    func credentialAndChallengeJourney() async throws {
        let login = CredentialSlotID(rawValue: "login-password")!
        let certificate = CredentialSlotID(rawValue: "certificate-passphrase")!
        let slots = try [
            CredentialSlotDescriptor(id: login, kind: .password, persistencePolicy: .allowed, label: "Login password"),
            CredentialSlotDescriptor(id: certificate, kind: .passphrase, persistencePolicy: .allowed, label: "Certificate passphrase"),
        ]
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: .openConnect(OpenConnectEditorTests.settings(identity: ClientIdentityID())))
        let h = try await M8UIHarness.make(profiles: [profile], slots: slots,
            expectedCredentials: [login: Array(UIFixtures.loginSentinel.utf8), certificate: Array(UIFixtures.certificateSentinel.utf8)])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.storeDirectory.deletingLastPathComponent()) }
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        let actions = PopoverActions(model: h.model)
        snapshot(h.model, editor, actions)
        await actions.perform(.connect, on: profile.id)
        #expect(await eventually { h.model.promptedSlots(profile.id).count == 2 })
        snapshot(h.model, editor, actions)
        for (slot, typed) in [(login, UIFixtures.loginSentinel), (certificate, UIFixtures.certificateSentinel)] {
            var entry = typed
            guard let secret = SecretEntry.take(&entry) else { Issue.record("credential missing"); return }
            #expect(entry.isEmpty)
            // An answer counts only for the prompt as it is by now.
            #expect(await eventually { h.model.promptedSlots(profile.id).first?.id == slot })
            #expect(await h.model.answer(profile.id, slot: slot, secret: secret, remember: slot == login) == CredentialAnswerResult())
            // Keep a refusal, so the snapshot covers a filled object.
            await actions.track(profile.id) { .secretTooLong }
            snapshot(h.model, editor, actions)
        }
        let attempt = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(attempt)?.startedSlots == [login, certificate] })
        let session = try #require(h.engine.session(attempt))
        #expect(session.startedCredentialMatches == [login: true, certificate: true])
        let form = try GatewayChallengeUITests.form()
        session.expect(GatewayChallengeUITests.textSentinel, for: GatewayChallengeUITests.text)
        session.expect(GatewayChallengeUITests.passwordSentinel, for: GatewayChallengeUITests.password)
        session.emit(.authenticationChallenge(form))
        #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(form))))
        snapshot(h.model, editor, actions)
        let operationsBefore = h.rig.backend.secretOperations
        guard let response = GatewayChallengeUITests.response(form) else { Issue.record("response missing"); return }
        let submitted = h.model.submitChallenge(profileID: profile.id, attemptID: attempt,
                                                promptID: form.promptID, response: response)
        let task = try #require(submitted)
        #expect(await task.value == nil)
        #expect(session.receipts.first?.textMatches == [GatewayChallengeUITests.text: true, GatewayChallengeUITests.password: true])
        #expect(h.rig.backend.secretOperations == operationsBefore)
        snapshot(h.model, editor, actions)
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await h.wait(profile.id, for: .connected(attempt)))
        #expect(await eventually { h.model.slotDisplay(profile.id, login) == .state(.saved) })
        #expect(h.model.slotDisplay(profile.id, certificate) == .memoryOnly)
        snapshot(h.model, editor, actions)
        await actions.perform(.disconnect, on: profile.id)
        #expect(await h.wait(profile.id, for: .disconnected))
        snapshot(h.model, editor, actions)
    }

    @Test("snapshot controls find planted String and byte-array copies; every observable UI type is explicitly covered")
    func snapshotControls() {
        for sentinel in Self.sentinels {
            #expect(Self.leaks(accDeepDump(["leak": sentinel])) == [sentinel])
            #expect(Self.leaks(accDeepDump(["leak": Array(sentinel.utf8)])) == [sentinel])
        }
        let expression = try! NSRegularExpression(pattern: #"@Observable\s+(?:final\s+)?class\s+(\w+)"#)
        var names: [String] = []
        var declarations = 0
        for (_, source) in ProductionSourceScanAcceptanceTests.swiftFiles() {
            declarations += source.components(separatedBy: "@Observable").count - 1
            for match in expression.matches(in: source, range: NSRange(source.startIndex..., in: source)) {
                if let range = Range(match.range(at: 1), in: source) { names.append(String(source[range])) }
            }
        }
        #expect(declarations == names.count)
        #expect(Set(names) == ["AppModel", "ProfileEditor", "PopoverActions", "PromptSession", "ReconnectSupervisor", "ChecksModel", "NotificationDispatcher", "QuitSheet", "ShownModel", "ServerKeyReview", "HealthMonitor", "OpenVPNImportModel", "NamesApprovalReview"])
    }

    @Test("a chosen certificate file keeps the passphrase out of the editor before, during, and after a failed and a good import")
    func pendingImportSnapshot() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.configureOpenConnect()
        let source = h.base.appendingPathComponent("source.p12")
        for (file, imports) in [(h.base.appendingPathComponent("missing.p12"), false), (source, true)] {
            if imports { try M8IdentityFixture.data.write(to: source) }
            let field = ClientCertificateSaveTests.Field(M8IdentityFixture.passphrase)
            editor.chooseCertificateFile(file)
            snapshot(h.model, editor)
            let started = try #require(editor.importPendingCertificate(passphrase: field.take))
            #expect(field.text.isEmpty)
            snapshot(h.model, editor)
            #expect(await started.value == imports)
            snapshot(h.model, editor)
        }
        await editor.discard()
        snapshot(h.model, editor)
    }

    @Test("an OpenVPN import shows nothing of a key or a password in the file, whether it is taken or refused")
    func openVPNImportSnapshot() async throws {
        let h = try await UIHarness.make(openVPN: true)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let secrets = [String(repeating: "0123456789abcdef", count: 2), "example-password"]
        let label = "OpenVPN Static key V1"
        let key = "-----BEGIN \(label)-----\n" + String(repeating: secrets[0] + "\n", count: 16) + "-----END \(label)-----\n"
        let fingerprint = Array(repeating: "AB", count: 32).joined(separator: ":")
        let start = "client\ndev tun\nremote vpn.example.com\npeer-fingerprint \(fingerprint)\n"
        #expect(Self.leaks(accDeepDump([key]), of: secrets) == [secrets[0]])
        for (file, isTaken) in [
            (start + "auth-user-pass\n<tls-crypt>\n\(key)</tls-crypt>\n", true),
            (start + "<auth-user-pass>\nuser\n\(secrets[1])\n</auth-user-pass>\n<tls-crypt>\n\(key)</tls-crypt>\n", true),
            (start + "auth-user-pass\n\(secrets[1])\n", false),
            (start + "auth-user-pass\n\(secrets[0])\n", false),
        ] {
            let url = h.base.appending(path: "source.ovpn")
            try Data(file.utf8).write(to: url)
            let model = OpenVPNImportModel(app: h.model)
            func check() {
                // Its reference to the app is covered by the journey above.
                let fields = Mirror(reflecting: model).children.filter { $0.label != "app" && $0.label?.contains("observationRegistrar") != true }
                #expect(fields.contains { $0.label?.contains("stage") == true })
                #expect(Self.leaks(fields.map { accDeepDump($0.value) }.joined(separator: "\n"), of: secrets).isEmpty)
            }
            await model.open(url)
            #expect(model.canSave == isTaken)
            check()
            await model.save()
            check()
            #expect(Self.leaks(SecretPathAcceptanceTests.uiOwnedDump(h.model).text, of: secrets).isEmpty)
        }
        #expect(h.model.profiles.count == 2)
    }

    /// It remembers which field had the keyboard, never what is in it.
    @Test("a sheet that can ask before quitting keeps nothing of a passphrase that is being typed")
    func quitSheetSnapshot() async throws {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 100), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        defer { window.close() }
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 100, height: 24))
        window.contentView?.addSubview(field)
        field.stringValue = Self.sentinels[0]
        #expect(window.makeFirstResponder(field) && field.currentEditor() != nil)
        let sheet = QuitSheet()
        sheet.window = window
        sheet.hasUnsavedChanges = true
        sheet.rememberFocus()
        #expect(Self.leaks(accDeepDump(sheet)).isEmpty)
        #expect(window.makeFirstResponder(nil) && field.currentEditor() == nil)
        await sheet.returnFocus().value
        #expect(field.currentEditor() != nil)
        #expect(Self.leaks(accDeepDump(sheet)).isEmpty)
    }

    /// The supervisor is handed no secret, but it sees every runtime state,
    /// and a sign-in state carries the gateway's form. It must keep none of it.
    @Test("the reconnect supervisor keeps nothing of a gateway sign-in form")
    func reconnectSupervisorSnapshot() throws {
        let supervisor = ReconnectSupervisor(.init(
            isEnabled: { _ in true }, control: { _ in .connect },
            connect: { _, _, _ in .started }, endAttempt: { _, _ in }
        ))
        let profile = ProfileID()
        let attempt = AttemptID()
        let form = try GatewayChallengeUITests.form(error: Self.sentinels[0])
        let state = ProfileRuntimeState.waitingForAuthentication(attempt, .engineChallenge(form))
        #expect(Self.leaks(accDeepDump(state)) == [Self.sentinels[0]])

        supervisor.manualAttemptRequested(profile, attempt)
        supervisor.stateChanged(profile, .connecting(attempt))
        supervisor.stateChanged(profile, state)
        let dump = accDeepDump(supervisor)
        // The dump reaches the private record, so an empty result means something.
        #expect(dump.contains(attempt.rawValue))
        #expect(Self.leaks(dump).isEmpty)
        #expect(!dump.contains("Enter answers"))
    }

    /// It sees the same states, and its text must be the app's own.
    @Test("the notification dispatcher keeps nothing of a gateway sign-in form")
    func notificationDispatcherSnapshot() throws {
        let dispatcher = NotificationDispatcher(delivery: NoNotificationDelivery(), settle: {})
        let (profile, attempt) = (ProfileID(), AttemptID())
        let form = try GatewayChallengeUITests.form(error: Self.sentinels[0])
        dispatcher.handle { planner, _ in planner.profilesChanged([profile: "Work VPN"]) }
        dispatcher.handle { $0.stateChanged(profile, .waitingForAuthentication(attempt, .engineChallenge(form)), visible: $1) }
        let dump = accDeepDump(dispatcher)
        #expect(dump.contains(attempt.rawValue))
        #expect(Self.leaks(dump).isEmpty)
        #expect(!dump.contains("Enter answers"))
    }

    @Test("the real import passphrase never enters the editor or observable model before, during, or after import and discard")
    func importSnapshot() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.configureOpenConnect()
        let source = h.base.appendingPathComponent("source.p12")
        try M8IdentityFixture.data.write(to: source)
        var entry = M8IdentityFixture.passphrase
        guard let secret = SecretEntry.take(&entry, maximumBytes: 1_024) else {
            Issue.record("passphrase missing")
            return
        }
        #expect(entry.isEmpty)
        snapshot(h.model, editor)
        let started = editor.importClientIdentity(from: source, passphrase: secret)
        snapshot(h.model, editor)
        let task = try #require(started)
        await task.value
        #expect(editor.formMessage == nil)
        #expect(editor.importedIdentities.count == 1)
        snapshot(h.model, editor)
        await editor.discard()
        #expect(editor.importedIdentities.isEmpty)
        snapshot(h.model, editor)
    }
}
