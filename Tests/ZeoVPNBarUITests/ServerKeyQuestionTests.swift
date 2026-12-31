import AppKit
import Foundation
import OpenConnectEngine
import os
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #118: the editor gets the pin of a new profile's server and asks once.
@Suite("Server key question", .timeLimit(.minutes(1)))
@MainActor
struct ServerKeyQuestionTests {
    private typealias Look = Result<ServerKeyReport, ServerKeyLookFailure>
    private static let pin = "pin-sha256:" + String(repeating: "B", count: 42) + "A="
    private static let typedPin = "pin-sha256:" + String(repeating: "C", count: 42) + "A="

    /// Counts the looks and gives the scripted answer.
    private final class Server: Sendable {
        private let state: OSAllocatedUnfairLock<(answer: ServerKeyLookFailure?, looks: [VPNEndpoint])>
        let opinion: ServerKeyReport.SystemOpinion
        init(_ opinion: ServerKeyReport.SystemOpinion = .trusted, failure: ServerKeyLookFailure? = nil) {
            self.opinion = opinion
            state = OSAllocatedUnfairLock(initialState: (failure, []))
        }
        var looks: [VPNEndpoint] { state.withLock { $0.looks } }
        func look(_ endpoint: VPNEndpoint) -> Result<ServerKeyReport, ServerKeyLookFailure> {
            let failure = state.withLock { $0.looks.append(endpoint); return $0.answer }
            if let failure { return .failure(failure) }
            return .success(ServerKeyQuestionTests.report(endpoint, opinion))
        }
    }

    nonisolated private static func report(
        _ endpoint: VPNEndpoint, _ opinion: ServerKeyReport.SystemOpinion, subject: String? = "vpn.example.com",
        issuer: String = "Example Issuing CA", needsAddedTrust: Bool = false
    ) -> ServerKeyReport {
        ServerKeyReport(endpoint: endpoint, pin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A=")!,
                        subject: subject, issuer: issuer, notBefore: Date(timeIntervalSince1970: 1_790_000_000),
                        notAfter: Date(timeIntervalSince1970: 1_820_000_000), opinion: opinion,
                        needsAddedTrust: needsAddedTrust)
    }

    private static func harness(_ server: Server, profiles: [VPNProfile] = []) async throws -> UIHarness {
        try await UIHarness.make(profiles: profiles, lookAtServerKey: { server.look($0) })
    }

    private static func newEditor(_ h: UIHarness) -> ProfileEditor {
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Work VPN", endpoints: [.init(host: "vpn.example.com", port: "443")])
        editor.draft.openConnect = OpenConnectDraft()
        return editor
    }

    /// Starts a save and waits for its question.
    private static func asked(_ editor: ProfileEditor) async throws -> Task<Bool, Never> {
        let save = Task { await editor.save() }
        try #require(await eventually { editor.serverKeyQuestion != nil })
        return save
    }

    @Test("nothing is stored before the approval, and then exactly the shown pin")
    func approval() async throws {
        let server = Server()
        let h = try await Self.harness(server)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newEditor(h)
        let save = try await Self.asked(editor)
        #expect(editor.saving)
        #expect(editor.serverKeyQuestion?.approveTitle == "Trust and Save")
        #expect(editor.draft.openConnect?.serverPins == [""])
        #expect(try await h.model.profileStore.profiles().isEmpty)
        editor.answerServerKeyQuestion(true)
        #expect(await save.value)
        #expect(try await h.model.profileStore.profiles().first?.openConnectPins == [Self.pin])
        #expect(server.looks == [try VPNEndpoint(host: "vpn.example.com", port: 443)])
        #expect(!editor.hasUnsavedChanges)
        // An answer after the end changes nothing.
        editor.answerServerKeyQuestion(true)
        #expect(try await h.model.profileStore.profiles().count == 1)
    }

    @Test("Trust and Connect starts an attempt of the saved profile")
    func approvalConnects() async throws {
        let h = try await Self.harness(Server())
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newEditor(h)
        let save = Task { await editor.saveAndConnect(passphrase: { nil }) }
        try #require(await eventually { editor.serverKeyQuestion != nil })
        #expect(editor.serverKeyQuestion?.approveTitle == "Trust and Connect")
        editor.answerServerKeyQuestion(true)
        let saved = try #require(await save.value)
        guard case .started? = await saved.start.value else { Issue.record("no attempt was started"); return }
        await h.model.disconnect(saved.profileID)
    }

    @Test("Cancel, and closing the editor, store nothing", arguments: [false, true])
    func refusal(closes: Bool) async throws {
        let h = try await Self.harness(Server())
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newEditor(h)
        let before = editor.draft
        let save = try await Self.asked(editor)
        if closes { await editor.discard() } else { editor.answerServerKeyQuestion(false) }
        #expect(await save.value == false)
        #expect(editor.draft == before)
        #expect(editor.formMessage == nil)
        #expect(!editor.saving && editor.serverKeyQuestion == nil)
        #expect(try await h.model.profileStore.profiles().isEmpty)
    }

    @Test("a failed look keeps the draft and says why, and a typed pin still works")
    func failedLook() async throws {
        let server = Server(failure: .unreachable)
        let h = try await Self.harness(server)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newEditor(h)
        #expect(await editor.save() == false)
        #expect(editor.formMessage == .serverKeyLook(.unreachable))
        #expect(editor.serverKeyQuestion == nil && editor.fieldErrors.isEmpty)
        editor.edit(.serverPin(0)) { $0.openConnect?.serverPins = [Self.typedPin] }
        #expect(await editor.save())
        #expect(server.looks.count == 1)
        #expect(try await h.model.profileStore.profiles().first?.openConnectPins == [Self.typedPin])
    }

    @Test("a cancelled look ends without a message")
    func cancelledLook() async throws {
        let h = try await UIHarness.make(lookAtServerKey: { _ in
            while !Task.isCancelled { try? await Task.sleep(for: .milliseconds(5)) }
            return .failure(.cancelled)
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newEditor(h)
        let save = Task { await editor.save() }
        try #require(await eventually { editor.isLookingAtServer })
        editor.cancelServerKeyLook()
        #expect(await save.value == false)
        #expect(editor.formMessage == nil && !editor.isLookingAtServer && !editor.saving)
    }

    @Test("other errors, several servers and a portal are reported without a look")
    func noLook() async throws {
        let server = Server()
        let h = try await Self.harness(server)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let badHost = Self.newEditor(h)
        badHost.draft.endpoints[0].port = "0"
        let several = Self.newEditor(h)
        several.draft.endpoints.append(.init(host: "backup.example.com", port: "443"))
        let portal = Self.newEditor(h)
        portal.draft.openConnect?.engineProtocol = .globalProtect
        portal.draft.openConnect?.gpEntry = .portal
        for editor in [badHost, several, portal] {
            #expect(await editor.save() == false)
            #expect(!editor.fieldErrors.isEmpty)
        }
        #expect(badHost.fieldErrors[.serverPin(0)] == nil)
        #expect(several.pinSource == .typed(.severalServers) && several.fieldErrors[.serverPin(0)] == .invalidServerPin)
        #expect(portal.pinSource == .typed(.portal) && portal.fieldErrors[.serverPin(0)] == .invalidServerPin)
        #expect(server.looks.isEmpty)
    }

    @Test("a saved profile whose pin was removed needs a typed one")
    func removedPin() async throws {
        let server = Server()
        let h = try await Self.harness(server)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let create = Self.newEditor(h)
        let save = try await Self.asked(create)
        create.answerServerKeyQuestion(true)
        #expect(await save.value)
        let id = try #require(h.model.profiles.first?.id)
        // In the same editor, and in a new one.
        for editor in [create, ProfileEditor(model: h.model, mode: .edit(id))] {
            editor.draft.openConnect?.serverPins = [""]
            #expect(editor.pinSource == .typed(.hadPins))
            #expect(await editor.save() == false)
            #expect(editor.fieldErrors[.serverPin(0)] == .invalidServerPin)
        }
        #expect(server.looks.count == 1)
    }

    @Test("a stored profile that the editor could not read needs a typed pin")
    func unreadProfile() async throws {
        let server = Server()
        let h = try await Self.harness(server)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(ProfileID()))
        editor.draft = Self.newEditor(h).draft
        #expect(editor.pinSource == .typed(.hadPins))
        #expect(await editor.save() == false)
        #expect(editor.fieldErrors[.serverPin(0)] == .invalidServerPin)
        #expect(server.looks.isEmpty)
    }

    /// The form is locked meanwhile; this checks the model behind it.
    @Test("an approved pin is saved only with the server it was approved for", .offCooperativePool)
    func changedDuringTheImport() async throws {
        let base = UIFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let paths = ProfileStorePaths(baseDirectory: base)
        let gate = M8IdentityGate()
        defer { gate.open() }
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(),
                                 identityValidator: GatedIdentityValidator(gate: gate))
        let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443)
        let (_, model) = ClientIdentityUITests.observedModel(paths: paths, store: store, server: Self.report(endpoint, .trusted))
        await model.start()
        let editor = ProfileEditor(model: model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Work VPN", endpoints: [.init(host: "vpn.example.com", port: "443")])
        editor.draft.openConnect = OpenConnectDraft()
        let source = base.appendingPathComponent("source.p12")
        try M8IdentityFixture.data.write(to: source)
        editor.chooseCertificateFile(source)
        let field = ClientCertificateSaveTests.Field(M8IdentityFixture.passphrase)
        let save = Task { await editor.save(passphrase: field.take) }
        try #require(await eventually { editor.serverKeyQuestion != nil })
        #expect(field.taken == 0)
        editor.answerServerKeyQuestion(true)
        try #require(await eventually { gate.arrived })
        editor.draft.endpoints[0].host = "other.example.com"
        gate.open()
        #expect(await save.value)
        let stored = try #require(try await store.profiles().first)
        #expect(stored.endpoints == [endpoint])
        #expect(stored.openConnectPins == [Self.pin])
        #expect(stored.clientIdentityID != nil)
    }

    /// A stored profile without OpenConnect settings never had a pin.
    @Test("an edit from elsewhere while the question is open is not overwritten")
    func changedMeanwhile() async throws {
        let server = Server()
        let old = try UIFixtures.profile("Work VPN")
        let h = try await Self.harness(server, profiles: [old])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(old.id))
        editor.configureOpenConnect()
        let save = try await Self.asked(editor)
        let newer = try VPNProfile(id: old.id, displayName: "Work VPN", backend: .openConnect,
                                   endpoints: [VPNEndpoint(host: "other.example.com", port: 443)])
        try await h.model.profileStore.upsert(newer)
        editor.answerServerKeyQuestion(true)
        #expect(await save.value == false)
        #expect(editor.formMessage == .profileStore(.profileChanged))
        #expect(editor.draft.openConnect?.serverPins == [""])
        #expect(try await h.model.profileStore.profile(id: old.id) == newer)
        // The next save asks again; the approval was used up.
        let again = try await Self.asked(editor)
        #expect(server.looks.count == 2)
        editor.answerServerKeyQuestion(false)
        #expect(await again.value == false)
    }

    @Test("names from the certificate are cleaned, shortened, and never empty")
    func untrustedNames() throws {
        let endpoint = try VPNEndpoint(host: "2001:db8::1", port: 8443)
        func question(_ subject: String?) -> ServerKeyQuestion {
            ServerKeyQuestion(report: Self.report(endpoint, .notTrusted, subject: subject), purpose: .save)
        }
        #expect(question(nil).name == "Not given")
        #expect(question(String(repeating: "x", count: 5000)).name.count == ServerKeyQuestion.maximumNameCharacters)
        #expect(!question("a\u{202E}b\nc").name.unicodeScalars.contains { $0 == "\u{202E}" || $0 == "\n" })
        #expect(question(nil).server == "[2001:db8::1]:8443")
        #expect(question(nil).needsComparison)
    }

    /// The way to approve stays the same; only the text says more.
    @Test("trust that only an added issuer gives is named, and offers what trust offers")
    func addedIssuer() throws {
        let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443)
        func question(_ opinion: ServerKeyReport.SystemOpinion, added: Bool) -> ServerKeyQuestion {
            ServerKeyQuestion(report: Self.report(endpoint, opinion, needsAddedTrust: added), purpose: .save)
        }
        #expect(question(.trusted, added: false).opinion == "macOS trusts this certificate for vpn.example.com.")
        #expect(question(.trusted, added: true).opinion == "macOS trusts this certificate for vpn.example.com, "
            + "but only because of an issuer or certificate that was added to this Mac.")
        #expect(!question(.trusted, added: true).needsComparison)
        for opinion in [ServerKeyReport.SystemOpinion.notTrusted, .notChecked] {
            #expect(question(opinion, added: true).opinion == question(opinion, added: false).opinion)
        }
    }

    @Test("every failure has its text, and says that nothing was saved")
    func failureTexts() {
        let failures: [ServerKeyLookFailure] = [.unreachable, .noUsableRoute, .timedOut, .cancelled, .unusableCertificate,
                                                .runnerUntrusted, .runnerFailed, .busy]
        #expect(Set(failures.map { UIMessage.serverKeyLook($0).text }).count == failures.count)
        #expect(failures.allSatisfy { UIMessage.serverKeyLook($0).text.contains("Nothing was saved.") })
    }

    /// The window does not scroll. 700 points fit on the smallest screens.
    @Test("the longest host and names leave the buttons on the screen")
    func longestNames() throws {
        let label = String(repeating: "h", count: 63)
        let endpoint = try VPNEndpoint(host: [label, label, label, String(repeating: "h", count: 61)].joined(separator: "."), port: 65535)
        let name = String(repeating: "W", count: 5000)
        let question = ServerKeyQuestion(report: Self.report(endpoint, .notTrusted, subject: name, issuer: name), purpose: .save)
        let height = NSHostingView(rootView: ServerKeyQuestionView(question: question) { _ in }).fittingSize.height
        #expect(height > 400 && height <= 700, "\(height)")
        let added = ServerKeyQuestion(
            report: Self.report(endpoint, .trusted, subject: name, issuer: name, needsAddedTrust: true), purpose: .save)
        let addedHeight = NSHostingView(rootView: ServerKeyQuestionView(question: added) { _ in }).fittingSize.height
        #expect(addedHeight > 400 && addedHeight <= 700, "\(addedHeight)")
        if renderDirectory != nil {
            try PopoverRenderTests.write(ServerKeyQuestionView(question: question) { _ in }, "server-key-longest", .aqua)
        }
    }

    @Test("pictures of the window", .enabled(if: renderDirectory != nil))
    func pictures() throws {
        let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443)
        let cases: [(String, ServerKeyReport.SystemOpinion, ServerKeyQuestion.Purpose, Bool)] = [
            ("trusted", .trusted, .connect, false), ("not-trusted", .notTrusted, .save, false),
            ("compared", .notTrusted, .save, true), ("not-checked", .notChecked, .save, false),
        ]
        for (name, opinion, purpose, compared) in cases {
            let question = ServerKeyQuestion(report: Self.report(endpoint, opinion), purpose: purpose)
            for appearance in [NSAppearance.Name.aqua, .darkAqua] {
                try PopoverRenderTests.write(ServerKeyQuestionView(question: question, compared: compared) { _ in },
                                             "server-key-\(name)", appearance)
            }
        }
        let added = ServerKeyQuestion(report: Self.report(endpoint, .trusted, needsAddedTrust: true), purpose: .connect)
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try PopoverRenderTests.write(ServerKeyQuestionView(question: added) { _ in }, "server-key-added", appearance)
        }
    }
}

extension VPNProfile {
    var openConnectPins: [String]? {
        guard case .openConnect(let settings)? = backendExtension else { return nil }
        return settings.serverPins.map(\.rawValue)
    }
}
