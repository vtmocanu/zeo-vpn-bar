import AppControl
import Foundation
@testable import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Issue #86: `zeovpn profile rename` changes a profile's name and nothing
/// else, against the real model and store.
@Suite("App control: profile rename", .timeLimit(.minutes(1)))
@MainActor
struct AppControlRenameTests {
    static func renamed(_ answer: ControlAnswer) -> ControlProfileRenamed? {
        guard case .profileRenamed(let renamed)? = answer.frames.first, answer.frames.count == 1 else { return nil }
        return renamed
    }

    static func refusal(_ answer: ControlAnswer) -> ControlError? { AppControlCreateTests.refusal(answer) }

    /// Profile A and Profile B, removed again after `body`.
    private static func with(_ body: (M8UIHarness, VPNProfile, VPNProfile) async throws -> Void) async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA), b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        try await body(h, a, b)
    }

    /// Lets a rename get as far as its write, and holds it there.
    private final class HeldWrite: @unchecked Sendable {
        private let lock = NSLock()
        private var questions = 0
        private let answer: Bool
        private let gate = DispatchSemaphore(value: 0)

        init(answer: Bool = true) { self.answer = answer }

        var isHeld: Bool { lock.withLock { questions == 2 } }
        func release() { gate.signal() }

        /// Asked when the request arrives, and again right before the write.
        func stillWanted() -> Bool {
            guard lock.withLock({ questions += 1; return questions == 2 }) else { return true }
            _ = gate.wait(timeout: .now() + 30)
            return answer
        }
    }

    // MARK: What changes

    @Test("by ID or by name, the new name is stored, listed and normalized, and the rest stays", arguments: [false, true])
    func renames(byID: Bool) async throws {
        try await Self.with { h, a, b in
            #expect(await h.model.setMenuBarLabel("Z", for: a.id) == nil)
            #expect(await h.model.setReconnectAutomatically(true, for: a.id) == nil)
            let answer = await h.model.controlRenameProfile(byID ? a.id.rawValue : a.displayName, to: "  Cafe\u{301}  ")
            #expect(Self.renamed(answer) == ControlProfileRenamed(id: a.id.rawValue, name: "Caf\u{E9}", nameShared: false))
            let expected = [try a.renamed(to: "Caf\u{E9}"), b]
            #expect(h.model.profiles == expected)
            #expect(try await AppControlCreateTests.persisted(h) == expected)
            #expect(h.model.storedMenuBarLabels[a.id] == "Z")
            #expect(h.model.localPreferences?.reconnectAutomatically(a.id) == true)
            #expect(h.model.renaming.isEmpty)
        }
    }

    @Test("no saved credential is touched and the helper is not asked for anything")
    func touchesNothingElse() async throws {
        try await Self.with { h, a, _ in
            let keychain = h.rig.backend.operations.count, helper = h.rig.helper.calls.count
            #expect(Self.renamed(await h.model.controlRenameProfile(a.id.rawValue, to: "New")) != nil)
            #expect(h.rig.backend.operations.count == keychain)
            #expect(h.rig.helper.calls.count == helper)
        }
    }

    @Test("a connected profile keeps its attempt, and status shows the new name")
    func whileConnected() async throws {
        try await Self.with { h, a, _ in
            #expect(await h.model.connect(a.id) != nil)
            #expect(await eventually { h.model.runtimeStates[a.id]?.attemptID.flatMap(h.engine.session) != nil })
            let attempt = try #require(h.model.runtimeStates[a.id]?.attemptID)
            let session = try #require(h.engine.session(attempt))
            session.emit(.authenticated)
            session.emit(.connected)
            #expect(await h.wait(a.id, for: .connected(attempt)))
            #expect(Self.renamed(await h.model.controlRenameProfile(a.displayName, to: "New")) != nil)
            #expect(h.model.runtimeStates[a.id] == .connected(attempt))
            let names = h.model.controlAnswer(ControlRequest(operation: .status)).frames.compactMap { frame in
                if case .profileStatus(let status) = frame { status.name + " " + status.state } else { nil }
            }
            #expect(names.first == "New connected")
            await h.model.disconnect(a.id)
        }
    }

    @Test("a name another profile has is allowed and flagged; the name it already has is no error")
    func sharedAndSameName() async throws {
        try await Self.with { h, a, b in
            #expect(Self.renamed(await h.model.controlRenameProfile(a.displayName, to: a.displayName))?.nameShared == false)
            #expect(Self.renamed(await h.model.controlRenameProfile(a.displayName, to: b.displayName))?.nameShared == true)
            #expect(h.model.profiles.map(\.displayName) == [b.displayName, b.displayName])
            let error = Self.refusal(await h.model.controlRenameProfile(b.displayName, to: "New"))
            #expect(error?.code == .ambiguousProfile)
            #expect(error?.candidates == [a.id.rawValue, b.id.rawValue])
        }
    }

    @Test("a settings check that runs during the rename keeps its results", .offCooperativePool)
    func readinessSurvives() async throws {
        try await Self.with { h, a, b in
            let held = HeldWrite()
            defer { held.release() }
            let renaming = Task { await h.model.controlRenameProfile(a.id.rawValue, to: "New") { held.stillWanted() } }
            #expect(await eventually { held.isHeld })
            // It started with the old name and needs the store, which is held.
            let checking = Task { await h.model.reloadReadiness() }
            #expect(await eventually { h.model.settledReadinessGeneration != h.model.readinessGeneration })
            held.release()
            #expect(Self.renamed(await renaming.value) != nil)
            await checking.value
            #expect(h.model.profileReadiness == [a.id: .ready, b.id: .ready])
        }
    }

    @Test("Save and connect that still waits for the settings check connects after a rename")
    func saveAndConnectSurvives() async throws {
        try await Self.with { h, a, _ in
            // A check that has started and has no result yet.
            h.model.profileReadiness[a.id] = nil
            h.model.readinessGeneration &+= 1
            let connecting = Task { await h.model.connectOnceChecked(a) }
            #expect(await eventually { !h.model.readinessWaiters.isEmpty })
            #expect(Self.renamed(await h.model.controlRenameProfile(a.id.rawValue, to: "New")) != nil)
            await h.model.reloadReadiness()
            guard case .started? = await connecting.value else {
                Issue.record("no attempt was started")
                return
            }
            await h.model.disconnect(a.id)
        }
    }

    @Test("an answer about the profiles that arrives after a newer one changes nothing, whether either is a list or a failure",
          arguments: [false, true], [false, true])
    func olderAnswer(olderFailed: Bool, newerFailed: Bool) async throws {
        try await Self.with { h, a, b in
            func answer(_ revision: UInt64, failed: Bool, _ name: String) throws -> ProfileListing {
                ProfileListing(revision: revision, result: failed ? .failure(.writeVerificationFailed) : .success([try a.renamed(to: name), b]))
            }
            let first = await h.model.profileStore.listing().revision
            h.model.showCatalog(try answer(first + 2, failed: newerFailed, "Newer"))
            let shown = h.model.profiles, message = h.model.storeMessage
            #expect(shown.first?.displayName == (newerFailed ? a.displayName : "Newer"))
            #expect(message == (newerFailed ? .profileStore(.writeVerificationFailed) : nil))
            h.model.showCatalog(try answer(first + 1, failed: olderFailed, "Older"))
            #expect(h.model.profiles == shown)
            #expect(h.model.storeMessage == message)
            #expect(h.model.catalogIsCurrent == !newerFailed)
        }
    }

    // MARK: Refused, with nothing written

    @Test("a name the editor refuses is refused with the editor's words", arguments: [
        "   ", "a\nb", "a\u{7}b", String(repeating: "a", count: 81), String(repeating: "\u{1F600}", count: 65),
    ])
    func invalidName(_ name: String) async throws {
        try await Self.with { h, a, b in
            let error = Self.refusal(await h.model.controlRenameProfile(a.id.rawValue, to: name))
            #expect(error?.code == .invalidProfile)
            #expect(error?.fieldErrors == [ControlFieldError(field: "name", message: ProfileFieldError.invalidDisplayName.text)])
            let saved = try await AppControlCreateTests.persisted(h)
            #expect(saved == [a, b])
        }
    }

    @Test("the longest name is accepted")
    func longestName() async throws {
        try await Self.with { h, a, _ in
            let name = String(repeating: "a", count: 80)
            #expect(Self.renamed(await h.model.controlRenameProfile(a.id.rawValue, to: name))?.name == name)
        }
    }

    enum Block: CaseIterable { case storage, cleanupRecords, loading, unknown, abandoned }

    @Test("the app refuses while it cannot save, for an unknown profile, and when nobody waits", arguments: Block.allCases)
    func blocked(_ block: Block) async throws {
        try await Self.with { h, a, b in
            var selector = a.id.rawValue, wanted = true
            let expected: ControlError
            switch block {
            case .storage:
                h.model.storeStatus = .unreadable(.unexpected)
                expected = ControlError(.profileRenameRefused, message: ProfileEditingBlock.storeUnavailable.text)
            case .cleanupRecords:
                h.model.manifestInRecovery = true
                expected = ControlError(.profileRenameRefused, message: ProfileEditingBlock.cleanupRecordsNeedRecovery.text)
            case .loading:
                h.model.storeStatus = .loading
                expected = ControlError(.notReady)
            case .unknown:
                selector = "Nope"
                expected = ControlError(.unknownProfile)
            case .abandoned:
                wanted = false
                expected = ControlError(.timedOut)
            }
            let answer = await h.model.controlRenameProfile(selector, to: "New") { [wanted] in wanted }
            #expect(Self.refusal(answer) == expected)
            let saved = try await AppControlCreateTests.persisted(h)
            #expect(saved == [a, b])
        }
    }

    @Test("a profile whose deletion began meanwhile is unknown")
    func deletedMeanwhile() async throws {
        try await Self.with { h, a, _ in
            try await h.model.profileStore.deleteProfile(id: a.id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])
            #expect(Self.refusal(await h.model.controlRenameProfile(a.id.rawValue, to: "New")) == ControlError(.unknownProfile))
        }
    }

    @Test("a name that another profile got meanwhile is ambiguous, although the list does not show it yet; the ID still works")
    func sharedMeanwhile() async throws {
        try await Self.with { h, a, _ in
            let twin = try UIFixtures.profile(a.displayName)
            try await h.model.profileStore.upsert(twin)
            #expect(!h.model.profiles.contains(twin))
            let error = Self.refusal(await h.model.controlRenameProfile(a.displayName, to: "New"))
            #expect(error?.code == .ambiguousProfile)
            #expect(error?.candidates == [a.id.rawValue, twin.id.rawValue])
            #expect(try await AppControlCreateTests.persisted(h).contains(a))
            #expect(Self.renamed(await h.model.controlRenameProfile(a.id.rawValue, to: "New")) != nil)
        }
    }

    @Test("a tool that stopped waiting before the write leaves the old name")
    func abandonedBeforeTheWrite() async throws {
        try await Self.with { h, a, b in
            let held = HeldWrite(answer: false)
            held.release()
            let answer = await h.model.controlRenameProfile(a.id.rawValue, to: "New") { held.stillWanted() }
            #expect(Self.refusal(answer) == ControlError(.timedOut))
            let saved = try await AppControlCreateTests.persisted(h)
            #expect(saved == [a, b])
            #expect(h.model.renaming.isEmpty)
        }
    }

    @Test("a write that fails is reported as possibly done")
    func saveFailure() async throws {
        try await Self.with { h, a, _ in
            let directory = h.rig.paths.storeDirectory.path
            try FileManager.default.setAttributes([.immutable: true], ofItemAtPath: directory)
            defer { try? FileManager.default.setAttributes([.immutable: false], ofItemAtPath: directory) }
            #expect(Self.refusal(await h.model.controlRenameProfile(a.id.rawValue, to: "New"))?.code == .profileSaveFailed)
            #expect(h.model.renaming.isEmpty)
        }
    }

    @Test("a write that fails after the new file is in place is possibly done, and the app shows the new name")
    func failsInPlace() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [a])
        let writer = AtomicFileWriter { if $0 == .afterRename { throw ProfileStoreError.ioFailure(code: EIO) } }
        let (_, model) = ClientIdentityUITests.observedModel(paths: paths, store: ProfileStore(paths: paths, migrators: [], writer: writer))
        await model.start()
        #expect(Self.refusal(await model.controlRenameProfile(a.id.rawValue, to: "New"))?.code == .profileSaveFailed)
        #expect(model.profiles.map(\.displayName) == ["New"])
        #expect(model.renaming.isEmpty)
    }

    // MARK: Editors

    @Test("an open editor of this profile refuses it, with and without changes, until it is closed", arguments: [false, true])
    func openEditor(isChanged: Bool) async throws {
        try await Self.with { h, a, b in
            let editor = try #require(h.model.editor(for: a.id))
            if isChanged { editor.typedName = "Typed" }
            let error = Self.refusal(await h.model.controlRenameProfile(a.id.rawValue, to: "New"))
            #expect(error?.code == .profileRenameRefused)
            #expect(error?.message == "This profile is open in the editor. Close the editor and try again.")
            let saved = try await AppControlCreateTests.persisted(h)
            #expect(saved == [a, b])
            #expect(Self.renamed(await h.model.controlRenameProfile(b.id.rawValue, to: "Other")) != nil)
            await editor.discard()
            #expect(Self.renamed(await h.model.controlRenameProfile(a.id.rawValue, to: "New")) != nil)
        }
    }

    @Test("the editor of a new profile is in the way only while it saves")
    func newProfileEditor() async throws {
        try await Self.with { h, a, _ in
            let editor = ProfileEditor(model: h.model, mode: .create)
            #expect(!h.model.isBeingEdited(a.id))
            #expect(Self.renamed(await h.model.controlRenameProfile(a.id.rawValue, to: "New")) != nil)
            withExtendedLifetime(editor) {}
        }
    }

    @Test("while the name is being written no editor opens for this profile, one of another does, and a second rename is told to wait", .offCooperativePool)
    func reservation() async throws {
        try await Self.with { h, a, b in
            let held = HeldWrite()
            defer { held.release() }
            let first = Task { await h.model.controlRenameProfile(a.id.rawValue, to: "New") { held.stillWanted() } }
            #expect(await eventually { held.isHeld })
            #expect(h.model.editor(for: a.id) == nil)
            let other = h.model.editor(for: b.id)
            #expect(other != nil)
            #expect(Self.refusal(await h.model.controlRenameProfile(a.id.rawValue, to: "Third")) == ControlError(.busy))
            held.release()
            #expect(Self.renamed(await first.value)?.name == "New")
            #expect(h.model.editor(for: a.id)?.typedName == "New")
        }
    }

    // MARK: Over the socket

    @Test("over the real socket and client: a rename, and a refused name")
    func overTheSocket() async throws {
        try await Self.with { h, a, _ in
            let base = try ShortTemporaryDirectory()
            defer { base.remove() }
            let location = ControlEndpointLocation(directory: base.path + "/ep")
            // Generous limits, as in the creation test.
            var limits = ControlServer.Limits.standard
            limits.requestTimeoutSeconds = 60
            let server = ControlServer(
                listener: try ControlListener(location: location), handler: AppControlHandler(model: h.model), limits: limits
            )
            try server.start()
            defer { _ = server.stop(timeout: 1, waitingFor: .followers) }
            let client = ControlSocketClient(location: location, answerTimeoutSeconds: 60)
            let selector = a.displayName
            let renamed = try await Task.detached { try client.renameProfile(selector, to: "New") }.value
            #expect(renamed == ControlProfileRenamed(id: a.id.rawValue, name: "New", nameShared: false))
            #expect(h.model.profiles.first?.displayName == "New")
            let refused = await Task.detached { () -> ControlClientError? in
                do throws(ControlClientError) { _ = try client.renameProfile("New", to: "a\nb"); return nil } catch { return error }
            }.value
            guard case .refused(let refusal)? = refused else { Issue.record("expected a refusal, got \(String(describing: refused))"); return }
            #expect(refusal.code == .invalidProfile)
        }
    }
}
