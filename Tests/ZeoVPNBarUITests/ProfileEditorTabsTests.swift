import Foundation
import os
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #43: errors in place, reordering, and Save and connect.
@Suite("Profile editor tabs", .timeLimit(.minutes(1)))
@MainActor
struct ProfileEditorTabsTests {
    private static func draft(_ rows: [(String, String)], name: String = "Profile A") -> ProfileDraft {
        ProfileDraft(displayName: name, endpoints: rows.map { .init(host: $0.0, port: $0.1) })
    }

    private static func editor(_ h: UIHarness, _ rows: [(String, String)], name: String = "Profile A") -> ProfileEditor {
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft = draft(rows, name: name)
        return editor
    }

    // MARK: Field errors

    @Test("typing an invalid port marks only that field; Save keeps the draft; fixing the port clears the mark")
    func typedPort() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.editor(h, [("vpn.example.com", "443"), ("vpn-b.example.com", "443")], name: "")
        #expect(editor.fieldErrorSummary == nil)
        editor.edit(.port(1)) { $0.endpoints[1].port = "84430" }
        // The empty name is invalid too, but was not edited.
        #expect(editor.fieldErrors == [.port(1): .invalidPort])
        #expect(editor.fieldErrors[.port(1)]?.text == "Enter a port from 1 to 65535.")
        #expect(editor.fieldErrorSummary == "1 field needs fixing")

        #expect(await editor.save() == false)
        #expect(editor.draft.endpoints[1].port == "84430")
        #expect(editor.fieldErrors == [.port(1): .invalidPort, .displayName: .invalidDisplayName])
        #expect(editor.fieldErrorSummary == "2 fields need fixing")

        editor.typedName = "Profile A"
        editor.edit(.port(1)) { $0.endpoints[1].port = "8443" }
        #expect(editor.fieldErrorSummary == nil)
        #expect(await editor.save())
    }

    @Test("an edit marks and clears a repeated server or pin on another row")
    func repeats() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.editor(h, [("vpn-a.example.com", "443"), ("vpn-b.example.com", "443")])
        editor.edit(.host(0)) { $0.endpoints[0].host = "vpn-b.example.com" }
        #expect(editor.fieldErrors == [.duplicate(1): .duplicateEndpoint])
        editor.edit(.port(0)) { $0.endpoints[0].port = "8443" }
        #expect(editor.fieldErrors.isEmpty)

        let other = "pin-sha256:" + String(repeating: "B", count: 42) + "A="
        editor.configureOpenConnect()
        editor.draft.openConnect?.serverPins = [other, OpenConnectEditorTests.pin]
        editor.edit(.serverPin(0)) { $0.openConnect?.serverPins[0] = OpenConnectEditorTests.pin }
        #expect(editor.fieldErrors == [.serverPin(1): .duplicateServerPin])
        editor.removePin(at: 0)
        #expect(editor.fieldErrors.isEmpty)
        #expect(editor.draft.openConnect?.serverPins == [OpenConnectEditorTests.pin])
    }

    @Test("adding a server or choosing GlobalProtect marks nothing that was not edited")
    func untouchedFieldsStayQuiet() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.editor(h, [("vpn.example.com", "443")])
        editor.configureOpenConnect()
        editor.addEndpoint()
        editor.addPin()
        editor.edit(nil) { $0.openConnect?.engineProtocol = .globalProtect }
        #expect(editor.fieldErrors.isEmpty)
        #expect(ProfileDraftValidator.validate(editor.draft).errors[.gpEntry] == .gpEntryRequired)
    }

    @Test("pins stop at the limit and a removed pin takes its error with it")
    func pins() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.editor(h, [("vpn.example.com", "443")])
        editor.addPin()
        #expect(editor.draft.openConnect == nil)
        editor.configureOpenConnect()
        for _ in 0..<10 { editor.addPin() }
        #expect(editor.draft.openConnect?.serverPins.count == OpenConnectSettings.maximumServerPins)
        editor.edit(.serverPin(2)) { $0.openConnect?.serverPins[2] = "pin-sha256:AAAA" }
        #expect(editor.fieldErrors == [.serverPin(2): .invalidServerPin])
        editor.removePin(at: 0)
        #expect(editor.fieldErrors == [.serverPin(1): .invalidServerPin])
        editor.removePin(at: 1)
        #expect(editor.fieldErrors.isEmpty)
    }

    // MARK: Order

    @Test("moving the second server above the first changes the saved order")
    func savedOrder() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.editor(h, [("vpn-a.example.com", "443")])
        editor.addEndpoint()
        editor.edit(.host(1)) { $0.endpoints[1].host = "vpn-b.example.com" }
        editor.edit(.port(1)) { $0.endpoints[1].port = "8443" }
        editor.moveEndpoint(from: 1, to: 0)
        #expect(await editor.save())
        #expect(h.model.profiles.first?.endpoints == [
            try VPNEndpoint(host: "vpn-b.example.com", port: 8443), try VPNEndpoint(host: "vpn-a.example.com", port: 443),
        ])
    }

    @Test("every move keeps shown errors on their rows and leaves untouched blank rows quiet")
    func movedErrors() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let count = 4
        for source in 0..<count {
            for destination in 0..<count {
                // Row 1 has a bad host, row 2 a bad port, row 3 is blank.
                let editor = Self.editor(h, [("vpn.example.com", "443"), ("", "1"), ("vpn-c.example.com", ""), ("", "3")])
                editor.edit(.host(1)) { $0.endpoints[1].host = "bad host" }
                editor.edit(.port(2)) { $0.endpoints[2].port = "0" }
                let before = editor.draft.endpoints
                editor.moveEndpoint(from: source, to: destination)
                let after = editor.draft.endpoints
                #expect(after[destination] == before[source])
                let host = try #require(after.firstIndex(of: before[1]))
                let port = try #require(after.firstIndex(of: before[2]))
                #expect(editor.fieldErrors == [.host(host): .invalidHost, .port(port): .invalidPort],
                        "move \(source) to \(destination)")
            }
        }
    }

    @Test("a repeat among three equal servers is reported on the first repeated row after any move or removal")
    func movedRepeats() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let same = ("vpn.example.com", "443")
        let editor = Self.editor(h, [same, same, same, ("vpn-d.example.com", "443")])
        #expect(await editor.save() == false)
        #expect(editor.fieldErrors == [.duplicate(1): .duplicateEndpoint])
        editor.moveEndpoint(from: 3, to: 1)
        #expect(editor.fieldErrors == [.duplicate(2): .duplicateEndpoint])
        editor.removeEndpoint(at: 0)
        #expect(editor.fieldErrors == [.duplicate(2): .duplicateEndpoint])
        editor.removeEndpoint(at: 2)
        #expect(editor.fieldErrors.isEmpty)
    }

    @Test("a drop moves only a row this editor offered from its current list")
    func drop() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let rows = [("vpn-a.example.com", "443"), ("vpn-b.example.com", "443")]
        let editor = Self.editor(h, rows)
        let original = editor.draft
        let payload = editor.endpointDragPayload(row: 1)
        for refused in ["", "vpn.example.com", editor.endpointDragPayload(row: 2),
                        Self.editor(h, rows).endpointDragPayload(row: 1)] {
            #expect(!editor.dropEndpoint(refused, onto: 0))
        }
        #expect(!editor.dropEndpoint(payload, onto: 1))
        #expect(!editor.dropEndpoint(payload, onto: 2))
        #expect(editor.draft == original)
        #expect(editor.dropEndpoint(payload, onto: 0))
        #expect(editor.draft.endpoints.map(\.host) == ["vpn-b.example.com", "vpn-a.example.com"])
        // The list changed, so the same drag no longer names a row.
        #expect(!editor.dropEndpoint(payload, onto: 0))
    }

    // MARK: Save and connect

    @Test("Save and connect saves a new profile and starts its attempt")
    func saveAndConnect() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.editor(h, [("vpn.example.com", "443")])
        #expect(editor.offersSaveAndConnect)
        let saved = try #require(await editor.saveAndConnect())
        #expect(h.model.profiles.map(\.id) == [saved.profileID])
        guard case .started(let attempt)? = await saved.start.value else {
            Issue.record("no attempt was started")
            return
        }
        #expect(await h.model.coordinator.state(of: saved.profileID).attemptID == attempt)
        await h.model.disconnect(saved.profileID)
    }

    @Test("an invalid or refused save connects nothing and keeps the draft")
    func refusedSave() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let invalid = Self.editor(h, [("vpn.example.com", "84430")])
        let typed = invalid.draft
        #expect(await invalid.saveAndConnect() == nil)
        #expect(invalid.draft == typed)
        #expect(invalid.fieldErrorSummary == "1 field needs fixing")

        let gone = ProfileEditor(model: h.model, mode: .edit(profile.id))
        await h.model.deleteProfile(profile.id)
        #expect(await gone.saveAndConnect() == nil)
        #expect(gone.formMessage == .profileStore(.profileNotFound))
        #expect(h.model.runtimeStates.values.allSatisfy { $0.attemptID == nil })
    }

    @Test("when Connect is unavailable the profile stays saved, nothing starts, and the status has the reason")
    func unavailable() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        h.model.helperStatus = .unavailable
        let editor = Self.editor(h, [("vpn.example.com", "443")])
        let saved = try #require(await editor.saveAndConnect())
        #expect(await saved.start.value == nil)
        let profile = try #require(h.model.profiles.first { $0.id == saved.profileID })
        #expect(h.model.connectControl(for: profile) == .unavailable(.helperNotReady))
        #expect(await h.model.coordinator.state(of: profile.id).attemptID == nil)

        let openVPN = Self.editor(h, [("vpn.example.com", "443")])
        openVPN.draft.backend = .openVPN
        let second = try #require(await openVPN.saveAndConnect())
        #expect(await second.start.value == nil)
        let other = try #require(h.model.profiles.first { $0.id == second.profileID })
        #expect(h.model.connectControl(for: other) == .notInstalled(.openVPN))
    }

    @Test("a profile that was replaced or removed after its save is not connected")
    func replacedAfterSave() async throws {
        let saved = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [saved])
        defer { try? FileManager.default.removeItem(at: h.base) }
        // The store already holds a newer version; the list still has the old.
        let newer = try VPNProfile(id: saved.id, displayName: saved.displayName, backend: saved.backend,
                                   endpoints: [VPNEndpoint(host: "192.0.2.1", port: 443)])
        try await h.model.profileStore.upsert(newer)
        #expect(h.model.profiles == [saved])
        #expect(await h.model.connectOnceChecked(saved) == nil)
        await h.model.reloadLists()
        #expect(await h.model.connectOnceChecked(saved) == nil)
        await h.model.deleteProfile(saved.id)
        #expect(await h.model.connectOnceChecked(newer) == nil)
        #expect(await h.model.coordinator.state(of: saved.id).attemptID == nil)
        #expect(h.model.runtimeStates.values.allSatisfy { $0.attemptID == nil })
    }

    @Test("a Disconnect while Save and connect still checks the settings stops the connect")
    func disconnectDuringTheCheck() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        // A check that has started and has no result yet.
        h.model.profileReadiness[profile.id] = nil
        h.model.readinessGeneration &+= 1
        let connecting = Task { await h.model.connectOnceChecked(profile) }
        #expect(await eventually { !h.model.readinessWaiters.isEmpty })
        await h.model.disconnect(profile.id)
        await h.model.reloadReadiness()
        #expect(await connecting.value == .withdrawn)
        #expect(await h.model.coordinator.state(of: profile.id).attemptID == nil)
        #expect(h.model.profileMessages[profile.id] == nil)
    }

    // MARK: Automatic reconnect

    @Test("the reconnect option is off for a new profile, saved with it, and shown and cleared by a later edit")
    func reconnectOption() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.editor(h, [("vpn.example.com", "443")])
        #expect(!editor.reconnectAutomatically)
        editor.reconnectAutomatically = true
        #expect(await editor.save())
        let id = try #require(h.model.profiles.first?.id)
        #expect(h.model.localPreferences?.reconnectAutomatically(id) == true)

        let edit = ProfileEditor(model: h.model, mode: .edit(id))
        #expect(edit.reconnectAutomatically)
        edit.reconnectAutomatically = false
        #expect(await edit.save())
        #expect(h.model.localPreferences?.reconnectAutomatically(id) == false)
    }

    @Test("a refused option keeps the editor open on the saved profile, so another Save creates no second one")
    func refusedReconnectOption() async throws {
        let h = try await UIHarness.make(beforeLoad: { directory in
            try Data(#"{"schemaVersion":2}"#.utf8).write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.editor(h, [("vpn.example.com", "443")])
        editor.reconnectAutomatically = true
        #expect(await editor.saveAndConnect() == nil)
        #expect(editor.formMessage == .reconnectOptionNotSaved(.localPreferences(.newerVersion)))
        let id = try #require(h.model.profiles.first?.id)
        #expect(editor.mode == .edit(id))
        #expect(editor.title == "Edit Profile A")
        #expect(await h.model.coordinator.state(of: id).attemptID == nil)

        editor.reconnectAutomatically = false
        #expect(await editor.save())
        #expect(h.model.profiles.map(\.id) == [id])
    }

    @Test("an option whose write failed after the rename is written again by the next Save, unless a newer settings file replaced it",
          arguments: [false, true])
    func unconfirmedReconnectOption(replacedByNewerFile: Bool) async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [profile])
        let file = paths.localPreferencesFile
        let fail = OSAllocatedUnfairLock(initialState: true)
        // The file exists only once the option itself has been renamed.
        let writer = AtomicFileWriter(failureHook: { phase in
            guard phase == .afterRename, fail.withLock({ $0 }), FileManager.default.fileExists(atPath: file.path) else { return }
            throw ProfileStoreError.writeVerificationFailed
        })
        let store = ProfileStore(paths: paths, migrators: [], writer: writer)
        let (_, model) = ClientIdentityUITests.observedModel(paths: paths, store: store)
        await model.start()
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        editor.reconnectAutomatically = true
        #expect(await !editor.save())
        #expect(editor.formMessage == .reconnectOptionUnconfirmed(.profileStore(.writeVerificationFailed)))
        #expect(model.localPreferences?.reconnectAutomatically(profile.id) == true)

        fail.withLock { $0 = false }
        if replacedByNewerFile {
            let newer = Data(#"{"schemaVersion":2}"#.utf8)
            try newer.write(to: file)
            #expect(await !editor.save())
            #expect(editor.formMessage == .reconnectOptionNotSaved(.localPreferences(.newerVersion)))
            // Off is what the newer file counts as, so nothing is left to write.
            editor.reconnectAutomatically = false
            #expect(await editor.save())
            #expect(try Data(contentsOf: file) == newer)
            return
        }
        // Without the file, only a new write can bring the option back.
        try FileManager.default.removeItem(at: file)
        #expect(await editor.save())
        #expect(FileManager.default.fileExists(atPath: file.path))
        #expect(model.localPreferences?.reconnectAutomatically(profile.id) == true)
    }

    @Test("an editor dismissed while Save and connect still saves the option keeps the profile and connects nothing")
    func dismissedDuringTheOption() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (gate, open) = AsyncStream.makeStream(of: Void.self)
        defer { open.finish() }
        var held = false
        h.model.beforePreferencesReadback = {
            held = true
            for await _ in gate {}
        }
        let editor = Self.editor(h, [("vpn.example.com", "443")])
        editor.reconnectAutomatically = true
        let saving = Task { await editor.saveAndConnect() }
        #expect(await eventually { held })
        await editor.discard()
        open.finish()
        #expect(await saving.value == nil)
        let id = try #require(h.model.profiles.first?.id)
        #expect(h.model.localPreferences?.reconnectAutomatically(id) == true)
        #expect(await h.model.coordinator.state(of: id).attemptID == nil)
    }

    @Test("a check that ended without a result for the profile is run again")
    func missingResultIsChecked() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        h.model.profileReadiness[profile.id] = nil
        guard case .started? = await h.model.connectOnceChecked(profile) else {
            Issue.record("no attempt was started")
            return
        }
        await h.model.disconnect(profile.id)
    }

    @Test("with an active attempt only Save is offered, and Save and connect does nothing")
    func activeAttempt() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        await h.model.connect(profile.id)
        #expect(await h.awaitState(profile.id) { $0.attemptID != nil })
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.typedName = UIFixtures.nameB
        #expect(!editor.offersSaveAndConnect)
        #expect(await editor.saveAndConnect() == nil)
        #expect(h.model.profiles == [profile])
        #expect(await editor.save())
        #expect(h.model.profiles.first?.displayName == UIFixtures.nameB)
        await h.model.disconnect(profile.id)
        #expect(await h.awaitState(profile.id) { $0.attemptID == nil })
        #expect(editor.offersSaveAndConnect)
    }

    // MARK: Tabs

    @Test("a tab keeps its width when it is selected or marked")
    func tabWidth() {
        for tab in ProfileEditorTab.allCases {
            let widths = [(false, false), (true, false), (false, true), (true, true)].map { isSelected, isMarked in
                NSHostingView(rootView: EditorTabLabel(title: tab.title, isSelected: isSelected, isMarked: isMarked)).fittingSize.width
            }
            #expect(widths[0] > 0 && Set(widths).count == 1)
        }
    }

    @Test("the arrow keys go to the tab beside, and stop at either end")
    func arrowKeys() {
        let tabs = ProfileEditorTab.allCases
        func next(_ tab: ProfileEditorTab, _ forward: Bool) -> ProfileEditorTab? { ProfileEditorView.tab(beside: tab, in: tabs, forward: forward) }
        #expect(next(.general, true) == .signInAndTrust && next(.routes, false) == .signInAndTrust && next(.routes, true) == .checks)
        #expect(next(.general, false) == nil && next(.checks, true) == nil)
        #expect(ProfileEditorView.tab(beside: .routes, in: [.general, .signInAndTrust], forward: false) == nil)
    }

    @Test("each field belongs to the tab that shows it, and the title names the opened profile")
    func tabs() async throws {
        let general: [ProfileField] = [.displayName, .endpointCount, .host(0), .port(0), .duplicate(0), .username, .gpEntry]
        let trust: [ProfileField] = [.authGroup, .serverPinCount, .serverPin(0), .clientIdentity]
        #expect(general.allSatisfy { ProfileEditorTab(showing: $0) == .general })
        #expect(trust.allSatisfy { ProfileEditorTab(showing: $0) == .signInAndTrust })
        #expect(ProfileEditorTab(showing: .leftOutRoutes) == .routes)

        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let edit = ProfileEditor(model: h.model, mode: .edit(profile.id))
        edit.typedName = UIFixtures.nameB
        #expect(edit.title == "Edit " + UIFixtures.nameA)
        #expect(edit.needsConfiguration)
        #expect(ProfileEditor(model: h.model, mode: .create).title == "New VPN")
    }
}
