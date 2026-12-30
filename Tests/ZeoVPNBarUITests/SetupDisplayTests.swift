import Foundation
import ProfileStore
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #44: when the first-run page shows, what its steps say, and the way
/// from it to the normal window.
@Suite("First-run setup", .timeLimit(.minutes(1)))
@MainActor
struct SetupDisplayTests {
    private static let empty = SettledSidebar(profiles: [], pending: [])

    // MARK: Steps

    nonisolated static let statuses: [(HelperStatus, SetupDisplay.StepState)] = [
        (.notIncludedInThisBuild, .unavailable), (.notInstalled, .current), (.approvalRequired, .current),
        (.unreachableOrUntrusted, .current), (.notResponding, .current), (.incompatible, .current),
        (.unavailable, .current), (.paused, .current), (.ready(activeLeaseCount: 0), .done), (.removing, .current),
        (.removalIncomplete(profiles: nil), .current), (.removalNeedsAttention(.retryLimitReached), .current),
    ]

    @Test("each helper status gives the steps their states, and exactly its own actions", arguments: statuses)
    func steps(status: HelperStatus, helper: SetupDisplay.StepState) {
        let display = SetupDisplay(helperStatus: status)
        #expect(display.helper.state == helper)
        #expect(display.helperActions == status.actions)
        #expect(display.addVPN.state == (helper == .current ? .upcoming : .current))
        #expect(display.connect.state == (helper == .unavailable ? .unavailable : .upcoming))
        if helper != .done { #expect(display.helper.text == status.summary) }
        // At most one step is the current one.
        #expect([display.helper, display.addVPN, display.connect].filter { $0.state == .current }.count == 1)
    }

    @Test("a ready helper keeps its number of active leases")
    func leases() {
        for count: UInt16 in [0, 1, 2] {
            let status = HelperStatus.ready(activeLeaseCount: count)
            #expect(SetupDisplay(helperStatus: status).helper.text.hasPrefix(status.summary + " "))
        }
    }

    @Test("the steps say their number and state in words, and promise nothing that does not exist")
    func words() {
        let ready = SetupDisplay(helperStatus: .ready(activeLeaseCount: 0))
        #expect(ready.helper.accessibilityLabel == "Step 1 of 3, Install the helper, done")
        #expect(ready.addVPN.accessibilityLabel == "Step 2 of 3, Add your first VPN, current step")
        #expect(ready.connect.accessibilityLabel == "Step 3 of 3, Connect from the menu bar, comes later")
        let none = SetupDisplay(helperStatus: .notIncludedInThisBuild)
        #expect(none.connect.accessibilityLabel.hasSuffix("not available"))
        #expect(!none.connect.text.contains("switch"))
        let texts = [SetupDisplay.introduction, SetupDisplay.storage] + [ready, none].flatMap { [$0.helper.text, $0.addVPN.text, $0.connect.text] }
        for text in texts {
            for claim in ["route", "domain", "DNS", "check"] {
                #expect(!text.localizedCaseInsensitiveContains(claim), "\(text)")
            }
        }
    }

    @Test("two choices open the editor with their protocol; OpenVPN has none")
    func choices() {
        #expect(SetupChoice.allCases.map(\.preset) == [.globalProtect, .anyConnect, nil])
        #expect(SetupChoice.openVPN.text(importsCertificates: true) == "Not available yet")
        #expect(SetupChoice.openVPN.text(importsCertificates: true, importsOpenVPN: true).contains(".ovpn"))
        #expect(SetupChoice.anyConnect.text(importsCertificates: true).contains("certificate file"))
        #expect(SetupChoice.anyConnect.text(importsCertificates: false).contains("macOS 15"))
    }

    // MARK: When it applies

    @Test("only a ready store whose two lists were read and are empty shows the page")
    func applies() {
        func applies(_ store: StoreStatus = .ready, recovery: Bool = false, _ settled: SettledSidebar? = Self.empty, profiles: Int = 0, pending: Int = 0) -> Bool {
            SetupDisplay.applies(storeStatus: store, cleanupInRecovery: recovery, settled: settled, profiles: profiles, pendingDeletions: pending)
        }
        let id = ProfileID()
        #expect(applies())
        #expect(!applies(recovery: true))
        #expect(!applies(.loading))
        #expect(!applies(.unreadable(.unexpected)))
        #expect(!applies(.ready, nil))
        #expect(!applies(profiles: 1))
        #expect(!applies(pending: 1))
        #expect(!applies(.ready, SettledSidebar(profiles: [id], pending: [])))
        #expect(!applies(.ready, SettledSidebar(profiles: [], pending: [id])))
    }

    @Test("a cold start shows the page only without profiles")
    func coldStart() async throws {
        let none = try await UIHarness.make(start: false)
        #expect(!none.model.showsSetup)
        await none.model.start()
        #expect(none.model.showsSetup)
        let one = try await UIHarness.make(profiles: [try UIFixtures.profile(UIFixtures.nameA)])
        #expect(!one.model.showsSetup)
    }

    @Test("cleanup records in recovery keep the normal window")
    func recovery() async throws {
        let h = try await UIHarness.make(beforeLoad: { directory in
            try Data("{".utf8).write(to: directory.appendingPathComponent("cleanup-manifest.json"))
        })
        #expect(h.model.manifestInRecovery)
        #expect(!h.model.showsSetup)
    }

    @Test("recovery that is found later ends the page at once, before the lists are read again")
    func laterRecovery() async throws {
        let h = try await UIHarness.make()
        #expect(h.model.showsSetup)
        h.model.manifestInRecovery = true
        #expect(h.model.settledSidebar == Self.empty)
        #expect(!h.model.showsSetup)
    }

    @Test("deleting the last profile shows its pending deletion first, and the page once that is finished")
    func lastProfileDeleted() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: FakeEngineAdapter.loginPassword)
        h.backend.setDeleteFailure(-25244)
        await h.model.deleteProfile(a.id)
        #expect(h.model.pendingDeletions.map(\.id) == [a.id])
        #expect(!h.model.showsSetup)
        h.backend.setDeleteFailure(nil)
        await h.model.retryCleanup(a.id)
        #expect(h.model.pendingDeletions.isEmpty)
        #expect(h.model.showsSetup)
    }

    @Test("deleting the last profile with nothing left to clean up shows the page")
    func lastProfileDeletedAtOnce() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.deleteProfile(a.id)
        #expect(h.model.pendingDeletions.isEmpty)
        #expect(h.model.showsSetup)
    }

    // MARK: Failed reads

    @Test("after a failed read of the profiles, pending rows show but no page, until both are read again")
    func catalogFailure() async throws {
        let h = try await UIHarness.make()
        let model = h.model
        #expect(model.showsSetup)
        model.catalogReadFailed()
        #expect(!model.showsSetup)
        #expect(model.showPendingDeletions([], from: model.beginCleanupRead()))
        #expect(!model.showsSetup)
        let row = PendingDeletion(id: ProfileID(), name: nil, steps: [])
        #expect(model.showPendingDeletions([row], from: model.beginCleanupRead()))
        #expect(model.pendingDeletions == [row])
        #expect(model.settledSidebar == nil)
        await model.reloadLists()
        #expect(model.showsSetup)
    }

    @Test("an older read that succeeds after a newer one failed does not bring the page back")
    func cleanupFailure() async throws {
        let h = try await UIHarness.make()
        let model = h.model
        let older = model.beginCleanupRead()
        let newer = model.beginCleanupRead()
        model.cleanupReadFailed(newer)
        #expect(!model.showsSetup)
        #expect(!model.showPendingDeletions([], from: older))
        #expect(!model.showsSetup)
        await model.reloadCleanupLists()
        #expect(model.showsSetup)
        // The other way round: an older failure changes nothing.
        model.cleanupReadFailed(older)
        #expect(model.showsSetup)
    }

    // MARK: The editor

    @Test("a preset is the new profile's protocol; without one the editor starts as before")
    func preset() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        for preset in [OpenConnectProtocol.anyConnect, .globalProtect] {
            let editor = ProfileEditor(model: h.model, mode: .create, preset: preset)
            #expect(editor.draft.backend == .openConnect)
            #expect(editor.draft.openConnect?.engineProtocol == preset)
            // Portal or gateway stays the user's choice.
            #expect(editor.draft.openConnect?.gpEntry == nil)
        }
        #expect(ProfileEditor(model: h.model, mode: .create).draft == ProfileDraft())
        #expect(ProfileEditor(model: h.model, mode: .edit(a.id), preset: .globalProtect).draft == ProfileDraft(a))
    }

    private static func firstProfile(_ h: UIHarness) -> ProfileEditor {
        let editor = ProfileEditor(model: h.model, mode: .create, preset: .anyConnect)
        editor.typedName = "Work VPN"
        editor.draft.endpoints = [.init(host: "vpn.example.com", port: "443")]
        editor.draft.openConnect?.serverPins = [OpenConnectEditorTests.pin]
        return editor
    }

    @Test("a first save whose option is refused ends the page and keeps the editor on the saved profile")
    func refusedOption() async throws {
        let h = try await UIHarness.make(beforeLoad: { directory in
            try Data(#"{"schemaVersion":2}"#.utf8).write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(h.model.showsSetup)
        let editor = Self.firstProfile(h)
        editor.reconnectAutomatically = true
        #expect(await !editor.save())
        #expect(!h.model.showsSetup)
        let id = try #require(h.model.profiles.first?.id)
        #expect(editor.mode == .edit(id))
        #expect(editor.draft.displayName == "Work VPN")
        #expect(editor.formMessage == .reconnectOptionNotSaved(.localPreferences(.newerVersion)))
        editor.reconnectAutomatically = false
        #expect(await editor.save())
        #expect(h.model.profiles.map(\.id) == [id])
    }

    @Test("Save, and Save and connect, end the page", arguments: [false, true])
    func firstSave(connects: Bool) async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.firstProfile(h)
        if connects {
            let saved = try #require(await editor.saveAndConnect())
            _ = await saved.start.value
            await h.model.disconnect(saved.profileID)
        } else {
            #expect(await editor.save())
        }
        #expect(!h.model.showsSetup)
        #expect(h.model.profiles.map(\.displayName) == ["Work VPN"])
    }
}
