import AppKit
import Foundation
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #49: the Settings page.
@Suite("Settings page", .timeLimit(.minutes(1)))
@MainActor
struct SettingsPageTests {
    @Test("every setting has exactly one checkbox, off only for profile names, and none can change before the settings are read")
    func defaults() {
        let display = SettingsDisplay(preferences: nil, permission: .allowed)
        let rows = display.general + display.notifications + display.sounds
        #expect(rows.count == AppPreference.allCases.count && Set(rows.map(\.preference)) == Set(AppPreference.allCases))
        #expect(rows.filter { !$0.isOn }.map(\.preference) == [.showProfileNamesInNotifications])
        #expect(!display.canChange)
    }

    @Test("a permission that is missing is explained, and System Settings offered only when it was denied")
    func permission() {
        let notes = [NotificationPermission.allowed, .notAsked, .denied].map { SettingsDisplay(preferences: nil, permission: $0).permission }
        #expect(notes[0] == nil)
        #expect(notes[1]?.offersSystemSettings == false)
        #expect(notes[2]?.offersSystemSettings == true)
        // One note is enough when no notification is allowed at all.
        let off = [NotificationPermission.allowed, .denied].map { SettingsDisplay(preferences: nil, permission: $0, isSoundOff: true).isSoundOff }
        #expect(off == [true, false])
    }

    @Test("a checkbox shows the stored value")
    func change() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        for preference in AppPreference.allCases {
            let value = !preference.defaultValue
            #expect(await h.model.setAppPreference(preference, to: value) == nil)
            let display = SettingsDisplay(preferences: h.model.localPreferences, permission: .allowed)
            #expect((display.general + display.notifications + display.sounds).first { $0.preference == preference }?.isOn == value)
            #expect(display.canChange)
        }
    }

    /// PRD #100.
    @Test("the schedule for new checks reaches the form of a new check, and no check that exists")
    func newCheckSchedule() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks)
        #expect(checks.newCheckSchedule == .one && CheckDisplay.noChecks(newCheckSchedule: nil).contains("only when you ask"))
        let saved = try ChecksModelTests.check(1)
        await checks.save(saved)
        for schedule in CheckDefinition.Schedule.allCases {
            #expect(await h.model.setNewCheckSchedule(schedule) == nil)
            #expect(SettingsDisplay(preferences: h.model.localPreferences, permission: .allowed).newCheckSchedule == schedule)
            #expect(checks.newCheckSchedule == schedule && CheckForm(schedule: checks.newCheckSchedule).schedule == schedule)
            #expect(CheckDisplay.noChecks(newCheckSchedule: schedule).contains(schedule == .one ? "every minute," : "every \(schedule.rawValue) minutes,"))
        }
        #expect(checks.checks == [saved] && CheckForm(saved).schedule == nil)
        #expect(await h.model.setNewCheckSchedule(nil) == nil)
        #expect(checks.newCheckSchedule == nil)
    }

    private struct OpenForm: View {
        let checks: ChecksModel
        let made: (CheckDefinition.Schedule?) -> Void

        var body: some View {
            made(checks.newCheckSchedule)
            return CheckFormView(model: checks, check: nil)
        }
    }

    @Test("a setting that changes behind an open form leaves it without unsaved changes")
    func newCheckScheduleBehindAForm() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks)
        let sheet = QuitSheet()
        sheet.hasUnsavedChanges = true
        var made: CheckDefinition.Schedule??
        let host = NSHostingView(rootView: OpenForm(checks: checks) { made = $0 }.environment(sheet))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 520), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return !sheet.hasUnsavedChanges })
        checks.newCheckSchedule = .five
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return made == .some(.five) })
        for _ in 0..<20 { host.layoutSubtreeIfNeeded(); await Task.yield() }
        #expect(!sheet.hasUnsavedChanges)
    }

    @Test("a refused change was not saved; a write that failed after the rename is unconfirmed and shows the new value")
    func failures() async throws {
        let refused = try await UIHarness.make(beforeLoad: { directory in
            try Data(#"{"schemaVersion":2}"#.utf8).write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        defer { try? FileManager.default.removeItem(at: refused.base) }
        let refusal = try #require(await refused.model.setAppPreference(.notifyWhenEnded, to: false))
        #expect(refusal == .localPreferences(.newerVersion))
        #expect(SettingsDisplay.saveProblem(refusal).hasPrefix("The setting was not saved. "))
        #expect(refused.model.localPreferences?.isOn(.notifyWhenEnded) == true)

        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [])
        let file = paths.localPreferencesFile
        let writer = AtomicFileWriter(failureHook: { phase in
            guard phase == .afterRename, FileManager.default.fileExists(atPath: file.path) else { return }
            throw ProfileStoreError.writeVerificationFailed
        })
        let (_, model) = ClientIdentityUITests.observedModel(paths: paths, store: ProfileStore(paths: paths, migrators: [], writer: writer))
        await model.start()
        let failure = try #require(await model.setAppPreference(.notifyWhenEnded, to: false))
        #expect(SettingsDisplay.saveProblem(failure).hasPrefix("Saving the setting could not be confirmed. "))
        #expect(model.localPreferences?.isOn(.notifyWhenEnded) == false)
    }

    @Test("the page builds over a real model")
    func builds() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let host = NSHostingView(rootView: SettingsPageView(model: h.model))
        host.frame = NSRect(x: 0, y: 0, width: 640, height: 700)
        host.layoutSubtreeIfNeeded()
        #expect(host.fittingSize.width > 0)
    }

    @Test("settings page images", .enabled(if: renderDirectory != nil))
    func images() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            try PopoverRenderTests.write(SettingsPageView(model: h.model).padding().frame(width: 640), "settings", appearance)
        }
    }
}
