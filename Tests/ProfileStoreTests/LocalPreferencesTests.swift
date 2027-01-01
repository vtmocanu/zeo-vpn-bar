import Foundation
import Testing
import VPNCore
@testable import ProfileStore

/// A store with profiles A and B whose profile file can be made unreadable,
/// and whose writer fails on demand.
private struct PreferencesHarness {
    let base = Fixtures.makeBase()
    let files: StoreFiles
    let idA: ProfileID
    let idB: ProfileID
    private let faults = Faults()

    /// The phases to fail at, consumed by the next writes in order.
    private final class Faults: @unchecked Sendable {
        private let lock = NSLock()
        private var pending: [AtomicFileWriter.Phase] = []

        func add(_ phase: AtomicFileWriter.Phase) { lock.withLock { pending.append(phase) } }
        func check(_ phase: AtomicFileWriter.Phase) throws {
            try lock.withLock {
                guard pending.first == phase else { return }
                pending.removeFirst()
                throw ProfileStoreError.ioFailure(code: EIO)
            }
        }
    }

    init() async throws {
        files = StoreFiles(base: base)
        idA = try #require(ProfileID(rawValue: Fixtures.idA))
        idB = try #require(ProfileID(rawValue: Fixtures.idB))
        let store = try await open()
        try await store.upsert(Fixtures.profile(id: Fixtures.idA, name: "Work VPN"))
        try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "Profile B"))
    }

    var file: URL { files.paths.localPreferencesFile }

    func open() async throws -> ProfileStore {
        let faults = faults
        let writer = AtomicFileWriter(failureHook: { try faults.check($0) })
        let store = ProfileStore(paths: files.paths, migrators: [], writer: writer)
        try await store.load()
        return store
    }

    func failNextWrite(at phase: AtomicFileWriter.Phase) {
        faults.add(phase)
    }

    func write(_ text: String) throws { try Data(text.utf8).write(to: file) }
    func text() throws -> String { String(decoding: try Data(contentsOf: file), as: UTF8.self) }
    func corruptProfiles() throws { try files.writeProfiles("not json") }

    func keptCopies() throws -> [Data] {
        try FileManager.default.contentsOfDirectory(at: files.paths.storeDirectory, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("local-preferences.corrupt-") }
            .map { try Data(contentsOf: $0) }
    }

    /// Both profiles with the option on, plus keys this build does not know.
    func writeFlagsAndUnknownKeys() throws {
        try write("""
        {"app":{"later":[1,2.50,null]},"future":true,"profiles":{\
        "\(Fixtures.idA)":{"automatic":{"connectAtLogin":true,"laterFlag":true,"reconnectAutomatically":true},"label":"a \\"b\\" \\u0001\\n"},\
        "\(Fixtures.idB)":{"automatic":{"reconnectAutomatically":true}}},"schemaVersion":1}
        """)
    }
}

@Test
func aMissingPreferencesFileReadsAsDefaultsAndLoadingWritesNothing() async throws {
    let h = try await PreferencesHarness()
    let store = try await h.open()
    let preferences = await store.localPreferences
    #expect(preferences.condition == .ready)
    #expect(!preferences.reconnectAutomatically(h.idA))
    #expect(!FileManager.default.fileExists(atPath: h.file.path))
}

@Test
func theOptionIsKeptPerProfileAcrossAReload() async throws {
    let h = try await PreferencesHarness()
    try await h.open().setReconnectAutomatically(true, for: h.idA)
    #expect(try h.text() == """
    {"app":{},"profiles":{"\(Fixtures.idA)":{"automatic":{"reconnectAutomatically":true}}},"schemaVersion":1}
    """)
    let mode = try FileManager.default.attributesOfItem(atPath: h.file.path)[.posixPermissions] as? Int
    #expect(mode == 0o600)

    let store = try await h.open()
    #expect(await store.localPreferences.reconnectAutomatically(h.idA))
    #expect(await !store.localPreferences.reconnectAutomatically(h.idB))
    try await store.setReconnectAutomatically(false, for: h.idA)
    #expect(await !store.localPreferences.reconnectAutomatically(h.idA))
}

@Test
func aHiddenProfileStaysHiddenUntilItIsShownAgainOrDeleted() async throws {
    let h = try await PreferencesHarness()
    try h.write("""
    {"profiles":{"\(Fixtures.idA)":{"later":1},"\(Fixtures.idB)":{"hiddenInPopup":"yes"}},"schemaVersion":1}
    """)
    var store = try await h.open()
    #expect(await !store.localPreferences.isHiddenInPopup(h.idA))
    #expect(await !store.localPreferences.isHiddenInPopup(h.idB))
    try await store.setHiddenInPopup(true, for: h.idA)
    #expect(try h.text() == """
    {"profiles":{"\(Fixtures.idA)":{"hiddenInPopup":true,"later":1},"\(Fixtures.idB)":{"hiddenInPopup":"yes"}},"schemaVersion":1}
    """)
    // A restore turns off what the app does by itself, and only that.
    try h.corruptProfiles()
    store = try await h.open()
    try await store.restoreFromValidatedBackup()
    #expect(await store.localPreferences.isHiddenInPopup(h.idA))
    try await store.setHiddenInPopup(false, for: h.idA)
    #expect(await !store.localPreferences.isHiddenInPopup(h.idA))

    let stranger = try #require(ProfileID(rawValue: Fixtures.idC))
    await #expect(throws: ProfileStoreError.profileNotFound) { try await store.setHiddenInPopup(true, for: stranger) }

    // A deleted profile's setting is not read any more, and the next change drops it from the file.
    try await store.setHiddenInPopup(true, for: h.idA)
    try await store.deleteProfile(id: h.idA, cleanupSteps: [])
    #expect(await !store.localPreferences.isHiddenInPopup(h.idA))
    try await store.setHiddenInPopup(true, for: h.idB)
    #expect(try h.text() == """
    {"profiles":{"\(Fixtures.idB)":{"hiddenInPopup":true}},"schemaVersion":1}
    """)

    try h.write(#"{"schemaVersion":2}"#)
    await #expect(throws: LocalPreferencesError.newerVersion) { try await store.setHiddenInPopup(true, for: h.idB) }
}

@Test
func anOverlapIsTurnedOffOncePerPairAndGoesWithEitherProfile() async throws {
    let h = try await PreferencesHarness()
    var store = try await h.open()
    #expect(await store.localPreferences.dismissedOverlap(h.idA, h.idB) == nil)
    try await store.setDismissedOverlap("one", h.idA, h.idB)
    try await store.setDismissedOverlap("two", h.idB, h.idA)
    store = try await h.open()
    #expect(await store.localPreferences.dismissedOverlap(h.idA, h.idB) == "two")
    #expect(await store.localPreferences.dismissedOverlap(h.idB, h.idA) == "two")
    let stranger = try #require(ProfileID(rawValue: Fixtures.idC))
    await #expect(throws: ProfileStoreError.profileNotFound) { try await store.setDismissedOverlap("three", h.idA, stranger) }

    // The entry sits with one of the two; deleting either one drops it.
    let saved = try Data(contentsOf: h.file)
    for deleted in [h.idA, h.idB] {
        let h = try await PreferencesHarness()
        try saved.write(to: h.file)
        let store = try await h.open()
        try await store.deleteProfile(id: deleted, cleanupSteps: [])
        #expect(await store.localPreferences.dismissedOverlap(h.idA, h.idB) == nil)
        try await store.setHiddenInPopup(true, for: deleted == h.idA ? h.idB : h.idA)
        #expect(try !h.text().contains(deleted.rawValue) && !h.text().contains("two"))
    }
}

@Test
func theShareAtWhichAWarningWasTurnedOffIsKeptAndGoesWithTheProfile() async throws {
    let h = try await PreferencesHarness()
    var store = try await h.open()
    #expect(await store.localPreferences.dismissedShare(of: h.idA) == nil)
    try await store.setDismissedShare(23, of: h.idA)
    store = try await h.open()
    #expect(await store.localPreferences.dismissedShare(of: h.idA) == 23)
    #expect(await store.localPreferences.dismissedShare(of: h.idB) == nil)
    let stranger = try #require(ProfileID(rawValue: Fixtures.idC))
    await #expect(throws: ProfileStoreError.profileNotFound) { try await store.setDismissedShare(23, of: stranger) }
    try await store.deleteProfile(id: h.idA, cleanupSteps: [])
    #expect(await store.localPreferences.dismissedShare(of: h.idA) == nil)

    for wrong in [#""23""#, "101", "-1", "2.5", "true"] {
        try h.write(#"{"profiles":{"\#(Fixtures.idB)":{"dismissedShare":\#(wrong)}},"schemaVersion":1}"#)
        store = try await h.open()
        #expect(await store.localPreferences.condition == .ready)
        #expect(await store.localPreferences.dismissedShare(of: h.idB) == nil)
    }
}

@Test
func anUnknownProfileCannotGetTheOption() async throws {
    let h = try await PreferencesHarness()
    let store = try await h.open()
    let stranger = try #require(ProfileID(rawValue: Fixtures.idC))
    await #expect(throws: ProfileStoreError.profileNotFound) {
        try await store.setReconnectAutomatically(true, for: stranger)
    }
}

@Test
func anEditKeepsKeysThisBuildDoesNotKnow() async throws {
    let h = try await PreferencesHarness()
    try h.writeFlagsAndUnknownKeys()
    let before = try h.text()
    let store = try await h.open()
    try await store.setReconnectAutomatically(true, for: h.idA)
    #expect(try h.text() == before)
    try await store.setReconnectAutomatically(false, for: h.idB)
    #expect(try h.text() == before.replacingOccurrences(
        of: #""\#(Fixtures.idB)":{"automatic":{"reconnectAutomatically":true}}"#,
        with: #""\#(Fixtures.idB)":{"automatic":{"reconnectAutomatically":false}}"#
    ))
}

@Test
func aWrongTypeReadsAsTheDefault() async throws {
    let h = try await PreferencesHarness()
    try h.write("""
    {"profiles":{"\(Fixtures.idA)":{"automatic":{"reconnectAutomatically":1}},"\(Fixtures.idB)":7},"schemaVersion":1}
    """)
    let store = try await h.open()
    #expect(await store.localPreferences.condition == .ready)
    #expect(await !store.localPreferences.reconnectAutomatically(h.idA))
    #expect(await !store.localPreferences.reconnectAutomatically(h.idB))
}

@Test(arguments: ["", "not json", "[]", #"{"schemaVersion":0}"#, #"{"schemaVersion":1,"profiles":[]}"#])
func anUnreadableFileIsKeptAsideAtTheFirstChange(contents: String) async throws {
    let h = try await PreferencesHarness()
    try h.write(contents)
    let store = try await h.open()
    #expect(await store.state == .ready)
    #expect(await store.localPreferences.condition == .unreadable)
    #expect(try h.text() == contents)
    #expect(try h.keptCopies().isEmpty)

    try await store.setReconnectAutomatically(true, for: h.idA)
    #expect(try h.keptCopies() == [Data(contents.utf8)])
    #expect(await store.localPreferences.condition == .ready)
    #expect(await store.localPreferences.reconnectAutomatically(h.idA))
}

@Test
func anOversizeFileIsUnreadableAndKeptWhole() async throws {
    let h = try await PreferencesHarness()
    let large = String(repeating: " ", count: LocalPreferencesTree.maximumFileBytes) + #"{"schemaVersion":1}"#
    try h.write(large)
    let store = try await h.open()
    #expect(await store.localPreferences.condition == .unreadable)
    try await store.setReconnectAutomatically(true, for: h.idA)
    #expect(try h.keptCopies() == [Data(large.utf8)])
}

@Test
func anUnreadableFileThatCannotBeKeptIsNotReplaced() async throws {
    let h = try await PreferencesHarness()
    let target = h.base.appendingPathComponent("elsewhere.json")
    try Data("{}".utf8).write(to: target)
    try FileManager.default.createSymbolicLink(at: h.file, withDestinationURL: target)
    let store = try await h.open()
    await #expect(throws: (any Error).self) { try await store.setReconnectAutomatically(true, for: h.idA) }
    #expect(try FileManager.default.destinationOfSymbolicLink(atPath: h.file.path) == target.path)
}

@Test
func aNewerFileReadsAsDefaultsAndIsNotChanged() async throws {
    let h = try await PreferencesHarness()
    let newer = #"{"schemaVersion":2,"profiles":{"\#(Fixtures.idA)":{"automatic":{"reconnectAutomatically":true}}}}"#
    try h.write(newer)
    let store = try await h.open()
    #expect(await store.localPreferences.condition == .newerVersion)
    #expect(await !store.localPreferences.reconnectAutomatically(h.idA))
    await #expect(throws: LocalPreferencesError.newerVersion) {
        try await store.setReconnectAutomatically(true, for: h.idA)
    }
    #expect(try h.text() == newer)
}

@Test
func aChangeThatWouldExceedTheBoundIsRefused() async throws {
    let h = try await PreferencesHarness()
    let filler = String(repeating: "x", count: LocalPreferencesTree.maximumFileBytes - 60)
    let full = #"{"app":{"f":"\#(filler)"},"profiles":{},"schemaVersion":1}"#
    try h.write(full)
    let store = try await h.open()
    #expect(await store.localPreferences.condition == .ready)
    await #expect(throws: LocalPreferencesError.tooLarge) {
        try await store.setReconnectAutomatically(true, for: h.idA)
    }
    #expect(try h.text() == full)
}

@Test
func entriesOfUnknownProfilesGoWithTheNextEditButNotDuringRecovery() async throws {
    let h = try await PreferencesHarness()
    try h.write("""
    {"profiles":{"\(Fixtures.idA)":{"automatic":{"reconnectAutomatically":true}},"\(Fixtures.idC)":{}},"schemaVersion":1}
    """)
    let store = try await h.open()
    try await store.setReconnectAutomatically(true, for: h.idB)
    #expect(try !h.text().contains(Fixtures.idC))
    #expect(await store.localPreferences.reconnectAutomatically(h.idA))

    try h.corruptProfiles()
    let recovering = try await h.open()
    #expect(await recovering.localPreferences.reconnectAutomatically(h.idA))
}

@Test
func aWriteThatFailsAfterTheRenameIsReadBack() async throws {
    let h = try await PreferencesHarness()
    let store = try await h.open()
    h.failNextWrite(at: .afterRename)
    await #expect(throws: (any Error).self) { try await store.setReconnectAutomatically(true, for: h.idA) }
    #expect(await store.localPreferences.reconnectAutomatically(h.idA))
    h.failNextWrite(at: .beforeRename)
    await #expect(throws: (any Error).self) { try await store.setReconnectAutomatically(false, for: h.idA) }
    #expect(await store.localPreferences.reconnectAutomatically(h.idA))
}

@Test
func connectAtLoginIsOffByDefaultAndKeptPerProfile() async throws {
    let h = try await PreferencesHarness()
    let store = try await h.open()
    #expect(await !store.localPreferences.connectAtLogin(h.idA))
    try await store.setConnectAtLogin(true, for: h.idA)
    let next = try await h.open()
    #expect(await next.localPreferences.connectAtLogin(h.idA))
    #expect(await !next.localPreferences.connectAtLogin(h.idB))
    #expect(await !next.localPreferences.reconnectAutomatically(h.idA))
    try await next.setConnectAtLogin(false, for: h.idA)
    #expect(await !next.localPreferences.connectAtLogin(h.idA))
}

// MARK: Restoring profiles

@Test
func aRestoreClearsEveryAutomaticFlagAndKeepsTheRest() async throws {
    let h = try await PreferencesHarness()
    try h.writeFlagsAndUnknownKeys()
    try h.corruptProfiles()
    let store = try await h.open()
    try await store.restoreFromValidatedBackup()

    #expect(await store.state == .ready)
    #expect(await !store.localPreferences.reconnectAutomatically(h.idA))
    #expect(await !store.localPreferences.connectAtLogin(h.idA))
    #expect(try h.text() == """
    {"app":{"later":[1,2.50,null]},"future":true,"profiles":{\
    "\(Fixtures.idA)":{"label":"a \\"b\\" \\u0001\\n"},"\(Fixtures.idB)":{}},"schemaVersion":1}
    """)
}

@Test
func aRestoreWithoutAPreferencesFileCreatesNone() async throws {
    let h = try await PreferencesHarness()
    try h.corruptProfiles()
    let store = try await h.open()
    try await store.restoreFromValidatedBackup()
    #expect(!FileManager.default.fileExists(atPath: h.file.path))
}

@Test
func aClearThatFailsRefusesTheRestoreEvenOnTheSecondCall() async throws {
    let h = try await PreferencesHarness()
    try h.writeFlagsAndUnknownKeys()
    try h.corruptProfiles()
    let corrupt = try h.files.readProfiles()
    let store = try await h.open()

    // The flags already look cleared after the first fault. The second call
    // must still write and confirm, not skip to the profiles.
    for _ in 0..<2 {
        h.failNextWrite(at: .afterRename)
        await #expect(throws: (any Error).self) { try await store.restoreFromValidatedBackup() }
        #expect(await store.state != .ready)
        #expect(await !store.localPreferences.reconnectAutomatically(h.idA))
        #expect(try h.files.readProfiles() == corrupt)
    }
    try await store.restoreFromValidatedBackup()
    #expect(await store.state == .ready)
}

@Test
func aStopBetweenTheTwoWritesLeavesTheFlagsClearedAndTheOldProfiles() async throws {
    let h = try await PreferencesHarness()
    try h.writeFlagsAndUnknownKeys()
    try h.corruptProfiles()
    let corrupt = try h.files.readProfiles()
    let first = try await h.open()
    try await first.clearAutomaticActionsForRestore()

    let store = try await h.open()
    #expect(try h.files.readProfiles() == corrupt)
    #expect(await store.state != .ready)
    #expect(await !store.localPreferences.reconnectAutomatically(h.idA))
}

@Test
func aRestoreKeepsAnUnreadableFileAsideAndReplacesIt() async throws {
    let h = try await PreferencesHarness()
    try h.write("not json")
    try h.corruptProfiles()
    let store = try await h.open()
    try await store.restoreFromValidatedBackup()
    #expect(try h.keptCopies() == [Data("not json".utf8)])
    #expect(await store.localPreferences.condition == .ready)
}

@Test
func aRestoreIsRefusedWhenAnUnreadableFileCannotBeKept() async throws {
    let h = try await PreferencesHarness()
    let target = h.base.appendingPathComponent("elsewhere.json")
    try h.corruptProfiles()
    let corrupt = try h.files.readProfiles()
    try FileManager.default.createSymbolicLink(at: h.file, withDestinationURL: target)
    let store = try await h.open()
    await #expect(throws: (any Error).self) { try await store.restoreFromValidatedBackup() }
    #expect(await store.state != .ready)
    #expect(try h.files.readProfiles() == corrupt)
}

@Test
func aRestoreAndAnEditUseTheFileAsItIsNow() async throws {
    let h = try await PreferencesHarness()
    try h.corruptProfiles()
    let corrupt = try h.files.readProfiles()
    let store = try await h.open()

    // Neither file was there at load.
    try h.write(#"{"schemaVersion":2}"#)
    await #expect(throws: LocalPreferencesError.newerVersion) { try await store.restoreFromValidatedBackup() }
    #expect(try h.files.readProfiles() == corrupt)
    try h.writeFlagsAndUnknownKeys()
    try await store.restoreFromValidatedBackup()
    #expect(try !h.text().contains("automatic"))

    try h.write(#"{"schemaVersion":2}"#)
    await #expect(throws: LocalPreferencesError.newerVersion) {
        try await store.setReconnectAutomatically(true, for: h.idA)
    }
    #expect(try h.text() == #"{"schemaVersion":2}"#)
}

@Test
func aRestoreIsRefusedWhenANewerAppWroteThePreferences() async throws {
    let h = try await PreferencesHarness()
    try h.write(#"{"schemaVersion":2}"#)
    try h.corruptProfiles()
    let corrupt = try h.files.readProfiles()
    let store = try await h.open()
    await #expect(throws: LocalPreferencesError.newerVersion) { try await store.restoreFromValidatedBackup() }
    #expect(await store.state != .ready)
    #expect(try h.files.readProfiles() == corrupt)
    #expect(try h.text() == #"{"schemaVersion":2}"#)
}

@Test
func appSettingsHaveDefaultsAndAreKeptAcrossAReload() async throws {
    let h = try await PreferencesHarness()
    var store = try await h.open()
    for preference in AppPreference.allCases {
        #expect(await store.localPreferences.isOn(preference) == (preference != .showProfileNamesInNotifications))
    }
    for preference in AppPreference.allCases {
        try await store.setAppPreference(preference, to: !preference.defaultValue)
    }
    #expect(try h.text() == """
    {"app":{"confirmQuitWhileConnected":false,"notifyBeforeCertificateExpires":false,"notifyWhenCheckFails":false,"notifyWhenEnded":false,"notifyWhenNeeded":false,"notifyWhenReconnected":false,\
    "playSoundWhenConnected":false,"playSoundWhenDropped":false,"showMenuBarLetters":false,"showProfileNamesInNotifications":true},"profiles":{},"schemaVersion":1}
    """)
    store = try await h.open()
    for preference in AppPreference.allCases {
        #expect(await store.localPreferences.isOn(preference) != preference.defaultValue)
    }
}

@Test
func anAppSettingKeepsUnknownKeysAndAWrongTypeReadsAsTheDefault() async throws {
    let h = try await PreferencesHarness()
    try h.write(#"{"app":{"later":[1],"notifyWhenEnded":0,"showProfileNamesInNotifications":"yes"},"profiles":{},"schemaVersion":1}"#)
    let store = try await h.open()
    #expect(await store.localPreferences.isOn(.notifyWhenEnded))
    #expect(await !store.localPreferences.isOn(.showProfileNamesInNotifications))
    try await store.setAppPreference(.notifyWhenEnded, to: false)
    #expect(try h.text() == #"{"app":{"later":[1],"notifyWhenEnded":false,"showProfileNamesInNotifications":"yes"},"profiles":{},"schemaVersion":1}"#)
}

/// PRD #100.
@Test
func theScheduleForNewChecksIsEveryMinuteUntilChosenAndAnUnknownOneReadsAsNone() async throws {
    let h = try await PreferencesHarness()
    var store = try await h.open()
    #expect(await store.localPreferences.newCheckSchedule == .one)
    for schedule in CheckDefinition.Schedule.allCases {
        try await store.setNewCheckSchedule(schedule)
        store = try await h.open()
        #expect(await store.localPreferences.newCheckSchedule == schedule)
    }
    #expect(try h.text() == #"{"app":{"newCheckSchedule":60},"profiles":{},"schemaVersion":1}"#)
    try await store.setNewCheckSchedule(nil)
    #expect(try h.text() == #"{"app":{"newCheckSchedule":0},"profiles":{},"schemaVersion":1}"#)
    store = try await h.open()
    #expect(await store.localPreferences.newCheckSchedule == nil)
    try h.write("{")
    store = try await h.open()
    #expect(await store.localPreferences.condition == .unreadable)
    #expect(await store.localPreferences.newCheckSchedule == nil)

    for unknown in ["30", "5.5", "-5", #""5""#, "true", "null"] {
        try h.write(#"{"app":{"later":[1],"newCheckSchedule":\#(unknown)},"profiles":{},"schemaVersion":1}"#)
        store = try await h.open()
        #expect(await store.localPreferences.newCheckSchedule == nil, "\(unknown)")
        // Another change leaves it alone, and a choice replaces it.
        try await store.setAppPreference(.notifyWhenEnded, to: false)
        #expect(try h.text().contains(#""newCheckSchedule":\#(unknown)"#), "\(unknown)")
        try await store.setNewCheckSchedule(.five)
        #expect(try h.text() == #"{"app":{"later":[1],"newCheckSchedule":5,"notifyWhenEnded":false},"profiles":{},"schemaVersion":1}"#)
    }
}

private func savedCertificate(_ store: ProfileStore, _ id: ProfileID) async throws -> ClientIdentityID {
    let identity = ClientIdentityID()
    try await store.upsert(VPNProfile(
        id: id, displayName: "Work VPN", backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
        backendExtension: .openConnect(OpenConnectSettings(
            engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            serverPins: [#require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))], clientIdentityID: identity))
    ))
    return identity
}

@Test
func aCertificateNoticeIsKeptAndNeverGoesBack() async throws {
    let h = try await PreferencesHarness()
    var store = try await h.open()
    let identity = try await savedCertificate(store, h.idA)
    #expect(await store.localPreferences.certificateNotice(of: h.idA) == nil)
    let soon = CertificateNotice(certificate: identity, stage: .soon), week = CertificateNotice(certificate: identity, stage: .withinWeek)
    try await store.recordCertificateNotice(soon, for: h.idA)
    #expect(try h.text() == """
    {"app":{},"profiles":{"\(Fixtures.idA)":{"certificateNotice":{"certificate":"\(identity.rawValue)","stage":"soon"}}},"schemaVersion":1}
    """)
    try await store.recordCertificateNotice(week, for: h.idA)
    try await store.recordCertificateNotice(soon, for: h.idA)
    store = try await h.open()
    #expect(await store.localPreferences.certificateNotice(of: h.idA) == week)

    // Another certificate took its place: the old one's notice is not stored.
    let next = try await savedCertificate(store, h.idA)
    try await store.recordCertificateNotice(week, for: h.idB)
    #expect(await store.localPreferences.certificateNotice(of: h.idB) == nil)
    try await store.recordCertificateNotice(CertificateNotice(certificate: next, stage: .soon), for: h.idA)
    try await store.recordCertificateNotice(week, for: h.idA)
    #expect(await store.localPreferences.certificateNotice(of: h.idA) == CertificateNotice(certificate: next, stage: .soon))
}

@Test
func aCertificateNoticeIsKeptForTheImportInUse() async throws {
    let h = try await PreferencesHarness()
    var store = try await h.open()
    let text = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 1_194)
    func save(certificate: String?) async throws -> OpenVPNRecord {
        var settings = OpenVPNSettings(
            servers: [.init(endpoint: endpoint, transport: .udp)], trust: .authority(text, mark: .extendedKeyUsage, name: nil))
        settings.asksForPassword = true
        settings.clientCertificate = certificate
        let record = OpenVPNRecord(importID: OpenVPNImportID(), settings: settings, clientKeyNeedsPassphrase: false)
        try await store.saveOpenVPNRecord(record, for: h.idA)
        return record
    }
    try await store.upsert(VPNProfile(id: h.idA, displayName: "Work VPN", backend: .openVPN, endpoints: [endpoint]))
    let first = try #require(try await save(certificate: text).clientCertificateID)
    let old = CertificateNotice(certificate: first, stage: .soon)
    try await store.recordCertificateNotice(old, for: h.idA)
    store = try await h.open()
    #expect(await store.localPreferences.certificateNotice(of: h.idA) == old)

    // Another import took its place: the old one's notice is not stored.
    let next = try #require(try await save(certificate: text).clientCertificateID)
    try await store.recordCertificateNotice(CertificateNotice(certificate: first, stage: .withinWeek), for: h.idA)
    #expect(await store.localPreferences.certificateNotice(of: h.idA) == old)
    let new = CertificateNotice(certificate: next, stage: .soon)
    try await store.recordCertificateNotice(new, for: h.idA)
    #expect(await store.localPreferences.certificateNotice(of: h.idA) == new)
    #expect(try await save(certificate: nil).clientCertificateID == nil)
}

@Test
func aCertificateNoticeNeverReplacesAFileThatCannotBeRead() async throws {
    let h = try await PreferencesHarness()
    let identity = try await savedCertificate(h.open(), h.idA)
    let notice = CertificateNotice(certificate: identity, stage: .soon)
    try h.write("not json")
    let store = try await h.open()
    try await store.recordCertificateNotice(notice, for: h.idA)
    #expect(try h.text() == "not json")
    #expect(try h.keptCopies().isEmpty)
    try h.write(#"{"schemaVersion":2}"#)
    try await store.recordCertificateNotice(notice, for: h.idA)
    #expect(try h.text() == #"{"schemaVersion":2}"#)

    // The file is damaged after it was read and before it is replaced.
    try FileManager.default.removeItem(at: h.file)
    let file = h.file
    let late = ProfileStore(paths: h.files.paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
        if phase == .afterTempWrite { try Data("not json".utf8).write(to: file) }
    }))
    try await late.load()
    await #expect(throws: ProfileStoreError.writeVerificationFailed) { try await late.recordCertificateNotice(notice, for: h.idA) }
    #expect(try h.text() == "not json")
    #expect(try h.keptCopies().isEmpty)
}

@Test
func aCertificateNoticeThatIsNotUnderstoodReadsAsAbsent() async throws {
    let h = try await PreferencesHarness()
    for notice in ["1", "{}", #"{"certificate":"x","stage":"soon"}"#, #"{"certificate":"\#(ClientIdentityID().rawValue)","stage":"later"}"#] {
        try h.write(#"{"profiles":{"\#(Fixtures.idA)":{"certificateNotice":\#(notice)}},"schemaVersion":1}"#)
        #expect(await (try h.open()).localPreferences.certificateNotice(of: h.idA) == nil)
    }
}

@Test
func anUnreadableOrNewerFileHidesProfileNames() async throws {
    for text in ["not json", #"{"app":{"showProfileNamesInNotifications":true},"schemaVersion":2}"#] {
        let h = try await PreferencesHarness()
        try h.write(text)
        #expect(await !(try h.open()).localPreferences.isOn(.showProfileNamesInNotifications))
    }
}
