import Foundation
import Testing
import VPNCore
@testable import ProfileStore

/// PRD #46: the menu bar label's text and its storage.
@Test(arguments: [
    ("Work VPN", "WO"), ("w", "W"), ("  lab ", "LA"), ("-- 7 of 9", "7O"), ("a b", "AB"),
    ("ß", "SS"), ("ﬁx", "FI"), ("e\u{301}t", "\u{C9}T"), ("日本語", "日本"),
    ("x²½①5", "X5"), ("٣a", "٣A"), ("🚀 Web", "WE"), ("1️⃣x", "X"), ("🅰b", "B"), ("🇷🇴r", "R"),
    // Letters by category, but drawn as nothing.
    ("\u{3164}\u{115F}x", "X"),
])
func aLabelKeepsTwoUppercaseLettersOrDigits(text: String, label: String) {
    #expect(ProfileLabel.normalized(text) == label)
    // By scalars: string equality hides a different spelling.
    let once = ProfileLabel.normalized(text) ?? ""
    #expect(ProfileLabel.normalized(once).map { Array($0.unicodeScalars) } == Array(once.unicodeScalars))
}

@Test(arguments: ["", " ", "🚀", "—", "\u{3164}", "\n\t", "\u{301}"])
func textWithoutALetterOrDigitGivesNoLabel(text: String) {
    #expect(ProfileLabel.normalized(text) == nil)
}

@Test
func aLabelIsAtMostSixteenBytesAndCutBetweenCharacters() {
    let marks = String(repeating: "\u{301}", count: 5)
    #expect(ProfileLabel.normalized("q" + marks + "x" + marks) == "Q" + marks)
    #expect(ProfileLabel.normalized("q" + marks + "xy") == "Q" + marks + "X")
    #expect(ProfileLabel.normalized("q" + String(repeating: "\u{301}", count: 8)) == nil)
}

private struct LabelStore {
    let files = StoreFiles(base: Fixtures.makeBase())
    let a = ProfileID(rawValue: Fixtures.idA)!
    let b = ProfileID(rawValue: Fixtures.idB)!

    init() async throws {
        let store = try await open()
        try await store.upsert(Fixtures.profile(id: Fixtures.idA, name: "Work VPN"))
        try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "Web"))
    }

    func open() async throws -> ProfileStore {
        let store = ProfileStore(paths: files.paths, migrators: [])
        try await store.load()
        return store
    }

    func write(a: String, b: String) throws {
        try Data(#"{"profiles":{"\#(Fixtures.idA)":\#(a),"\#(Fixtures.idB)":\#(b)},"schemaVersion":1}"#.utf8)
            .write(to: files.paths.localPreferencesFile)
    }

    func text() throws -> String {
        String(decoding: try Data(contentsOf: files.paths.localPreferencesFile), as: UTF8.self)
    }
}

@Test
func aLabelIsStoredNormalizedKeptAcrossAReloadAndRemoved() async throws {
    let s = try await LabelStore()
    try s.write(a: #"{"automatic":{"reconnectAutomatically":true},"later":1}"#, b: "{}")
    try await s.open().setMenuBarLabel(" wk ", for: s.a)
    let store = try await s.open()
    #expect(await store.localPreferences.menuBarLabels(for: [s.a, s.b]) == [s.a: "WK"])
    #expect(await store.localPreferences.reconnectAutomatically(s.a))
    try await store.setMenuBarLabel(nil, for: s.a)
    #expect(await store.localPreferences.menuBarLabels(for: [s.a, s.b]).isEmpty)
    #expect(try s.text() == """
    {"profiles":{"\(Fixtures.idA)":{"automatic":{"reconnectAutomatically":true},"later":1},"\(Fixtures.idB)":{}},"schemaVersion":1}
    """)
}

@Test
func aStoredLabelIsNotTrustedAsItIs() async throws {
    let s = try await LabelStore()
    try s.write(a: #"{"menuBarLabel":"work vpn letters"}"#, b: #"{"menuBarLabel":7}"#)
    #expect(try await s.open().localPreferences.menuBarLabels(for: [s.a, s.b]) == [s.a: "WO"])
    try s.write(a: #"{"menuBarLabel":"\u0007"}"#, b: #"{"menuBarLabel":"b"}"#)
    #expect(try await s.open().localPreferences.menuBarLabels(for: [s.a, s.b]) == [s.b: "B"])
}

@Test
func twoEqualLabelsOnDiskAreKeptByTheFirstProfileOnly() async throws {
    let s = try await LabelStore()
    try s.write(a: #"{"menuBarLabel":"W"}"#, b: #"{"menuBarLabel":"w"}"#)
    let store = try await s.open()
    #expect(await store.localPreferences.condition == .ready)
    #expect(await store.localPreferences.menuBarLabels(for: [s.a, s.b]) == [s.a: "W"])
    #expect(await store.localPreferences.menuBarLabels(for: [s.b, s.a]) == [s.b: "W"])
    // The owner can save it again; the other one cannot claim it.
    try await store.setMenuBarLabel("W", for: s.a)
    await #expect(throws: LocalPreferencesError.labelInUse(by: s.a)) { try await store.setMenuBarLabel("W", for: s.b) }
}

@Test
func aLabelOfAnotherProfileIsRefusedAndNothingIsWritten() async throws {
    let s = try await LabelStore()
    let store = try await s.open()
    try await store.setMenuBarLabel("W", for: s.a)
    let before = try s.text()
    await #expect(throws: LocalPreferencesError.labelInUse(by: s.a)) { try await store.setMenuBarLabel("w", for: s.b) }
    await #expect(throws: LocalPreferencesError.invalidLabel) { try await store.setMenuBarLabel("🚀", for: s.b) }
    #expect(try s.text() == before)
    // Its own label again, and another one, are fine.
    try await store.setMenuBarLabel("W", for: s.a)
    try await store.setMenuBarLabel("WE", for: s.b)
    let stranger = try #require(ProfileID(rawValue: Fixtures.idC))
    await #expect(throws: ProfileStoreError.profileNotFound) { try await store.setMenuBarLabel("X", for: stranger) }
}

@Test
func ofTwoSavesOfTheSameLabelOnlyOneWins() async throws {
    let s = try await LabelStore()
    let store = try await s.open()
    async let first = Result { try await store.setMenuBarLabel("X", for: s.a) }
    async let second = Result { try await store.setMenuBarLabel("X", for: s.b) }
    let won = await [first, second].count { if case .success = $0 { true } else { false } }
    #expect(won == 1)
    #expect(await store.localPreferences.menuBarLabels(for: [s.a, s.b]).count == 1)
}

@Test
func aRestoreFromBackupKeepsTheLabels() async throws {
    let s = try await LabelStore()
    try s.write(a: #"{"automatic":{"reconnectAutomatically":true},"menuBarLabel":"W"}"#, b: "{}")
    try s.files.writeProfiles("not json")
    let store = try await s.open()
    try await store.restoreFromValidatedBackup()
    #expect(await store.localPreferences.menuBarLabels(for: [s.a, s.b]) == [s.a: "W"])
    #expect(await !store.localPreferences.reconnectAutomatically(s.a))
}

private extension Result where Failure == any Error {
    init(_ body: () async throws -> Success) async {
        do { self = .success(try await body()) } catch { self = .failure(error) }
    }
}
