import AppKit
import Foundation
import os
@testable import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #46: letters for connected profiles.
@Suite("Menu bar letters", .timeLimit(.minutes(1)))
@MainActor
struct MenuBarLabelsTests {
    typealias T = PopoverDisplayTests

    private static func profile(_ name: String, _ stored: String? = nil, _ phase: ConnectionPhase = .up) -> MenuBarLabels.Profile {
        .init(id: ProfileID(), name: name, stored: stored, phase: phase)
    }

    /// "W" is solid, "(W)" dashed, "+2" the count.
    private static func drawn(_ profiles: [MenuBarLabels.Profile]) -> [String] {
        let result = MenuBarLabels(profiles)
        return result.labels.map { $0.isSolid ? $0.text : "(\($0.text))" } + (result.overflow > 0 ? ["+\(result.overflow)"] : [])
    }

    // MARK: Allocation

    @Test("letters follow the list, chosen ones go first, and a taken default moves on")
    func allocation() {
        let p = Self.profile
        let cases: [([MenuBarLabels.Profile], [String])] = [
            ([p("Work VPN", nil, .up), p("Lab", nil, .up)], ["W", "L"]),
            ([p("Work VPN", nil, .none), p("Lab", nil, .up)], ["L"]),
            ([p("Work VPN", nil, .up), p("Web", nil, .up)], ["W", "WE"]),
            // Not connected, but its letter stays its own.
            ([p("Work VPN", nil, .none), p("Web", nil, .up)], ["WE"]),
            ([p("Work VPN", nil, .up), p("Web", "W", .up)], ["WO", "W"]),
            ([p("Work VPN", "X", .up), p("Web", nil, .up)], ["X", "W"]),
            ([p("Work", nil, .up), p("Work", nil, .up), p("Work", nil, .up)], ["W", "WO", "+1"]),
            ([p("W", nil, .up), p("W", nil, .up)], ["W", "+1"]),
            ([p("🚀", nil, .up)], ["+1"]),
            ([p("🚀 lab", nil, .connecting)], ["(L)"]),
            ([p("ßeta", nil, .up), p("Sun", nil, .up)], ["S", "SU"]),
            ([p("A", nil, .up), p("B", nil, .connecting), p("C", nil, .reconnecting), p("D", nil, .up), p("E", nil, .up)],
             ["A", "(B)", "(C)", "+2"]),
            ([p("🚀", nil, .up), p("A", nil, .up), p("B", nil, .up), p("C", nil, .up)], ["A", "B", "C", "+1"]),
            ([], []),
        ]
        for (profiles, expected) in cases { #expect(Self.drawn(profiles) == expected) }
        #expect(MenuBarLabels([p("Work VPN", nil, .none)]).isEmpty)
        #expect(!MenuBarLabels([p("🚀", nil, .up)]).isEmpty)
    }

    // MARK: Phase

    @Test("every runtime state and retry has its phase")
    func phases() throws {
        let form = try GatewayChallengeUITests.form()
        let live = try T.details(reconnecting: true)
        let old = try T.details(attemptID: AttemptID(), reconnecting: true)
        let waiting = ReconnectStatus.trying(number: 2)
        let stopped = ReconnectStatus.stopped(.needsUser)
        let cases: [(ProfileRuntimeState, RuntimeConnectionDetails?, ReconnectStatus?, ConnectionPhase)] = [
            (.disconnected, nil, nil, .none), (.connecting(T.attempt), nil, nil, .connecting),
            (.waitingForAuthentication(T.attempt, .credentials([T.slot])), nil, nil, .connecting),
            (.waitingForAuthentication(T.attempt, .engineChallenge(form)), nil, nil, .connecting),
            (.waitingForCredentialAccess(T.attempt), nil, nil, .connecting),
            (.finalizingCredentials(T.attempt), nil, nil, .connecting),
            (.connected(T.attempt), nil, nil, .up), (.connected(T.attempt), live, nil, .reconnecting),
            // Details of an earlier attempt say nothing about this one.
            (.connected(T.attempt), old, nil, .up),
            (.connectedWithPersistenceWarning(T.attempt, slots: [T.slot: -25308]), nil, nil, .up),
            (.disconnecting(T.attempt), nil, nil, .none), (.cleanupPending(T.lease), nil, nil, .none),
            (.failed(.userCancelled), nil, nil, .none), (.failed(.gatewayUnreachable), nil, nil, .none),
            (.failed(.gatewayUnreachable), nil, waiting, .reconnecting), (.disconnected, nil, waiting, .reconnecting),
            (.connecting(T.attempt), nil, waiting, .reconnecting), (.failed(.gatewayUnreachable), nil, stopped, .none),
            // A retry still listed during teardown does not count.
            (.disconnecting(T.attempt), nil, waiting, .none), (.cleanupPending(T.lease), nil, waiting, .none),
            (.connected(T.attempt), nil, waiting, .up),
        ]
        for (state, details, reconnect, phase) in cases {
            #expect(ConnectionPhase(state, details: details, reconnect: reconnect) == phase, "\(state)")
        }
    }

    // MARK: Icon

    private static func icon(_ rows: [PopoverRowDisplay], _ stored: [ProfileID: String] = [:]) -> MenuBarIconDisplay {
        MenuBarIconDisplay(storeStatus: .ready, rows: rows, storedLabels: stored)
    }

    private static func up(_ name: String) -> PopoverRowDisplay { T.row(.connected(T.attempt), .disconnect, name: name) }

    /// Alpha of every pixel at twice the size.
    private static func pixels(_ image: NSImage) throws -> (alpha: [[Double]], columns: Int) {
        let columns = Int(image.size.width * 2), rows = Int(image.size.height * 2)
        let bitmap = try #require(NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: columns, pixelsHigh: rows, bitsPerSample: 8, samplesPerPixel: 4,
            hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0))
        bitmap.size = image.size
        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
        image.draw(in: NSRect(origin: .zero, size: image.size))
        return ((0..<rows).map { y in (0..<columns).map { x in bitmap.colorAt(x: x, y: y)?.alphaComponent ?? 0 } }, columns)
    }

    @Test("with five connected the icon shows three letters and a count, and its sentence every name but no letter")
    func fiveConnected() {
        let names = ["Work VPN", "Lab", "Client", "Home", "Test"]
        let icon = Self.icon(names.map(Self.up))
        #expect(icon.labels.labels.map(\.text) == ["W", "L", "C"])
        #expect(icon.labels.overflow == 2)
        #expect(icon.summary == "Zeo VPN Bar, 5 connected: " + names.joined(separator: ", "))
    }

    @Test("the image is a template, stays the shield alone without letters, and widens for connecting or a bare count")
    func imageSize() {
        let shield = MenuBarIcon.image(MenuBarIconDisplay.Kind.idle).size
        #expect(MenuBarIcon.image(Self.icon([T.row(.disconnected, .connect)])).size == shield)
        #expect(MenuBarIcon.image(Self.icon([T.row(.failed(.gatewayUnreachable), .connect)])).size.width
            == MenuBarIcon.image(MenuBarIconDisplay.Kind.failed).size.width)
        for rows in [[T.row(.connecting(T.attempt), .cancel)], [Self.up("🚀")], [Self.up("Lab")]] {
            let image = MenuBarIcon.image(Self.icon(rows))
            #expect(image.isTemplate)
            #expect(image.size.width > shield.width + 8)
        }
        #expect(MenuBarIcon.badge("W").size == NSSize(width: 16, height: 16))
    }

    /// PRD #83.
    @Test("turned off in Settings, the letters go at once and come back unchanged; the shield and its sentence stay")
    func turnedOff() async throws {
        let profiles = try [UIFixtures.profile("Work VPN"), UIFixtures.profile("Lab")]
        let h = try await UIHarness.make(profiles: profiles)
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(await h.model.setMenuBarLabel("X", for: profiles[0].id) == nil)
        for profile in profiles { h.model.runtimeStates[profile.id] = .connected(AttemptID()) }
        let shown = h.model.menuBarIcon
        #expect(shown.labels.labels.map(\.text) == ["X", "L"])

        #expect(await h.model.setAppPreference(.showMenuBarLetters, to: false) == nil)
        let hidden = h.model.menuBarIcon
        #expect(hidden.labels.isEmpty)
        #expect(hidden.kind == .connected && hidden.summary == shown.summary && hidden.header == shown.header)
        #expect(MenuBarIcon.image(hidden).size == MenuBarIcon.image(MenuBarIconDisplay.Kind.connected).size)

        #expect(await h.model.setAppPreference(.showMenuBarLetters, to: true) == nil)
        #expect(h.model.menuBarIcon == shown)
    }

    @Test("the widest letters and count stay within 130 points")
    func widthLimit() {
        func width(_ labels: [String], more: Int = 0) -> CGFloat {
            let rows = (0..<(labels.count + more)).map { Self.up("Profile \($0)") }
            let stored = Dictionary(uniqueKeysWithValues: zip(rows.map(\.id), labels))
            return MenuBarIcon.image(Self.icon(rows, stored)).size.width
        }
        for (name, value) in [("1 letter", width(["W"])), ("2 letters", width(["W", "L"])), ("3 letters", width(["W", "L", "C"])),
                              ("3 letters and count", width(["W", "L", "C"], more: 2)), ("one of two", width(["WE"])),
                              ("three of two", width(["WE", "LA", "CL"])), ("three of two and count", width(["WE", "LA", "CL"], more: 2))] {
            if ProcessInfo.processInfo.environment["ZEOVPN_RENDER_DIR"] != nil {
                FileHandle.standardError.write(Data("icon width, \(name): \(value)\n".utf8))
            }
            #expect(value < 115, "\(name)")
        }
        #expect(width(["WW", "MW", "WM"], more: 125) <= 130)
        // Cuneiform signs are far wider than high.
        #expect(width(["\u{12219}\u{12219}", "\u{12219}", "\u{12031}\u{12219}"], more: 125) <= 130)
    }

    /// PRD #94.
    @Test("a failed check adds a badge on the corner of the shield, with and without letters, inside the 130 points")
    func failedCheck() throws {
        func display(_ rows: [PopoverRowDisplay], failed: Int, _ stored: [ProfileID: String] = [:]) -> MenuBarIconDisplay {
            MenuBarIconDisplay(storeStatus: .ready, rows: rows, storedLabels: stored, failedChecks: failed)
        }
        func image(_ rows: [PopoverRowDisplay], failed: Int, _ stored: [ProfileID: String] = [:]) -> NSImage {
            MenuBarIcon.image(display(rows, failed: failed, stored))
        }
        for rows in [[], [T.row(.failed(.pinMismatch), .connect)], [Self.up("W")], ["Work", "Lab", "Client", "Home"].map(Self.up)] {
            let plain = image(rows, failed: 0), marked = image(rows, failed: 1)
            #expect(marked.isTemplate && marked.size.width == plain.size.width + 5 && marked.size.width <= 130)
            // How many failed is said in words only.
            #expect(image(rows, failed: 9).size == marked.size)
            // Outside the badge and its clear ring the shield is the same, with
            // the image one point higher on both sides.
            let alone = MenuBarIcon.image(display(rows, failed: 0).kind)
            let before = try Self.pixels(alone).alpha, after = try Self.pixels(marked).alpha
            #expect(after.count == before.count + 4)
            let centre = (x: alone.size.width * 2 + 1, y: Double(after.count) - 9)
            for (y, row) in before.enumerated() {
                for (x, alpha) in row.enumerated() where hypot(Double(x) + 0.5 - centre.x, Double(y) + 2.5 - centre.y) > 12 {
                    #expect(abs(after[y + 2][x] - alpha) < 0.02, "\(x), \(y)")
                }
            }
            // The badge is solid, with a cross cut out of its middle.
            let (x, y) = (Int(centre.x), Int(centre.y))
            #expect(after[y][x] < 0.3 && after[y][x - 7] > 0.9 && after[y][x + 6] > 0.9)
        }
        // The widest letters move into the count.
        let rows = (0..<128).map { Self.up("Profile \($0)") }
        let wide = Dictionary(uniqueKeysWithValues: zip(rows.map(\.id), ["WW", "MW", "WM"]))
        #expect(image(rows, failed: 1, wide).size.width <= 130)
        let labels = display(rows, failed: 1, wide).labels
        #expect(labels.labels.count == 3 && labels.overflow == 125)
        let whole = MenuBarIcon.fitting(labels, in: 1_000)
        #expect(whole.labels == labels.labels && whole.overflow == 125)
        for width in [100, 75, 50, 0] as [CGFloat] {
            let shown = MenuBarIcon.fitting(labels, in: width)
            // None is lost, and the first ones stay.
            #expect(shown.labels.count < 3 && shown.labels.count + shown.overflow == 128)
            #expect(shown.labels == Array(labels.labels.prefix(shown.labels.count)))
        }
    }

    @Test("a solid letter is cut out of a filled box, and a dashed one drawn inside a broken outline")
    func solidAndDashed() throws {
        let solid = try Self.pixels(MenuBarIcon.badge("W")).alpha
        let dashed = try Self.pixels(MenuBarIcon.badge("W", isSolid: false)).alpha
        // Twice the size: 32 by 32. The top edge between the corners, and the
        // inside where only the letter is.
        let edge = 10..<22, inside = 7..<25
        #expect(edge.allSatisfy { solid[1][$0] > 0.9 })
        #expect(edge.contains { dashed[1][$0] > 0.9 })
        #expect(edge.contains { dashed[1][$0] < 0.1 })
        func share(_ image: [[Double]], _ test: (Double) -> Bool) -> Double {
            let values = inside.flatMap { y in inside.map { image[y][$0] } }
            return Double(values.count(where: test)) / Double(values.count)
        }
        #expect(share(solid) { $0 < 0.1 } > 0.1)
        #expect(share(solid) { $0 > 0.9 } > 0.3)
        #expect(share(dashed) { $0 > 0.9 } > 0.1)
        #expect(share(dashed) { $0 < 0.1 } > 0.3)
    }

    @Test("the shield keeps its place when letters come, and is not cut into by them")
    func shieldKeepsItsPlace() throws {
        let alone = try Self.pixels(MenuBarIcon.image(MenuBarIconDisplay.Kind.connected))
        let lettered = try Self.pixels(MenuBarIcon.image(Self.icon([Self.up("W"), Self.up("Lab")])))
        func firstColumn(_ image: (alpha: [[Double]], columns: Int)) -> Int? {
            (0..<image.columns).first { x in image.alpha.contains { $0[x] > 0.5 } }
        }
        #expect(firstColumn(alone) == firstColumn(lettered))
        let ink = { (image: (alpha: [[Double]], columns: Int)) in
            image.alpha.reduce(0) { $0 + $1.prefix(alone.columns).reduce(0, +) }
        }
        #expect(abs(ink(alone) - ink(lettered)) < ink(alone) * 0.05)
    }

    // MARK: Editor

    private static func work(_ label: String?) async throws -> (UIHarness, VPNProfile) {
        let work = try UIFixtures.profile("Work VPN")
        let h = try await UIHarness.make(profiles: [work])
        #expect(await h.model.setMenuBarLabel(label, for: work.id) == nil)
        return (h, work)
    }

    private static func newProfile(_ h: UIHarness, _ name: String) -> ProfileEditor {
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft = ProfileDraft(displayName: name, endpoints: [.init(host: "vpn.example.com", port: "443")])
        return editor
    }

    @Test("an empty field shows the default as it will be, follows the name, and stores nothing")
    func placeholder() async throws {
        let (h, _) = try await Self.work(nil)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newProfile(h, "Lab")
        #expect(editor.menuBarLabelPreview == "L")
        editor.typedName = "Web"
        #expect(editor.defaultMenuBarLabel == "WE")
        #expect(editor.menuBarLabelPreview == "WE")
        editor.typedName = "🚀"
        #expect(editor.menuBarLabelPreview == nil)
        editor.typedName = "Web"
        #expect(await editor.save())
        #expect(h.model.storedMenuBarLabels.isEmpty)
        let web = try #require(h.model.profiles.last)
        #expect(ProfileEditor(model: h.model, mode: .edit(web.id)).typedMenuBarLabel.isEmpty)
    }

    @Test("another profile's chosen letter is refused with its name; its default is not")
    func conflict() async throws {
        let (h, _) = try await Self.work("W")
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newProfile(h, "Web")
        editor.typedMenuBarLabel = "w"
        #expect(editor.fieldErrors == [.menuBarLabel: .menuBarLabelInUse(name: "Work VPN")])
        #expect(editor.fieldErrors[.menuBarLabel]?.text.contains("Work VPN") == true)
        #expect(await !editor.save())
        #expect(h.model.profiles.count == 1)
        editor.typedMenuBarLabel = "🚀"
        #expect(editor.fieldErrors == [.menuBarLabel: .invalidMenuBarLabel])
        editor.typedMenuBarLabel = "wb"
        #expect(editor.fieldErrors.isEmpty)
        #expect(editor.menuBarLabelPreview == "WB")
        #expect(await editor.save())
        #expect(Set(h.model.storedMenuBarLabels.values) == ["W", "WB"])

        let (other, work) = try await Self.work(nil)
        defer { try? FileManager.default.removeItem(at: other.base) }
        let taking = Self.newProfile(other, "Web")
        taking.typedMenuBarLabel = "W"
        #expect(await taking.save())
        #expect(ProfileEditor(model: other.model, mode: .edit(work.id)).defaultMenuBarLabel == "WO")
    }

    @Test("of two equal letters already on disk, the first profile can still be saved and the second cannot claim it")
    func conflictOnDisk() async throws {
        let first = try UIFixtures.profile("Work VPN"), second = try UIFixtures.profile("Web")
        let h = try await UIHarness.make(profiles: [first, second], beforeLoad: { directory in
            let entries = [first, second].map { #""\#($0.id.rawValue)":{"menuBarLabel":"W"}"# }.joined(separator: ",")
            try Data(#"{"profiles":{\#(entries)},"schemaVersion":1}"#.utf8)
                .write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(h.model.storedMenuBarLabels == [first.id: "W"])
        let owner = ProfileEditor(model: h.model, mode: .edit(first.id))
        owner.typedName = "Office"
        #expect(await owner.save())
        let other = ProfileEditor(model: h.model, mode: .edit(second.id))
        #expect(other.typedMenuBarLabel.isEmpty)
        other.typedMenuBarLabel = "W"
        #expect(other.fieldErrors == [.menuBarLabel: .menuBarLabelInUse(name: "Office")])
    }

    @Test("clearing a stored letter shows the default again and removes it")
    func clearing() async throws {
        let (h, work) = try await Self.work("X")
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .edit(work.id))
        #expect(editor.typedMenuBarLabel == "X")
        // Its own letter is no conflict.
        editor.typedMenuBarLabel = "x"
        #expect(editor.fieldErrors.isEmpty)
        editor.typedMenuBarLabel = " "
        #expect(editor.fieldErrors.isEmpty)
        #expect(editor.menuBarLabelPreview == "W")
        #expect(await editor.save())
        #expect(h.model.storedMenuBarLabels.isEmpty)
    }

    @Test("a letter taken during the save marks the field, and the next Save edits the profile it just made")
    func takenDuringTheSave() async throws {
        let (h, work) = try await Self.work(nil)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newProfile(h, "Web")
        editor.typedMenuBarLabel = "Q"
        editor.reconnectAutomatically = true
        // The option is written first; the letter is taken before its readback.
        h.model.beforePreferencesReadback = { [store = h.model.profileStore] in
            try? await store.setMenuBarLabel("Q", for: work.id)
        }
        #expect(await !editor.save())
        h.model.beforePreferencesReadback = nil
        #expect(editor.fieldErrors == [.menuBarLabel: .menuBarLabelInUse(name: "Work VPN")])
        #expect(editor.formMessage == .menuBarLabelNotSaved(.localPreferences(.labelInUse(by: work.id))))
        let web = try #require(h.model.profiles.last)
        #expect(editor.mode == .edit(web.id))
        #expect(h.model.localPreferences?.reconnectAutomatically(web.id) == true)
        // What is saved is no unsaved change any more; what was refused is.
        #expect(editor.hasUnsavedChanges)
        editor.typedMenuBarLabel = ""
        #expect(!editor.hasUnsavedChanges)
        editor.reconnectAutomatically = false
        #expect(editor.hasUnsavedChanges)
        editor.reconnectAutomatically = true
        #expect(!editor.hasUnsavedChanges)
        editor.typedMenuBarLabel = "E"
        #expect(await editor.save())
        #expect(h.model.profiles.count == 2)
        #expect(h.model.storedMenuBarLabels[web.id] == "E")
        #expect(!editor.hasUnsavedChanges)
    }

    @Test("a settings file of a newer app refuses both the option and the letter, and says so for each")
    func bothRefused() async throws {
        let h = try await UIHarness.make(beforeLoad: { directory in
            try Data(#"{"schemaVersion":2}"#.utf8).write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = Self.newProfile(h, "Web")
        editor.typedMenuBarLabel = "Q"
        editor.reconnectAutomatically = true
        #expect(await !editor.save())
        let refusal = UIMessage.localPreferences(.newerVersion)
        #expect(editor.formMessage == .several([.reconnectOptionNotSaved(refusal), .menuBarLabelNotSaved(refusal)]))
    }

    @Test("a letter whose write failed after the rename is written again by the next Save")
    func unconfirmed() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.baseDirectory) }
        try await AccFixtures.seed(paths, profiles: [profile])
        let file = paths.localPreferencesFile
        let fail = OSAllocatedUnfairLock(initialState: true)
        let writer = AtomicFileWriter(failureHook: { phase in
            guard phase == .afterRename, fail.withLock({ $0 }), FileManager.default.fileExists(atPath: file.path) else { return }
            throw ProfileStoreError.writeVerificationFailed
        })
        let (_, model) = ClientIdentityUITests.observedModel(paths: paths, store: ProfileStore(paths: paths, migrators: [], writer: writer))
        await model.start()
        let editor = ProfileEditor(model: model, mode: .edit(profile.id))
        editor.typedMenuBarLabel = "Q"
        #expect(await !editor.save())
        #expect(editor.formMessage == .menuBarLabelUnconfirmed(.profileStore(.writeVerificationFailed)))
        fail.withLock { $0 = false }
        try FileManager.default.removeItem(at: file)
        #expect(await editor.save())
        #expect(FileManager.default.fileExists(atPath: file.path))
        #expect(model.storedMenuBarLabels == [profile.id: "Q"])
    }
}
