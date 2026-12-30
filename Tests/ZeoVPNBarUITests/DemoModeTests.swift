import CredentialStore
import Foundation
import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #95: the app shows examples instead of the user's own VPNs.
@Suite("Demo mode", .timeLimit(.minutes(1)))
@MainActor
struct DemoModeTests {
    private static let noQuit = DemoQuit(question: { nil }, quit: {})

    /// A private place for the demo folders of one test.
    private static func place() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-demo-test-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        return url
    }

    private static func folders(in place: URL) -> [String] { (try? FileManager.default.contentsOfDirectory(atPath: place.path)) ?? [] }

    private static func id(_ name: String, in model: AppModel) throws -> ProfileID {
        try #require(model.profiles.first { $0.displayName == name }).id
    }

    @MainActor
    private final class Counter { var count = 0 }

    @MainActor
    private struct World {
        let place: URL
        let own: UIHarness
        let shown: ShownModel

        init(_ names: [String] = [UIFixtures.nameA, UIFixtures.nameB]) async throws {
            let place = try DemoModeTests.place()
            self.place = place
            own = try await UIHarness.make(profiles: try names.map { try UIFixtures.profile($0) })
            shown = ShownModel(own: own.model) { try await DemoComposition.start(in: place, quit: $0) }
        }

        func cleanUp() async {
            shown.turnOff()
            await shown.ending?.value
            await own.model.stop()
            for url in [place, own.base] { try? FileManager.default.removeItem(at: url) }
        }
    }

    // MARK: The examples

    @Test("the examples come up in the states that the plan lists")
    func examples() async throws {
        let place = try Self.place()
        defer { try? FileManager.default.removeItem(at: place) }
        let demo = try await DemoComposition.start(in: place, quit: Self.noQuit)
        let model = demo.model
        func state(_ name: String) -> ProfileRuntimeState? {
            model.profiles.first { $0.displayName == name }.map { model.runtimeStates[$0.id] ?? .disconnected }
        }
        let (work, client, staging) = (try Self.id("Work VPN", in: model), try Self.id("Client Portal", in: model), try Self.id("Staging", in: model))
        #expect(await eventually { model.runtimeStates[work]?.isConnected == true })
        #expect(await eventually { state("Lab")?.isConnected == true })
        #expect(await eventually { model.promptedSlots(staging) == [DemoEngine.loginPassword] })
        #expect(await eventually { model.runtimeStates[client]?.isPrompting == true })
        #expect(model.promptedSlots(client).isEmpty, "it asks the server's question, not for a password")
        #expect(await eventually { if case .failed? = state("Office") { true } else { false } })
        #expect(state("Data Centre") == .disconnected && state("Backup Site") == .disconnected)
        guard case .rows(let rows) = model.popoverDisplay.content else {
            Issue.record("the popover shows no list")
            return
        }
        #expect(rows.map(\.name).contains("Data Centre") && !rows.map(\.name).contains("Backup Site"))
        #expect(rows.first { $0.id == work }?.facts?.contains("utun256") == true)
        #if ZEOVPN_ROUTE_SLICE
        #expect(await eventually { model.routeOverlaps.count == 1 })
        #endif
        let checks = try #require(model.checks)
        #expect(checks.checks.count == 3 && checks.lastRuns.count == 2 && checks.failedChecks.count == 1)
        await demo.end()
        #expect(Self.folders(in: place).isEmpty)
    }

    @Test("any password is accepted, Connect and Disconnect lead on, and nothing typed is kept")
    func useTheExamples() async throws {
        let place = try Self.place()
        defer { try? FileManager.default.removeItem(at: place) }
        let demo = try await DemoComposition.start(in: place, quit: Self.noQuit)
        let model = demo.model, staging = try Self.id("Staging", in: model), dataCentre = try Self.id("Data Centre", in: model)
        #expect(await eventually { model.promptedSlots(staging) == [DemoEngine.loginPassword] })
        var entry = UIFixtures.loginSentinel
        let secret = try #require(SecretEntry.take(&entry))
        await model.answer(staging, slot: DemoEngine.loginPassword, secret: secret, remember: true)
        #expect(await eventually { model.runtimeStates[staging]?.isConnected == true })
        await model.connect(dataCentre)
        #expect(await eventually { model.runtimeStates[dataCentre]?.isConnected == true })
        await model.disconnect(dataCentre)
        #expect(await eventually { model.runtimeStates[dataCentre] == .disconnected })
        let backend = DemoCredentialBackend(), key = CredentialItemKey(profileID: staging, slotID: DemoEngine.loginPassword)
        entry = UIFixtures.loginSentinel
        try backend.add(key, secret: try #require(SecretEntry.take(&entry)))
        let kept = try #require(try backend.copy(key))
        #expect(kept.count == 1)
        for case let url as URL in try #require(FileManager.default.enumerator(at: place, includingPropertiesForKeys: nil)) {
            guard let data = try? Data(contentsOf: url) else { continue }
            #expect(data.range(of: Data(UIFixtures.loginSentinel.utf8)) == nil, "\(url.lastPathComponent)")
        }
        await demo.end()
    }

    // MARK: Switching

    @Test("the examples replace the user's VPNs, which stay as they are, and every start begins with the same examples")
    func switching() async throws {
        let w = try await World()
        let own = w.own.model, profiles = own.profiles, attempt = AttemptID()
        own.runtimeStates[profiles[0].id] = .connected(attempt)
        #expect(w.shown.model === own && w.shown.phase == .off)
        own.windowRequest = .newProfile
        await w.shown.turnOn()
        let first = w.shown.model
        #expect(first !== own && w.shown.phase == .on && w.shown.models.count == 2)
        #expect(own.windowRequest == nil && first.windowRequest == nil)
        #expect(Set(first.profiles.map(\.id)).isDisjoint(with: profiles.map(\.id)))
        let names = first.profiles.map(\.displayName)
        await first.deleteProfile(try Self.id("Lab", in: first))
        #expect(await eventually { first.profiles.count == names.count - 1 })
        #expect(own.profiles == profiles && own.runtimeStates[profiles[0].id] == .connected(attempt))

        first.windowRequest = .newProfile
        w.shown.turnOff()
        #expect(w.shown.model === own && own.windowRequest == nil && !own.notifications.isHolding)
        await w.shown.turnOn()
        #expect(first.isStopped && w.shown.model !== first && w.shown.model.profiles.map(\.displayName) == names)
        #expect(Self.folders(in: w.place).count == 1)
        await w.cleanUp()
        #expect(Self.folders(in: w.place).isEmpty)
    }

    @Test("without cleared notifications, with an open form or without a folder, the user's own VPNs stay shown and nothing is held", arguments: [
        ShownModel.Problem.notifications, .openForm, .examples,
    ])
    func cannotStart(problem: ShownModel.Problem) async throws {
        let w = try await World()
        switch problem {
        case .notifications: w.shown.clearNotifications = { _ in false }
        case .openForm: w.own.model.quitSheets = [QuitSheet()]
        case .examples: try FileManager.default.removeItem(at: w.place)
        }
        await w.shown.turnOn()
        #expect(w.shown.model === w.own.model && w.shown.phase == .off && w.shown.problem == problem)
        #expect(!w.own.model.notifications.isHolding)
        await w.shown.ending?.value
        #expect(Self.folders(in: w.place).isEmpty)
        await w.cleanUp()
    }

    @Test("the user's VPNs are shown until the notifications are gone")
    func pending() async throws {
        let w = try await World()
        let gate = Counter()
        w.shown.clearNotifications = {
            while gate.count == 0 { try? await Task.sleep(for: .milliseconds(5)) }
            return await $0.hold()
        }
        let turning = Task { await w.shown.turnOn() }
        #expect(await eventually { w.shown.phase == .turningOn })
        for _ in 0..<20 { try await Task.sleep(for: .milliseconds(5)) }
        #expect(w.shown.model === w.own.model && Self.folders(in: w.place).isEmpty)
        gate.count = 1
        await turning.value
        #expect(w.shown.phase == .on)
        await w.cleanUp()
    }

    // MARK: Quit

    @Test("Quit asks by the number of the user's own connections alone, and quits the user's own model")
    func quit() async throws {
        let w = try await World()
        let own = w.own.model
        let terminations = Counter()
        own.terminateApp = { terminations.count += 1 }
        await w.shown.turnOn()
        let demo = w.shown.model, work = try Self.id("Work VPN", in: demo)
        #expect(await eventually { demo.runtimeStates[work]?.isConnected == true })
        #expect(demo.quitQuestion == nil)
        own.runtimeStates[own.profiles[0].id] = .connected(AttemptID())
        #expect(demo.quitQuestion == "Quit Zeo VPN Bar? This disconnects one of your own VPNs.")
        own.runtimeStates[own.profiles[1].id] = .connected(AttemptID())
        #expect(demo.quitQuestion == "Quit Zeo VPN Bar? This disconnects 2 of your own VPNs.")
        #expect(demo.quitFromAppMenu(questionIsCovered: false) && demo.asksToQuit && terminations.count == 0)
        demo.quitFromMenu()
        #expect(terminations.count == 1 && own.controlQuitRequested)
        w.shown.appWillTerminate()
        #expect(Self.folders(in: w.place).isEmpty)
        await w.cleanUp()
    }

    // MARK: Folders

    @Test("a start removes a folder that a crash left, and none that is in use, unfinished or not the app's")
    func leftOvers() throws {
        let place = try Self.place()
        defer { try? FileManager.default.removeItem(at: place) }
        let inUse = try DemoFolder(in: place)
        var left: DemoFolder? = try DemoFolder(in: place)
        let leftURL = try #require(left).url
        left = nil
        let unfinished = place.appendingPathComponent(DemoFolder.prefix + UUID().uuidString), other = place.appendingPathComponent("other")
        for url in [unfinished, other] { try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false) }
        let link = place.appendingPathComponent(DemoFolder.prefix + UUID().uuidString)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: other)
        #expect(Set(Self.folders(in: place)).contains(leftURL.lastPathComponent))
        DemoFolder.removeLeftOvers(in: place)
        #expect(Set(Self.folders(in: place)) == Set([inUse.url, unfinished, other, link].map(\.lastPathComponent)))
        inUse.remove()
    }

    // MARK: Settings and scenes

    @Test("Settings says how many of the user's own VPNs are in trouble, and never which")
    func texts() {
        #expect(DemoText.trouble(.init()).isEmpty)
        #expect(DemoText.trouble(.init(needUser: 1, disconnected: 1)) == ["One of your own VPNs needs you.", "One of your own VPNs disconnected."])
        #expect(DemoText.trouble(.init(needUser: 2, disconnected: 3)) == ["2 of your own VPNs need you.", "3 of your own VPNs disconnected."])
    }

    /// A new scene has to be added here, and take the shown model too.
    @Test("every scene takes the shown model")
    func scenes() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let app = try String(contentsOf: root.appendingPathComponent("Sources/ZeoVPNBar/ZeoVPNBarApp.swift"), encoding: .utf8)
        let start = try #require(app.range(of: "public var body: some Scene {")), end = try #require(app.range(of: "/// Shows the main window when"))
        let scenes = String(app[start.upperBound..<end.lowerBound])
        for view in ["PopoverView", "MenuBarLabel", "MainWindowView", "QuitCommand"] {
            #expect(scenes.contains(view + "(model: appDelegate.shown.model)"), "\(view)")
        }
        #expect(scenes.components(separatedBy: "(model:").count == 5 && !scenes.contains("appDelegate.model"))
        for scene in ["MenuBarExtra", "Window"] { #expect(scenes.components(separatedBy: scene + (scene == "Window" ? "(" : " {")).count == 2) }
        #expect(!["WindowGroup", "Settings {", "DocumentGroup"].contains(where: scenes.contains))
    }
}
