import CredentialStore
import Darwin
import Foundation
import OpenConnectEngine
import ProfileStore
import SwiftUI
import TestFolders
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #95: the app shows examples instead of the user's own VPNs.
/// One after the other: the request to bring the window forward belongs to the
/// whole app, and a switch in one test would end that of another.
@Suite("Demo mode", .serialized, .timeLimit(.minutes(1)))
@MainActor
struct DemoModeTests {
    private static let noQuit = DemoQuit(question: { nil }, quit: {})

    /// A private place for the demo folders of one test.
    private static func place() throws -> URL {
        let url = TestFolders.run.appendingPathComponent("zeo-demo-test-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        return url
    }

    private static func folders(in place: URL) -> [String] {
        let root = place.appendingPathComponent(DemoFolder.rootName)
        return ((try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []).filter { $0.hasPrefix(DemoFolder.prefix) }
    }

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

        /// `change` puts other parts into the user's own graph.
        init(_ change: (inout AppDependencies) -> Void = { _ in }) async throws {
            let place = try DemoModeTests.place()
            self.place = place
            let made = try await UIHarness.make(profiles: [UIFixtures.profile(UIFixtures.nameA), UIFixtures.profile(UIFixtures.nameB)], start: false)
            var dependencies = made.model.dependencies
            change(&dependencies)
            own = UIHarness(base: made.base, paths: made.paths, backend: made.backend, credentialStore: made.credentialStore, helper: made.helper,
                            engine: made.engine, status: made.status, model: AppModel(dependencies: dependencies).ignoringUnresponsiveHelper())
            await own.model.start()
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
        #expect(await eventually { model.promptedSlots(staging).map(\.id) == [DemoEngine.loginPassword] })
        #expect(await eventually {
            if case .waitingForAuthentication(_, .engineChallenge)? = model.runtimeStates[client] { true } else { false }
        })
        #expect(model.promptedSlots(client).isEmpty, "it asks the server's question, not for a password")
        #expect(await eventually { if case .failed? = state("Office") { true } else { false } })
        #expect(state("Data Centre") == .disconnected && state("Backup Site") == .disconnected)
        guard case .rows(let rows) = model.popoverDisplay.content else {
            Issue.record("the popover shows no list")
            return
        }
        #expect(rows.map(\.name).contains("Data Centre") && !rows.map(\.name).contains("Backup Site"))
        #expect(rows.first { $0.id == work }?.facts?.contains("utun256") == true)
        #expect(await eventually { model.routeOverlaps.count == 1 })
        let checks = try #require(model.checks)
        #expect(checks.checks.count == 3)
        // The one that fails ends after the others.
        #expect(await eventually { checks.lastRuns.count == 2 && checks.failedChecks.count == 1 })
        await demo.end()
        #expect(Self.folders(in: place).isEmpty)
    }

    @Test("any password is accepted, Connect and Disconnect lead on, and nothing typed is kept")
    func useTheExamples() async throws {
        let place = try Self.place()
        defer { try? FileManager.default.removeItem(at: place) }
        let demo = try await DemoComposition.start(in: place, quit: Self.noQuit)
        let model = demo.model, staging = try Self.id("Staging", in: model), dataCentre = try Self.id("Data Centre", in: model)
        #expect(await eventually { model.promptedSlots(staging).map(\.id) == [DemoEngine.loginPassword] })
        let typed = Array(UIFixtures.loginSentinel.utf8), secret = SecretBytes(copying: typed)
        await model.answer(staging, slot: DemoEngine.loginPassword, secret: secret, remember: true)
        #expect(await eventually { model.runtimeStates[staging]?.isConnected == true })
        #expect(EngineSecretSnapshotTests.leaks(SecretPathAcceptanceTests.uiOwnedDump(model).text).isEmpty)
        await model.connect(dataCentre)
        #expect(await eventually { model.runtimeStates[dataCentre]?.isConnected == true })
        await model.disconnect(dataCentre)
        #expect(await eventually { model.runtimeStates[dataCentre] == .disconnected })
        let backend = DemoCredentialBackend(), key = CredentialItemKey(profileID: staging, slotID: DemoEngine.loginPassword)
        let binding = CredentialBinding(profile: try #require(model.profiles.first { $0.id == staging }))
        let other = CredentialBinding(profile: try #require(model.profiles.first { $0.id == dataCentre }))
        try backend.add(key, secret: SecretBytes(copying: typed), binding: binding)
        switch try backend.copy(key, for: binding) {
        case .found(let kept): #expect(kept.count == 1)
        default: Issue.record("the saved password is not found")
        }
        #expect(try backend.match(key, binding) == .same && backend.match(key, other) == .otherServer)
        let files = try FileManager.default.subpathsOfDirectory(atPath: place.path)
        #expect(files.contains { $0.hasSuffix("profiles.json") })
        for file in files {
            guard let data = try? Data(contentsOf: place.appendingPathComponent(file)) else { continue }
            #expect(data.range(of: Data(typed)) == nil, "\(file)")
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

    /// Counts what the app asks macOS to show.
    @MainActor
    private final class RecordingActions: SystemActions {
        private(set) var calls = 0
        func certificateFile() -> CertificateFileSource { calls += 1; return .none }
        func reportDestination(suggestedName: String) -> URL? { calls += 1; return nil }
        func notificationSettingsPage() -> URL? { calls += 1; return nil }
    }

    @Test("every action on the examples works, and calls nothing of the user's")
    func actionsStayInTheDemo() async throws {
        let loginItem = FakeLoginItem(.off), actions = RecordingActions()
        let w = try await World {
            $0.loginItem = loginItem
            $0.systemActions = actions
        }
        let own = w.own
        try await own.saveCredential(UIFixtures.loginSentinel, profileID: own.model.profiles[0].id, slot: FakeEngineAdapter.loginPassword)
        await w.shown.turnOn()
        let demo = w.shown.model
        /// Every file of the user's store.
        func files() throws -> [String: Data] {
            var found: [String: Data] = [:]
            for case let url as URL in try #require(FileManager.default.enumerator(at: own.base, includingPropertiesForKeys: nil)) {
                if let data = try? Data(contentsOf: url) { found[url.path] = data }
            }
            return found
        }
        let before = try (files(), own.backend.operations, own.helper.calls.count, own.status.registerCount, own.status.observeCount)
        let loginCalls = loginItem.log, settingsOpened = own.status.openSettingsCount
        #expect(!before.0.isEmpty)

        let work = try Self.id("Work VPN", in: demo), backup = try Self.id("Backup Site", in: demo), dataCentre = try Self.id("Data Centre", in: demo)
        await demo.connect(backup)
        await demo.disconnect(work)
        await demo.forget(dataCentre, DemoEngine.loginPassword)
        await demo.connect(dataCentre)
        #expect(await eventually { demo.promptedSlots(dataCentre).map(\.id) == [DemoEngine.loginPassword] })
        await demo.disconnect(dataCentre)
        let editor = ProfileEditor(model: demo, mode: .create)
        editor.draft = ProfileDraft(displayName: "New example", backend: .openConnect, endpoints: [.init(host: "vpn.example.com", port: "443")])
        #expect(await editor.save())
        await demo.deleteProfile(dataCentre)
        #expect(await eventually { !demo.profiles.contains { $0.id == dataCentre } })
        #expect(await demo.setAppPreference(.showMenuBarLetters, to: false) == nil)
        #expect(await demo.setReconnectAutomatically(true, for: work) == nil)
        let checks = try #require(demo.checks)
        await checks.run(try #require(checks.checks.first))
        #expect(await checks.delete(try #require(checks.checks.first)) == nil)
        // The helper stays while a VPN uses it.
        for profile in demo.profiles { await demo.disconnect(profile.id) }
        #expect(await eventually { demo.profiles.allSatisfy { demo.runtimeStates[$0.id]?.attemptID == nil } })
        #expect(await demo.removeHelper(ledgerPolicy: .requireEmpty) == .removed)
        await demo.refreshHelperStatus()
        if case .ready = demo.helperStatus { Issue.record("the example helper is still there") }
        #expect(await demo.installHelper() == .submitted)
        await demo.refreshHelperStatus()
        if case .ready = demo.helperStatus {} else { Issue.record("the example helper did not come back") }
        // Not offered in this state, so called directly.
        demo.dependencies.helperStatusSource.openSystemSettings()

        await demo.setOpensAtLogin(true)
        #expect(demo.loginItemStatus == .on)
        await demo.setOpensAtLogin(false)
        #expect(demo.loginItemStatus == .off)
        demo.openLoginItemSettings()

        guard case .file(let certificate) = demo.dependencies.systemActions.certificateFile() else {
            Issue.record("the demo offers no example certificate")
            return
        }
        #expect(certificate.path.hasPrefix(w.place.path))
        let change = ProfileEditor(model: demo, mode: .edit(work))
        await change.importClientIdentity(from: certificate, passphrase: SecretBytes(copying: [0x78]))?.value
        let identity = try #require(change.draft.openConnect?.clientIdentityID)
        #expect(await change.save())
        #expect(await eventually { demo.certificateDetails[identity]?.name == "Alex Example" })
        #expect(demo.dependencies.systemActions.notificationSettingsPage() == nil)
        #expect(demo.dependencies.systemActions.reportDestination(suggestedName: "report") == nil)

        let after = try (files(), own.backend.operations, own.helper.calls.count, own.status.registerCount, own.status.observeCount)
        #expect(after.0 == before.0 && after.1 == before.1 && after.2 == before.2 && after.3 == before.3 && after.4 == before.4)
        #expect(loginItem.log == loginCalls && own.status.openSettingsCount == settingsOpened && actions.calls == 0)
        await w.cleanUp()
    }

    @Test("a server's key: the examples show an invented one, look at no server, and trust it only among themselves")
    func serverKey() async throws {
        let looks = Counter()
        let w = try await World {
            $0.lookAtServerKey = { _ in
                await MainActor.run { looks.count += 1 }
                return .failure(.unreachable)
            }
        }
        let own = try await w.own.model.profileStore.profiles()
        await w.shown.turnOn()
        try #require(w.shown.model !== w.own.model)
        let model = w.shown.model, pin = try #require(DemoServerKey.pin)

        // A new VPN without a pin.
        let editor = ProfileEditor(model: model, mode: .create)
        editor.draft = ProfileDraft(displayName: "New VPN", endpoints: [.init(host: "new.example.com", port: "443")])
        editor.draft.openConnect = OpenConnectDraft()
        let save = Task { await editor.save(passphrase: { nil }) }
        try #require(await eventually { editor.serverKeyQuestion != nil })
        let report = try #require(editor.serverKeyQuestion).report
        #expect(report.pin == pin && report.subject == "*.example.com" && report.issuer?.contains("invented") == true)
        editor.answerServerKeyQuestion(true)
        #expect(await save.value)
        #expect(model.profiles.first { $0.displayName == "New VPN" }?.openConnectPins == [pin.rawValue])

        // The example whose key changed.
        let office = try Self.id("Office", in: model)
        #expect(await eventually { model.runtimeStates[office] == .failed(.pinMismatch) })
        let example = try #require(model.profiles.first { $0.id == office })
        let review = try #require(ServerKeyReview(model: model, profile: example))
        review.start()
        #expect(await eventually { review.canApprove })
        #expect(await review.approve().value)
        #expect(await eventually { model.promptedSlots(office).map(\.id) == [DemoEngine.loginPassword] })
        await model.answer(office, slot: DemoEngine.loginPassword, secret: SecretBytes(copying: [0x78]), remember: false)
        #expect(await eventually { model.runtimeStates[office]?.isConnected == true })

        #expect(looks.count == 0)
        #expect(try await w.own.model.profileStore.profiles() == own)
        await w.cleanUp()
    }

    @Test("a window that was still coming forward for one model does not take the keyboard for the other", arguments: [true, false])
    func windowOnItsWay(turnsOn: Bool) async throws {
        let w = try await World()
        if !turnsOn { await w.shown.turnOn() }
        let active = Counter(), pauses = Counter(), forward = Counter()
        MainWindow.bringForward(MainWindow.Actions(
            isActive: { active.count > 0 }, isOpen: { true }, makeKey: { forward.count += 1 }, show: { forward.count += 1 },
            now: { ContinuousClock.now }, pause: { pauses.count += 1; try await Task.sleep(for: .milliseconds(5)) }
        ), limit: .seconds(20))
        #expect(await eventually { pauses.count > 0 })
        if turnsOn { await w.shown.turnOn() } else { w.shown.turnOff() }
        active.count = 1
        for _ in 0..<20 { try await Task.sleep(for: .milliseconds(5)) }
        #expect(forward.count == 0)
        await w.cleanUp()
    }

    @Test("DNS: one example uses its own DNS server, the others do not, and without the route to it neither does that one")
    func exampleDNS() async throws {
        let w = try await World()
        await w.shown.turnOn()
        let model = w.shown.model, work = try Self.id("Work VPN", in: model), lab = try Self.id("Lab", in: model)
        #expect(await eventually { [work, lab].allSatisfy { model.runtimeStates[$0]?.isConnected == true && model.connectionDetails[$0]?.network != nil } })
        let used = RouteReportDisplay(try #require(model.connectionDetails[work]?.network), ended: false)
        #expect(used.dnsState == "DNS configured: 198.51.100.53 · 1 domain" && used.dnsNotApplied == nil)
        let unused = RouteReportDisplay(try #require(model.connectionDetails[lab]?.network), ended: false)
        #expect(unused.dnsState == nil && unused.dnsNotApplied == "DNS not applied: 1 server, 0 domains")

        let editor = ProfileEditor(model: model, mode: .edit(work))
        editor.setCarried(false, try #require(IPPrefix(rawValue: "198.51.100.0/24")))
        #expect(await editor.save())
        await model.disconnect(work)
        #expect(await eventually { model.runtimeStates[work] == .disconnected })
        await model.connect(work)
        #expect(await eventually { model.runtimeStates[work]?.isConnected == true && model.connectionDetails[work]?.network != nil })
        let without = RouteReportDisplay(try #require(model.connectionDetails[work]?.network), ended: false)
        #expect(without.dnsState == nil && without.dnsNotApplied == "DNS not applied: 1 server, 1 domain")
        await w.cleanUp()
    }

    @Test("routes: an example offers only its own, a route that is off is left out, and the user's profiles keep theirs")
    func leftOutRoutes() async throws {
        let real = try #require(IPPrefix(rawValue: "203.0.113.0/24"))
        let w = try await World()
        let own = w.own.model, id = try #require(own.profiles.first).id
        let mine = ProfileEditor(model: own, mode: .edit(id))
        mine.setCarried(false, real)
        #expect(await mine.save())
        let before = own.profiles
        await w.shown.turnOn()
        let model = w.shown.model, lab = try Self.id("Lab", in: model)
        #expect(await eventually { model.runtimeStates[lab]?.isConnected == true && model.reportedNetworks[lab] != nil })
        #expect(model.profiles.allSatisfy { $0.networkPolicyExtension == nil })
        let editor = ProfileEditor(model: model, mode: .edit(lab))
        #expect(editor.routesDisplay.rows.map(\.id) == ["198.51.100.128/25"])
        editor.setCarried(false, try #require(IPPrefix(rawValue: "198.51.100.128/25")))
        #expect(await editor.save())
        #expect(await eventually { model.routeOverlaps.count == 1 })
        await model.disconnect(lab)
        #expect(await eventually { model.runtimeStates[lab] == .disconnected })
        await model.connect(lab)
        #expect(await eventually { model.runtimeStates[lab]?.isConnected == true && model.connectionDetails[lab]?.network != nil })
        let report = try #require(model.connectionDetails[lab]?.network)
        #expect(report.installedRouteCount == 0 && report.leftOutRoutes.map(\.rawValue) == ["198.51.100.128/25"])
        #expect(await eventually { model.routeOverlaps.isEmpty })
        #expect(own.profiles == before && own.reportedNetworks.isEmpty)
        await w.cleanUp()
    }

    // MARK: Pictures

    /// Runs only when asked, like ``PopoverRenderTests``: `demo-menu`,
    /// `demo-window`, `demo-checks` and `demo-settings`.
    @Test("demo mode images", .enabled(if: renderDirectory != nil))
    func images() async throws {
        let w = try await World()
        do { try await Self.drawImages(w) } catch {
            await w.cleanUp()
            throw error
        }
        await w.cleanUp()
    }

    private static func drawImages(_ w: World) async throws {
        await w.shown.turnOn()
        let model = w.shown.model, work = try Self.id("Work VPN", in: model), client = try Self.id("Client Portal", in: model)
        #expect(await eventually {
            if case .waitingForAuthentication(_, .engineChallenge)? = model.runtimeStates[client] { true } else { false }
        })
        for name in ["Work VPN", "Lab"] {
            let id = try Self.id(name, in: model)
            #expect(await eventually { model.runtimeStates[id]?.isConnected == true })
        }
        let staging = try Self.id("Staging", in: model), office = try Self.id("Office", in: model)
        #expect(await eventually { !model.promptedSlots(staging).isEmpty })
        #expect(await eventually { if case .failed? = model.runtimeStates[office] { true } else { false } })
        let menu = VStack(alignment: .leading, spacing: 8) {
            Image(nsImage: MenuBarIcon.image(model.menuBarIcon)).padding(.leading, 16)
            PopoverView(model: model)
                .background(Color(nsColor: .controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator))
        }.padding(20)
        try await PictureWindow.write(menu, "demo-menu")
        // The window pictures cannot show the ring of a profile that is off, so
        // the two that are off at the start connect first.
        for name in ["Data Centre", "Backup Site"] {
            let id = try Self.id(name, in: model)
            await model.connect(id)
            #expect(await eventually { model.runtimeStates[id]?.isConnected == true })
        }
        let window = MainWindowView(model: model).environment(w.shown).frame(width: 960, height: 640)
        for (name, request) in [("demo-window", WindowRequest.profile(work)), ("demo-checks", .checks)] {
            try await PictureWindow.write(window, name, prepare: { model.requestWindow(request) }, until: { model.windowRequest == nil })
        }
        try await PictureWindow.write(SettingsPageView(model: model).environment(w.shown).frame(width: 720).padding(20), "demo-settings")
    }

    private static func picture(_ view: some View) throws -> Data {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 700), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        defer { window.close() }
        let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
        window.contentView = host
        // The settings are taller than the window, and what is cut off is not compared.
        window.setContentSize(NSSize(width: 900, height: max(700, host.fittingSize.height)))
        host.layoutSubtreeIfNeeded()
        let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: bitmap)
        return try #require(bitmap.tiffRepresentation)
    }

    /// Every surface as it looks now, once nothing moves any more.
    private static func pictures(_ shown: ShownModel) async throws -> [String: Data] {
        func draw() throws -> [String: Data] {
            let model = shown.model
            return [
                "popover": try picture(PopoverView(model: model)),
                "icon": try picture(MenuBarLabel(model: model)),
                "window": try picture(MainWindowView(model: model).environment(shown).frame(width: 900, height: 700)),
                "settings": try picture(SettingsPageView(model: model).environment(shown).frame(width: 600)),
            ]
        }
        var last = try draw()
        for _ in 0..<100 {
            try await Task.sleep(for: .milliseconds(100))
            let next = try draw()
            if next == last { return next }
            last = next
        }
        Issue.record("the pictures do not come to rest")
        return last
    }

    /// The safety net below the tests of what is shown and called. It sees what
    /// is drawn, not texts for VoiceOver, help texts or what is scrolled away.
    @Test("names, states, the store message and a setting of the user's own model change nothing in newly drawn pictures of the examples")
    func ownVPNsInNoPicture() async throws {
        let w = try await World()
        let own = w.own.model
        /// Other display names and connection states, another store message, and one setting.
        func change(_ name: String, connects: Bool) async throws {
            own.profiles = try own.profiles.enumerated().map { try $1.renamed(to: "\(name) \($0)") }
            for profile in own.profiles { own.runtimeStates[profile.id] = connects ? .connected(AttemptID()) : .disconnected }
            own.storeMessage = connects ? .unexpected : nil
            #expect(await own.setAppPreference(.confirmQuitWhileConnected, to: connects) == nil)
        }
        await w.shown.turnOn()
        let demo = w.shown.model
        #expect(await eventually { demo.runtimeStates.values.count { $0.isConnected } == 2 && demo.runtimeStates.values.count { $0.isWaiting } == 2 })
        let office = try Self.id("Office", in: demo)
        #expect(await eventually { if case .failed? = demo.runtimeStates[office] { true } else { false } })
        // The popover's line about shared addresses comes 2 seconds after both are connected.
        #expect(await eventually { demo.routeOverlaps.count == 1 && demo.popoverDisplay.sameAddresses != nil })
        let before = try await Self.pictures(w.shown), display = demo.popoverDisplay
        try await change("First", connects: true)
        let after = try await Self.pictures(w.shown)
        // Names what changed, where the picture gives only its size.
        #expect(demo.popoverDisplay == display)
        for (surface, picture) in before { #expect(after[surface] == picture, "\(surface)") }

        w.shown.turnOff()
        let first = try await Self.pictures(w.shown)
        try await change("Second", connects: false)
        let second = try await Self.pictures(w.shown)
        for (surface, picture) in first { #expect(second[surface] != picture, "control: \(surface)") }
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
        // The user cannot see them now, so this setting does not count.
        #expect(await own.setAppPreference(.confirmQuitWhileConnected, to: false) == nil)
        #expect(own.quitQuestion == nil && demo.quitQuestion == "Quit Zeo VPN Bar? This disconnects 2 of your own VPNs.")
        #expect(demo.quitFromAppMenu(questionIsCovered: false) && demo.asksToQuit && terminations.count == 0)
        demo.quitFromMenu()
        #expect(terminations.count == 1 && own.controlQuitRequested)
        await w.cleanUp()
    }

    // MARK: Folders

    @Test("a start removes a folder that was left behind, and none that is in use, unfinished or not the app's")
    func leftOvers() throws {
        let place = try Self.place(), files = FileManager.default
        defer { try? files.removeItem(at: place) }
        DemoFolder.removeLeftOvers(in: place)
        #expect(try files.contentsOfDirectory(atPath: place.path).isEmpty, "a clean-up makes nothing")
        let inUse = try DemoFolder(in: place), root = inUse.url.deletingLastPathComponent()
        _ = try DemoFolder(in: place)
        /// A folder with the right name, and this file in the marker's place.
        func planted(_ content: Data?, permissions: Int = 0o700, name: String = DemoFolder.prefix + UUID().uuidString) throws -> URL {
            let url = root.appendingPathComponent(name)
            try files.createDirectory(at: url, withIntermediateDirectories: false)
            try content?.write(to: url.appendingPathComponent(DemoFolder.markerName))
            try files.setAttributes([.posixPermissions: permissions], ofItemAtPath: url.path)
            return url
        }
        let kept = try [
            planted(nil), planted(Data()), planted(Data("something else".utf8)), planted(DemoFolder.marker + Data([0])),
            planted(DemoFolder.marker, permissions: 0o755), planted(DemoFolder.marker, name: "other"),
        ]
        let target = try planted(DemoFolder.marker, name: "target"), link = root.appendingPathComponent(DemoFolder.prefix + UUID().uuidString)
        try files.createSymbolicLink(at: link, withDestinationURL: target)
        // Control: this one has all that is asked for.
        let left = try planted(DemoFolder.marker)
        #expect(Self.folders(in: place).count == 9)
        DemoFolder.removeLeftOvers(in: place)
        #expect(!files.fileExists(atPath: left.path))
        #expect(Set(Self.folders(in: place)) == Set((kept + [inUse.url, link, target]).map(\.lastPathComponent).filter { $0.hasPrefix(DemoFolder.prefix) }))
        #expect(files.fileExists(atPath: target.appendingPathComponent(DemoFolder.markerName).path))
        inUse.remove()
    }

    @Test("a clean-up at the same time never takes a folder that is being made")
    func cleanUpWhileMaking() async throws {
        let place = try Self.place()
        defer { try? FileManager.default.removeItem(at: place) }
        let cleaning = Task.detached {
            while !Task.isCancelled {
                DemoFolder.removeLeftOvers(in: place)
                // Without a pause it would hold the lock nearly all the time.
                try? await Task.sleep(for: .microseconds(Int.random(in: 0...3_000)))
            }
        }
        // A result, so that the clean-up has ended before anything is thrown.
        let making = await Task.detached {
            var made: [DemoFolder] = []
            for _ in 0..<100 { made.append(try await DemoFolder.make(in: place, limit: .seconds(20))) }
            return made
        }.result
        cleaning.cancel()
        await cleaning.value
        let made = try making.get()
        #expect(made.allSatisfy { FileManager.default.fileExists(atPath: $0.url.path) })
        #expect(Self.folders(in: place).count == made.count)
    }

    @Test("while another app is busy with the folders, demo mode waits without holding the app up, then says that it cannot start")
    func foldersAreBusy() async throws {
        let w = try await World()
        // Makes the root.
        try DemoFolder(in: w.place).remove()
        let lock = open(w.place.appendingPathComponent(DemoFolder.rootName + "/lock").path, O_RDWR)
        #expect(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0)
        let turning = Task { await w.shown.turnOn() }
        #expect(await eventually { w.shown.phase == .turningOn })
        // The main actor is free: this runs while it waits.
        for _ in 0..<10 { try await Task.sleep(for: .milliseconds(5)) }
        #expect(w.shown.phase == .turningOn)
        await turning.value
        #expect(w.shown.phase == .off && w.shown.problem == .examples && !w.own.model.notifications.isHolding)
        close(lock)
        await w.shown.turnOn()
        #expect(w.shown.phase == .on)
        await w.cleanUp()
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
        // `zeovpn` and the end of the app belong to the user's own VPNs.
        #expect(app.contains("AppControlEndpoint.start(model: model,") && app.contains("AppControlEndpoint.shutDown(model: model,"))
        #expect(!["WindowGroup", "Settings {", "DocumentGroup"].contains(where: scenes.contains))
    }
}

private extension ProfileRuntimeState {
    var isWaiting: Bool {
        if case .waitingForAuthentication = self { true } else { false }
    }
}
