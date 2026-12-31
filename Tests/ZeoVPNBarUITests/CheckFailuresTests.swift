import AppKit
import Foundation
@testable import LocalChecks
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// Refuses the connections it is told to, and holds them all when asked.
private final class SwitchedTransport: CheckTransport, @unchecked Sendable {
    func ask(for site: WebsiteAddress, at address: IPAddressLiteral) async -> AttemptOutcome { .failed }

    let held = HeldDelays()
    private let lock = NSLock()
    private var refused: Set<String> = []
    private var holds = false
    private var count = 0

    /// Connections asked for so far.
    var tried: Int { lock.withLock { count } }
    func refuse(_ hosts: Set<String>) { lock.withLock { refused = hosts } }
    func hold(_ value: Bool) { lock.withLock { holds = value } }

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        let waits = lock.withLock {
            count += 1
            return holds
        }
        if waits { await held.sleep(.zero) }
        return lock.withLock { refused.contains(address.rawValue) } ? .refused : .connected
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation { .noAddress }
    func lookUp(_ name: String) -> any HostLookup { SystemHostLookup(name) }
}

/// PRD #84: which checks are failing, and what reaches the notifications.
@Suite("Checks that start failing", .timeLimit(.minutes(1)))
@MainActor
struct CheckFailuresTests {
    /// The model with scheduled checks, one interval at a time.
    @MainActor
    private final class Rig {
        let transport = SwitchedTransport()
        let runner: CheckRunner
        let model: ChecksModel
        let time = Timeline()
        var isOnline = true
        var networkLosses: UInt64 = 0
        /// The Mac slept since the model last asked.
        var slept = false
        private(set) var counted = 0

        init(_ checks: [CheckDefinition]) async {
            runner = CheckRunner(transport: transport, clock: ContinuousClock())
            model = ChecksModel(store: CheckStore(paths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase())), runner: runner)
            let time = time
            model.now = { time.now }
            model.sleep = { try await time.wait(until: $0) }
            await model.start()
            for check in checks { #expect(await model.save(check) == nil) }
            model.failuresWereCounted = { [weak self] in self?.counted += 1 }
            model.networkPeriod = { [weak self] in
                guard let self else { return 0 }
                return isOnline ? networkLosses : nil
            }
            model.didSleep = { [weak self] in
                defer { self?.slept = false }
                return self?.slept ?? false
            }
        }

        /// The Mac wakes when a run is due. Returns when the run waits.
        func wake(afterMinutes minutes: Int) async {
            slept = true
            time.advance(minutes: minutes)
            #expect(await eventually { self.time.next == self.time.now.advanced(by: HealthMonitor.quietAfterWake) })
        }

        /// One scheduled run of every check. These hosts refuse.
        func round(refusing hosts: Set<String> = []) async {
            transport.refuse(hosts)
            let before = counted
            time.advance(minutes: 5)
            #expect(await eventually { self.counted == before + 1 })
        }

        /// Until this many requests wait for the check's run.
        func waiting(_ count: Int, for check: CheckDefinition) async {
            while await runner.waiting(for: check.id) != count { await Task.yield() }
        }
    }

    private static func host(_ number: Int) -> String { "192.0.2.\(number)" }

    private static func check(_ number: Int, id: CheckID = CheckID(), notifies: Bool = true) throws -> CheckDefinition {
        try CheckDefinition(
            id: id, kind: .tcpConnect(VPNEndpoint(host: host(number), port: 443), expect: .connects), schedule: .five, notifiesWhenFailing: notifies
        )
    }

    /// F and P are the runs; the other text says whether it is failing after each.
    @Test("two failures in a row start it, two passes in a row end it", arguments: [
        ("FF", "-x"), ("FPFF", "---x"), ("FFF", "-xx"), ("FFPFPF", "-xxxxx"), ("FFPP", "-xx-"), ("FFPPFF", "-xx--x"), ("PPF", "---"),
    ])
    func rows(runs: String, failing: String) async throws {
        let check = try Self.check(1), rig = await Rig([check])
        var seen = ""
        for run in runs {
            await rig.round(refusing: run == "F" ? [Self.host(1)] : [])
            seen += rig.model.failing.isEmpty ? "-" : "x"
        }
        #expect(seen == failing)
    }

    @Test("the same failure keeps its identity, and a new one gets another")
    func identity() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        for _ in 0..<2 { await rig.round(refusing: hosts) }
        let first = try #require(rig.model.failing[check.id])
        for hosts in [[], hosts] { await rig.round(refusing: hosts) }
        #expect(rig.model.failing[check.id] == first)
        for hosts in [[], [], hosts, hosts] { await rig.round(refusing: hosts) }
        let second = try #require(rig.model.failing[check.id])
        #expect(second != first && second.check == check.id)
    }

    @Test("after a sleep, what is due waits for the network to come back, and then counts")
    func afterSleep() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        rig.transport.refuse(hosts)
        // Two short wakes: nothing runs in either of them.
        await rig.wake(afterMinutes: 5)
        await rig.wake(afterMinutes: 1)
        #expect(rig.transport.tried == 0 && rig.model.lastRuns.isEmpty && rig.model.failing.isEmpty)
        // A long one: once, although it was missed more often.
        await rig.round(refusing: hosts)
        #expect(rig.transport.tried == 1 && rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.count == 1)
    }

    @Test("a run during which the Mac slept shows its result and does not count")
    func sleepDuringRun() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        await rig.round(refusing: hosts)
        rig.transport.hold(true)
        let before = rig.counted
        rig.time.advance(minutes: 5)
        #expect(await eventually { rig.transport.tried == 2 && !rig.transport.held.requested.isEmpty })
        rig.slept = true
        rig.transport.hold(false)
        rig.transport.held.release()
        #expect(await eventually { rig.counted == before + 1 })
        #expect(rig.model.lastRuns[check.id]?.result.verdict == .failed && rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.count == 1)
    }

    @Test("a scheduled run that joins one from before a sleep does not count")
    func joinedAcrossSleep() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        await rig.round(refusing: hosts)
        rig.transport.hold(true)
        let run = Task { await rig.model.run(check) }
        #expect(await eventually { !rig.transport.held.requested.isEmpty })
        await rig.wake(afterMinutes: 5)
        let before = rig.counted
        rig.time.advance(minutes: 1)
        await rig.waiting(2, for: check)
        rig.transport.hold(false)
        rig.transport.held.release()
        await run.value
        #expect(await eventually { rig.counted == before + 1 })
        #expect(rig.transport.tried == 2 && rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.transport.tried == 3 && rig.model.failing.count == 1)
    }

    @Test("a network that went and came back during a run: the result does not count")
    func shortLoss() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        await rig.round(refusing: hosts)
        rig.transport.hold(true)
        let before = rig.counted
        rig.time.advance(minutes: 5)
        #expect(await eventually { !rig.transport.held.requested.isEmpty })
        rig.networkLosses += 1
        rig.transport.hold(false)
        rig.transport.held.release()
        #expect(await eventually { rig.counted == before + 1 })
        #expect(rig.model.lastRuns[check.id]?.result.verdict == .failed && rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.count == 1)
    }

    @Test("without a network a run shows its result and does not count, also when the network goes or comes during it")
    func offline() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        rig.isOnline = false
        for _ in 0..<3 { await rig.round(refusing: hosts) }
        #expect(rig.model.lastRuns[check.id]?.result.verdict == .failed && rig.model.failing.isEmpty)
        for isOnlineBefore in [true, false] {
            rig.isOnline = isOnlineBefore
            rig.transport.hold(true)
            let before = rig.counted, tried = rig.transport.tried, held = rig.transport.held.requested.count
            rig.time.advance(minutes: 5)
            #expect(await eventually { rig.transport.tried == tried + 1 && rig.transport.held.requested.count == held + 1 })
            rig.isOnline.toggle()
            rig.transport.hold(false)
            rig.transport.held.release()
            #expect(await eventually { rig.counted == before + 1 })
        }
        #expect(rig.isOnline && rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.count == 1)
        // A pass without a network does not end it either.
        rig.isOnline = false
        for _ in 0..<2 { await rig.round() }
        #expect(rig.model.failing.count == 1)
    }

    @Test("a run the user asks for changes the row and nothing else")
    func manual() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        await rig.round(refusing: hosts)
        await rig.model.run(check)
        #expect(rig.model.lastRuns[check.id]?.result.verdict == .failed && rig.model.failing.isEmpty)
        rig.transport.refuse([])
        await rig.model.run(check)
        #expect(rig.model.lastRuns[check.id]?.result.verdict == .pass)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.count == 1)
        await rig.round()
        rig.transport.refuse(hosts)
        await rig.model.run(check)
        #expect(rig.model.failing.count == 1)
        await rig.round()
        #expect(rig.model.failing.isEmpty)
    }

    @Test("a scheduled run that the user joined counts, once")
    func shared() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        rig.transport.hold(true)
        rig.transport.refuse(hosts)
        let user = Task { await rig.model.run(check) }
        await rig.waiting(1, for: check)
        rig.time.advance(minutes: 5)
        await rig.waiting(2, for: check)
        rig.transport.hold(false)
        #expect(await eventually { rig.transport.held.requested.count == 1 })
        rig.transport.held.release()
        await user.value
        #expect(await eventually { rig.counted == 1 })
        #expect(rig.transport.tried == 1 && rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.count == 1)
    }

    @Test("two rounds that get the same result count it once")
    func overlapping() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        rig.transport.hold(true)
        rig.transport.refuse(hosts)
        for number in 1...2 {
            rig.time.advance(minutes: 5)
            await rig.waiting(number, for: check)
        }
        rig.transport.hold(false)
        #expect(await eventually { rig.transport.held.requested.count == 1 })
        rig.transport.held.release()
        #expect(await eventually { rig.counted == 2 })
        #expect(rig.transport.tried == 1 && rig.model.failing.isEmpty && rig.model.running.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.count == 1)
    }

    @Test("the checks of one round are counted together; only those with the option notify")
    func together() async throws {
        let checks = try (1...6).map { try Self.check($0, notifies: $0 != 6) }, rig = await Rig(checks)
        let hosts = Set((2...6).map(Self.host))
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.counted == 2 && Set(rig.model.failing.keys) == Set(checks.dropFirst().map(\.id)))
        #expect(Set(rig.model.failuresToNotify.map(\.check)) == Set(checks[1...4].map(\.id)))
    }

    @Test("a changed or deleted check starts from nothing, also during its run", arguments: [true, false])
    func changed(isDeleted: Bool) async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        for _ in 0..<2 { await rig.round(refusing: hosts) }
        #expect(rig.model.failuresToNotify.count == 1)
        rig.transport.hold(true)
        rig.time.advance(minutes: 5)
        await rig.waiting(1, for: check)
        let new = try Self.check(1, id: check.id)
        if isDeleted { await rig.model.delete(check) } else { await rig.model.save(new, replacing: check) }
        #expect(rig.model.failing.isEmpty)
        rig.transport.hold(false)
        #expect(await eventually { rig.transport.held.requested.count == 1 })
        rig.transport.held.release()
        #expect(await eventually { rig.model.running.isEmpty && rig.counted == 4 })
        #expect(rig.model.failing.isEmpty)
        guard !isDeleted else { return }
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.isEmpty)
        await rig.round(refusing: hosts)
        #expect(rig.model.failing.count == 1)
    }

    // MARK: On the page

    @Test("a row tells about its failure only with the newest result, and only a failed one")
    func row() async throws {
        let check = try Self.check(1), rig = await Rig([check]), hosts: Set = [Self.host(1)]
        await rig.round(refusing: hosts)
        let first = try #require(rig.model.lastRuns[check.id])
        #expect(rig.model.failure(drawnAs: first) == nil)
        await rig.round(refusing: hosts)
        let second = try #require(rig.model.lastRuns[check.id])
        #expect(rig.model.failure(drawnAs: second) == rig.model.failing[check.id] && rig.model.failing.count == 1)
        #expect(rig.model.failure(drawnAs: first) == nil)
        await rig.round()
        let passed = try #require(rig.model.lastRuns[check.id])
        #expect(rig.model.failing.count == 1 && rig.model.failure(drawnAs: passed) == nil)
    }

    @Test("every row reports what it has drawn, and nothing in a window that is not in front")
    func page() async throws {
        let checks = try [Self.check(1), Self.check(2)], rig = await Rig(checks)
        await rig.round(refusing: [Self.host(1)])
        #expect(rig.model.rows.allObjects.isEmpty)
        let host = NSHostingView(rootView: ChecksPageView(model: rig.model) { _ in })
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 640, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        let rows = rig.model.rows.allObjects
        #expect(rows.count == 2 && rows.allSatisfy { $0.window === window && $0.bounds.height > 40 && $0.bounds.width > 200 })
        #expect(Set(rows.compactMap { $0.run?.result.number }) == Set(rig.model.lastRuns.values.map(\.result.number)))
        #expect(rows.allSatisfy { $0.shown == nil } && rig.model.failuresInSight.isEmpty)
    }

    // MARK: Through the app

    @Test("a second failing check replaces the notification; a click opens the checks")
    func throughTheApp() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks), delivery = FakeDelivery()
        delivery.current = .allowed
        h.model.notifications = NotificationDispatcher(delivery: delivery, settle: {})
        h.model.notifications.activate { h.model.openFromNotification($0) }
        var failures: Set<CheckFailure> = []
        func fail(_ number: UInt64) {
            failures.insert(CheckFailure(check: CheckID(), result: number))
            h.model.notifications.handle { planner, _ in planner.checksChanged(failures) }
        }
        fail(1)
        #expect(await eventually { delivery.shown.values.map(\.title) == ["A check is failing"] })
        fail(2)
        #expect(await eventually { delivery.shown.values.map(\.title) == ["2 checks are failing"] })
        #expect(delivery.presented == 2 && checks.failing.isEmpty)
        delivery.opened?(delivery.shown.keys.first)
        #expect(h.model.windowRequest == .checks && h.model.opensMainWindow)
        h.model.requestWindow(.newProfile)
        #expect(h.model.takeWindowRequest(editorIsOpen: true) == nil && h.model.windowRequest == .checks)
        #expect(h.model.takeWindowRequest(editorIsOpen: false) == .checks && h.model.windowRequest == nil)
        #expect(await h.model.setAppPreference(.notifyWhenCheckFails, to: false) == nil)
        #expect(delivery.shown.isEmpty)
    }

    @Test("the model hands every count to the notifications")
    func handedOver() async throws {
        let h = try await UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks), delivery = FakeDelivery()
        delivery.current = .allowed
        h.model.notifications = NotificationDispatcher(delivery: delivery, settle: {})
        h.model.notifications.handle { planner, _ in planner.checksChanged([CheckFailure(check: CheckID(), result: 1)]) }
        #expect(await eventually { delivery.shown.count == 1 })
        // The model itself knows of no failing check.
        checks.failuresWereCounted()
        #expect(delivery.shown.isEmpty)
    }

    @Test("nothing is posted before the settings were read; then what is failing is")
    func beforeTheSettings() async throws {
        let h = try await UIHarness.make(start: false)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks), delivery = FakeDelivery(), time = Timeline()
        delivery.current = .allowed
        h.model.notifications = NotificationDispatcher(delivery: delivery, settle: {})
        checks.now = { time.now }
        checks.sleep = { try await time.wait(until: $0) }
        var counted = 0
        checks.failuresWereCounted = {
            counted += 1
            h.model.applyNotificationChecks()
        }
        await checks.start()
        // The harness refuses this port.
        let check = try CheckDefinition(
            kind: .tcpConnect(VPNEndpoint(host: Self.host(1), port: 22), expect: .connects), schedule: .five, notifiesWhenFailing: true
        )
        #expect(await checks.save(check) == nil)
        for _ in 0..<2 {
            let before = counted
            time.advance(minutes: 5)
            #expect(await eventually { counted == before + 1 })
        }
        for _ in 0..<20 { await Task.yield() }
        #expect(checks.failuresToNotify.count == 1 && delivery.shown.isEmpty && delivery.presented == 0)
        try await h.model.profileStore.load()
        await h.model.readLocalPreferences()
        #expect(await eventually { delivery.shown.values.map(\.title) == ["A check is failing"] })
    }

    @Test("the settings about checks hold although the profiles cannot be read", arguments: [true, false])
    func unreadableProfiles(isOn: Bool) async throws {
        let h = try await UIHarness.make(beforeLoad: { directory in
            try Data(#"{"app":{"newCheckSchedule":15,"notifyWhenCheckFails":\#(isOn)},"schemaVersion":1}"#.utf8)
                .write(to: directory.appendingPathComponent("local-preferences.json"))
            let profiles = directory.appendingPathComponent("profiles.json")
            try Data("{}".utf8).write(to: profiles)
            try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: profiles.path)
        }, start: false)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let delivery = FakeDelivery()
        delivery.current = .allowed
        h.model.notifications = NotificationDispatcher(delivery: delivery, settle: {})
        await h.model.start()
        guard case .unreadable = h.model.storeStatus else { Issue.record("the profiles were read"); return }
        #expect(h.model.checks?.state == .ready([]) && h.model.checks?.newCheckSchedule == .fifteen)
        h.model.notifications.handle { planner, _ in planner.checksChanged([CheckFailure(check: CheckID(), result: 1)]) }
        #expect(await eventually { !isOn || delivery.shown.count == 1 })
        for _ in 0..<20 { await Task.yield() }
        #expect(delivery.shown.count == (isOn ? 1 : 0))
    }

    @Test("a replacement that is no news any more when the system asks late stays without an alert", arguments: [true, false])
    func askedLate(isSeen: Bool) async {
        let delivery = FakeDelivery()
        (delivery.current, delivery.asksWhileAdding) = (.allowed, false)
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
        dispatcher.activate { _ in }
        let (first, second) = (CheckFailure(check: CheckID(), result: 1), CheckFailure(check: CheckID(), result: 2))
        dispatcher.handle { planner, _ in planner.checksChanged([first]) }
        #expect(await eventually { delivery.presented == 1 })
        for _ in 0..<20 { await Task.yield() }
        dispatcher.handle { planner, _ in planner.checksChanged([first, second]) }
        #expect(await eventually { delivery.removals.count == 1 && delivery.shown.count == 1 })
        let id = delivery.shown.keys.first
        #expect(id.map { delivery.presentation?($0) } == .alert)
        if isSeen {
            dispatcher.visible = { .init(checkFailures: [second]) }
        } else {
            dispatcher.handle { planner, _ in planner.checksChanged([first]) }
        }
        #expect(id.map { delivery.presentation?($0) } == .listOnly)
        #expect(delivery.shown.values.map(\.title) == ["2 checks are failing"])
        // It is still the app's to withdraw.
        dispatcher.handle { planner, _ in planner.checksChanged([]) }
        #expect(delivery.shown.isEmpty)
    }

    @Test("a replacement the system refuses, or that is seen meanwhile, leaves the earlier one", arguments: [true, false])
    func replacementGivenUp(isRefused: Bool) async {
        let delivery = FakeDelivery()
        delivery.current = .allowed
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
        dispatcher.activate { _ in }
        let (first, second) = (CheckFailure(check: CheckID(), result: 1), CheckFailure(check: CheckID(), result: 2))
        dispatcher.handle { planner, _ in planner.checksChanged([first]) }
        #expect(await eventually { delivery.presented == 1 })
        for _ in 0..<20 { await Task.yield() }
        let shown = delivery.shown
        var asked = false
        delivery.whileAdding = {
            asked = true
            if isRefused { delivery.accepts = false } else { dispatcher.visible = { .init(checkFailures: [second]) } }
        }
        dispatcher.handle { planner, _ in planner.checksChanged([first, second]) }
        #expect(await eventually { asked })
        for _ in 0..<20 { await Task.yield() }
        #expect(delivery.shown == shown && shown.count == 1)
        // The refused one comes with the next count, the seen one does not.
        (delivery.accepts, delivery.whileAdding) = (true, nil)
        dispatcher.visible = { .init() }
        dispatcher.handle { planner, _ in planner.checksChanged([first, second]) }
        #expect(await eventually { !isRefused || delivery.presented == 2 })
        for _ in 0..<20 { await Task.yield() }
        #expect(delivery.shown.count == 1 && delivery.presented == (isRefused ? 2 : 1))
    }
}
