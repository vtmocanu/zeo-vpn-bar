import Darwin
import Foundation
@testable import LocalChecks
import os
import PrivilegedIPC
@testable import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// A tunnel whose hosts answer as told. Nothing is sent.
private final class FakeTunnel: CheckSockets, @unchecked Sendable {
    let held = HeldDelays()
    private let lock = NSLock()
    private var outcomes: [String: ConnectOutcome] = [:]
    private var tries: [String] = []
    private var holds = false

    var tried: [String] { lock.withLock { tries } }
    func answer(_ outcome: ConnectOutcome, at host: String) { lock.withLock { outcomes[host] = outcome } }
    func hold(_ value: Bool) { lock.withLock { holds = value } }

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        let waits = lock.withLock {
            tries.append(address.rawValue)
            return holds
        }
        if waits { await held.sleep(.zero) }
        return lock.withLock { outcomes[address.rawValue] ?? .connected }
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation { .noAddress }
}

/// PRD #53: the checks of a VPN in the app, from its tunnel's state to the pages.
@Suite("A VPN's checks", .timeLimit(.minutes(1)))
@MainActor
struct VPNChecksTests {
    private static let profile = ProfileID()
    private static let other = ProfileID()

    @MainActor
    private final class Rig {
        let tunnel = FakeTunnel()
        let model: ChecksModel
        let time = Timeline()
        private(set) var counted = 0

        init(_ checks: [CheckDefinition], route: (@Sendable (IPAddressLiteral) async -> SystemRoute)? = nil) async {
            model = ChecksModel(store: CheckStore(paths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase())), runner: CheckRunner(
                transport: SampleTransport(), tunnelSockets: { [tunnel] _ in tunnel }, route: route, clock: ContinuousClock()
            ))
            let time = time
            model.now = { time.now }
            model.sleep = { try await time.wait(until: $0) }
            await model.start()
            for check in checks { #expect(await model.save(check) == nil) }
            model.failuresWereCounted = { [weak self] in self?.counted += 1 }
        }

        /// A new usable period, until its first round has been counted.
        func connect(_ profile: ProfileID = VPNChecksTests.profile, hasRound: Bool = true) async throws {
            let before = counted, path = try #require(TunnelPath(interfaceName: "lo0"))
            model.use(.usable(path), for: profile)
            #expect(await eventually { self.counted == before + (hasRound ? 2 : 1) })
        }

        func round() async {
            let before = counted
            time.advance(minutes: 5)
            #expect(await eventually { self.counted == before + 1 })
        }
    }

    private static func host(_ number: Int) -> String { "198.51.100.\(number)" }

    private static func check(_ number: Int, of profile: ProfileID = profile, every schedule: CheckDefinition.Schedule? = .five) throws -> CheckDefinition {
        try CheckDefinition(
            kind: .tcpConnect(VPNEndpoint(host: host(number), port: 443), expect: .connects), schedule: schedule,
            notifiesWhenFailing: schedule != nil, scope: .profile(profile)
        )
    }

    // MARK: Periods

    @Test("a VPN that is down has skipped checks, and nothing runs")
    func down() async throws {
        let check = try Self.check(1), rig = await Rig([check])
        #expect(rig.model.skip(of: check) == .notConnected)
        await rig.model.run(check)
        await rig.model.runAll()
        rig.time.advance(minutes: 60)
        for _ in 0..<50 { await Task.yield() }
        #expect(rig.tunnel.tried.isEmpty && rig.model.lastRuns.isEmpty && rig.model.running.isEmpty && rig.time.count == 0)
        #expect(rig.model.failedChecks.isEmpty)
    }

    @Test("after connecting, the checks with a schedule run once, then on it")
    func afterConnecting() async throws {
        let scheduled = try Self.check(1), manual = try Self.check(2, every: nil), rig = await Rig([scheduled, manual])
        try await rig.connect()
        #expect(rig.tunnel.tried == [Self.host(1)])
        #expect(rig.model.lastRuns[scheduled.id]?.result.verdict == .pass && rig.model.lastRuns[manual.id] == nil)
        #expect(rig.model.skip(of: scheduled) == nil && rig.model.skip(of: manual) == nil)
        await rig.round()
        #expect(rig.tunnel.tried == [Self.host(1), Self.host(1)])
        await rig.model.run(manual)
        #expect(rig.model.lastRuns[manual.id]?.result.verdict == .pass)
    }

    @Test("a VPN's checks do not count without a network, and wait after a sleep")
    func disturbed() async throws {
        let check = try Self.check(1), rig = await Rig([check])
        rig.tunnel.answer(.refused, at: Self.host(1))
        try await rig.connect()
        rig.model.networkPeriod = { nil }
        for _ in 0..<2 { await rig.round() }
        #expect(rig.model.lastRuns[check.id]?.result.verdict == .failed && rig.model.failing.isEmpty)
        rig.model.networkPeriod = { 0 }
        var slept = true
        rig.model.didSleep = {
            defer { slept = false }
            return slept
        }
        let tried = rig.tunnel.tried.count
        rig.time.advance(minutes: 5)
        #expect(await eventually { rig.time.next == rig.time.now.advanced(by: HealthMonitor.quietAfterWake) })
        #expect(rig.tunnel.tried.count == tried)
        for _ in 0..<2 { await rig.round() }
        #expect(rig.model.failing.count == 1)
    }

    @Test("the run after connecting shows its failure, but two scheduled ones are needed to notify")
    func firstRun() async throws {
        let check = try Self.check(1), rig = await Rig([check])
        rig.tunnel.answer(.failed, at: Self.host(1))
        try await rig.connect()
        #expect(rig.model.failedChecks == [check.id] && rig.model.failing.isEmpty)
        await rig.round()
        #expect(rig.model.failing.isEmpty)
        await rig.round()
        #expect(rig.model.failing[check.id] != nil && rig.model.failuresToNotify.count == 1)
    }

    @Test("the end of a period takes every trace of a failure away, at once")
    func ending() async throws {
        let check = try Self.check(1), rig = await Rig([check])
        rig.tunnel.answer(.failed, at: Self.host(1))
        try await rig.connect()
        for _ in 0..<2 { await rig.round() }
        #expect(rig.model.failuresToNotify.count == 1)
        let before = rig.counted
        rig.model.use(.unavailable(.notReady), for: Self.profile)
        // Without waiting for anything.
        #expect(rig.model.skip(of: check) == .notReady && rig.model.lastRuns.isEmpty)
        #expect(rig.model.failedChecks.isEmpty && rig.model.failing.isEmpty && rig.model.failuresToNotify.isEmpty)
        #expect(rig.counted == before + 1)
        // The count begins again.
        try await rig.connect()
        await rig.round()
        #expect(rig.model.failing.isEmpty)
    }

    @Test("a run that is cut off leaves no result, also when the next period has begun")
    func cutOff() async throws {
        let check = try Self.check(1, every: nil), rig = await Rig([check])
        try await rig.connect(hasRound: false)
        rig.tunnel.hold(true)
        rig.tunnel.answer(.failed, at: Self.host(1))
        let run = Task { await rig.model.run(check) }
        #expect(await eventually { rig.tunnel.held.requested.count == 1 })
        #expect(rig.model.isRunning(check))
        rig.model.use(.unavailable(.notConnected), for: Self.profile)
        #expect(!rig.model.isRunning(check) && rig.model.skip(of: check) == .notConnected)
        try await rig.connect(hasRound: false)
        rig.tunnel.held.release()
        await run.value
        #expect(rig.model.lastRuns.isEmpty && rig.model.skip(of: check) == nil && rig.model.running.isEmpty)
    }

    @Test("a result shows only in the period it belongs to")
    func otherPeriod() async throws {
        let check = try Self.check(1, every: nil), rig = await Rig([check])
        try await rig.connect(hasRound: false)
        await rig.model.run(check)
        var result = try #require(rig.model.lastRuns[check.id]?.result)
        rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: Self.profile)
        #expect(rig.model.lastRuns.isEmpty)
        result.number += 1
        rig.model.show(result, of: check)
        result.period = nil
        rig.model.show(result, of: check)
        #expect(rig.model.lastRuns.isEmpty)
    }

    @Test("a check whose address other programs reach another way is skipped, ends a failure without a pass, and runs again later")
    func routedElsewhere() async throws {
        let check = try Self.check(1), route = OSAllocatedUnfairLock(initialState: SystemRoute.interface(if_nametoindex("lo0")))
        let rig = await Rig([check], route: { _ in route.withLock { $0 } })
        rig.tunnel.answer(.failed, at: Self.host(1))
        try await rig.connect()
        for _ in 0..<2 { await rig.round() }
        #expect(rig.model.failing.count == 1)
        let tried = rig.tunnel.tried.count
        route.withLock { $0 = .interface(.max) }
        await rig.model.run(check)
        #expect(rig.model.skip(of: check) == .routedElsewhere(nil) && rig.tunnel.tried.count == tried)
        #expect(rig.model.failing.isEmpty && rig.model.failedChecks.isEmpty && rig.model.lastRuns.isEmpty)
        route.withLock { $0 = .interface(if_nametoindex("lo0")) }
        await rig.model.run(check)
        #expect(rig.model.skip(of: check) == nil && rig.model.lastRuns[check.id]?.result.verdict == .failed)
    }

    @Test("an address without a route is skipped, and ends a failure")
    func noRoute() async throws {
        let check = try Self.check(1), rig = await Rig([check])
        rig.tunnel.answer(.failed, at: Self.host(1))
        try await rig.connect()
        for _ in 0..<2 { await rig.round() }
        #expect(rig.model.failing.count == 1)
        rig.tunnel.answer(.notSent, at: Self.host(1))
        await rig.model.run(check)
        #expect(rig.model.skip(of: check) == .noRoute && rig.model.lastRuns.isEmpty)
        #expect(rig.model.failing.isEmpty && rig.model.failedChecks.isEmpty)
        rig.tunnel.answer(.connected, at: Self.host(1))
        await rig.model.run(check)
        #expect(rig.model.skip(of: check) == nil && rig.model.lastRuns[check.id]?.result.verdict == .pass)
    }

    @Test("a local network left out of the VPN takes a pass and a failure away, and the check is skipped until it is gone")
    func localNetwork() async throws {
        let passing = try Self.check(1), failing = try Self.check(2), rig = await Rig([passing, failing])
        rig.tunnel.answer(.refused, at: Self.host(2))
        try await rig.connect()
        for _ in 0..<2 { await rig.round() }
        #expect(rig.model.lastRuns[passing.id]?.result.verdict == .pass && rig.model.failing.count == 1)
        let tried = rig.tunnel.tried.count, before = rig.counted
        var path = try #require(TunnelPath(interfaceName: "lo0"))
        path.localNetworks = [try #require(IPPrefix(rawValue: "198.51.100.0/24"))]
        rig.model.use(.usable(path), for: Self.profile)
        #expect(await eventually { rig.counted == before + 2 })
        for check in [passing, failing] {
            #expect(rig.model.skip(of: check) == .localNetwork && rig.model.lastRuns[check.id] == nil)
        }
        #expect(rig.model.failing.isEmpty && rig.model.failedChecks.isEmpty && rig.tunnel.tried.count == tried)
        try await rig.connect()
        #expect(rig.model.skip(of: passing) == nil && rig.model.lastRuns[passing.id]?.result.verdict == .pass)
    }

    @Test("only a range that a local network has now is left out")
    func localRanges() throws {
        typealias Skipped = EngineNetworkReport.Skipped
        var expected: Set<IPPrefix> = [], skipped: [Skipped] = []
        for (index, reason) in EngineNetworkReport.SkipReason.allCases.enumerated() {
            let prefix = try #require(IPPrefix(rawValue: "198.51.100.\(index)/32"))
            skipped.append(reason == .ownedByOtherProfile ? .owned(prefix, by: Self.other) : Skipped(prefix: prefix, reason: reason))
            if reason == .localNetwork || reason == .localNetworkUnreachable { expected.insert(prefix) }
        }
        let report = try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: skipped,
            skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil)
        #expect(expected.count == 2 && AppModel.localNetworks(in: report) == expected && AppModel.localNetworks(in: nil).isEmpty)
    }

    @Test("the checks of another VPN and of this Mac are not touched")
    func others() async throws {
        let own = try ChecksModelTests.check(1), first = try Self.check(1, every: nil), second = try Self.check(2, of: Self.other, every: nil)
        let rig = await Rig([own, first, second])
        for profile in [Self.profile, Self.other] { try await rig.connect(profile, hasRound: false) }
        await rig.model.runAll()
        #expect(rig.model.lastRuns.count == 3)
        rig.model.use(.unavailable(.notConnected), for: Self.profile)
        #expect(Set(rig.model.lastRuns.keys) == [own.id, second.id])
    }

    @Test("the rounds of two VPNs run one after the other")
    func turns() async throws {
        let first = try Self.check(1), second = try Self.check(2, of: Self.other), rig = await Rig([first, second])
        rig.tunnel.hold(true)
        for profile in [Self.profile, Self.other] {
            rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: profile)
        }
        #expect(await eventually { rig.tunnel.held.requested.count == 1 })
        for _ in 0..<50 { await Task.yield() }
        #expect(rig.tunnel.tried == [Self.host(1)])
        rig.tunnel.hold(false)
        rig.tunnel.held.release()
        #expect(await eventually { rig.model.lastRuns.count == 2 })
        #expect(rig.tunnel.tried == [Self.host(1), Self.host(2)])
    }

    @Test("a round that still waits for its turn when the Mac wakes waits for the network, too")
    func queuedDuringSleep() async throws {
        let first = try Self.check(1), second = try Self.check(2, of: Self.other), rig = await Rig([first, second])
        var slept = false
        rig.model.didSleep = {
            defer { slept = false }
            return slept
        }
        rig.tunnel.hold(true)
        for profile in [Self.profile, Self.other] {
            rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: profile)
        }
        #expect(await eventually { rig.tunnel.held.requested.count == 1 })
        // The end of the first round is what notices the sleep.
        slept = true
        rig.tunnel.hold(false)
        rig.tunnel.held.release()
        #expect(await eventually { rig.time.next == rig.time.now.advanced(by: HealthMonitor.quietAfterWake) && rig.model.running.isEmpty })
        #expect(!slept && rig.tunnel.tried == [Self.host(1)] && rig.model.lastRuns[second.id] == nil)
        rig.time.advance(minutes: 1)
        #expect(await eventually { rig.model.lastRuns[second.id] != nil })
        #expect(rig.tunnel.tried == [Self.host(1), Self.host(2)])
    }

    @Test("a check that runs every minute waits at most once while a slow round lasts")
    func slowRound() async throws {
        let check = try Self.check(1, every: .one), rig = await Rig([check])
        try await rig.connect()
        rig.tunnel.hold(true)
        for minute in 1...4 {
            let waits = rig.time.count
            rig.time.advance(minutes: 1)
            #expect(await eventually { rig.time.count > waits })
            if minute == 1 { #expect(await eventually { rig.tunnel.held.requested.count == 1 }) }
        }
        #expect(rig.tunnel.tried.count == 2)
        let before = rig.counted
        rig.tunnel.hold(false)
        rig.tunnel.held.release()
        #expect(await eventually { rig.counted == before + 2 })
        for _ in 0..<50 { await Task.yield() }
        #expect(rig.tunnel.tried.count == 3)
    }

    @Test("a scheduled run counts although it is the one that waits since the VPN connected")
    func waitingRoundCounts() async throws {
        let first = try Self.check(1, every: .sixty), second = try Self.check(2, of: Self.other, every: .one)
        let rig = await Rig([first, second])
        rig.tunnel.answer(.failed, at: Self.host(2))
        rig.tunnel.hold(true)
        for profile in [Self.profile, Self.other] {
            rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: profile)
        }
        #expect(await eventually { rig.tunnel.held.requested.count == 1 })
        let waits = rig.time.count
        rig.time.advance(minutes: 1)
        #expect(await eventually { rig.time.count > waits })
        let before = rig.counted
        rig.tunnel.hold(false)
        rig.tunnel.held.release()
        #expect(await eventually { rig.counted == before + 2 })
        #expect(rig.tunnel.tried == [Self.host(1), Self.host(2)] && rig.model.failing.isEmpty)
        rig.time.advance(minutes: 1)
        #expect(await eventually { rig.model.failing[second.id] != nil })
        #expect(rig.tunnel.tried == [Self.host(1), Self.host(2), Self.host(2)])
    }

    @Test("stopping while one VPN's round runs and another's waits ends both")
    func stoppedWhileWaiting() async throws {
        let rig = await Rig([try Self.check(1), try Self.check(2, of: Self.other)])
        rig.tunnel.hold(true)
        for profile in [Self.profile, Self.other] {
            rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: profile)
        }
        #expect(await eventually { rig.tunnel.held.requested.count == 1 })
        var hasStopped = false
        let stop = Task { await rig.model.stop(); hasStopped = true }
        for _ in 0..<50 { await Task.yield() }
        #expect(!hasStopped)
        rig.tunnel.hold(false)
        rig.tunnel.held.release()
        await stop.value
        #expect(rig.tunnel.tried == [Self.host(1)] && rig.model.lastRuns.isEmpty)
    }

    @Test("nothing runs once the model has stopped, also for a VPN that connects then")
    func stopped() async throws {
        let check = try Self.check(1), rig = await Rig([check])
        try await rig.connect()
        await rig.model.stop()
        rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: Self.other)
        rig.time.advance(minutes: 60)
        for _ in 0..<50 { await Task.yield() }
        #expect(rig.tunnel.tried == [Self.host(1)])
    }

    @Test("each VPN and this Mac have a result of their own")
    func groupSummary() async throws {
        let own = try ChecksModelTests.check(1), first = try Self.check(1, every: nil), second = try Self.check(2, every: nil)
        let rig = await Rig([own, first, second, try Self.check(3, of: Self.other, every: nil)])
        rig.tunnel.answer(.failed, at: Self.host(2))
        try await rig.connect(hasRound: false)
        await rig.model.runAll()
        func text(_ scope: CheckDefinition.Scope?) -> String? { ChecksSummary(rig.model, scope: scope).text }
        #expect(text(.profile(Self.profile)) == "1 passed, 1 failed" && text(.profile(Self.other)) == "1 skipped")
        #expect(text(.thisMac) == "1 passed" && text(nil) == "2 passed, 1 failed, 1 skipped")
    }

    @Test("the checks of a VPN that needs a newer version are named in one line and not counted as skipped")
    func checksOfNewerVPNs() async throws {
        let rig = await Rig([
            try ChecksModelTests.check(1), try Self.check(1, every: nil), try Self.check(2, every: nil), try Self.check(3, of: Self.other, every: nil),
        ])
        #expect(ChecksSummary(rig.model).text == "3 skipped" && ChecksSummary(rig.model, without: [Self.profile]).text == "1 skipped")
        #expect(rig.model.note(ofNewerVPNs: []) == nil)
        #expect(rig.model.note(ofNewerVPNs: [Self.other]) == "1 check belongs to a VPN that needs a newer version of Zeo. It is kept and does not run.")
        #expect(rig.model.note(ofNewerVPNs: [Self.profile])?.hasPrefix("2 checks belong to a VPN that needs") == true)
        #expect(rig.model.note(ofNewerVPNs: [Self.profile, Self.other]) == "3 checks belong to VPNs that need a newer version of Zeo. They are kept and do not run.")
    }

    @Test("a round of this Mac that is due goes before the next VPN's")
    func thisMacFirst() async throws {
        let own = try ChecksModelTests.check(1, every: .five), first = try Self.check(1), second = try Self.check(2, of: Self.other)
        let rig = await Rig([own, first, second])
        rig.tunnel.hold(true)
        for profile in [Self.profile, Self.other] {
            rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: profile)
        }
        #expect(await eventually { rig.tunnel.held.requested.count == 1 })
        rig.time.advance(minutes: 5)
        // While the first VPN's round still runs.
        #expect(await eventually { rig.model.lastRuns[own.id] != nil })
        #expect(rig.tunnel.tried == [Self.host(1)])
        rig.tunnel.hold(false)
        rig.tunnel.held.release()
        #expect(await eventually { rig.model.lastRuns.count == 3 })
        let (mine, next) = (try #require(rig.model.lastRuns[own.id]), try #require(rig.model.lastRuns[second.id]))
        #expect(mine.result.number < next.result.number)
    }

    /// A failed result by its number, a passed one as a negative one, or a skip.
    private enum Event { case result(Int), skip(UInt64) }

    private static func failures(after events: [Event]) throws -> CheckFailure? {
        let check = try check(1)
        var failures = CheckFailures()
        for event in events {
            switch event {
            case .skip(let number): failures.skip(check, number: number)
            case .result(let number):
                var result = CheckResult(
                    id: check.id, revision: check.revision, observation: .notConnected, verdict: number < 0 ? .pass : .failed, elapsed: .zero)
                result.number = UInt64(abs(number))
                failures.count(result, of: check)
            }
        }
        return failures.failing[check.id]
    }

    @Test("a skip ends what came before it, and nothing that came after, whenever it arrives")
    func skipOrder() throws {
        // In order: the count begins again, and an older result is not counted.
        #expect(try Self.failures(after: [.result(1), .result(2), .skip(4)]) == nil)
        #expect(try Self.failures(after: [.result(1), .skip(4), .result(3), .result(5)]) == nil)
        #expect(try Self.failures(after: [.result(1), .skip(4), .result(5), .result(6)])?.result == 6)
        // Late, from before both failures.
        #expect(try Self.failures(after: [.result(6), .result(7), .skip(5)])?.result == 7)
        #expect(try Self.failures(after: [.result(6), .result(7), .result(-8), .skip(5)])?.result == 7)
        // Late, with failures on both sides.
        // The later ones are a new failure, to notify about again.
        let both: [Event] = [.result(1), .result(2), .result(6), .result(7), .skip(5)]
        #expect(try Self.failures(after: both)?.result == 7)
        #expect(try Self.failures(after: both + [.skip(5)])?.result == 7)
        #expect(try Self.failures(after: both + [.result(8), .skip(5)])?.result == 7)
        #expect(try Self.failures(after: [.result(1), .result(2), .result(6), .skip(5)]) == nil)
        // Late, between the two.
        #expect(try Self.failures(after: [.result(4), .result(6), .skip(5)]) == nil)
        #expect(try Self.failures(after: [.result(4), .result(6), .skip(5), .result(7)])?.result == 7)
        // Twice.
        #expect(try Self.failures(after: [.result(4), .result(6), .skip(5), .skip(5), .result(7)])?.result == 7)
        #expect(try Self.failures(after: [.skip(5), .result(6), .result(7), .skip(5)])?.result == 7)
    }

    @Test("a break that is known before the app shows it stops every use of the tunnel")
    func brokenEarly() async throws {
        let check = try Self.check(1, every: nil), rig = await Rig([check])
        try await rig.connect(hasRound: false)
        #expect(rig.model.noteTunnel(Self.profile, false) == 0 && rig.model.noteTunnel(Self.profile, true) == 1)
        await rig.model.run(check)
        #expect(rig.tunnel.tried.isEmpty && rig.model.lastRuns.isEmpty)
        // An event from before the break is received only now.
        rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: Self.profile, breaks: 0)
        await rig.model.run(check)
        #expect(rig.tunnel.tried.isEmpty)
        rig.model.use(.usable(try #require(TunnelPath(interfaceName: "lo0"))), for: Self.profile, breaks: 1)
        await rig.model.run(check)
        #expect(rig.tunnel.tried == [Self.host(1)] && rig.model.lastRuns.count == 1)
    }

    @Test("a test run that outlives its period is skipped")
    func trial() async throws {
        let check = try Self.check(1, every: nil), rig = await Rig([])
        #expect(await rig.model.tryOut(check, trial: rig.model.newTrial()).skip == .notConnected)
        try await rig.connect(hasRound: false)
        guard case .finished = await rig.model.tryOut(check, trial: rig.model.newTrial()) else { Issue.record("no result"); return }
        rig.tunnel.hold(true)
        let run = Task { await rig.model.tryOut(check, trial: rig.model.newTrial()) }
        #expect(await eventually { rig.tunnel.held.requested.count == 1 })
        rig.model.use(.unavailable(.notReady), for: Self.profile)
        #expect(await run.value.skip == .notReady)
        rig.tunnel.held.release()
    }

    @Test("a result that comes after a break does not show, also before the app hears of the break")
    func lateResult() async throws {
        let check = try Self.check(1, every: nil), rig = await Rig([check])
        try await rig.connect(hasRound: false)
        await rig.model.run(check)
        var ready = try #require(rig.model.lastRuns[check.id]?.result)
        rig.tunnel.hold(true)
        rig.tunnel.answer(.failed, at: Self.host(1))
        let run = Task { await rig.model.run(check) }
        #expect(await eventually { rig.tunnel.held.requested.count == 1 })
        _ = rig.model.noteTunnel(Self.profile, true)
        rig.tunnel.held.release()
        await run.value
        #expect(rig.model.lastRuns.isEmpty && rig.model.skip(of: check) == .notReady)
        // One that had left the runner before the break.
        ready.number += 100
        rig.model.show(ready, of: check)
        #expect(rig.model.lastRuns.isEmpty)
    }

    @Test("a skip that arrives after a later run by hand still ends the failure")
    func lateSkip() async throws {
        let check = try Self.check(1), rig = await Rig([check])
        rig.tunnel.answer(.failed, at: Self.host(1))
        try await rig.connect()
        for _ in 0..<2 { await rig.round() }
        let counted = try #require(rig.model.failing[check.id]).result
        for _ in 0..<2 { await rig.model.run(check) }
        let shown = try #require(rig.model.lastRuns[check.id])
        #expect(shown.result.number > counted + 1 && rig.model.failing.count == 1)
        rig.model.ended(check, .skipped(.noRoute, number: counted + 1), askedIn: shown.result.period)
        #expect(rig.model.lastRuns[check.id] == shown && rig.model.skip(of: check) == nil)
        #expect(rig.model.failing.isEmpty)
        await rig.round()
        #expect(rig.model.failing.isEmpty)
        await rig.round()
        #expect(rig.model.failing.count == 1)
    }

    // MARK: The list

    @Test("a VPN has room for 16 checks, all VPNs for 48, and this Mac keeps its own")
    func limits() async throws {
        let profiles = (0..<4).map { _ in ProfileID() }
        let rig = await Rig(try profiles.prefix(3).flatMap { profile in try (1...16).map { try Self.check($0, of: profile, every: nil) } })
        #expect(profiles.allSatisfy { !rig.model.canAdd(to: .profile($0)) } && rig.model.canAdd(to: .thisMac))
        #expect(rig.model.limit(reachedBy: .profile(profiles[0]))?.contains("16") == true)
        #expect(rig.model.limit(reachedBy: .profile(profiles[3]))?.contains("48") == true)
        await rig.model.removeChecks(of: [profiles[0]])
        #expect(rig.model.checks.count == 32 && rig.model.canAdd(to: .profile(profiles[3])))
    }

    // MARK: The form

    @Test("the form of a VPN's check offers no system lookup and no website, and asks for a resolver only with a name")
    func form() throws {
        let scope = CheckDefinition.Scope.profile(Self.profile)
        var form = CheckForm(scope: scope)
        #expect(form.subjects == [.resolver, .connection] && CheckForm().subjects.count == 4)
        form.host = Self.host(1)
        #expect(!form.needsResolver)
        #expect(try form.definition().kind == .tcpConnect(VPNEndpoint(host: Self.host(1), port: 443), expect: .connects))
        form.host = " Git.Work.Example.com "
        #expect(form.needsResolver)
        #expect(throws: CheckForm.Problem(field: .resolver, text: "Enter the resolver's IP address.")) { try form.definition() }
        form.resolver = "198.51.100.53"
        let check = try form.definition()
        guard case .resolvedConnect(let endpoint, let resolver, .connects?) = check.kind else { Issue.record("\(check.kind)"); return }
        #expect(endpoint.host.lowercased() == "git.work.example.com" && resolver.rawValue == "198.51.100.53" && check.scope == scope)
        #expect(try CheckForm(check).definition(id: check.id).kind == check.kind)
        form.resolver = "::1"
        do { _ = try form.definition(); Issue.record("loopback was taken") } catch { #expect((error as CheckForm.Problem).field == .resolver) }
    }

    // MARK: In words

    @Test("skipped is said with its reason, without a mark and before any result")
    func row() throws {
        let check = try Self.check(1)
        let row = CheckRowDisplay(check, last: nil, isRunning: false, skip: .notConnected, now: .now)
        #expect(row.isSkipped && row.mark == nil && row.result == "Skipped: this VPN is not connected")
        #expect(CheckRowDisplay(check, last: nil, isRunning: false, skip: .localNetwork, now: .now).result
            == "Skipped: an address of this check is in a local network that this VPN leaves out, so other programs may not reach it through the VPN")
        func elsewhere(_ other: ProfileID?) -> String {
            CheckRowDisplay(check, last: nil, isRunning: false, skip: .routedElsewhere(other), vpnName: { $0 == Self.other ? "Profile B" : nil }, now: .now).result
        }
        #expect(elsewhere(Self.other) == "Skipped: other programs reach an address of this check through “Profile B”, not through this VPN")
        let unnamed = "Skipped: other programs do not reach an address of this check through this VPN. Your local network, another VPN or another program has the way there"
        #expect(elsewhere(nil) == unnamed && elsewhere(ProfileID()) == unnamed)
        #expect(!CheckRowDisplay(check, last: nil, isRunning: true, skip: .noRoute, now: .now).isSkipped)
        let address = try #require(IPAddressLiteral(rawValue: Self.host(1)))
        let result = CheckResultDisplay(check, observation: .connected(address), elapsed: .milliseconds(21))
        #expect(result.text == "Connected to 198.51.100.1 through this VPN · 21 ms")
        #expect(CheckDisplay(check).egress == CheckDisplay.tunnelEgress)
    }

    @Test("the summary counts what there is")
    func summary() {
        #expect(ChecksSummary(passed: 5, failed: 1, skipped: 1).text == "5 passed, 1 failed, 1 skipped")
        #expect(ChecksSummary(passed: 0, failed: 0, skipped: 2).text == "2 skipped" && ChecksSummary(passed: 0, failed: 0, skipped: 0).text == nil)
    }

    // MARK: Through the app

    @Test("deleting a VPN deletes its checks and keeps the others")
    func deleted() async throws {
        let (first, second) = (try UIFixtures.profile("Profile A"), try UIFixtures.profile("Profile B"))
        let h = try await UIHarness.make(profiles: [first, second])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks)
        let kept = [try ChecksModelTests.check(1), try Self.check(2, of: second.id)]
        for check in [try Self.check(1, of: first.id)] + kept { #expect(await checks.save(check) == nil) }
        await h.model.deleteProfile(first.id)
        #expect(checks.checks == kept)
    }

    @Test("checks of a VPN that does not exist go when the app starts")
    func orphans() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let kept = try Self.check(1, of: profile.id)
        try await CheckStore(paths: h.paths).save([try Self.check(2, of: Self.other), kept])
        let next = await h.restarted()
        #expect(next.model.checks?.checks == [kept])
    }

    @Test("without a profile file no check goes; with it again they are used, and those of a VPN deleted then still go")
    func missingProfileFile() async throws {
        let (first, last) = (try UIFixtures.profile("Profile A"), try UIFixtures.profile("Profile B"))
        let h = try await UIHarness.make(profiles: [first, last])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let all = [try ChecksModelTests.check(1), try Self.check(2, of: first.id), try Self.check(3, of: last.id)]
        try await CheckStore(paths: h.paths).save(all)
        let file = h.paths.storeDirectory.appendingPathComponent("profiles.json"), saved = try Data(contentsOf: file)

        try FileManager.default.removeItem(at: file)
        let without = await h.restarted()
        #expect(without.model.storeStatus == .ready && without.model.profiles.isEmpty && without.model.checks?.checks == all)

        try saved.write(to: file)
        let back = await without.restarted()
        let checks = try #require(back.model.checks)
        #expect(back.model.profiles.count == 2 && checks.checks == all)
        await back.model.deleteProfile(first.id)
        #expect(checks.checks == [all[0], all[2]])
        // The last VPN leaves a file without any, which is not a missing one.
        await back.model.deleteProfile(last.id)
        #expect(checks.checks == [all[0]])
    }

    /// `count` checks that only a newer version can run.
    private static func newer(_ count: Int, of profile: ProfileID?) -> [String] {
        (0..<count).map { _ in
            #"{"id":"\#(UUID().uuidString)","needs":6"# + (profile.map { #","profile":"\#($0.rawValue)""# } ?? "") + "}"
        }
    }

    private static func write(_ entries: [String], to file: URL) throws {
        try Data(#"{"checks":[\#(entries.joined(separator: ","))],"schemaVersion":5}"#.utf8).write(to: file)
    }

    @Test("a check of a newer version never runs, the others do, and it is said and counted")
    func newerCheck() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let file = h.paths.storeDirectory.appendingPathComponent("checks.json")
        try Self.write(Self.newer(1, of: profile.id) + Self.newer(15, of: nil), to: file)
        let next = await h.restarted()
        let checks = try #require(next.model.checks)
        #expect(checks.state != .newerVersion && checks.checks.isEmpty && checks.profiles == [profile.id])
        #expect(checks.newerNote(of: .profile(profile.id))?.hasPrefix("1 check was made with a newer version") == true)
        #expect(checks.newerNote(of: .thisMac)?.hasPrefix("15 checks were made with a newer version") == true)
        #expect(ChecksSidebarDisplay(checks).text == "16 saved" && !ChecksSidebarDisplay(checks).showsMark)

        #expect(checks.canAdd(to: .thisMac))
        let own = try ChecksModelTests.check(1)
        #expect(await checks.save(own) == nil && checks.checks == [own])
        #expect(checks.limit(reachedBy: .thisMac) == "The list is full: at most 16 checks. That includes 15 that need a newer version of Zeo.")
        await checks.runAll()
        #expect(Set(checks.lastRuns.keys) == [own.id] && checks.running.isEmpty && checks.failing.isEmpty)

        await next.model.deleteProfile(profile.id)
        #expect(checks.profiles.isEmpty && checks.newerCount(of: .thisMac) == 15)
    }

    @Test("deleting a VPN also removes a check of it that another copy of the app wrote meanwhile")
    func writtenElsewhere() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks)
        #expect(checks.profiles.isEmpty)
        try Self.write(Self.newer(1, of: profile.id) + Self.newer(1, of: nil), to: h.paths.storeDirectory.appendingPathComponent("checks.json"))
        await h.model.deleteProfile(profile.id)
        #expect(checks.newerCount(of: .profile(profile.id)) == 0 && checks.newerCount(of: .thisMac) == 1 && checks.problem == nil)
    }

    @Test("one of a VPN that does not exist goes when the app starts")
    func newerOrphan() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Profile A")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        try Self.write(Self.newer(1, of: Self.other) + Self.newer(1, of: nil), to: h.paths.storeDirectory.appendingPathComponent("checks.json"))
        let checks = try #require(await h.restarted().model.checks)
        #expect(checks.profiles.isEmpty && checks.newerCount(of: .thisMac) == 1)
    }

#if ZEOVPN_ROUTE_SLICE
    @Test("a tunnel is usable only when all of it holds, and every break begins a new period")
    func eligibility() async throws {
        let profile = try UIFixtures.profile("Profile A"), h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let model = h.model, attempt = AttemptID()
        func path() -> TunnelPath? { model.usableTunnels[profile.id]?.path }
        func show(_ failure: EngineNetworkReport.Failure? = nil, reported: Bool = true, reconnecting: Bool = false, of shown: AttemptID? = nil,
                  skipped: [EngineNetworkReport.Skipped] = [], interface: String) throws {
            var details = RuntimeConnectionDetails(attemptID: shown ?? attempt)
            details.interfaceName = TunnelInterfaceName(rawValue: interface)
            details.isReconnecting = reconnecting
            details.network = !reported ? nil : try EngineNetworkReport(
                installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: skipped,
                skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: failure)
            model.connectionDetails[profile.id] = details
            model.readTunnels()
        }
        // Loopback stands in for the tunnel: every Mac has it.
        let name = "utun301"
        model.tunnelPath = { $0.rawValue == name ? TunnelPath(interfaceName: "lo0") : nil }
        model.runtimeStates[profile.id] = .connected(attempt)
        try show(reported: false, interface: name)
        #expect(path() == nil)
        try show(interface: name)
        let first = try #require(path())
        try show(.takeoverFailed, interface: name)
        #expect(path() == first)
        try show(reconnecting: true, interface: name)
        #expect(path() == nil)
        try show(interface: name)
        let second = try #require(path())
        #expect(second != first && second.interfaceIndex == first.interfaceIndex)
        // A break that no state between the two readings showed.
        let checks = try #require(model.checks)
        model.tunnelBreaks[profile.id] = checks.noteTunnel(profile.id, true)
        model.readTunnels()
        let third = try #require(path())
        #expect(third != second && checks.period(of: .profile(profile.id)) == third.period)
        model.readTunnels()
        #expect(path() == third)
        // So does a local network that comes or goes, but not a second report of it.
        let range = try #require(IPPrefix(rawValue: "198.51.100.0/24"))
        try show(skipped: [.init(prefix: range, reason: .localNetworkUnreachable)], interface: name)
        let local = try #require(path())
        #expect(local.period != third.period && local.localNetworks == [range])
        try show(skipped: [.init(prefix: range, reason: .localNetwork)], interface: name)
        #expect(path() == local)
        try show(skipped: [.init(prefix: range, reason: .localNetworkGone)], interface: name)
        let after = try #require(path())
        #expect(after.period != local.period && after.localNetworks.isEmpty)
        try show(interface: "utun302")
        #expect(path() == nil)
        try show(.routesLost, interface: name)
        #expect(path() == nil)
        try show(of: AttemptID(), interface: name)
        #expect(path() == nil)
        model.runtimeStates[profile.id] = .disconnecting(attempt)
        try show(interface: name)
        #expect(path() == nil)
    }
#else
    @Test("a build without routes says so, connected or not")
    func withoutRoutes() async throws {
        let profile = try UIFixtures.profile("Profile A"), h = try await UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks), check = try Self.check(1, of: profile.id)
        #expect(await checks.save(check) == nil)
        #expect(checks.skip(of: check) == .noRoutesInThisBuild)
        h.model.runtimeStates[profile.id] = .connected(AttemptID())
        h.model.readTunnels()
        #expect(checks.skip(of: check) == .noRoutesInThisBuild)
    }
#endif
}
