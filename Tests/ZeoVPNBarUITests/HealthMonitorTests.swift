import Foundation
import Testing
import PrivilegedIPC
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// A monitor with a hand-driven clock and a tunnel that says what a test
/// wants. Rounds run only through `rounds`.
@MainActor
private final class Bench {
    let id = ProfileID()
    let attempt = AttemptID()
    var reading: HealthMonitor.Reading? = .init(isAnswered: false, received: 100)
    /// The first look is answered: the servers are known to answer.
    var answersFirst = true
    /// Whether something else than the questions is sent.
    var isUsed = true
    private var sent: UInt64 = 0
    var isOnline = true
    /// Whether a request leads to a reconnect.
    var engineReconnects = true
    private var reconnectsRun: UInt16 = 0
    /// Whether the app sees the connection being repaired, or only the count.
    var showsRepair = true
    /// Runs while the helper is asked to reconnect.
    var duringRequest: (@MainActor () -> Void)?
    /// Runs while the servers are asked.
    var duringLook: (@MainActor () -> Void)?
    private var server = "192.0.2.53"
    private(set) var asked: [HealthMonitor.Subject] = []
    private(set) var acts: [String] = []
    private var sleepers: [UUID: CheckedContinuation<Void, any Error>] = [:]
    private var clock = ReconnectClockReading.current()
    private(set) var monitor: HealthMonitor!

    init() {
        monitor = HealthMonitor(.init(
            look: { [weak self] in await self?.look($0) },
            isOnline: { [weak self] in self?.isOnline ?? false },
            reconnect: { [weak self] in
                guard let self else { return }
                note("reconnect", $0, $1)
                duringRequest?()
                if engineReconnects { try? carryOut() }
            },
            recovered: { [weak self] in self?.note("recovered", $0, $1) },
            end: { [weak self] in self?.note("end", $0, $1) },
            now: { [weak self] in self?.clock ?? .current() },
            sleep: { [weak self] _ in
                guard let self else { throw CancellationError() }
                try await self.sleep()
            }
        ))
    }

    var isDegraded: Bool { monitor.degraded[id] != nil }
    var isWatching: Bool { !sleepers.isEmpty }

    private func look(_ subject: HealthMonitor.Subject) -> HealthMonitor.Reading? {
        asked.append(subject)
        duringLook?()
        sent += isUsed ? 41 : 1
        let isFirst = answersFirst && asked.count == 1
        return reading.map { .init(isAnswered: $0.isAnswered || isFirst, received: $0.received, sent: sent) }
    }

    /// The engine makes the connection that was asked for.
    func carryOut() throws {
        reconnectsRun += 1
        if showsRepair { try connect(server: server, isRepairing: true) }
        try connect(server: server)
    }

    private func note(_ act: String, _ profileID: ProfileID, _ attemptID: AttemptID) {
        #expect(profileID == id && attemptID == attempt)
        acts.append(act)
    }

    private func sleep() async throws {
        let key = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                if Task.isCancelled { continuation.resume(throwing: CancellationError()) } else { sleepers[key] = continuation }
            }
        } onCancel: {
            Task { @MainActor in self.sleepers.removeValue(forKey: key)?.resume(throwing: CancellationError()) }
        }
    }

    func settle() async { for _ in 0..<50 { await Task.yield() } }

    /// Lets `count` intervals pass. `asleep`: the Mac slept through them.
    func rounds(_ count: Int, asleep: Bool = false) async throws {
        for _ in 0..<count {
            await settle()
            // On a busy Mac the turns above can be too few.
            for _ in 0..<10_000 where sleepers.isEmpty { try await Task.sleep(for: .milliseconds(1)) }
            try #require(sleepers.count == 1)
            let (key, sleeper) = try #require(sleepers.first)
            clock.continuous += HealthMonitor.interval
            if !asleep { clock.suspending += HealthMonitor.interval }
            sleepers[key] = nil
            sleeper.resume()
            await settle()
        }
    }

    func subject(_ attemptID: AttemptID? = nil, server: String = "192.0.2.53", domain: String = "corp.example") throws -> HealthMonitor.Subject {
        .init(
            attemptID: attemptID ?? attempt, interfaceName: try #require(TunnelInterfaceName(rawValue: "utun256")),
            servers: [try #require(IPAddressLiteral(rawValue: server))], domain: try #require(DNSDomain(rawValue: domain)))
    }

    func connect(server: String = "192.0.2.53", isRepairing: Bool = false) throws {
        self.server = server
        monitor.connectionChanged(id, try subject(server: server), isRepairing: isRepairing,
            requested: .init(attemptID: attempt, count: reconnectsRun))
    }
}

@MainActor
@Suite("Watching the health of a connection")
struct HealthMonitorTests {
    /// The first round only begins to count, so the seventh after it is the
    /// first with three minutes behind it.
    private static let untilRescue = 8

    @Test("a frozen connection: a warning, one reconnect, then the end")
    func frozen() async throws {
        let bench = Bench()
        try bench.connect()
        try await bench.rounds(4)
        #expect(!bench.isDegraded)
        try await bench.rounds(1)
        #expect(bench.isDegraded && bench.acts.isEmpty)
        try await bench.rounds(Self.untilRescue - 5)
        #expect(bench.acts == ["reconnect"])
        try await bench.rounds(Self.untilRescue - 1)
        #expect(bench.acts == ["reconnect"])
        try await bench.rounds(1)
        #expect(bench.acts == ["reconnect", "end"])
        #expect(bench.asked.allSatisfy { $0 == bench.asked.first })
    }

    @Test("an idle connection whose servers never answered is never touched")
    func neverAnswered() async throws {
        let bench = Bench()
        bench.answersFirst = false
        try bench.connect()
        try await bench.rounds(500)
        #expect(bench.acts.isEmpty && bench.isDegraded)
    }

    @Test("the same servers with a name they never answer end nothing")
    func otherName() async throws {
        let bench = Bench()
        try bench.connect()
        try await bench.rounds(3)
        bench.monitor.connectionChanged(bench.id, try bench.subject(domain: "lab.example"), isRepairing: false, requested: nil)
        try await bench.rounds(100)
        #expect(bench.acts.isEmpty && bench.isDegraded)
    }

    @Test("an idle connection whose servers went down is reconnected once and not ended")
    func idle() async throws {
        let bench = Bench()
        bench.isUsed = false
        try bench.connect()
        try await bench.rounds(200)
        #expect(bench.acts == ["reconnect"] && bench.isDegraded)
    }

    /// The repair was over before the app looked: only the count tells.
    @Test("a rescue that only the count shows starts the time anew and makes a running question worthless")
    func unseenRepair() async throws {
        let bench = Bench()
        (bench.showsRepair, bench.engineReconnects) = (false, false)
        try bench.connect()
        try await bench.rounds(Self.untilRescue)
        #expect(bench.acts == ["reconnect"])
        try await bench.rounds(4)
        bench.duringLook = { [weak bench] in
            bench?.duringLook = nil
            try? bench?.carryOut()
            // Belongs to the connection before the rescue.
            bench?.reading = .init(isAnswered: true, received: 101)
        }
        try await bench.rounds(1)
        #expect(bench.acts == ["reconnect"])
        bench.reading = .init(isAnswered: false, received: 101)
        // That round was the disturbed one, so one less than after a start.
        try await bench.rounds(Self.untilRescue - 2)
        #expect(bench.acts == ["reconnect"])
        try await bench.rounds(1)
        #expect(bench.acts == ["reconnect", "end"])
    }

    @Test("a reconnect that helped is told once, also when the watch began anew; one that never was is not")
    func recovered() async throws {
        for engineReconnects in [true, false] {
            let bench = Bench()
            bench.engineReconnects = engineReconnects
            try bench.connect()
            try await bench.rounds(Self.untilRescue)
            try bench.connect(isRepairing: true)
            try await bench.rounds(1)
            bench.monitor.connectionChanged(bench.id, nil, isRepairing: false, requested: nil)
            try bench.connect(server: "192.0.2.54")
            bench.reading = .init(isAnswered: true, received: 5)
            try await bench.rounds(4)
            #expect(bench.acts == (engineReconnects ? ["reconnect", "recovered"] : ["reconnect"]))
        }
    }

    @Test("a request that is not carried out ends nothing and is made again, also when the engine repairs by itself", arguments: [true, false])
    func neverRan(ownRepair: Bool) async throws {
        let bench = Bench()
        bench.engineReconnects = false
        if ownRepair {
            bench.duringRequest = { [weak bench] in
                try? bench?.connect(isRepairing: true)
                try? bench?.connect()
            }
        }
        try bench.connect()
        try await bench.rounds(Self.untilRescue * 3)
        let asked = bench.acts
        #expect(asked.count >= 3 && asked.allSatisfy { $0 == "reconnect" })
        // Data that comes by itself is no rescue that helped.
        bench.reading = .init(isAnswered: true, received: 101)
        try await bench.rounds(3)
        #expect(bench.acts == asked)
    }

    @Test("an answer ends the warning")
    func answer() async throws {
        let bench = Bench()
        try bench.connect()
        try await bench.rounds(5)
        #expect(bench.isDegraded)
        bench.reading = .init(isAnswered: true, received: 101)
        try await bench.rounds(1)
        #expect(!bench.isDegraded && bench.acts.isEmpty)
    }

    @Test("a repair by the engine starts the count anew, also a short one, but a used rescue stays used")
    func repair() async throws {
        let bench = Bench()
        try bench.connect()
        try await bench.rounds(Self.untilRescue - 1)
        // It began and ended between two rounds.
        try bench.connect(isRepairing: true)
        try bench.connect()
        try await bench.rounds(Self.untilRescue - 1)
        #expect(bench.acts.isEmpty)
        try await bench.rounds(1)
        #expect(bench.acts == ["reconnect"])
        try bench.connect(isRepairing: true)
        try await bench.rounds(20)
        #expect(bench.acts == ["reconnect"])
        try bench.connect()
        try await bench.rounds(Self.untilRescue)
        #expect(bench.acts == ["reconnect", "end"])
    }

    @Test("nothing is asked and nothing counts without a network")
    func offline() async throws {
        let bench = Bench()
        try bench.connect()
        try await bench.rounds(Self.untilRescue - 1)
        bench.isOnline = false
        let asked = bench.asked.count
        try await bench.rounds(20)
        #expect(bench.asked.count == asked && bench.acts.isEmpty)
        bench.isOnline = true
        try await bench.rounds(6)
        #expect(bench.acts.isEmpty)
        try await bench.rounds(1)
        #expect(bench.acts == ["reconnect"])
    }

    @Test("a sleep does not count, nor do the seconds after it")
    func sleep() async throws {
        let bench = Bench()
        try bench.connect()
        try await bench.rounds(Self.untilRescue - 1)
        let asked = bench.asked.count
        try await bench.rounds(1, asleep: true)
        #expect(bench.asked.count == asked)
        try await bench.rounds(6)
        #expect(bench.asked.count == asked + 6 && bench.acts.isEmpty)
        try await bench.rounds(1)
        #expect(bench.acts == ["reconnect"])
    }

    @Test("what disturbs the connection while the servers are asked makes the silence worthless")
    func disturbedLook() async throws {
        let bench = Bench()
        try bench.connect()
        try await bench.rounds(Self.untilRescue - 1)
        bench.duringLook = { [weak bench] in
            try? bench?.connect(isRepairing: true)
            try? bench?.connect()
        }
        try await bench.rounds(1)
        #expect(bench.acts.isEmpty)
        // The end of the connection, too.
        bench.duringLook = { [weak bench] in
            guard let bench else { return }
            bench.monitor.connectionChanged(bench.id, nil, isRepairing: false, requested: nil)
        }
        bench.reading = .init(isAnswered: true, received: 200)
        try await bench.rounds(1)
        #expect(!bench.isDegraded && !bench.isWatching && bench.acts.isEmpty)
    }

    @Test("a tunnel that cannot be asked says nothing")
    func noTunnel() async throws {
        let bench = Bench()
        bench.reading = nil
        try bench.connect()
        try await bench.rounds(30)
        #expect(!bench.isDegraded && bench.acts.isEmpty)
    }

    @Test("other servers of the same attempt end nothing before one of them answered; another attempt starts from nothing")
    func otherSubject() async throws {
        let bench = Bench()
        try bench.connect()
        try await bench.rounds(Self.untilRescue)
        #expect(bench.acts == ["reconnect"])
        bench.monitor.connectionChanged(bench.id, nil, isRepairing: false, requested: nil)
        #expect(!bench.isDegraded)
        try bench.connect(server: "192.0.2.54")
        try await bench.rounds(Self.untilRescue * 3)
        #expect(bench.acts == ["reconnect"] && bench.isDegraded)
        #expect(bench.asked.last == (try bench.subject(server: "192.0.2.54")))

        bench.monitor.connectionChanged(bench.id, try bench.subject(AttemptID()), isRepairing: false, requested: nil)
        #expect(!bench.isDegraded)
        try await bench.rounds(4)
        #expect(!bench.isDegraded)
    }

    @Test("it stops with the connection, and all at once")
    func stops() async throws {
        let bench = Bench()
        try bench.connect()
        await bench.settle()
        #expect(bench.isWatching)
        bench.monitor.connectionChanged(bench.id, nil, isRepairing: false, requested: nil)
        await bench.settle()
        #expect(!bench.isWatching)
        try bench.connect()
        await bench.settle()
        bench.monitor.stopAll()
        await bench.settle()
        #expect(!bench.isWatching)
    }
}
