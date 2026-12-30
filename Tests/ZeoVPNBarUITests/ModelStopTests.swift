import Foundation
@testable import LocalChecks
@testable import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #95: a model that is not shown any more ends all it does, before its
/// folder is removed.
@Suite("Stopping a model", .timeLimit(.minutes(1)))
@MainActor
struct ModelStopTests {
    /// Never answers unless its run is cancelled.
    private final class SilentTransport: CheckTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var counts = (begun: 0, ended: 0)
        var begun: Int { lock.withLock { counts.begun } }
        var ended: Int { lock.withLock { counts.ended } }

        func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
            lock.withLock { counts.begun += 1 }
            try? await Task.sleep(for: .seconds(3600))
            lock.withLock { counts.ended += 1 }
            return .refused
        }

        func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation { .noAddress }
        func lookUp(_ name: String) -> any HostLookup { SystemHostLookup(name) }
    }

    @Test("an attempt that waits for the user ends, and no new one can start")
    func attempts() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA), b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await UIHarness.make(profiles: [a, b])
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        await h.model.stop()
        #expect(h.state(a.id)?.attemptID == nil, "the end was seen before stop returned")
        await h.model.connect(b.id)
        #expect(await h.model.coordinator.state(of: b.id) == .disconnected)
        // Twice is once.
        await h.model.stop()
    }

    @Test("a check that runs is cancelled and has ended, and the schedule is over")
    func checks() async throws {
        let transport = SilentTransport(), time = Timeline()
        let model = ChecksModel(store: CheckStore(paths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase())),
                                runner: CheckRunner(transport: transport, clock: ContinuousClock()))
        model.now = { time.now }
        model.sleep = { try await time.wait(until: $0) }
        await model.start()
        let scheduled = try ChecksModelTests.check(1, every: .five), other = try ChecksModelTests.check(2)
        await model.save(scheduled)
        await model.save(other)
        let byHand = Task { await model.run(other) }
        #expect(await eventually { transport.begun == 1 && time.count > 0 })
        time.advance(minutes: 5)
        #expect(await eventually { transport.begun == 2 })
        await model.stop()
        #expect(transport.ended == 2)
        await byHand.value
        #expect(model.running.isEmpty && model.lastRuns.isEmpty)
        let waits = time.count
        time.advance(minutes: 60)
        await model.run(other)
        for _ in 0..<50 { await Task.yield() }
        #expect(transport.begun == 2 && time.count == waits)
    }

    @Test("the model hears no notice about the date any more")
    func dates() async throws {
        let h = try await UIHarness.make(start: false)
        let notices = NotificationCenter()
        h.model.certificateNotices = notices
        var reads = 0
        h.model.certificateDate = { reads += 1; return Date(timeIntervalSince1970: 0) }
        await h.model.start()
        notices.post(name: .NSCalendarDayChanged, object: nil)
        let before = reads
        #expect(await eventually { reads > before })
        await h.model.stop()
        let after = reads
        notices.post(name: .NSCalendarDayChanged, object: nil)
        for _ in 0..<50 { await Task.yield() }
        #expect(reads == after && h.model.certificateTimer?.isCancelled != false)
    }
}
