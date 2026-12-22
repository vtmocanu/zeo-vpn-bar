import Foundation
import PrivilegedLaneProtocol
import Testing

private typealias Schedule = NetworkSpikeReadinessSchedule
private typealias Evidence = NetworkSpikeReadinessEvidence

struct NetworkSpikeReadinessRunTests {
    @Test("probes start every cadence from the first step until C + window + one cadence")
    func cadenceUntilWindow() {
        var schedule = Schedule()
        #expect(schedule.step(now: 0, running: 0, configuredAt: nil) == .start)
        #expect(schedule.step(now: Schedule.cadence - 1, running: 1, configuredAt: nil) == .wait)
        #expect(schedule.step(now: Schedule.cadence, running: 1, configuredAt: nil) == .start)
        let c: Int64 = 3_000_000
        let end = c + NetworkSpikeProductionReadiness.window + Schedule.cadence
        var now = Schedule.cadence * 2
        while now < end {
            #expect(schedule.step(now: now, running: 1, configuredAt: c) == .start)
            now += Schedule.cadence
        }
        #expect(schedule.step(now: end, running: 1, configuredAt: c) == .stop(capped: false))
        // Stop is final.
        #expect(schedule.step(now: end + 1, running: 0, configuredAt: nil) == .stop(capped: false))
        #expect(schedule.started == Int(end / Schedule.cadence))
    }

    @Test("too many in flight waits without losing the cadence; the cap stops capped")
    func boundsAndCap() {
        var busy = Schedule()
        #expect(busy.step(now: 0, running: 0, configuredAt: nil) == .start)
        #expect(busy.step(now: Schedule.cadence, running: Schedule.maximumRunning, configuredAt: nil) == .wait)
        #expect(busy.step(now: Schedule.cadence + 10, running: Schedule.maximumRunning - 1, configuredAt: nil) == .start)
        var capped = Schedule()
        #expect(capped.step(now: 5, running: 0, configuredAt: nil) == .start)
        #expect(capped.step(now: 5 + Schedule.cap - 1, running: 0, configuredAt: nil) == .start)
        #expect(capped.step(now: 5 + Schedule.cap, running: 0, configuredAt: nil) == .stop(capped: true))
        // An explicit stop instant ends probing uncapped, and stays ended.
        var drift = Schedule()
        #expect(drift.step(now: 0, running: 0, stopAt: nil) == .start)
        #expect(drift.step(now: Schedule.cadence, running: 0, stopAt: Schedule.cadence + 1) == .start)
        #expect(drift.step(now: Schedule.cadence + 1, running: 0, stopAt: Schedule.cadence + 1) == .stop(capped: false))
        #expect(drift.step(now: Schedule.cadence + 2, running: 0, stopAt: nil) == .stop(capped: false))
        var huge = Schedule()
        #expect(huge.step(now: 0, running: 0, configuredAt: .max) == .start)
        // A clock that runs backwards stops the case capped.
        var backwards = Schedule()
        #expect(backwards.step(now: 1_000_000, running: 0, configuredAt: nil) == .start)
        #expect(backwards.step(now: 999_999, running: 0, configuredAt: nil) == .stop(capped: true))
    }

    @Test("starts at the cadence within the cap leave the reserved labels in the capture's tracked nonces")
    func fitsCapture() {
        let probes = NetworkSpikeMarkerLimits.trackedNonces - NetworkSpikeReadinessCapture.reservedLabels
        #expect(Schedule.cap / Schedule.cadence == Int64(probes))
        var schedule = Schedule()
        var now: Int64 = 0
        while schedule.step(now: now, running: 0, configuredAt: nil) == .start { now += Schedule.cadence }
        #expect(schedule.started == probes)
        #expect(schedule.step(now: now, running: 0, configuredAt: nil) == .stop(capped: true))
    }

    @Test("a late tick past both the window end and the cap stops capped")
    func capWinsOverWindow() {
        var schedule = Schedule()
        #expect(schedule.step(now: 0, running: 0, configuredAt: nil) == .start)
        let c: Int64 = 1_000_000
        #expect(c + NetworkSpikeProductionReadiness.window + Schedule.cadence < Schedule.cap)
        #expect(schedule.step(now: Schedule.cap, running: 0, configuredAt: c) == .stop(capped: true))
        var before = Schedule()
        #expect(before.step(now: 0, running: 0, configuredAt: nil) == .start)
        #expect(before.step(now: Schedule.cap - 1, running: 0, configuredAt: c) == .stop(capped: false))
    }

    @Test("a lookup's deadline wins over an outcome seen on the same check")
    func lookupDeadline() {
        let spawned: Int64 = 1_000
        #expect(Schedule.check(nil, spawnedAt: spawned, now: spawned) == .pending)
        #expect(Schedule.check(.firstAnswer, spawnedAt: spawned, now: spawned + Schedule.lookupDeadline - 1) == .completed(.firstAnswer))
        #expect(Schedule.check(.firstAnswer, spawnedAt: spawned, now: spawned + Schedule.lookupDeadline) == .expired)
        #expect(Schedule.check(nil, spawnedAt: spawned, now: spawned + Schedule.lookupDeadline) == .expired)
        #expect(Schedule.check(.firstAnswer, spawnedAt: spawned, now: spawned - 1) == .expired)
    }

    private func nonce(_ value: Int) -> NetworkSpikeNonce { try! NetworkSpikeNonce(hex: String(format: "%016x", value)) }
    private func lookup(_ value: Int, _ outcome: NetworkSpikeLookupOutcome? = .firstAnswer) -> Evidence.Lookup {
        .init(nonce: nonce(value), start: Int64(value)...Int64(value + 10), outcome: outcome)
    }

    @Test("probes succeed only with the fixture's answer and carry a receipt only for their own nonce")
    func probes() throws {
        let lookups = [lookup(1), lookup(2, .otherAnswer), lookup(3), lookup(4, .deadline)]
        let packet = NetworkSpikeProductionReadiness.Packet(time: 1...2, destination: .other)
        let built = Evidence.probes(lookups, receipts: [nonce(1).label, nonce(2).label], exhausted: false, logClean: true,
                                    packets: [nonce(3).label: [packet]])
        #expect(built.refusal == nil)
        let probes = built.probes
        #expect(probes.map(\.succeeded) == [true, false, true, false])
        #expect(probes.map(\.receipt) == [true, true, false, false])
        #expect(probes.map(\.packets) == [[], [], [packet], []])
        #expect(probes.map(\.start) == lookups.map(\.start))
    }

    @Test("incomplete or untrustworthy receipt evidence refuses the case but keeps its packets")
    func refusals() {
        let packet = NetworkSpikeProductionReadiness.Packet(time: 1...2, destination: .other)
        func refusal(_ lookups: [Evidence.Lookup], _ receipts: [String], exhausted: Bool = false, clean: Bool = true) -> Evidence.Refusal? {
            let built = Evidence.probes(lookups, receipts: receipts, exhausted: exhausted, logClean: clean, packets: [nonce(1).label: [packet]])
            // Every probe is still built with its packets; no receipt counts under a refusal.
            #expect(built.probes.count == lookups.count)
            #expect(built.probes.allSatisfy { $0.packets == [packet] })
            if built.refusal != nil { #expect(built.probes.allSatisfy { !$0.receipt }) }
            return built.refusal
        }
        #expect(refusal([lookup(1)], [], clean: false) == .receiptLog)
        #expect(refusal([lookup(1)], [], exhausted: true) == .receiptsExhausted)
        #expect(refusal([lookup(1, nil)], []) == .lookupIncomplete)
        #expect(refusal([lookup(1), lookup(1)], []) == .lookupIncomplete)
        #expect(refusal([lookup(1)], [nonce(1).label, nonce(1).label]) == .duplicateReceipt)
        #expect(refusal([lookup(1)], [nonce(9).label]) == .foreignReceipt)
        #expect(refusal([lookup(1)], [nonce(1).label]) == nil)
    }
}
