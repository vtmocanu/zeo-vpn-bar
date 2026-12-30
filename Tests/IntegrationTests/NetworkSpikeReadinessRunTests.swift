import Foundation
import PrivilegedLaneProtocol
import Testing

private typealias Schedule = NetworkSpikeReadinessSchedule
private typealias Evidence = NetworkSpikeReadinessEvidence

struct NetworkSpikeReadinessRunTests {
    @Test("probes start every 250 ms until C, then every 200 ms from C until C + window + 250 ms")
    func cadenceUntilWindow() {
        var schedule = Schedule()
        #expect(schedule.step(now: 0, running: 0, configuredAt: nil) == .start)
        #expect(schedule.step(now: Schedule.cadence - 1, running: 1, configuredAt: nil) == .wait)
        #expect(schedule.step(now: Schedule.cadence, running: 1, configuredAt: nil) == .start)
        // C falls between ticks; it is seen a little later.
        let c: Int64 = 380_000
        let end = c + NetworkSpikeProductionReadiness.window + Schedule.cadence
        #expect(schedule.step(now: c + 9_000, running: 1, configuredAt: c) == .start)
        #expect(schedule.step(now: c + Schedule.windowCadence - 1, running: 1, configuredAt: c) == .wait)
        var now = c + Schedule.windowCadence
        while now < end {
            #expect(schedule.step(now: now, running: 1, configuredAt: c) == .start)
            now += Schedule.windowCadence
        }
        #expect(schedule.step(now: end, running: 1, configuredAt: c) == .stop(capped: false))
        // Stop is final.
        #expect(schedule.step(now: end + 1, running: 0, configuredAt: nil) == .stop(capped: false))
        #expect(schedule.started == 2 + Schedule.windowLabels && schedule.skippedTicks == 0)
        // A C still ahead of the clock is not reached yet.
        var early = Schedule()
        #expect(early.step(now: 0, running: 0, configuredAt: 10) == .start)
        #expect(early.step(now: 9, running: 0, configuredAt: 10) == .wait)
        #expect(early.step(now: 10, running: 0, configuredAt: 10) == .start)
    }

    @Test("a late C still gets every window tick: the ticks before it stop at the labels kept for the window")
    func lateBoundary() {
        #expect(Schedule.labels == 133 && Schedule.windowLabels == 52)
        let before = Schedule.labels - Schedule.windowLabels
        /// Steps every 5 ms, as the prober does, with C seen at the next step.
        func run(boundary c: Int64) -> (schedule: Schedule, starts: [Int64], end: Schedule.Step) {
            var schedule = Schedule()
            var starts: [Int64] = []
            var now: Int64 = 0
            while true {
                let step = schedule.step(now: now, running: 0, configuredAt: now > c ? c : nil)
                if step == .start { starts.append(now) }
                if case .stop = step { return (schedule, starts, step) }
                now += 5_000
            }
        }
        // The latest C whose window still ends within the wall limit.
        let latest = Schedule.cap - NetworkSpikeProductionReadiness.window - Schedule.cadence - 5_000
        for c in [1_000, 3_123_000, Int64(before) * Schedule.cadence, latest] {
            let ran = run(boundary: c)
            let inside = ran.starts.filter { $0 >= c && $0 <= c + NetworkSpikeProductionReadiness.window }
            #expect(ran.end == .stop(capped: false) && inside.count >= 50, "\(c)")
            #expect(ran.starts.count <= Schedule.labels && ran.schedule.started == ran.starts.count)
            #expect(ran.starts.filter { $0 <= c }.count <= before)
        }
        // At the latest C the reservation is what leaves the labels.
        let last = run(boundary: latest)
        #expect(last.starts.count == Schedule.labels && last.starts.filter { $0 <= latest }.count == before)
        #expect(last.schedule.skippedTicks > 0)
        // Without C the case waits out the wall limit, then stops capped.
        let never = run(boundary: .max - 1)
        #expect(never.starts.count == before && never.end == .stop(capped: true))
        // A window that cannot end within the wall limit stops capped.
        #expect(run(boundary: latest + 10_000).end == .stop(capped: true))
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

    @Test("ticks are fixed: a late start does not delay the next, and a missed tick is skipped without a burst")
    func fixedTicks() {
        // Every step is seen 9 ms late; the starts still keep the cadence.
        var late = Schedule()
        #expect(late.step(now: 0, running: 0, stopAt: nil) == .start)
        for tick in 1...80 {
            let due = Int64(tick) * Schedule.cadence
            #expect(late.step(now: due - 1, running: 0, stopAt: nil) == .wait)
            #expect(late.step(now: due + 9_000, running: 0, stopAt: nil) == .start)
        }
        #expect(late.started == 81 && late.skippedTicks == 0)
        // A stall over ticks 1 to 3 starts once, in tick 4, then waits for tick 5.
        var stalled = Schedule()
        #expect(stalled.step(now: 0, running: 0, stopAt: nil) == .start)
        #expect(stalled.step(now: Schedule.cadence * 4 + 5, running: 0, stopAt: nil) == .start)
        #expect(stalled.step(now: Schedule.cadence * 4 + 6, running: 0, stopAt: nil) == .wait)
        #expect(stalled.step(now: Schedule.cadence * 5, running: 0, stopAt: nil) == .start)
        #expect(stalled.skippedTicks == 3)
        // Ticks 6 and 7 pass before the stop in tick 8.
        #expect(stalled.step(now: Schedule.cadence * 8, running: 0, stopAt: Schedule.cadence * 8) == .stop(capped: false))
        #expect(stalled.skippedTicks == 5 && stalled.started == 3)
        #expect(stalled.step(now: Schedule.cadence * 20, running: 0, stopAt: nil) == .stop(capped: false) && stalled.skippedTicks == 5)
    }

    @Test("starts at the cadence within the cap leave the reserved labels in the capture's tracked nonces")
    func fitsCapture() {
        let probes = NetworkSpikeMarkerLimits.trackedNonces - NetworkSpikeReadinessCapture.reservedLabels
        #expect(Schedule.cap / Schedule.cadence == Int64(probes) && Schedule.labels == probes)
        var schedule = Schedule()
        var now: Int64 = 0
        while schedule.step(now: now, running: 0, stopAt: nil) == .start { now += Schedule.cadence }
        #expect(schedule.started == probes)
        #expect(schedule.step(now: now, running: 0, stopAt: nil) == .stop(capped: true))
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
