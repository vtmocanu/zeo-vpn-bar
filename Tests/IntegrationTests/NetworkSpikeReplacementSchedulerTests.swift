import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 14 probe scheduler over a fake clock: cadence, the
/// outstanding limit, deadlines, bracketed mutations, and draining.
struct NetworkSpikeReplacementSchedulerTests {
    @Test("probes start at the cadence and never exceed two outstanding; a due start waits for capacity")
    func cadenceAndLimit() {
        var s = NetworkSpikeReplacementScheduler()
        #expect(s.tick(now: 0) == [.start(0)])
        #expect(s.tick(now: 100_000).isEmpty)
        #expect(s.tick(now: 250_000) == [.start(1)])
        #expect(s.tick(now: 500_000).isEmpty && s.outstanding == 2)
        s.completed(0, at: 600_000, succeeded: true)
        // A completed lookup holds its slot until its child is confirmed stopped.
        #expect(s.tick(now: 600_000).isEmpty && s.live == 2)
        s.reaped(0)
        #expect(s.tick(now: 600_000) == [.start(2)] && s.outstanding == 2)
        #expect(s.slots[0].endMicroseconds == 600_000 && s.slots[0].succeeded)
    }

    @Test("a lookup past its deadline expires and holds its slot until its child is reaped; a late completion is ignored")
    func deadlines() {
        var s = NetworkSpikeReplacementScheduler()
        _ = s.tick(now: 0); _ = s.tick(now: 250_000)
        // Expired but its child not yet stopped: still counts against the limit.
        #expect(s.tick(now: 5_000_000) == [.expire(0)] && s.live == 2)
        s.completed(0, at: 5_100_000, succeeded: true)
        #expect(s.slots[0].expired && s.slots[0].endMicroseconds == nil && !s.slots[0].succeeded)
        s.reaped(0)
        #expect(s.live == 1 && s.tick(now: 5_200_000) == [.start(2)])
    }

    @Test("a completion arriving at or past the deadline before the next tick is refused by the same cutoff")
    func lateCompletionBeforeTick() {
        var s = NetworkSpikeReplacementScheduler()
        _ = s.tick(now: 0)
        s.completed(0, at: 5_000_000, succeeded: true)
        #expect(s.slots[0].expired && !s.slots[0].reaped && s.slots[0].endMicroseconds == nil && !s.slots[0].succeeded)
        #expect(s.live == 1)
        s.reaped(0)
        #expect(s.live == 0 && s.tick(now: 5_000_001).isEmpty == false)
        var t = NetworkSpikeReplacementScheduler()
        _ = t.tick(now: 0)
        t.completed(0, at: 4_999_999, succeeded: true)
        #expect(t.slots[0].endMicroseconds == 4_999_999 && t.slots[0].succeeded)
    }

    @Test("a mutation is bracketed by an outstanding earlier probe, or one started for it; the next probe is due on return")
    func brackets() {
        var s = NetworkSpikeReplacementScheduler()
        // Nothing outstanding: prepare starts one; asking again reuses it rather than starting another.
        let first = s.prepareMutation(now: 0)
        #expect(first?.index == 0 && first?.started == true)
        let again = s.prepareMutation(now: 0)
        #expect(again?.index == 0 && again?.started == false && s.slots.count == 1)
        var t = NetworkSpikeReplacementScheduler()
        _ = t.tick(now: 0)
        // An outstanding probe started before now brackets the mutation.
        let open = t.prepareMutation(now: 100_000)
        #expect(open?.index == 0 && open?.started == false)
        t.mutationReturned()
        // The follow-up probe is due at once, off the cadence.
        #expect(t.tick(now: 120_000) == [.start(1)])
    }

    @Test("an overdue probe is never reused as a bracket before the next tick, and it still holds its capacity")
    func overdueNotABracket() {
        var s = NetworkSpikeReplacementScheduler()
        _ = s.tick(now: 0)
        let fresh = s.prepareMutation(now: 5_000_000)
        #expect(fresh?.index == 1 && fresh?.started == true && s.live == 2)
        var one = NetworkSpikeReplacementScheduler(maximumOutstanding: 1)
        _ = one.tick(now: 0)
        #expect(one.prepareMutation(now: 5_000_000) == nil && one.live == 1)
        #expect(one.prepareMutation(now: 4_999_999)?.index == 0)
    }

    @Test("a mutation cannot be bracketed once stopped or exhausted, even with a probe outstanding; a completed probe does not bracket it")
    func missedBracket() {
        var stopped = NetworkSpikeReplacementScheduler()
        _ = stopped.tick(now: 0)
        stopped.stop()
        #expect(stopped.outstanding == 1 && stopped.prepareMutation(now: 10) == nil)
        var spent = NetworkSpikeReplacementScheduler(maximumProbes: 2)
        _ = spent.tick(now: 0); _ = spent.tick(now: 250_000)
        spent.completed(0, at: 300_000, succeeded: true)
        spent.reaped(0)
        _ = spent.tick(now: 500_000)
        #expect(spent.exhausted && spent.outstanding == 1 && spent.prepareMutation(now: 600_000) == nil)
        var full = NetworkSpikeReplacementScheduler(maximumProbes: 1)
        _ = full.tick(now: 0)
        full.completed(0, at: 10, succeeded: true)
        #expect(full.prepareMutation(now: 20) == nil && full.exhausted)
        // A probe that already completed is not reused as the bracket.
        var s = NetworkSpikeReplacementScheduler()
        _ = s.tick(now: 0)
        s.completed(0, at: 10, succeeded: true)
        let fresh = s.prepareMutation(now: 20)
        #expect(fresh?.index == 1 && fresh?.started == true)
    }

    @Test("after stop no probe starts; drained once every outstanding lookup completed or expired")
    func draining() {
        var s = NetworkSpikeReplacementScheduler()
        _ = s.tick(now: 0); _ = s.tick(now: 250_000)
        s.stop()
        #expect(!s.drained && s.tick(now: 500_000).isEmpty && s.prepareMutation(now: 600_000)?.started != true)
        s.completed(1, at: 700_000, succeeded: true)
        s.reaped(1)
        #expect(!s.drained)
        #expect(s.tick(now: 5_000_000) == [.expire(0)] && !s.drained)
        s.reaped(0)
        #expect(s.drained)
    }

    @Test("starts beyond the probe bound mark the scheduler exhausted")
    func exhausted() {
        var s = NetworkSpikeReplacementScheduler(maximumProbes: 2)
        _ = s.tick(now: 0); _ = s.tick(now: 250_000)
        s.completed(0, at: 300_000, succeeded: true)
        s.reaped(0)
        #expect(s.tick(now: 500_000).isEmpty && s.exhausted)
    }

    @Test("a reserved slot counts against the limit until reaped and is never a cadence bracket; outstanding slots cannot be reaped")
    func reservedSlots() {
        var s = NetworkSpikeReplacementScheduler()
        _ = s.tick(now: 0)
        let held = s.reserve(now: 10)
        #expect(held == 1 && s.slots[1].reserved && s.live == 2)
        // No cadence start while the reserved child holds capacity.
        #expect(s.tick(now: 300_000).isEmpty)
        s.reaped(1)
        #expect(!s.slots[1].reaped && s.live == 2)
        s.completed(1, at: 400_000, succeeded: true)
        s.reaped(1)
        #expect(s.live == 1)
        // A reserved slot is not reused as a cadence bracket.
        var t = NetworkSpikeReplacementScheduler(maximumOutstanding: 3)
        _ = t.reserve(now: 0)
        let bracket = t.prepareMutation(now: 10)
        #expect(bracket?.index == 1 && bracket?.started == true)
        var full = NetworkSpikeReplacementScheduler(maximumOutstanding: 1)
        _ = full.tick(now: 0)
        #expect(full.reserve(now: 10) == nil)
    }

    @Test("a reserved slot expired by tick stays live until its owner reaps it")
    func reservedExpiry() {
        var s = NetworkSpikeReplacementScheduler()
        let held = s.reserve(now: 0)
        #expect(s.tick(now: 5_000_000).contains(.expire(held ?? -1)) && s.live >= 1 && s.slots[0].expired)
        let before = s.live
        s.reaped(held ?? -1)
        #expect(s.live == before - 1)
    }
}
