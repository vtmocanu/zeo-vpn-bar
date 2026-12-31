import LocalChecks
import Testing

/// PRD #4, M6: what silence means, with a clock of the test's own.
@Suite("Tunnel health")
struct TunnelHealthTests {
    /// A round every 30 seconds.
    private struct Rig {
        var health = TunnelHealth()
        var now = ContinuousClock.now
        var packets: UInt64? = 100
        var steps: [TunnelHealth.Step] = []

        mutating func rounds(_ count: Int, answered: Bool = false, packetsEach: UInt64 = 0) {
            for _ in 0..<count {
                packets? += packetsEach
                steps.append(health.round(at: now, answered: answered, received: packets))
                now += .seconds(30)
            }
        }

        /// Rounds that end with a request, and the reconnect that follows it.
        mutating func rescued(after count: Int) {
            rounds(count)
            health.rescueRan()
        }

        var acts: [TunnelHealth.Step] { steps.filter { $0 != .none } }
    }

    @Test("servers that answer: nothing to do, whatever the tunnel receives")
    func healthy() {
        var rig = Rig()
        rig.rounds(100, answered: true)
        #expect(rig.acts.isEmpty && !rig.health.isDegraded)
    }

    @Test("90 seconds without an answer degrade the connection; one answer ends that")
    func degraded() {
        var rig = Rig()
        rig.rounds(1, answered: true)
        rig.rounds(2, packetsEach: 1)
        #expect(!rig.health.isDegraded)
        rig.rounds(1, packetsEach: 1)
        #expect(rig.health.isDegraded)
        rig.rounds(1, answered: true)
        #expect(!rig.health.isDegraded && rig.acts.isEmpty)
    }

    @Test("silent servers while data arrives never lead to a rescue")
    func dataArrives() {
        var rig = Rig()
        rig.rounds(200, packetsEach: 1)
        #expect(rig.acts.isEmpty && rig.health.isDegraded)
    }

    @Test("nothing at all: one reconnect after 3 minutes, the end after 3 more")
    func frozen() {
        var rig = Rig()
        rig.rounds(6)
        #expect(rig.acts.isEmpty)
        rig.rounds(1)
        #expect(rig.steps.last == .reconnect)
        rig.health.rescueRan()
        rig.rounds(5)
        #expect(rig.acts == [.reconnect])
        rig.rounds(1)
        #expect(rig.acts == [.reconnect, .end])
    }

    @Test("the pause of the reconnect itself starts the time again, but gives no second rescue")
    func pausedByReconnect() {
        var rig = Rig()
        rig.rescued(after: 7)
        #expect(rig.acts == [.reconnect])
        rig.health.pause()
        rig.rounds(6)
        #expect(rig.acts == [.reconnect])
        rig.rounds(1)
        #expect(rig.acts == [.reconnect, .end])
    }

    @Test("a sign of life after the rescue makes the next freeze a new one", arguments: [true, false])
    func lifeAfterRescue(byAnswer: Bool) {
        var rig = Rig()
        rig.rescued(after: 7)
        rig.rounds(1, answered: byAnswer, packetsEach: byAnswer ? 0 : 1)
        rig.rounds(6)
        #expect(rig.acts == [.reconnect, .reconnect])
    }

    @Test("a reconnect that never began is asked for again, and nothing ends")
    func rescueThatNeverRan() {
        var rig = Rig()
        rig.rounds(7 + 6 * 5)
        #expect(rig.acts == Array(repeating: .reconnect, count: 6) && !rig.health.isRescued)
    }

    @Test("a pause forgets the silence before it")
    func pauses() {
        var rig = Rig()
        for _ in 0..<20 {
            rig.rounds(3)
            rig.health.pause()
        }
        #expect(rig.acts.isEmpty && !rig.health.isDegraded)
    }

    @Test("a count that can never be read holds the rescue back")
    func neverRead() {
        var rig = Rig()
        rig.packets = nil
        rig.rounds(50)
        #expect(rig.acts.isEmpty && rig.health.isDegraded)
    }

    @Test("a count that starts anew, or is unread once, just before a deadline begins the silence again, but is no sign of life", arguments: [true, false])
    func brokenCount(startsAnew: Bool) {
        var rig = Rig()
        func interrupt() {
            let earlier = rig.packets
            rig.packets = startsAnew ? 0 : nil
            rig.rounds(1)
            // An unread count: the next one that is read is the new start.
            if !startsAnew {
                rig.packets = earlier
                rig.rounds(1)
            }
        }
        rig.rounds(6)
        interrupt()
        rig.rounds(5)
        #expect(rig.acts.isEmpty)
        rig.rounds(1)
        #expect(rig.acts == [.reconnect])
        // The same before the end; the rescue stays used.
        rig.packets = 50
        rig.rounds(1, answered: true)
        rig.rescued(after: 6)
        #expect(rig.acts == [.reconnect, .reconnect])
        rig.rounds(5)
        interrupt()
        rig.rounds(5)
        #expect(rig.acts == [.reconnect, .reconnect])
        rig.rounds(1)
        #expect(rig.acts == [.reconnect, .reconnect, .end])
    }
}
