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
        var sent: UInt64? = 0
        var servers = 2
        /// Somebody else uses the tunnel too.
        var isUsed = true
        var steps: [TunnelHealth.Step] = []
        /// The first round is answered: the servers are known to answer.
        var answersFirst = true

        mutating func rounds(_ count: Int, answered: Bool = false, packetsEach: UInt64 = 0) {
            for _ in 0..<count {
                packets? += packetsEach
                health.willAsk(servers)
                if let sent { self.sent = sent + UInt64(servers) + (isUsed ? 40 : 0) }
                steps.append(health.round(at: now, answered: answered || (answersFirst && steps.isEmpty), received: packets, sent: sent))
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

    @Test("servers that never answered: a warning, and nothing else however long the tunnel is idle", arguments: [true, false])
    func neverAnswered(questionChanged: Bool) {
        var rig = Rig()
        rig.answersFirst = questionChanged
        if questionChanged {
            rig.rounds(1)
            rig.health.questionChanged()
        }
        rig.rounds(1_000)
        #expect(rig.acts.isEmpty && rig.health.isDegraded)
        rig.rounds(1, answered: true)
        rig.rounds(6)
        #expect(rig.acts == [.reconnect])
    }

    @Test("an idle tunnel whose servers went down is reconnected once and never ended; use in vain ends it 90 seconds later", arguments: [true, false])
    func idle(pauses: Bool) {
        var rig = Rig()
        rig.isUsed = false
        rig.rescued(after: 7)
        if pauses { rig.health.pause() }
        rig.rounds(1_000)
        #expect(rig.acts == [.reconnect] && rig.health.isDegraded && rig.health.isRescued)
        // Used once, just before a round: its answer can still come.
        rig.isUsed = true
        rig.rounds(1)
        rig.isUsed = false
        rig.rounds(2)
        #expect(rig.acts == [.reconnect])
        rig.rounds(1)
        #expect(rig.acts == [.reconnect, .end])
    }

    @Test("questions that are counted late, also after a pause, are not taken for use", arguments: [true, false])
    func countedLate(pauses: Bool) {
        var rig = Rig()
        rig.isUsed = false
        rig.rescued(after: 7)
        rig.rounds(3)
        for _ in 0..<20 {
            // This round's two questions wait, and the next count has all four.
            rig.sent = rig.sent.map { $0 - 2 }
            rig.rounds(1)
            if pauses { rig.health.pause() }
            rig.sent = rig.sent.map { $0 + 2 }
            rig.rounds(2)
            // Given up after it asked; counted in the next round.
            rig.health.willAsk(2)
            rig.health.pause()
            rig.rounds(1)
            rig.sent = rig.sent.map { $0 + 2 }
            rig.rounds(9)
        }
        #expect(rig.acts == [.reconnect] && rig.health.isRescued)
    }

    @Test("packets of others from before the rescue do not turn late questions into use")
    func usedBeforeRescue() {
        var rig = Rig()
        rig.isUsed = false
        rig.rounds(6)
        // Two packets of others are counted, this round's two questions wait.
        rig.rescued(after: 1)
        #expect(rig.acts == [.reconnect])
        // Now they are counted, with the next two.
        rig.sent = rig.sent.map { $0 + 2 }
        rig.rounds(100)
        #expect(rig.acts == [.reconnect] && rig.health.isRescued)
    }

    @Test("questions held back while later ones were answered do not turn into use", arguments: [1, 19])
    func heldBackBeforeAnswer(rounds: UInt64) {
        var rig = Rig()
        rig.isUsed = false
        rig.rounds(200, answered: true)
        rig.sent = rig.sent.map { $0 - 2 * rounds }
        rig.rounds(1)
        rig.rounds(3, answered: true)
        rig.rescued(after: 6)
        #expect(rig.acts == [.reconnect])
        rig.sent = rig.sent.map { $0 + 2 * rounds }
        rig.rounds(100)
        #expect(rig.acts == [.reconnect] && rig.health.isRescued)
    }

    @Test("fewer servers do not make the questions to the earlier ones look like use")
    func fewerServers() {
        var rig = Rig()
        (rig.isUsed, rig.servers) = (false, 8)
        rig.rounds(1)
        // Nineteen rounds are asked and held back.
        for _ in 0..<19 {
            rig.health.willAsk(8)
            rig.health.pause()
        }
        rig.servers = 1
        rig.rounds(1, answered: true)
        rig.rescued(after: 6)
        #expect(rig.acts == [.reconnect])
        rig.sent = rig.sent.map { $0 + 8 * 19 }
        rig.rounds(100)
        #expect(rig.acts == [.reconnect] && rig.health.isRescued)
    }

    @Test("use shows soon also after a long time with answers")
    func usedAfterLongTime() {
        var rig = Rig()
        rig.rounds(3_000, answered: true)
        rig.rescued(after: 6)
        rig.rounds(6)
        #expect(rig.acts == [.reconnect, .end])
    }

    @Test("use seen before a count that is unread or starts anew does not count", arguments: [true, false])
    func brokenSentCount(startsAnew: Bool) {
        var rig = Rig()
        rig.isUsed = false
        rig.rescued(after: 7)
        rig.rounds(10)
        rig.isUsed = true
        rig.rounds(1)
        rig.isUsed = false
        rig.rounds(1)
        let earlier = rig.sent
        rig.sent = startsAnew ? 0 : nil
        rig.rounds(1)
        if !startsAnew { rig.sent = earlier }
        rig.rounds(50)
        #expect(rig.acts == [.reconnect] && rig.health.isRescued)
    }

    @Test("use that gets an answer in time ends nothing")
    func usedWithSuccess() {
        var rig = Rig()
        rig.isUsed = false
        rig.rescued(after: 7)
        rig.rounds(20)
        rig.isUsed = true
        rig.rounds(1)
        rig.isUsed = false
        rig.rounds(1, packetsEach: 1)
        rig.rounds(5)
        #expect(rig.acts == [.reconnect] && !rig.health.isRescued)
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
