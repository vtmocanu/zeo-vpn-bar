import COpenVPN
import Testing

/// When a connection is made again because its server is used in vain.
@Suite struct WatchTests {
    /// Limit 600 seconds, 10 more for the last answer. Each look says at which
    /// second it is and what happened since the look before.
    private struct Tunnel {
        var watch = copenvpn_watch()
        var look = copenvpn_look()

        init() { (look.limit, look.last_wait) = (600_000_000_000, 10_000_000_000) }

        mutating func at(_ second: Double, sent: Bool = false, heardAt: Double? = nil, stray: Bool = false, delivered: Bool = false) -> Bool {
            look.now = UInt64(second * 1e9)
            if let heardAt {
                let time = Int64(heardAt * 1_024)
                if abs(time - look.heard_at) > Int64(COPENVPN_SAME_PACKET) { look.received += 1 }
                look.heard_at = time
            }
            if stray { look.received += 1 }
            if sent { look.sent += 1 }
            if delivered { look.delivered += 1 }
            return copenvpn_watch_look(&watch, &look)
        }
    }

    @Test func useWithoutAnAnswerReconnects() {
        var tunnel = Tunnel()
        for second in 1...600 { #expect(!tunnel.at(Double(second), sent: true)) }
        #expect(!tunnel.at(601, sent: true))
        #expect(!tunnel.at(610, sent: true))
        #expect(tunnel.at(611))
    }

    @Test func anUnusedTunnelStaysUp() {
        var tunnel = Tunnel()
        for second in stride(from: 1.0, to: 100_000, by: 100) { #expect(!tunnel.at(second)) }
        // One packet that got no answer, and nobody uses it after that.
        #expect(!tunnel.at(100_000, sent: true))
        for second in stride(from: 100_001.0, to: 200_000, by: 100) { #expect(!tunnel.at(second)) }
    }

    /// The last sign of the server and the first packet are in one look.
    @Test func rareUseOfADeadServerIsNoticed() {
        var tunnel = Tunnel()
        #expect(!tunnel.at(10, sent: true, heardAt: 9.9))
        #expect(!tunnel.at(700, sent: true))
        #expect(tunnel.at(711))
    }

    /// The question and its answer are in one look, too, and the next question
    /// comes much later.
    @Test func rareUseOfAWorkingServerKeepsIt() {
        var tunnel = Tunnel()
        for second in stride(from: 10.0, to: 10_000, by: 700) {
            #expect(!tunnel.at(second, sent: true, heardAt: second - 0.1, delivered: true))
            #expect(!tunnel.at(second + 650, sent: true))
            #expect(!tunnel.at(second + 652, heardAt: second + 651, delivered: true))
            #expect(!tunnel.at(second + 670))
        }
    }

    @Test func anAnswerCountsInALateLook() {
        var tunnel = Tunnel()
        #expect(!tunnel.at(10, sent: true))
        #expect(!tunnel.at(650, sent: true))
        // The look comes 30 seconds late. The answer came after 3.
        #expect(!tunnel.at(680, heardAt: 653))
        #expect(!tunnel.at(700))
    }

    /// The time of one packet can come out a little later at the next look.
    @Test func theSamePacketCountsOnce() {
        var tunnel = Tunnel()
        #expect(!tunnel.at(10, heardAt: 9))
        #expect(!tunnel.at(11, sent: true, heardAt: 9.002))
        #expect(!tunnel.at(620, sent: true, heardAt: 9.001))
        #expect(tunnel.at(631, heardAt: 9.002))
    }

    /// Packets of others are counted, but have no time.
    @Test func strayPacketsAreNoSignOfTheServer() {
        var tunnel = Tunnel()
        #expect(!tunnel.at(10, heardAt: 9))
        for second in 11...620 { #expect(!tunnel.at(Double(second), sent: true, heardAt: 9.002, stray: true)) }
        #expect(tunnel.at(621, stray: true))
    }

    /// The wall clock is set back by an hour. New packets then have an earlier
    /// time than the last one before.
    @Test func answersCountAfterTheClockWasSetBack() {
        var tunnel = Tunnel()
        #expect(!tunnel.at(5_000, sent: true, heardAt: 5_000))
        #expect(!tunnel.at(5_001, sent: true))
        #expect(!tunnel.at(5_601, sent: true))
        #expect(!tunnel.at(5_602, heardAt: 2_002))
        #expect(!tunnel.at(5_620))
    }

    /// The clock was set back so that the answer has the time of the packet
    /// before it.
    @Test func whatComesThroughCountsWithoutANewTime() {
        var tunnel = Tunnel()
        #expect(!tunnel.at(10, sent: true, heardAt: 10))
        #expect(!tunnel.at(611, sent: true))
        #expect(!tunnel.at(621, heardAt: 10, stray: true, delivered: true))
        #expect(!tunnel.at(640))
    }

    /// Set back as well, but the server is dead. The library then calls the old
    /// packet new at every look.
    @Test func aClockThatIsSetBackIsNoSignOfTheServer() {
        var tunnel = Tunnel()
        #expect(!tunnel.at(5_000, sent: true, heardAt: 5_000))
        #expect(!tunnel.at(5_001, sent: true))
        for second in 5_002...5_609 {
            tunnel.look.heard_at = Int64(second - 3_600) * 1_024
            #expect(!tunnel.at(Double(second), sent: true))
        }
        #expect(tunnel.at(5_610))
    }

    @Test func itHappensOnceUntilSomethingComesThrough() {
        var tunnel = Tunnel()
        #expect(!tunnel.at(1, sent: true))
        #expect(!tunnel.at(602, sent: true))
        #expect(tunnel.at(612))
        copenvpn_watch_connected(&tunnel.watch)
        // The handshake is no use of the tunnel.
        for second in 613...3_000 { #expect(!tunnel.at(Double(second), sent: true, heardAt: 613)) }
        #expect(!tunnel.at(3_001, heardAt: 3_001, delivered: true))
        #expect(!tunnel.at(3_002, sent: true))
        #expect(!tunnel.at(3_603, sent: true))
        #expect(tunnel.at(3_613))
    }
}
