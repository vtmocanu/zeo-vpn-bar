import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #5, M2c: test, move, test again, and the return. Pure.
@Suite("Internet switch order")
struct InternetSwitchTests {
    private let a = ProfileID(), b = ProfileID()
    private let first = AttemptID(), second = AttemptID()

    private func connection(_ attempt: AttemptID) -> InternetSwitch.Connection { .init(profileID: a, attemptID: attempt) }

    /// Answers each step as it comes, until the one that `failing` names.
    private func through(_ change: inout InternetSwitch, from effects: [InternetSwitch.Effect]) -> [InternetSwitch.Effect] {
        var effects = effects, all = effects
        while let effect = effects.first {
            switch effect {
            case .prepare(_, let step), .testThroughTunnel(_, let step), .take(_, let step), .testOrdinaryWay(_, let step):
                effects = change.answered(step: step, worked: true)
            case .giveBack, .sayReturned: effects = []
            }
            all += effects
        }
        return all
    }

    @Test("a connected VPN is prepared, tested, takes the traffic and is tested again")
    func order() {
        var change = InternetSwitch()
        let effects = through(&change, from: change.choose(a, connected: first))
        let c = connection(first)
        #expect(effects == [.prepare(c, step: 1), .testThroughTunnel(c, step: 2), .take(c, step: 3), .testOrdinaryWay(c, step: 4)])
        #expect(change.phase == .through && change.chosen == a)
    }

    @Test("a VPN that is off is waited for, and choosing it connects nothing")
    func waiting() {
        var change = InternetSwitch()
        #expect(change.choose(a, connected: nil).isEmpty)
        #expect(change.phase == .waiting)
        #expect(change.connected(b, second).isEmpty)
        #expect(change.connected(a, first) == [.prepare(connection(first), step: 1)])
        #expect(change.connected(a, first).isEmpty, "the same connection again")
    }

    @Test("each failure leaves the normal connection and takes back what was asked",
          arguments: [(1, InternetSwitch.Stop.refused), (2, .firstTestFailed), (3, .refused), (4, .secondTestFailed)])
    func failures(at step: Int, why: InternetSwitch.Stop) {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        for earlier in 1..<step { _ = change.answered(step: earlier, worked: true) }
        #expect(change.answered(step: step, worked: false) == [.giveBack(connection(first))])
        #expect(change.phase == .stopped(why))
        #expect(change.answered(step: step, worked: true).isEmpty, "late")
        #expect(change.connected(a, first).isEmpty, "no second try on the same connection")
        #expect(change.connected(a, second) == [.prepare(connection(second), step: step + 2)])
    }

    @Test("use anyway moves the traffic only after a failed first test")
    func anyway() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        #expect(change.useAnyway().isEmpty)
        _ = change.answered(step: 1, worked: true)
        _ = change.answered(step: 2, worked: false)
        #expect(change.useAnyway() == [.take(connection(first), step: 4)])
    }

    @Test("after a drop the traffic returns with the same tests, and it is said once")
    func returns() {
        var change = InternetSwitch()
        _ = through(&change, from: change.choose(a, connected: first))
        #expect(change.ended(a, second).isEmpty && change.phase == .through, "another attempt")
        #expect(change.ended(a, first).isEmpty)
        #expect(change.phase == .waiting)
        let effects = through(&change, from: change.connected(a, second))
        #expect(effects.last == .sayReturned(a))
        #expect(effects.filter { $0 == .sayReturned(a) }.count == 1)
    }

    @Test("an answer that comes after the connection ended changes nothing")
    func lateAnswer() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        _ = change.ended(a, first)
        #expect(change.answered(step: 1, worked: true).isEmpty && change.phase == .waiting)
    }

    @Test("the normal connection, or a deleted profile, takes back only what was asked")
    func back() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        #expect(change.choose(nil, connected: nil) == [.giveBack(connection(first))])
        #expect(change.phase == .normal && change.chosen == nil)
        _ = change.choose(a, connected: nil)
        #expect(change.forget().isEmpty && change.phase == .normal)
    }

    @Test("another VPN is not taken while one is in use")
    func other() {
        var change = InternetSwitch()
        _ = through(&change, from: change.choose(a, connected: first))
        #expect(change.choose(b, connected: second).isEmpty)
        #expect(change.chosen == a && change.phase == .through)
    }

    @Test("with the test off the traffic moves at once")
    func untested() {
        var change = InternetSwitch()
        change.tests = false
        #expect(change.choose(a, connected: first) == [.take(connection(first), step: 1)])
        #expect(change.answered(step: 1, worked: true).isEmpty && change.phase == .through)
    }

    @Test("only a plain 200 with Apple's text is an answer of Apple's page")
    func answers() throws {
        let right = Array(InternetTestPage.appleText.utf8)
        #expect(InternetTestPage.apple.isRightAnswer(status: 200, body: right + [0x0A]))
        #expect(!InternetTestPage.apple.isRightAnswer(status: 302, body: right))
        #expect(!InternetTestPage.apple.isRightAnswer(status: 200, body: Array("<html>Sign in</html>".utf8)))
        let own = InternetTestPage.own(try WebsiteAddress("https://vpn.example.com/ok"))
        #expect(own.isRightAnswer(status: 200, body: []))
        #expect(!own.isRightAnswer(status: 200, body: Array(repeating: 0x41, count: InternetTestPage.bodyLimit + 1)))
        #expect(!InternetTestPage.off.isRightAnswer(status: 200, body: []))
        #expect(InternetTestPage.apple.address?.isEncrypted == false)
    }
}
