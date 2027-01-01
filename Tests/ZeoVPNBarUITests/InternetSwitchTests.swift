import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #5, M2c: test, move, test again, and the return. Pure.
@Suite("Internet switch order")
struct InternetSwitchTests {
    private let a = ProfileID(), b = ProfileID()
    private let first = AttemptID(), second = AttemptID()

    private var address: IPAddressLiteral { IPAddressLiteral(rawValue: "192.0.2.7")! }

    private func connection(_ attempt: AttemptID) -> InternetSwitch.Connection { .init(profileID: a, attemptID: attempt) }

    /// Answers every step well, as it comes.
    private func run(_ change: inout InternetSwitch, _ effects: [InternetSwitch.Effect]) -> [InternetSwitch.Effect] {
        var effects = effects, all = effects
        while let effect = effects.first {
            switch effect {
            case .lookUp(_, _, let step): effects = change.lookedUp(step: step, address: address)
            case .prepare(_, _, let step), .testThroughTunnel(_, _, _, let step), .take(_, _, let step),
                 .testOrdinaryWay(_, _, _, let step):
                effects = change.answered(step: step, worked: true)
            case .giveBack(_, let step): effects = change.gaveBack(step: step, proven: true)
            case .awaitProof, .sayReturned: effects = []
            }
            all += effects
        }
        return all
    }

    /// Choose, looked up (1), prepared (2), tested (3): the move is step 4.
    private func moving(_ change: inout InternetSwitch) {
        _ = change.choose(a, connected: first)
        _ = change.lookedUp(step: 1, address: address)
        _ = change.answered(step: 2, worked: true)
        _ = change.answered(step: 3, worked: true)
    }

    private func lookUp(_ attempt: AttemptID, _ step: Int) -> InternetSwitch.Effect { .lookUp(connection(attempt), .apple, step: step) }

    @Test("a connected VPN is looked up, prepared, tested, takes the traffic and is tested again at the same address")
    func order() {
        var change = InternetSwitch()
        let effects = run(&change, change.choose(a, connected: first))
        let c = connection(first)
        #expect(effects == [
            lookUp(first, 1), .prepare(c, address, step: 2), .testThroughTunnel(c, .apple, address, step: 3),
            .take(c, preparation: 2, step: 4), .testOrdinaryWay(c, .apple, address, step: 5),
        ])
        #expect(change.phase == .through && change.chosen == a)
    }

    @Test("the profile a route may be held for is known until it is proven gone, and each change is counted")
    func holding() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        #expect(change.heldProfile == nil && change.holdings == 0)
        _ = change.lookedUp(step: 1, address: address)
        #expect(change.heldProfile == a && change.holdings == 1)
        _ = change.choose(nil, connected: nil)
        #expect(change.heldProfile == a && change.holdings == 1)
        _ = change.gaveBack(step: 3, proven: true)
        #expect(change.heldProfile == nil && change.holdings == 2)
    }

    @Test("a preparation that is gone is made anew, once")
    func preparationRunsOut() {
        var change = InternetSwitch()
        moving(&change)
        #expect(change.preparationGone(step: 4) == [.giveBack(connection(first), step: 5)])
        #expect(change.gaveBack(step: 5, proven: true) == [lookUp(first, 6)])
        _ = change.lookedUp(step: 6, address: address)
        _ = change.answered(step: 7, worked: true)
        _ = change.answered(step: 8, worked: true)
        #expect(change.preparationGone(step: 9) == [.giveBack(connection(first), step: 10)])
        #expect(change.gaveBack(step: 10, proven: true).isEmpty && change.phase == .stopped(.refused))
    }

    @Test("a VPN that is off is waited for")
    func waiting() {
        var change = InternetSwitch()
        #expect(change.choose(a, connected: nil).isEmpty && change.phase == .waiting)
        #expect(change.connected(b, second).isEmpty)
        #expect(change.connected(a, first) == [lookUp(first, 1)])
        #expect(change.connected(a, first).isEmpty, "the same connection again")
    }

    @Test("without an address to test nothing is asked of the helper")
    func noAddress() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        #expect(change.lookedUp(step: 1, address: nil).isEmpty && change.phase == .stopped(.firstTestFailed))
        #expect(change.useAnyway() == [.take(connection(first), preparation: nil, step: 3)])
        var left = InternetSwitch()
        _ = left.choose(a, connected: first)
        #expect(left.choose(nil, connected: nil).isEmpty && left.phase == .normal)
        #expect(left.lookedUp(step: 1, address: address).isEmpty, "late")
    }

    @Test("a failure takes back first, and only a proven take-back leaves the switch stopped")
    func failure() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        _ = change.lookedUp(step: 1, address: address)
        _ = change.answered(step: 2, worked: true)
        #expect(change.answered(step: 3, worked: false) == [.giveBack(connection(first), step: 4)])
        #expect(change.choose(a, connected: first).isEmpty && change.phase == .givingBack, "nothing new meanwhile")
        #expect(change.gaveBack(step: 4, proven: false).isEmpty && change.phase == .cleanupPending)
        #expect(change.retryGiveBack() == [.giveBack(connection(first), step: 5)])
        #expect(change.gaveBack(step: 5, proven: true) == [lookUp(first, 6)], "chosen again meanwhile")
    }

    @Test("a stopped switch tries again only on a new connection")
    func stopped() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        _ = change.lookedUp(step: 1, address: address)
        _ = change.answered(step: 2, worked: false)
        #expect(change.gaveBack(step: 3, proven: true).isEmpty && change.phase == .stopped(.refused))
        #expect(change.connected(a, first).isEmpty)
        #expect(change.connected(a, second) == [lookUp(second, 5)], "step 4 ended the old one")
        #expect(change.connected(a, first).isEmpty, "a late word of the replaced attempt")
    }

    @Test("use anyway is not tested at all, and a later return is tested again")
    func anyway() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        #expect(change.useAnyway().isEmpty)
        _ = change.lookedUp(step: 1, address: address)
        _ = change.answered(step: 2, worked: true)
        _ = change.answered(step: 3, worked: false)
        _ = change.gaveBack(step: 4, proven: true)
        #expect(change.useAnyway() == [.take(connection(first), preparation: nil, step: 5)])
        #expect(change.answered(step: 5, worked: true).isEmpty && change.phase == .through)
        _ = run(&change, change.ended(a, first))
        #expect(change.connected(a, second) == [lookUp(second, 8)])
    }

    @Test("after a drop the traffic returns with the same tests, and it is said once", arguments: [false, true])
    func returns(duringSecondTest: Bool) {
        var change = InternetSwitch()
        if duringSecondTest {
            moving(&change)
            _ = change.answered(step: 4, worked: true)
        } else {
            _ = run(&change, change.choose(a, connected: first))
        }
        _ = run(&change, change.ended(a, first))
        #expect(change.phase == .waiting)
        let effects = run(&change, change.connected(a, second))
        #expect(effects.filter { $0 == .sayReturned(a) }.count == 1 && effects.last == .sayReturned(a))
    }

    @Test("what was asked for an ended attempt is taken back before anything new")
    func endedAttempt() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        _ = change.lookedUp(step: 1, address: address)
        #expect(change.connected(a, second) == [.giveBack(connection(first), step: 3)])
        #expect(change.answered(step: 2, worked: true).isEmpty, "late")
        #expect(change.gaveBack(step: 3, proven: false).isEmpty && change.phase == .cleanupPending)
        #expect(change.gaveBack(step: 3, proven: true) == [lookUp(second, 4)], "proven later")
        #expect(change.connected(a, first).isEmpty)
    }

    @Test("a drop while a failed second test is taken back is still a drop")
    func dropWhileGivingBack() {
        var change = InternetSwitch()
        moving(&change)
        _ = change.answered(step: 4, worked: true)
        _ = change.answered(step: 5, worked: false)
        _ = change.ended(a, first)
        _ = change.gaveBack(step: 6, proven: true)
        #expect(run(&change, change.connected(a, second)).last == .sayReturned(a))
    }

    @Test("the helper's own take-back stops the switch, and a late test answer counts nothing", arguments: [false, true])
    func helperTookBack(cleanupPending: Bool) {
        var change = InternetSwitch()
        moving(&change)
        _ = change.answered(step: 4, worked: true)
        #expect(change.helperGaveBack(taken: 2, because: .routeLost, cleanupPending: false).isEmpty)
        #expect(change.phase == .testingSecond, "a word about another move")
        let effects = change.helperGaveBack(taken: 4, because: .routeLost, cleanupPending: cleanupPending)
        #expect(effects == (cleanupPending ? [.awaitProof(connection(first), step: 6)] : []))
        #expect(change.answered(step: 5, worked: true).isEmpty)
        if cleanupPending { #expect(change.gaveBack(step: 6, proven: true).isEmpty) }
        #expect(change.phase == .stopped(.givenBack(.routeLost)))
    }

    @Test("a drop while the helper still cleans up is said after the return")
    func dropWhileTheHelperCleansUp() {
        var change = InternetSwitch()
        moving(&change)
        _ = change.answered(step: 4, worked: true)
        #expect(change.helperGaveBack(taken: 4, because: .routeLost, cleanupPending: true).count == 1)
        _ = change.ended(a, first)
        _ = change.gaveBack(step: 6, proven: true)
        #expect(run(&change, change.connected(a, second)).last == .sayReturned(a))
    }

    @Test("a replacement does not inherit the failure of the attempt before it")
    func replacementStarts() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        _ = change.lookedUp(step: 1, address: address)
        _ = change.answered(step: 2, worked: false)
        _ = change.connected(a, second)
        #expect(change.gaveBack(step: 3, proven: true) == [lookUp(second, 4)])
    }

    @Test("the normal connection, or a deleted profile, takes back only what was asked")
    func back() {
        var change = InternetSwitch()
        _ = change.choose(a, connected: first)
        _ = change.lookedUp(step: 1, address: address)
        #expect(change.choose(nil, connected: nil) == [.giveBack(connection(first), step: 3)])
        #expect(change.gaveBack(step: 3, proven: true).isEmpty && change.phase == .normal && change.chosen == nil)
        _ = change.choose(a, connected: nil)
        #expect(change.forget().isEmpty && change.phase == .normal)
    }

    @Test("another VPN is not taken while one is in use")
    func other() {
        var change = InternetSwitch()
        _ = run(&change, change.choose(a, connected: first))
        #expect(change.choose(b, connected: second).isEmpty)
        #expect(change.chosen == a && change.phase == .through)
    }

    @Test("with the test off the traffic moves at once")
    func untested() {
        var change = InternetSwitch()
        change.page = .off
        #expect(change.choose(a, connected: first) == [.take(connection(first), preparation: nil, step: 1)])
        #expect(change.answered(step: 1, worked: true).isEmpty && change.phase == .through)
    }

    @Test("an address that stays out of any VPN is not tested with")
    func testAddresses() {
        func literal(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
        let attached = [IPPrefix(rawValue: "192.0.2.0/24")!]
        #expect(InternetTestPage.canTest(literal("198.51.100.7"), attached: attached, servers: []))
        #expect(!InternetTestPage.canTest(literal("192.0.2.9"), attached: attached, servers: []))
        #expect(!InternetTestPage.canTest(literal("198.51.100.7"), attached: [], servers: [literal("198.51.100.7")]))
        #expect(!InternetTestPage.canTest(literal("224.0.0.1"), attached: [], servers: []))
        #expect(!InternetTestPage.canTest(literal("2001:db8::1"), attached: [], servers: []))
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
