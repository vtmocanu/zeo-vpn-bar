import Foundation
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #95: while the app shows examples, no notification about the user's own
/// VPNs is on screen, and none that still matters is lost.
@Suite("Notifications held back", .timeLimit(.minutes(1)))
@MainActor
struct NotificationHoldTests {
    private static let password = AuthenticationPrompt.credentials([CredentialSlotID(rawValue: "password")!])

    /// A dispatcher over a scripted system, with two profiles.
    @MainActor
    private struct Rig {
        let delivery = FakeDelivery()
        let dispatcher: NotificationDispatcher
        let a = ProfileID(), b = ProfileID()

        init(_ settings: NotificationPlanner.Settings = .init()) {
            dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
            dispatcher.activate { _ in }
            delivery.current = .allowed
            let names = [a: "Work VPN", b: "Client Portal"]
            dispatcher.handle { planner, _ in planner.settingsChanged(settings) + planner.profilesChanged(names) }
        }

        func state(_ id: ProfileID, _ state: ProfileRuntimeState) {
            dispatcher.handle { $0.stateChanged(id, state, visible: $1) }
        }

        func end(_ id: ProfileID, _ attempt: AttemptID, _ cause: RuntimeFailureCause = .engineExited, connected: Bool = true) {
            let report = AttemptEndReport(attemptID: attempt, cause: cause, connectedFor: connected ? .seconds(60) : nil, cleanup: .confirmed)
            dispatcher.handle { $0.attemptEnded(id, report, visible: $1) }
        }

        func prompt(_ id: ProfileID, _ attempt: AttemptID = AttemptID()) { state(id, .waitingForAuthentication(attempt, password)) }

        func drop(_ id: ProfileID) {
            let attempt = AttemptID()
            state(id, .connected(attempt))
            state(id, .failed(.engineExited))
            end(id, attempt)
        }

        /// Everything that was started has had the time to arrive.
        func settle() async { for _ in 0..<50 { await Task.yield() } }
        var titles: [String] { delivery.shown.values.map(\.title).sorted() }
    }

    @Test("what was shown goes, nothing new is shown, and at the end each reason that still holds comes once")
    func holdAndRelease() async {
        let rig = Rig()
        rig.prompt(rig.a)
        #expect(await eventually { rig.titles == ["A VPN needs you"] })
        #expect(await rig.dispatcher.hold())
        #expect(rig.titles.isEmpty && rig.dispatcher.isHolding)
        #expect(rig.dispatcher.trouble == .init(needUser: 1))
        rig.drop(rig.b)
        await rig.settle()
        #expect(rig.titles.isEmpty)
        #expect(rig.dispatcher.trouble == .init(needUser: 1, disconnected: 1))
        rig.dispatcher.release()
        #expect(await eventually { rig.titles == ["A VPN disconnected", "A VPN needs you"] })
        #expect(rig.dispatcher.trouble == .init())
        await rig.settle()
        #expect(rig.delivery.presented == 3)
    }

    @Test("a drop from before, one that came back, a user's disconnect and an answered prompt are neither counted nor told")
    func endedReasons() async {
        let rig = Rig()
        rig.drop(rig.a)
        #expect(await eventually { rig.titles.count == 1 })
        #expect(await rig.dispatcher.hold())
        #expect(rig.dispatcher.trouble == .init())
        // It comes back, asks, is answered, and the user ends it.
        rig.drop(rig.b)
        #expect(rig.dispatcher.trouble == .init(disconnected: 1))
        let attempt = AttemptID()
        rig.prompt(rig.b, attempt)
        #expect(rig.dispatcher.trouble == .init(needUser: 1))
        rig.state(rig.b, .connected(attempt))
        #expect(rig.dispatcher.trouble == .init())
        rig.state(rig.b, .failed(.userCancelled))
        rig.end(rig.b, attempt, .userCancelled)
        #expect(rig.dispatcher.trouble == .init())
        rig.dispatcher.release()
        await rig.settle()
        #expect(rig.titles.isEmpty)
    }

    @Test("a VPN that automatic reconnect brought back is not told at the end")
    func reconnected() async {
        let rig = Rig()
        #expect(await rig.dispatcher.hold())
        rig.drop(rig.a)
        let retry = AttemptID()
        rig.dispatcher.automaticTryWillStart(rig.a, retry)
        rig.state(rig.a, .connecting(retry))
        #expect(rig.dispatcher.trouble == .init(disconnected: 1))
        rig.state(rig.a, .connected(retry))
        rig.dispatcher.handle { $0.connectionHeld(rig.a, retry, visible: $1) }
        #expect(rig.dispatcher.trouble == .init())
        rig.dispatcher.release()
        await rig.settle()
        #expect(rig.titles.isEmpty)
    }

    @Test("the settings decide what is posted, not what is counted")
    func settingsOff() async {
        let rig = Rig(.init(needsUser: false, ended: false))
        #expect(await rig.dispatcher.hold())
        rig.prompt(rig.a)
        rig.drop(rig.b)
        #expect(rig.dispatcher.trouble == .init(needUser: 1, disconnected: 1))
        rig.dispatcher.release()
        await rig.settle()
        #expect(rig.titles.isEmpty)
    }

    /// Holds the system's answer to one `add` until the test lets it go.
    @MainActor
    private final class Gate {
        private(set) var arrived = false
        private var waiting: CheckedContinuation<Void, Never>?
        func wait() async {
            arrived = true
            await withCheckedContinuation { waiting = $0 }
        }
        func open() {
            waiting?.resume()
            waiting = nil
        }
    }

    @Test("the hold waits for a notification on its way, which is then removed and told once at the end")
    func onItsWay() async {
        let rig = Rig(), gate = Gate()
        rig.delivery.whileAdding = { await gate.wait() }
        rig.prompt(rig.a)
        #expect(await eventually { gate.arrived })
        rig.delivery.whileAdding = nil
        let holding = Task { await rig.dispatcher.hold(limit: { try await Task.sleep(for: .seconds(3600)) }) }
        #expect(await eventually { rig.dispatcher.isHolding })
        await rig.settle()
        #expect(rig.delivery.clearings == 1, "only the one at the start")
        gate.open()
        #expect(await holding.value)
        await rig.settle()
        #expect(rig.titles.isEmpty && rig.delivery.clearings == 2)
        rig.dispatcher.release()
        #expect(await eventually { rig.titles == ["A VPN needs you"] })
    }

    @Test("without an answer from the system there is no hold: what was shown stays, and nothing comes twice")
    func noAnswer() async {
        let rig = Rig(), gate = Gate()
        rig.prompt(rig.a)
        #expect(await eventually { rig.titles.count == 1 })
        rig.delivery.whileAdding = { await gate.wait() }
        rig.prompt(rig.b)
        #expect(await eventually { gate.arrived })
        rig.delivery.whileAdding = nil
        #expect(await rig.dispatcher.hold(limit: {}) == false)
        await rig.settle()
        #expect(!rig.dispatcher.isHolding && rig.delivery.clearings == 1)
        #expect(rig.titles.count == 1, "the late one is not posted a second time")
        gate.open()
        #expect(await eventually { rig.titles.count == 2 })
        await rig.settle()
        #expect(rig.delivery.presented == 2 && rig.delivery.removals.isEmpty)
    }

    @Test("the hold is there only when the system has removed what it showed")
    func slowRemoval() async {
        let rig = Rig()
        rig.prompt(rig.a)
        #expect(await eventually { rig.titles.count == 1 })
        rig.delivery.removesAtOnce = false
        var held: Bool?
        let holding = Task { held = await rig.dispatcher.hold(limit: { try await Task.sleep(for: .seconds(3600)) }) }
        #expect(await eventually { rig.delivery.clearings == 2 })
        await rig.settle()
        #expect(held == nil)
        rig.delivery.shown = [:]
        await holding.value
        #expect(held == true)
        rig.dispatcher.release()
        #expect(await eventually { rig.titles == ["A VPN needs you"] })
    }

    @Test("a removal that takes too long: no hold, and an open prompt is told again only when the old one is gone")
    func noRemoval() async {
        let rig = Rig(), limit = Gate()
        rig.prompt(rig.a)
        #expect(await eventually { rig.titles.count == 1 })
        rig.delivery.removesAtOnce = false
        let holding = Task { await rig.dispatcher.hold(limit: { await limit.wait() }) }
        #expect(await eventually { rig.delivery.clearings == 2 && limit.arrived })
        limit.open()
        #expect(await holding.value == false)
        #expect(!rig.dispatcher.isHolding)
        await rig.settle()
        #expect(rig.delivery.presented == 1, "the old one can still be on screen")
        rig.delivery.shown = [:]
        #expect(await eventually { rig.delivery.presented == 2 && rig.titles == ["A VPN needs you"] })
    }

    @Test("one that macOS took before the hold and wants to show during it is told at the end")
    func suppressed() async throws {
        let rig = Rig()
        rig.delivery.asksWhileAdding = false
        rig.drop(rig.a)
        rig.drop(rig.b)
        #expect(await eventually { rig.titles.count == 2 })
        let ids = Array(rig.delivery.shown.keys)
        #expect(await rig.dispatcher.hold())
        #expect(rig.delivery.presentation?(ids[0]) == .nothing)
        rig.dispatcher.release()
        #expect(await eventually { rig.titles == ["A VPN disconnected"] })
        await rig.settle()
        #expect(rig.delivery.presented == 3, "the other one was seen before the hold")
    }

    @Test("a suppressed one whose VPN came back is not told")
    func suppressedAndOver() async throws {
        let rig = Rig()
        rig.delivery.asksWhileAdding = false
        rig.drop(rig.a)
        #expect(await eventually { rig.titles.count == 1 })
        let id = try #require(rig.delivery.shown.keys.first)
        #expect(await rig.dispatcher.hold())
        #expect(rig.delivery.presentation?(id) == .nothing)
        rig.state(rig.a, .connected(AttemptID()))
        rig.dispatcher.release()
        await rig.settle()
        #expect(rig.titles.isEmpty)
    }

    @Test("a VPN that was down before the hold is not counted when its reconnect gives up")
    func gaveUp() async {
        let rig = Rig()
        rig.drop(rig.a)
        #expect(await eventually { rig.titles.count == 1 })
        #expect(await rig.dispatcher.hold())
        let retry = AttemptID()
        rig.dispatcher.automaticTryWillStart(rig.a, retry)
        rig.state(rig.a, .connecting(retry))
        rig.state(rig.a, .failed(.engineExited))
        rig.dispatcher.handle { $0.reconnectGaveUp(rig.a, visible: $1) }
        rig.end(rig.a, retry, connected: false)
        #expect(rig.dispatcher.trouble == .init())
        rig.dispatcher.release()
        #expect(await eventually { rig.titles == ["A VPN stays disconnected"] })
    }

    @Test("an open question for the permission does not hold up the hold, and its notification waits")
    func openQuestion() async {
        let rig = Rig(), gate = Gate()
        rig.delivery.current = .notAsked
        rig.delivery.whileAsking = { await gate.wait() }
        rig.prompt(rig.a)
        #expect(await eventually { gate.arrived })
        #expect(await rig.dispatcher.hold())
        gate.open()
        await rig.settle()
        #expect(rig.titles.isEmpty)
        rig.dispatcher.release()
        #expect(await eventually { rig.titles == ["A VPN needs you"] })
    }

    @Test("a second hold begins to count anew, and a quit during a hold posts nothing")
    func twiceAndQuit() async {
        let rig = Rig()
        #expect(await rig.dispatcher.hold())
        #expect(await rig.dispatcher.hold() == false)
        rig.drop(rig.a)
        rig.dispatcher.release()
        #expect(await eventually { rig.titles == ["A VPN disconnected"] })
        #expect(await rig.dispatcher.hold())
        #expect(rig.titles.isEmpty && rig.dispatcher.trouble == .init())
        rig.prompt(rig.b)
        rig.dispatcher.shutDown()
        rig.dispatcher.release()
        await rig.settle()
        #expect(rig.titles.isEmpty)
    }

    @Test("a click that still arrives during a hold names no profile")
    func click() async {
        let rig = Rig()
        var opened: [WindowRequest?] = []
        rig.dispatcher.activate { opened.append($0) }
        rig.prompt(rig.a)
        #expect(await eventually { rig.delivery.shown.count == 1 })
        let id = rig.delivery.shown.keys.first
        #expect(await rig.dispatcher.hold())
        rig.delivery.opened?(id)
        #expect(opened == [nil])
    }
}
