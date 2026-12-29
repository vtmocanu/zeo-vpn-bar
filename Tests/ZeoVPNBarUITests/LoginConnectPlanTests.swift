import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #54: what is started after a login, and when. Pure, with given times.
@Suite("Login connect plan")
struct LoginConnectPlanTests {
    private typealias Step = LoginConnectPlan.Step

    private let launched = ContinuousClock.now
    private let a = ProfileID(), b = ProfileID(), c = ProfileID()
    private let notReady = ConnectControl.unavailable(.helperNotReady)

    private func plan(_ profiles: [ProfileID]) throws -> LoginConnectPlan {
        try #require(LoginConnectPlan(launch: .confirmedLogin, launchedAt: launched, profiles: profiles))
    }

    private func after(_ seconds: Double) -> ContinuousClock.Instant { launched.advanced(by: .seconds(seconds)) }

    @Test("only a confirmed login with a chosen profile gives a plan")
    func launchKind() {
        #expect(LoginConnectPlan(launch: .notConfirmed, launchedAt: launched, profiles: [a]) == nil)
        #expect(LoginConnectPlan(launch: .confirmedLogin, launchedAt: launched, profiles: []) == nil)
        #expect(LoginConnectPlan(launch: .confirmedLogin, launchedAt: launched, profiles: [a]) != nil)
    }

    @Test("ready profiles start in list order, each once")
    func order() throws {
        var plan = try plan([b, a, c])
        let steps = (0..<4).map { _ in plan.step(at: after(1)) { _ in .connect } }
        #expect(steps == [.start(b), .start(a), .start(c), .finished([])])
    }

    @Test("a profile that is not ready holds back no other, and starts when it becomes ready")
    func readyLater() throws {
        var plan = try plan([a, b])
        var controls: [ProfileID: ConnectControl] = [a: notReady, b: .connect]
        #expect(plan.step(at: after(1)) { controls[$0] } == .start(b))
        // b now has an attempt, and waits for the user for as long as it likes.
        controls[b] = .cancel
        #expect(plan.step(at: after(2)) { controls[$0] } == .wait(until: after(120)))
        controls[a] = .connect
        #expect(plan.step(at: after(60)) { controls[$0] } == .start(a))
        #expect(plan.step(at: after(61)) { controls[$0] } == .finished([]))
    }

    @Test("a start needs a time before the deadline")
    func deadline() throws {
        var before = try plan([a])
        #expect(before.step(at: after(119.999)) { _ in .connect } == .start(a))
        var at = try plan([a])
        #expect(at.step(at: after(120)) { _ in .connect } == .finished([.init(profileID: a, control: .connect)]))
        #expect(at.step(at: after(121)) { _ in .connect } == .finished([]), "reported once, never started later")
    }

    @Test("what was not started in time is reported with its own reason, in list order")
    func expired() throws {
        var plan = try plan([a, b, c])
        let controls: [ProfileID: ConnectControl] = [a: notReady, b: .unavailable(.profileIncomplete), c: .notInstalled(.openVPN)]
        #expect(plan.step(at: after(0)) { controls[$0] } == .wait(until: after(120)))
        guard case .finished(let missed) = plan.step(at: after(120), control: { controls[$0] }) else {
            Issue.record("still waiting at the deadline")
            return
        }
        #expect(missed.map(\.profileID) == [a, b, c])
        #expect(missed.map(\.text) == [
            "Did not connect at login. Connecting needs the privileged helper.",
            "Did not connect at login. Connection settings are incomplete. Choose Edit to configure this profile.",
            "Did not connect at login. The OpenVPN engine is not installed in this build.",
        ])
    }

    @Test("a profile that is gone or already has an attempt is neither started nor reported",
          arguments: [nil, ConnectControl.cancel, .disconnect, .unavailable(.busy)])
    func nothingToDo(control: ConnectControl?) throws {
        for seconds in [1.0, 120] {
            var plan = try plan([a])
            #expect(plan.step(at: after(seconds)) { _ in control } == .finished([]))
        }
        // Nor started once that attempt has ended: the user may have ended it.
        var plan = try plan([a, b])
        #expect(plan.step(at: after(1)) { [a: control, b: notReady][$0] ?? nil } == .wait(until: after(120)))
        #expect(plan.step(at: after(2)) { [a: .connect, b: notReady][$0] } == .wait(until: after(120)))
    }

    @Test("a withdrawn profile is neither started nor reported, and the others go on")
    func withdraw() throws {
        var plan = try plan([a, b])
        plan.withdraw(a)
        #expect(plan.step(at: after(1)) { _ in .connect } == .start(b))
        var late = try self.plan([a, b])
        late.withdraw(a)
        #expect(late.step(at: after(120)) { _ in notReady } == .finished([.init(profileID: b, control: notReady)]))
    }

    @Test("withdrawing everything ends the plan without a report")
    func withdrawAll() throws {
        for seconds in [1.0, 120] {
            var plan = try plan([a, b])
            plan.withdrawAll()
            #expect(plan.step(at: after(seconds)) { _ in .connect } == .finished([]))
        }
    }
}
