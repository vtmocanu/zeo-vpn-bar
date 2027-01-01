import Foundation
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #54: what is started after a login, and when. Pure, with given times.
@Suite("Login connect plan")
struct LoginConnectPlanTests {
    private typealias Plan = LoginConnectPlan

    private let launched = ContinuousClock.now
    private let a = ProfileID(), b = ProfileID(), c = ProfileID()
    private let notReady = LoginConnectPlan.Reason.control(.unavailable(.helperNotReady))

    private func plan(_ profiles: [ProfileID]) throws -> Plan {
        try #require(Plan(launch: .confirmedLogin, launchedAt: launched, profiles: profiles))
    }

    private func after(_ seconds: Double) -> ContinuousClock.Instant { launched.advanced(by: .seconds(seconds)) }

    private func step(
        _ plan: inout Plan, _ seconds: Double, _ progress: Plan.Progress = .settled,
        _ readiness: (ProfileID) -> Plan.Readiness = { _ in .ready }
    ) -> Plan.Step {
        plan.step(at: after(seconds), readiness: readiness, progress: { _ in progress })
    }

    @Test("only a confirmed login with a chosen profile gives a plan")
    func launchKind() {
        #expect(Plan(launch: .notConfirmed, launchedAt: launched, profiles: [a]) == nil)
        #expect(Plan(launch: .confirmedLogin, launchedAt: launched, profiles: []) == nil)
        #expect(Plan(launch: .confirmedLogin, launchedAt: launched, profiles: [a]) != nil)
    }

    @Test("only the exact build of macOS counts, and none is measured yet")
    func measured() {
        #expect(LaunchMark.isMeasured("27A100", in: ["27A100"]))
        #expect(!LaunchMark.isMeasured("27A101", in: ["27A100"]))
        #expect(!LaunchMark.isMeasured("27A100a", in: ["27A100"]))
        #expect(!LaunchMark.isMeasured(nil, in: ["27A100"]))
        #expect(LaunchMark.runningBuild?.isEmpty == false)
        #expect(LaunchMark.measuredBuilds.isEmpty)
    }

    @Test("profiles start in list order, each once, and the next only when the one before has settled")
    func order() throws {
        var plan = try plan([b, a, c])
        #expect(step(&plan, 1) == .start(b, before: after(120)))
        #expect(step(&plan, 2, .starting) == .wait(until: after(600)))
        #expect(step(&plan, 50, .connecting) == .wait(until: after(600)))
        // The two minutes of the others count from here.
        #expect(step(&plan, 60) == .start(a, before: after(180)))
        #expect(step(&plan, 61) == .start(c, before: after(181)))
        #expect(step(&plan, 62, .starting) == .wait(until: after(600)), "it can still come back")
        #expect(step(&plan, 63, .connecting) == .finished([]))
    }

    @Test("a profile that is not ready holds back no other, and starts when it becomes ready")
    func readyLater() throws {
        var plan = try plan([a, b])
        let notReady = Plan.Readiness.notYet(notReady)
        #expect(step(&plan, 1) { $0 == a ? notReady : .ready } == .start(b, before: after(120)))
        #expect(step(&plan, 10) { _ in notReady } == .wait(until: after(130)))
        #expect(step(&plan, 129) == .start(a, before: after(130)))
        #expect(step(&plan, 130) == .finished([]))
    }

    @Test("a start needs a time before the deadline, and what comes too late is reported once")
    func deadline() throws {
        var before = try plan([a])
        #expect(step(&before, 119.999) == .start(a, before: after(120)))
        var at = try plan([a])
        #expect(step(&at, 120) == .finished([.init(profileID: a, reason: .tooLate)]))
        #expect(step(&at, 121) == .finished([]))
    }

    @Test("nothing starts later than the overall limit, however long the one before it took",
          arguments: [Plan.Progress.starting, .connecting, .settled])
    func overallLimit(progress: Plan.Progress) throws {
        var plan = try plan([a, b])
        #expect(step(&plan, 1) == .start(a, before: after(120)))
        #expect(step(&plan, 600, progress) == .finished([.init(profileID: b, reason: .tooLate)]))
        var late = try self.plan([a, b])
        _ = step(&late, 1)
        #expect(step(&late, 590) == .start(b, before: after(600)))
    }

    @Test("what was not started in time is reported with its own reason, in list order")
    func expired() throws {
        var plan = try plan([a, b, c])
        let reasons: [ProfileID: Plan.Reason] = [a: notReady, b: .noNetwork, c: .control(.notInstalled(.openVPN))]
        guard case .finished(let missed) = step(&plan, 120, .settled, { reasons[$0].map(Plan.Readiness.notYet) ?? .out }) else {
            Issue.record("still waiting at the deadline")
            return
        }
        #expect(missed.map(\.profileID) == [a, b, c])
        #expect(missed.map(\.reason.text) == [
            "Did not connect at login. Connecting needs the privileged helper.",
            "Did not connect at login. There was no network connection.",
            "Did not connect at login. The OpenVPN engine is not installed in this build.",
        ])
    }

    @Test("a profile that is out is neither started nor reported, also not later")
    func out() throws {
        var plan = try plan([a, b])
        #expect(step(&plan, 1) { $0 == a ? .out : .notYet(notReady) } == .wait(until: after(120)))
        #expect(step(&plan, 2) == .start(b, before: after(120)))
        #expect(step(&plan, 3) == .finished([]))
    }

    @Test("a refused start waits again, first in line and without new time")
    func putBack() throws {
        var plan = try plan([a, b])
        #expect(step(&plan, 1) == .start(a, before: after(120)))
        plan.putBack(b)
        #expect(plan.waiting == [b], "only the one that was started")
        plan.putBack(a)
        #expect(step(&plan, 100) == .start(a, before: after(120)))
        plan.putBack(a)
        #expect(step(&plan, 120) { _ in .notYet(.cleanupOwed) } == .finished([
            .init(profileID: a, reason: .cleanupOwed), .init(profileID: b, reason: .cleanupOwed),
        ]))
    }

    @Test("a withdrawn profile is neither started nor reported, and the others go on")
    func withdraw() throws {
        var plan = try plan([a, b])
        plan.withdraw(a)
        #expect(step(&plan, 1) == .start(b, before: after(120)))
        var late = try self.plan([a, b])
        late.withdraw(a)
        #expect(step(&late, 120) == .finished([.init(profileID: b, reason: .tooLate)]))
    }
}
