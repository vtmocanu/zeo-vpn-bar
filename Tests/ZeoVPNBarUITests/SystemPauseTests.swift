import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// A lock or sleep empties typed text. Whether macOS sends the events, only a
/// real lock and a real sleep show.
@Suite("Lock and sleep", .timeLimit(.minutes(1)))
@MainActor
struct SystemPauseTests {
    @Test("sleep is reported before it is allowed, and every question is answered once")
    func power() {
        func steps(_ message: UInt32) -> [String] {
            var steps: [String] = []
            SystemPauseObserver.handle(message, report: { steps.append("\($0)") }, allow: { steps.append("allow") })
            return steps
        }
        #expect(steps(SystemPauseObserver.PowerMessage.willSleep) == ["sleep", "allow"])
        #expect(steps(SystemPauseObserver.PowerMessage.canSleep) == ["allow"])
        // Waking up, 0xE0000300, asks nothing and must not be answered.
        #expect(steps(0xE000_0300).isEmpty)
    }

    @Test("both surfaces are emptied, and a surface that is gone is forgotten", arguments: [SystemPauseObserver.Event.screenLocked, .sleep])
    func surfaces(event: SystemPauseObserver.Event) async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let identity = try #require(h.model.promptIdentity(a.id))
        let popover = PromptSession(surface: .popover) {}, window = PromptSession(surface: .window) {}
        var gone: PromptSession? = PromptSession(surface: .window) {}
        for session in [popover, window] {
            session.show(identity)
            h.model.watch(session)
            // Twice is once.
            h.model.watch(session)
        }
        if let session = gone { h.model.watch(session) }
        #expect(h.model.promptSessions.count == 3)
        gone = nil
        let before = [popover.key, window.key]
        h.model.emptyTypedText(for: event)
        #expect(popover.key != before[0] && window.key != before[1])
        #expect(popover.generation == 2 && window.generation == 2)
        h.model.watch(popover)
        #expect(h.model.promptSessions.count == 2)
    }

    @Test("the popover takes sign-in text only when sleep is reported")
    func withoutSleepReports() async throws {
        let h = try await UIHarness.make(profiles: [])
        h.model.popoverSignInIsProven = true
        let session = PromptSession(surface: .popover) {}
        session.closingIsWatched = true
        #expect(!h.model.offersPopoverSignIn(in: session))
        for reported in [true, false] {
            let observer = SystemPauseObserver(report: { _ in }, unlocked: {})
            h.model.sleepIsReported = observer.start(registerForSleep: { _ in reported })
            #expect(h.model.offersPopoverSignIn(in: session) == reported)
        }
    }

    @Test("a prompt's identity follows the attempt and ends with it")
    func identity() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        #expect(h.model.promptIdentity(a.id) == nil)
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let attempt = try #require(h.state(a.id)?.attemptID)
        #expect(h.model.promptIdentity(a.id) == .credentials(a.id, attempt))
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0.attemptID == nil })
        #expect(h.model.promptIdentity(a.id) == nil)
    }
}
