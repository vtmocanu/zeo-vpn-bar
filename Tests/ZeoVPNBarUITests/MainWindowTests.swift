import Testing
@testable import ZeoVPNBarUI

/// Which steps bring the main window forward, and when. Whether macOS follows
/// them only a real menu bar app shows.
@Suite("Main window comes forward")
@MainActor
struct MainWindowTests {
    /// What the app sees, by how many pauses of 100 milliseconds have passed.
    private struct Course {
        var activeFrom: Int?
        var openFrom: Int?
        var cancelledAt: Int?
    }

    private func steps(_ course: Course, cancelFirst: Bool = false) async -> (done: [String], pauses: Int) {
        var done: [String] = [], pauses = 0
        let start = ContinuousClock.now
        func reached(_ pause: Int?) -> Bool { pause.map { pauses >= $0 } ?? false }
        let actions = MainWindow.Actions(
            isActive: { reached(course.activeFrom) },
            isOpen: { reached(course.openFrom) },
            makeKey: { done.append("key") },
            show: { done.append("show") },
            now: { start.advanced(by: .milliseconds(100 * pauses)) },
            pause: {
                pauses += 1
                if reached(course.cancelledAt) { throw CancellationError() }
            }
        )
        let request = Task { await MainWindow.comeForward(actions, limit: .seconds(1)) }
        // The task cannot have started: this function has not paused yet.
        if cancelFirst { request.cancel() }
        await request.value
        return (done, pauses)
    }

    @Test("an active app's window gets the keyboard at once")
    func atOnce() async {
        let result = await steps(Course(activeFrom: 0, openFrom: 0))
        #expect(result.done == ["key"] && result.pauses == 0)
    }

    @Test("it waits for the app and for the window, up to the last pause", arguments: [(3, 0), (0, 3), (2, 3), (10, 0)])
    func waits(active: Int, open: Int) async {
        let result = await steps(Course(activeFrom: active, openFrom: open))
        #expect(result.done == ["key"] && result.pauses == max(active, open))
    }

    @Test("when macOS never makes the app active, the window is shown without the keyboard")
    func fallback() async {
        let result = await steps(Course(openFrom: 0))
        #expect(result.done == ["show"] && result.pauses == 10)
    }

    @Test("a window that is not open is not brought back", arguments: [nil, 0])
    func noWindow(active: Int?) async {
        let result = await steps(Course(activeFrom: active))
        #expect(result.done.isEmpty && result.pauses == 10)
    }

    @Test("a request replaced before it starts does nothing")
    func cancelledFirst() async {
        let result = await steps(Course(activeFrom: 0, openFrom: 0), cancelFirst: true)
        #expect(result.done.isEmpty && result.pauses == 0)
    }

    @Test("a replaced request does nothing more")
    func cancelled() async {
        let result = await steps(Course(activeFrom: 5, openFrom: 0, cancelledAt: 4))
        #expect(result.done.isEmpty && result.pauses == 4)
    }
}
