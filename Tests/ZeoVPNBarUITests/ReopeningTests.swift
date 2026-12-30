import AppKit
import Testing
@testable import ZeoVPNBarUI

/// Opening the running app again. That macOS asks the delegate, and that the
/// window then comes to the front, needs a real screen: `--live-reopen`.
@Suite("Opening the app again")
@MainActor
struct ReopeningTests {
    private final class Delegate: ReopeningDelegate {
        let model: AppModel
        init(_ model: AppModel) { self.model = model }
        override var shownModel: AppModel? { model }
    }

    @Test("it asks for the main window, also with a visible window, and leaves nothing to the system", arguments: [false, true])
    func opensTheWindow(hasVisibleWindows: Bool) async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile(UIFixtures.nameA)])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let states = h.model.runtimeStates
        #expect(!h.model.reopensMainWindow)
        let delegate = Delegate(h.model)
        #expect(!delegate.applicationShouldHandleReopen(.shared, hasVisibleWindows: hasVisibleWindows))
        // The window alone: whatever it showed stays selected.
        #expect(h.model.reopensMainWindow && h.model.windowRequest == nil)
        // Not the way that makes the app active by itself.
        #expect(!h.model.opensMainWindow)
        #expect(h.model.runtimeStates == states)
    }

    @Test("the app's own delegate does this")
    func appDelegate() {
        #expect(AppDelegate.isSubclass(of: ReopeningDelegate.self))
        #expect(AppDelegate.instancesRespond(to: #selector(NSApplicationDelegate.applicationShouldHandleReopen(_:hasVisibleWindows:))))
    }
}
