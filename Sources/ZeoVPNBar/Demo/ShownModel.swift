import Foundation
import Observation

/// Decides whose VPNs the app shows: the user's own, or examples for
/// screenshots. Every scene takes its model from here. The user's own model
/// lives and works as long as the app, shown or not.
@MainActor
@Observable
final class ShownModel {
    enum Phase: Equatable { case off, turningOn, on }

    /// Why the examples are not shown although the user asked for them.
    enum Problem: Equatable { case notifications, openForm, examples }

    let own: AppModel
    private var demo: Demo?
    private(set) var phase = Phase.off
    private(set) var problem: Problem?
    @ObservationIgnored private let startDemo: @MainActor (DemoQuit) async throws -> Demo
    /// Waits for macOS to clear the notifications; tests replace it.
    @ObservationIgnored var clearNotifications: @MainActor (NotificationDispatcher) async -> Bool = { await $0.hold() }
    /// The last demo, on its way out.
    @ObservationIgnored private(set) var ending: Task<Void, Never>?

    init(own: AppModel, startDemo: @escaping @MainActor (DemoQuit) async throws -> Demo = { try await DemoComposition.start(quit: $0) }) {
        self.own = own
        self.startDemo = startDemo
    }

    var model: AppModel { demo?.model ?? own }

    /// All that run now, for what concerns the whole app.
    var models: [AppModel] { [own, demo?.model].compactMap(\.self) }

    /// How many of the user's own VPNs are in trouble while they are not shown.
    var ownTrouble: NotificationPlanner.Trouble { own.notifications.trouble }

    /// Shows the examples once none of the app's notifications is left, because
    /// one can carry a real name.
    func turnOn() async {
        guard phase == .off else { return }
        (phase, problem) = (.turningOn, nil)
        await ending?.value
        guard await clearNotifications(own.notifications) else { return giveUp(.notifications) }
        let started: Demo
        do {
            started = try await startDemo(DemoQuit(
                question: { [weak own] in own?.quitQuestionAboutNumber }, quit: { [weak own] in own?.quitFromMenu() }
            ))
        } catch {
            own.notifications.release()
            return giveUp(.examples)
        }
        // Opened meanwhile. What was typed there would be lost.
        guard own.quitSheets.isEmpty else {
            end(started)
            own.notifications.release()
            return giveUp(.openForm)
        }
        own.dropWindowRequests()
        (demo, phase) = (started, .on)
    }

    private func giveUp(_ reason: Problem) { (phase, problem) = (.off, reason) }

    /// Shows the user's own VPNs at once. The examples end behind them.
    func turnOff() {
        guard phase == .on, let old = demo else { return }
        own.dropWindowRequests()
        (demo, phase) = (nil, .off)
        own.notifications.release()
        end(old)
    }

    private func end(_ old: Demo) { ending = Task { await old.end() } }

    /// For the end of the app. What is left behind, the next start removes.
    func appWillTerminate() { demo?.removeFolder() }
}

extension AppModel {
    /// Asked for before the change, about VPNs that are not shown any more.
    fileprivate func dropWindowRequests() {
        (windowRequest, opensMainWindow, reopensMainWindow, asksToQuit) = (nil, false, false, false)
    }
}
