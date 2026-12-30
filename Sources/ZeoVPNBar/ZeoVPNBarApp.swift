import AppControl
import AppKit
#if ZEOVPN_ROUTE_SLICE
import PrivilegedIPC
#endif
import SwiftUI

public struct ZeoVPNBarApplication: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    /// Performs no I/O: the model loads its stores once the app has launched.
    public init() {
        #if ZEOVPN_ROUTE_SLICE
        RouteSliceBuild.retain()
        #endif
    }

    public var body: some Scene {
        MenuBarExtra {
            PopoverView(model: appDelegate.shown.model)
                // Nothing typed, chosen or opened for one model reaches another.
                .id(ObjectIdentifier(appDelegate.shown.model))
        } label: {
            MenuBarLabel(model: appDelegate.shown.model)
        }
        .menuBarExtraStyle(.window)

        Window(MainWindow.title, id: MainWindow.id) {
            MainWindowView(model: appDelegate.shown.model)
                .id(ObjectIdentifier(appDelegate.shown.model))
                .environment(appDelegate.shown)
        }
        .commands { QuitCommand(model: appDelegate.shown.model) }
    }
}

/// Shows the main window when the running app is opened again, as from Finder,
/// Spotlight or the Dock. The system's own answer opens no window for an app
/// whose first scene is a menu bar item.
@MainActor
class ReopeningDelegate: NSObject, NSApplicationDelegate {
    /// The model whose window is shown.
    var shownModel: AppModel? { nil }

    /// Also with a visible window: that can be the popover, or a main window
    /// behind those of another app. False: nothing is left for the system to do.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        shownModel?.reopensMainWindow = true
        return false
    }
}

/// Owns the app model and starts it after launch.
@MainActor
final class AppDelegate: ReopeningDelegate {
    /// The user's own, also while the examples are shown.
    private let model: AppModel
    let shown: ShownModel
    override var shownModel: AppModel? { shown.model }
    private var control: AppControlEndpoint?
    /// The one listener for the whole system; the models register none.
    private lazy var pauses = SystemPauseObserver(
        report: { [shown] event in shown.models.forEach { $0.emptyTypedText(for: event) } },
        unlocked: { [model] in Task { await model.keychainMayHaveUnlocked() } }
    )

    override init() {
        model = AppModel(dependencies: AppComposition.production())
        shown = ShownModel(own: model)
        super.init()
    }

    /// macOS can deliver the open event before or after this.
    func applicationWillFinishLaunching(_ notification: Notification) {
        noteLaunchMark()
    }

    private func noteLaunchMark() {
        guard model.openedAtLogin == nil else { return }
        model.openedAtLogin = LaunchMark.openedAtLogin(NSAppleEventManager.shared().currentAppleEvent)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        noteLaunchMark()
        NSApplication.shared.letEverySheetEnd()
        Task.detached { DemoFolder.removeLeftOvers() }
        // Of a notification that still arrives during the demo, this gets nil.
        model.notifications.activate { [shown] in shown.model.openFromNotification($0) }
        control = AppControlEndpoint.start(model: model, location: ControlEndpointLocation.standard())
        model.sleepIsReported = pauses.start()
        Task { await model.start() }
    }

    func applicationWillTerminate(_ notification: Notification) {
        AppControlEndpoint.shutDown(model: model, endpoint: control)
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        Task { await model.refreshHelperStatus() }
        Task { await model.notifications.refreshPermission() }
        Task { await model.refreshLoginItem() }
    }
}
