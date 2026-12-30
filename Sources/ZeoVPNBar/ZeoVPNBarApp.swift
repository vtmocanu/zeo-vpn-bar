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
            PopoverView(model: appDelegate.model)
        } label: {
            MenuBarLabel(model: appDelegate.model)
        }
        .menuBarExtraStyle(.window)

        Window(MainWindow.title, id: MainWindow.id) {
            MainWindowView(model: appDelegate.model)
        }
        .commands { QuitCommand(model: appDelegate.model) }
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
    let model = AppModel(dependencies: AppComposition.production())
    override var shownModel: AppModel? { model }
    private var control: AppControlEndpoint?
    private lazy var pauses = SystemPauseObserver { [model] in model.emptyTypedText(for: $0) }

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
        model.notifications.activate { [model] in model.openFromNotification($0) }
        control = AppControlEndpoint.start(model: model, location: ControlEndpointLocation.standard())
        // Without word of sleep, typed text is still emptied on a screen lock.
        _ = pauses.start()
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
