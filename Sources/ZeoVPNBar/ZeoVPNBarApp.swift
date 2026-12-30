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

/// Owns the app model and starts it after launch.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = AppModel(dependencies: AppComposition.production())
    private var control: AppControlEndpoint?
    private lazy var pauses = SystemPauseObserver { [model] in model.emptyTypedText(for: $0) }

    func applicationDidFinishLaunching(_ notification: Notification) {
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
