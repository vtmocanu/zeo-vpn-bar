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
            MenuContentView(model: appDelegate.model)
        } label: {
            Label("Zeo VPN Bar", systemImage: "network.badge.shield.half.filled")
        }
        .menuBarExtraStyle(.menu)

        Window("Zeo VPN Bar", id: MainWindow.id) {
            MainWindowView(model: appDelegate.model)
        }
    }
}

enum MainWindow {
    static let id = "main"
}

/// Owns the app model and starts it after launch.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = AppModel(dependencies: AppComposition.production())
    private var control: AppControlEndpoint?

    func applicationDidFinishLaunching(_ notification: Notification) {
        control = AppControlEndpoint.start(model: model, location: ControlEndpointLocation.standard())
        Task { await model.start() }
    }

    func applicationWillTerminate(_ notification: Notification) {
        AppControlEndpoint.shutDown(model: model, endpoint: control)
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        Task { await model.refreshHelperStatus() }
    }
}
