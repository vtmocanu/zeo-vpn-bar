import AppControl
import AppKit
import SwiftUI

public struct ZeoVPNBarApplication: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    /// Performs no I/O: the model loads its stores once the app has launched.
    public init() {}

    public var body: some Scene {
        MenuBarExtra {
            PopoverView(model: appDelegate.model)
        } label: {
            MenuBarLabel(model: appDelegate.model)
        }
        .menuBarExtraStyle(.window)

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
    private lazy var pauses = SystemPauseObserver { [model] in model.emptyTypedText(for: $0) }

    func applicationDidFinishLaunching(_ notification: Notification) {
        control = AppControlEndpoint.start(model: model, location: ControlEndpointLocation.standard())
        model.sleepIsReported = pauses.start()
        Task { await model.start() }
    }

    func applicationWillTerminate(_ notification: Notification) {
        AppControlEndpoint.shutDown(model: model, endpoint: control)
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        Task { await model.refreshHelperStatus() }
    }
}
