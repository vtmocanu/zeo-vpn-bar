#if DEBUG
import AppKit
import Foundation
import ProfileStore
import SwiftUI
@testable import ZeoVPNBarUI

/// The app's own scenes over a model of the demo mode, for the checks that need
/// no VPN of the user's: invented VPNs and checks, and nothing real behind them.
@MainActor
private struct ExamplesApp: App {
    static var model: AppModel?

    var body: some Scene {
        MenuBarExtra {
            if let model = Self.model { PopoverView(model: model) }
        } label: {
            if let model = Self.model { MenuBarLabel(model: model) }
        }
        .menuBarExtraStyle(.window)
        Window(MainWindow.title, id: MainWindow.id) {
            if let model = Self.model { MainWindowView(model: model) }
        }
        .commands { if let model = Self.model { QuitCommand(model: model) } }
    }
}

/// `isEmpty`: without any VPN, so that the window shows the setup page, where
/// the checks open as a sheet. An accepted quit is only said, not done.
@MainActor
func runExamplesHost(_ folder: RehearsalFolder, isEmpty: Bool) throws {
    let gone = try endWithParent(owning: folder)
    final class Prepared { var result: Result<(AppModel, Demo?), any Error>? }
    let prepared = Prepared()
    Task { @MainActor in
        do { prepared.result = .success(try await prepareExamples(folder.url, isEmpty: isEmpty)) } catch { prepared.result = .failure(error) }
    }
    while prepared.result == nil { RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.05)) }
    guard let (model, demo) = try prepared.result?.get() else { throw AXObservationFailure.unavailable }
    ExamplesApp.model = model
    NSApplication.shared.setActivationPolicy(.accessory)
    DispatchQueue.main.async { signInEvent("ready") }
    withExtendedLifetime((gone, demo)) { ExamplesApp.main() }
}

@MainActor
private func prepareExamples(_ place: URL, isEmpty: Bool) async throws -> (AppModel, Demo?) {
    let quit: @MainActor @Sendable () -> Void = { signInEvent("quit") }
    guard isEmpty else {
        let demo = try await DemoComposition.start(in: place, quit: DemoQuit(question: { nil }, quit: quit))
        return (demo.model, demo)
    }
    let folder = try await DemoFolder.make(in: place)
    var parts = try DemoComposition.dependencies(ProfileStorePaths(baseDirectory: folder.url), folder, DemoExamples(), DemoQuit(question: { nil }, quit: quit))
    // The app's own question, about what is typed in this model's forms.
    parts.quitQuestion = nil
    let model = AppModel(dependencies: parts)
    await model.start()
    guard model.showsSetup, model.checks != nil else { throw AXObservationFailure.unavailable }
    return (model, nil)
}
#endif
