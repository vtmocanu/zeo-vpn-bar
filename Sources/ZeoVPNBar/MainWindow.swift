import AppKit

enum MainWindow {
    static let id = "main"
    static let title = "Zeo VPN Bar"

    /// What bringing the window forward asks of AppKit and the clock.
    @MainActor
    struct Actions {
        var isActive: () -> Bool = { NSApp.isActive }
        var isOpen: () -> Bool = { window?.isVisible == true }
        /// In front and with the keyboard. An open editor is a sheet of the
        /// window and keeps the keyboard.
        var makeKey: () -> Void = {
            guard let window else { return }
            if let sheet = window.attachedSheet {
                window.orderFront(nil)
                sheet.makeKey()
            } else {
                window.makeKeyAndOrderFront(nil)
            }
        }
        /// In front, but the keyboard stays where it is.
        var show: () -> Void = { window?.orderFrontRegardless() }
        var now: () -> ContinuousClock.Instant = { .now }
        var pause: () async throws -> Void = { try await Task.sleep(for: .milliseconds(50)) }

        private static var window: NSWindow? { NSApp.windows.first { $0.title == title && $0.canBecomeMain } }
    }

    @MainActor private static var pending: Task<Void, Never>?

    /// Brings the main window forward after it was opened. A later request
    /// replaces an earlier one that is still waiting.
    @MainActor
    static func bringForward(_ actions: Actions = Actions(), limit: Duration = .seconds(1)) {
        pending?.cancel()
        // A window in the Dock is open but not visible.
        if let window = NSApplication.shared.windows.first(where: { $0.title == title && $0.isMiniaturized }) { window.deminiaturize(nil) }
        pending = Task { await comeForward(actions, limit: limit) }
    }

    /// Gives up a request that is still waiting.
    @MainActor
    static func stopComingForward() {
        pending?.cancel()
        pending = nil
    }

    /// macOS may take a moment to make a menu bar app active, or may not do it
    /// at all. If it has not after the limit, the window is shown in front
    /// without the keyboard: typing may be meant for another app by then.
    @MainActor
    static func comeForward(_ actions: Actions = Actions(), limit: Duration = .seconds(1)) async {
        let end = actions.now().advanced(by: limit)
        while true {
            guard !Task.isCancelled else { return }
            if actions.isActive(), actions.isOpen() { return actions.makeKey() }
            guard actions.now() < end else {
                // Not a window that was closed in the meantime.
                if actions.isOpen() { actions.show() }
                return
            }
            do { try await actions.pause() } catch { return }
        }
    }
}
