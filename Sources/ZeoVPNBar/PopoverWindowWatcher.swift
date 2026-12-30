import AppKit
import SwiftUI

/// Knows the popover's window and says when it is no longer in use. The menu
/// bar keeps that window and its views alive while they are hidden, so typed
/// text cannot wait for a view to disappear.
@MainActor
final class PopoverWindowWatcher {
    private let center: NotificationCenter
    private let isVisible: @MainActor (NSWindow) -> Bool
    private var observers: [any NSObjectProtocol] = []
    private var watched: ObjectIdentifier?
    private weak var window: NSWindow?

    /// Told in the same turn as the system's notification.
    var dismissed: @MainActor (PromptSession.Trigger) -> Void = { _ in }
    /// Whether a window is watched now.
    var attached: @MainActor (Bool) -> Void = { _ in }

    init(center: NotificationCenter = .default, isVisible: @escaping @MainActor (NSWindow) -> Bool = { $0.occlusionState.contains(.visible) }) {
        self.center = center
        self.isVisible = isVisible
    }

    /// Watches `next` instead of the window before it. Losing or changing the
    /// window counts as closing it.
    func attach(_ next: NSWindow?) {
        let id = next.map(ObjectIdentifier.init)
        guard id != watched || next !== window else { return }
        if watched != nil {
            for observer in observers { center.removeObserver(observer) }
            observers = []
            watched = nil
            dismissed(.dismissed)
        }
        window = next
        watched = id
        if let next {
            observe(NSWindow.didResignKeyNotification, of: next, .dismissed)
            observe(NSWindow.willCloseNotification, of: next, .dismissed)
            // The only signal of Mission Control, which leaves the keyboard here.
            observe(NSWindow.didChangeOcclusionStateNotification, of: next, .dismissed) { [weak self] in
                guard let self, let window = self.window else { return true }
                return !self.isVisible(window)
            }
            observe(NSApplication.didResignActiveNotification, of: nil, .appInactive)
        }
        attached(next != nil)
    }

    /// Makes the window's text editor let go, and empties the fields that are in
    /// the window now: SwiftUI may replace them only when they are shown again.
    func emptyFields() {
        guard let window else { return }
        if !window.makeFirstResponder(nil) { window.endEditing(for: nil) }
        func empty(_ view: NSView) {
            (view as? NSSecureTextField)?.stringValue = ""
            view.subviews.forEach(empty)
        }
        window.contentView.map(empty)
    }

    private func observe(
        _ name: Notification.Name, of object: NSWindow?, _ trigger: PromptSession.Trigger,
        when applies: @escaping @MainActor () -> Bool = { true }
    ) {
        let expected = watched
        // Without a queue the block runs before the poster goes on. AppKit posts
        // these on the main thread.
        observers.append(center.addObserver(forName: name, object: object, queue: nil) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.watched == expected, applies() else { return }
                self.dismissed(trigger)
            }
        })
    }
}

/// Tells the watcher which window the popover's content is in.
struct PopoverWindowReader: NSViewRepresentable {
    let watcher: PopoverWindowWatcher

    final class Reader: NSView {
        var watcher: PopoverWindowWatcher?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            watcher?.attach(window)
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }

    func makeNSView(context: Context) -> Reader {
        let view = Reader()
        view.watcher = watcher
        return view
    }

    func updateNSView(_ view: Reader, context: Context) {}

    static func dismantleNSView(_ view: Reader, coordinator: ()) { view.watcher?.attach(nil) }
}
