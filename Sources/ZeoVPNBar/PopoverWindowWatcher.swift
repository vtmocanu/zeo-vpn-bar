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
    private(set) weak var window: NSWindow?
    /// Who said so last. A view that is taken down late must not detach the
    /// window of the one that replaced it.
    private weak var reader: AnyObject?

    /// Told in the same turn as the system's notification.
    var dismissed: @MainActor (PromptSession.Trigger) -> Void = { _ in }
    /// Whether a window is watched now.
    var attached: @MainActor (Bool) -> Void = { _ in }

    init(center: NotificationCenter = .default, isVisible: @escaping @MainActor (NSWindow) -> Bool = { $0.occlusionState.contains(.visible) }) {
        self.center = center
        self.isVisible = isVisible
    }

    /// Watches `next`, the window `reader` is in, instead of the window before
    /// it. Losing or changing the window counts as closing it.
    func attach(_ next: NSWindow?, by reader: AnyObject) {
        if next == nil, let current = self.reader, current !== reader { return }
        self.reader = next == nil ? nil : reader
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

    /// Empties the text fields that are in the window now, and the text
    /// editor that one of them uses: SwiftUI may replace them only when they are
    /// shown again. The popover's only such fields are those of the prompt.
    func emptyFields() {
        guard let window else { return }
        if let editor = window.firstResponder as? NSTextView, editor.isFieldEditor, editor.delegate is NSTextField {
            if !window.makeFirstResponder(nil) { window.endEditing(for: nil) }
            // After it let go, so that the field does not take this for typing.
            editor.string = ""
        }
        func empty(_ view: NSView) {
            // Not only secure ones: a server may ask for a code in a plain field.
            if let field = view as? NSTextField, field.isEditable { field.stringValue = "" }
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

/// Lets a check on a real screen look at the prompt in the very turn in which it
/// was emptied. The app gives none.
@MainActor
struct PopoverSignInProbe {
    /// A prompt shows: what its Connect button was made with, and what it does.
    let shown: (PromptSession.Key, @escaping () -> Void) -> Void
    /// After the fields were emptied because the window is no longer in use.
    let emptied: (PromptSession.Trigger, PromptSession, NSWindow?) -> Void
    /// The popover got a window to watch, or lost it.
    var attached: (Bool, PromptSession) -> Void = { _, _ in }
}

/// Tells the watcher which window the popover's content is in.
struct PopoverWindowReader: NSViewRepresentable {
    let watcher: PopoverWindowWatcher

    final class Reader: NSView {
        var watcher: PopoverWindowWatcher?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            watcher?.attach(window, by: self)
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }

    func makeNSView(context: Context) -> Reader {
        let view = Reader()
        view.watcher = watcher
        return view
    }

    func updateNSView(_ view: Reader, context: Context) {}

    static func dismantleNSView(_ view: Reader, coordinator: ()) { view.watcher?.attach(nil, by: view) }
}
