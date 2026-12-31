import AppKit
import SwiftUI

/// The question before quitting. Part of a window's content and never a
/// dialog: macOS does not end an app that shows one, so a dialog could hold up
/// a logout, a shutdown or `zeovpn quit`.
struct QuitQuestionView: View {
    let question: String
    /// Not where Return may belong to something else, like a password field.
    let returnQuits: Bool
    /// Unsaved changes are at stake: Return keeps them.
    var keepsEditing = false
    let confirm: () -> Void
    let cancel: () -> Void
    /// Once they were at stake, Return stays safe until the question is gone:
    /// a save may end just before the key is pressed.
    @State private var keptEditing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Many long names scroll, so the buttons always stay on screen.
            CappedHeight(maximum: 96) {
                ViewThatFits(in: .vertical) {
                    text
                    ScrollView { text }
                }
            }
            HStack {
                Spacer()
                if keepsEditing || keptEditing {
                    Button("Quit", action: confirm)
                    Button("Keep Editing", action: cancel)
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        // Escape as well; a button takes one shortcut.
                        .background {
                            Button("", action: cancel)
                                .keyboardShortcut(.cancelAction)
                                .opacity(0)
                                .accessibilityHidden(true)
                        }
                } else {
                    Button("Cancel", action: cancel)
                        .keyboardShortcut(.cancelAction)
                    Button("Quit", action: confirm)
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(returnQuits ? .defaultAction : nil)
                }
            }
        }
        // A second ⌘Q is not the answer, and must not reach the app's menu.
        .background {
            Button("") {}
                .keyboardShortcut("q")
                .opacity(0)
                .accessibilityHidden(true)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .onChange(of: keepsEditing, initial: true) { _, keeps in if keeps { keptEditing = true } }
    }

    private var text: some View {
        Text(verbatim: question)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The question at the bottom of the main window, after ⌘Q.
struct QuitQuestionBar: ViewModifier {
    let model: AppModel

    func body(content: Content) -> some View {
        VStack(spacing: 0) {
            content
            if model.asksToQuit, model.quitSheets.isEmpty, let question = model.quitQuestion {
                Divider()
                QuitQuestionView(question: question, returnQuits: false, confirm: model.quitFromMenu) { model.asksToQuit = false }
                    .background(.bar)
            }
        }
        // An old question must come back neither with the window nor with the
        // next connection.
        .onDisappear { model.asksToQuit = false }
        .onChange(of: model.quitQuestion == nil) { model.asksToQuit = false }
    }
}

/// One open sheet that can show the question before quitting.
@MainActor @Observable
final class QuitSheet {
    /// Set by the form in the sheet: quitting now would lose something.
    var hasUnsavedChanges = false
    @ObservationIgnored weak var window: NSWindow?
    @ObservationIgnored private weak var focus: NSResponder?

    @ObservationIgnored private var returning: Task<Void, Never>?

    /// The question disables the form, which takes the keyboard from its field.
    func rememberFocus() {
        // Asked again before the field had the keyboard back: still that field.
        let isWaiting = returning != nil && window?.firstResponder === window
        stopReturningFocus()
        if !isWaiting { focus = Self.edited(in: window) }
    }

    /// SwiftUI can take the keyboard away again with an update that is still on
    /// its way, so this looks for a moment whether the field keeps it. A field
    /// that the user has chosen meanwhile is left alone. `pause` is for tests.
    @discardableResult
    func returnFocus(pause: @escaping @MainActor () async -> Void = { try? await Task.sleep(for: .milliseconds(10)) }) -> Task<Void, Never> {
        returning?.cancel()
        let task = Task {
            await keepFocus(pause)
            // A cancelled one has been replaced, or is over anyway.
            if !Task.isCancelled { returning = nil }
        }
        returning = task
        return task
    }

    /// The next question, or the end of the sheet, ends it.
    func stopReturningFocus() {
        returning?.cancel()
        returning = nil
    }

    private func keepFocus(_ pause: @MainActor () async -> Void) async {
        guard let focus = focus as? NSView else { return }
        var kept = 0
        for _ in 0..<200 where kept < 20 {
            guard !Task.isCancelled, let window, focus.window === window else { return }
            if window.firstResponder === window {
                kept = 0
                if (focus as? NSControl)?.isEnabled != false { window.makeFirstResponder(focus) }
            } else if Self.edited(in: window) === focus {
                kept += 1
            } else {
                return
            }
            await pause()
        }
    }

    /// The view that has the keyboard. A field that is being edited lends its
    /// place to a shared text view.
    private static func edited(in window: NSWindow?) -> NSResponder? {
        let responder = window?.firstResponder
        guard let text = responder as? NSTextView, text.isFieldEditor else { return responder }
        return text.delegate as? NSResponder
    }
}

/// The same question at the bottom of a sheet, which covers the main window.
/// The sheet's content stays in place with all that was typed.
struct QuitQuestionSheet: ViewModifier {
    let model: AppModel
    @State private var sheet = QuitSheet()

    func body(content: Content) -> some View {
        VStack(spacing: 0) {
            // Escape and Return would reach the content's own buttons as well.
            content.disabled(isAsking)
            if isAsking, let question = model.quitQuestion {
                Divider()
                QuitQuestionView(question: question, returnQuits: false, keepsEditing: model.hasUnsavedChanges,
                                 confirm: model.quitFromMenu) { model.asksToQuit = false }
                    .background(.bar)
            }
        }
        .environment(sheet)
        .background(SheetWindowReader(sheet: sheet))
        .onChange(of: isAsking) { _, asks in
            if asks { sheet.stopReturningFocus() } else { sheet.returnFocus() }
        }
        // A question belongs to what was open when it was asked.
        .onAppear {
            model.asksToQuit = false
            model.quitSheets.append(sheet)
        }
        .onDisappear {
            sheet.stopReturningFocus()
            model.asksToQuit = false
            model.quitSheets.removeAll { $0 === sheet }
        }
    }

    /// Only the front sheet asks.
    private var isAsking: Bool { model.asksToQuit && model.quitSheets.last === sheet }
}

private struct SheetWindowReader: NSViewRepresentable {
    let sheet: QuitSheet

    final class Reader: NSView {
        var sheet: QuitSheet?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let window { sheet?.window = window }
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }

    func makeNSView(context: Context) -> Reader {
        let view = Reader()
        view.sheet = sheet
        return view
    }

    func updateNSView(_ view: Reader, context: Context) {}
}

/// Quit in the app's own menu, which has ⌘Q while a window is in front. macOS
/// itself quits the app without it.
struct QuitCommand: Commands {
    let model: AppModel

    var body: some Commands {
        CommandGroup(replacing: .appTermination) {
            Button("Quit " + MainWindow.title) {
                if !model.quitFromAppMenu(questionIsCovered: model.quitQuestionIsCovered) { NSSound.beep() }
            }
            .keyboardShortcut("q")
        }
    }
}

extension AppModel {
    /// A dialog or a picker is in front of the place that shows the question.
    var quitQuestionIsCovered: Bool {
        let app = NSApplication.shared
        if app.modalWindow != nil { return true }
        guard let sheet = quitSheets.last else { return app.windows.contains { $0.attachedSheet != nil } }
        return sheet.window.map { $0.attachedSheet != nil } ?? true
    }
}
