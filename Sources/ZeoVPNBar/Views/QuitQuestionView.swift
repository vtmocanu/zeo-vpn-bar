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

    /// The question disables the form, which takes the keyboard from its field.
    func rememberFocus() {
        let responder = window?.firstResponder
        // A field that is being edited lends its place to a shared text view.
        if let text = responder as? NSTextView, text.isFieldEditor {
            focus = text.delegate as? NSResponder
        } else {
            focus = responder
        }
    }

    func returnFocus() {
        guard let window, let focus else { return }
        self.focus = nil
        if (focus as? NSView)?.window === window { window.makeFirstResponder(focus) }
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
            // On the next turn, when the fields are enabled again.
            if !asks { Task { sheet.returnFocus() } }
        }
        // A question belongs to what was open when it was asked.
        .onAppear {
            model.asksToQuit = false
            model.quitSheets.append(sheet)
        }
        .onDisappear {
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
