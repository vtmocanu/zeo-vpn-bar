import AppKit
import SwiftUI

/// The question before quitting. Part of a window's content and never a
/// dialog: macOS does not end an app that shows one, so a dialog could hold up
/// a logout, a shutdown or `zeovpn quit`.
struct QuitQuestionView: View {
    let question: String
    /// Not where Return may belong to something else, like a password field.
    let returnQuits: Bool
    let confirm: () -> Void
    let cancel: () -> Void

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
                Button("Cancel", action: cancel)
                    .keyboardShortcut(.cancelAction)
                Button("Quit", action: confirm)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(returnQuits ? .defaultAction : nil)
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
            if model.asksToQuit, let question = model.quitQuestion {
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

/// Quit in the app's own menu, which has ⌘Q while a window is in front. macOS
/// itself quits the app without it.
struct QuitCommand: Commands {
    let model: AppModel

    var body: some Commands {
        CommandGroup(replacing: .appTermination) {
            Button("Quit " + MainWindow.title) {
                if !model.quitFromAppMenu(sheetIsOpen: NSApp.windows.contains { $0.attachedSheet != nil }) { NSSound.beep() }
            }
            .keyboardShortcut("q")
        }
    }
}
