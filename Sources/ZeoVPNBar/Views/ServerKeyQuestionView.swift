import AppKit
import SwiftUI

/// Asks once whether to trust the key of a server. Return always cancels.
struct ServerKeyQuestionView: View {
    let question: ServerKeyQuestion
    /// Gets true for an approval.
    let answer: (Bool) -> Void
    @State private var compared: Bool

    init(question: ServerKeyQuestion, compared: Bool = false, answer: @escaping (Bool) -> Void) {
        self.question = question
        self.answer = answer
        _compared = State(initialValue: compared)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(verbatim: ServerKeyQuestion.title)
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
            Label {
                Text(verbatim: question.opinion).fontWeight(.medium)
            } icon: {
                Image(systemName: question.needsComparison ? "exclamationmark.triangle.fill" : "checkmark.seal")
                    .foregroundStyle(question.needsComparison ? StatusColor.warning : StatusColor.good)
            }
            ServerKeyFacts(question: question)
            EditorNote(ServerKeyQuestion.sharedKeyNote)
            if question.needsComparison {
                Toggle(isOn: $compared) { Text(verbatim: ServerKeyQuestion.comparedLabel) }
                    .toggleStyle(.checkbox)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { answer(false) }
                    .keyboardShortcut(.defaultAction)
                Button(question.approveTitle) { answer(true) }
                    .disabled(question.needsComparison && !compared)
            }
        }
        .padding(24)
        .frame(width: 520)
        .fixedSize(horizontal: false, vertical: true)
        // Return is Cancel's, so Escape needs its own way there.
        .onExitCommand { answer(false) }
    }
}

/// What the server showed; with `savedPin` beside the pin saved until now.
struct ServerKeyFacts: View {
    let question: ServerKeyQuestion
    var savedPin: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            row("Server", question.server)
            row("Certificate name", question.name)
            row("Issuer", question.issuer)
            row("Valid", question.validity())
            if let savedPin { row("Saved pin", savedPin, monospaced: true) }
            // The button is below, so that both pins have the same width and
            // can be compared character by character.
            row(savedPin == nil ? "Public-key pin" : "New pin", question.report.pin.rawValue, monospaced: true)
            Button("Copy Pin") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(question.report.pin.rawValue, forType: .string)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .editorCard()
    }

    private func row(_ title: String, _ value: String, monospaced: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: title).font(.caption).foregroundStyle(StatusColor.quiet)
            Text(verbatim: value)
                .fontDesign(monospaced ? .monospaced : nil)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}
