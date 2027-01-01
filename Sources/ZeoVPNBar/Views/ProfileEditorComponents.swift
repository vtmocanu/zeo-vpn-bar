import SwiftUI

/// A field's error, shown under the field it belongs to.
struct FieldErrorText: View {
    let error: ProfileFieldError?

    var body: some View {
        if let error {
            Text(verbatim: error.text)
                .foregroundStyle(StatusColor.bad)
                .font(.caption)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A heading above its content, with an optional note at the trailing edge.
struct EditorGroup<Content: View>: View {
    let title: String
    var note: String?
    /// Longer explanations, behind a button beside the title.
    var info: [String] = []
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: title)
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                InfoButton(subject: title, paragraphs: info)
                Spacer()
                if let note { EditorNote(note) }
            }
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Shows longer explanations on request. Without any it shows nothing.
struct InfoButton: View {
    /// What it explains, for VoiceOver.
    let subject: String
    let paragraphs: [String]
    @State private var isShown = false

    var body: some View {
        if !paragraphs.isEmpty {
            Button { isShown.toggle() } label: { Image(systemName: "info.circle") }
                .buttonStyle(.borderless)
                .help("More about this")
                .accessibilityLabel(Text(verbatim: "More about: \(subject)"))
                .popover(isPresented: $isShown, arrowEdge: .trailing) {
                    InfoText(paragraphs: paragraphs)
                }
        }
    }
}

/// What an `InfoButton` opens.
struct InfoText: View {
    let paragraphs: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(paragraphs, id: \.self) { Text(verbatim: $0).fixedSize(horizontal: false, vertical: true) }
        }
        .padding(16)
        .frame(width: 340, alignment: .leading)
    }
}

/// A short text about what the user set here, and has to act on.
struct EditorWarning: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(verbatim: text)
            .font(.caption)
            .foregroundStyle(StatusColor.warning)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Secondary explanatory text.
struct EditorNote: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(verbatim: text)
            .font(.caption)
            .foregroundStyle(StatusColor.quiet)
            .fixedSize(horizontal: false, vertical: true)
    }
}

extension View {
    /// The bordered box around a server list or a certificate.
    func editorCard() -> some View {
        overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.separator))
    }

    /// Outlines a field with an error and reads the error with the field.
    func markedInvalid(_ error: ProfileFieldError?) -> some View {
        textFieldStyle(.roundedBorder)
            .overlay {
                if error != nil {
                    RoundedRectangle(cornerRadius: 6).strokeBorder(.red, lineWidth: 2)
                }
            }
            .accessibilityHint(Text(verbatim: error?.text ?? ""))
    }
}
