import SwiftUI
import VPNCore
import VPNRuntime

/// A profile's password prompt in the popover, in place of the list. The caller
/// gives it `.id(promptKey)`, so that emptying it makes new fields.
struct PopoverPromptView: View {
    /// Sanitized for display.
    let name: String
    let slots: [CredentialSlotDescriptor]
    /// Above a field: why it is asked for, and which servers it is for.
    let explanations: [CredentialSlotID: String]
    let changeWarning: String?
    let session: PromptSession
    let promptKey: PromptSession.Key
    let submit: (inout [CredentialSlotID: String], Set<CredentialSlotID>) -> Void
    let cancel: () -> Void
    let back: () -> Void
    /// Told what Connect does once the prompt shows.
    let shown: (@escaping () -> Void) -> Void
    /// View-local; never stored in a model.
    @State private var entries = [CredentialSlotID: String]()
    @State private var remember: Set<CredentialSlotID>
    @FocusState private var focus: CredentialSlotID?
    /// The popover's window has the keyboard.
    @Environment(\.controlActiveState) private var activity

    init(
        name: String, slots: [CredentialSlotDescriptor], explanations: [CredentialSlotID: String], changeWarning: String?, remembered: Set<CredentialSlotID>,
        session: PromptSession, promptKey: PromptSession.Key,
        submit: @escaping (inout [CredentialSlotID: String], Set<CredentialSlotID>) -> Void,
        cancel: @escaping () -> Void, back: @escaping () -> Void, shown: @escaping (@escaping () -> Void) -> Void = { _ in }
    ) {
        self.name = name
        self.slots = slots
        self.explanations = explanations
        self.changeWarning = changeWarning
        self.session = session
        self.promptKey = promptKey
        self.submit = submit
        self.cancel = cancel
        self.back = back
        self.shown = shown
        _remember = State(initialValue: remembered)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            PopoverPromptHeader(name: name, line: "Needs your password to connect", back: back)
            Divider()
            VStack(alignment: .leading, spacing: 14) {
                Label("Asked by Zeo VPN Bar on this Mac", systemImage: "lock")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(StatusColor.quiet)
                // Outside the part that scrolls: a long list of servers could
                // move the same words above a field out of sight.
                if let changeWarning {
                    Text(verbatim: changeWarning)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(StatusColor.warning)
                        .fixedSize(horizontal: false, vertical: true)
                }
                // One copy of the fields only, so no ViewThatFits here.
                CappedHeight(maximum: 300) {
                    ScrollView { fields }
                        .scrollBounceBehavior(.basedOnSize)
                }
                if let message = session.notice ?? session.result.refusal { refusal(message) }
                HStack {
                    Spacer()
                    Button("Cancel connection", action: cancel)
                    Button("Connect", action: connect)
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!isFilled || session.isSubmitting)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            Divider()
            Text("Closing the popover empties the fields. You can open the request again while the connection is waiting.")
                .font(.caption)
                .foregroundStyle(StatusColor.quiet)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
        }
        .onAppear { shown(connect) }
        // After a yield, as in the main window's prompt.
        .task {
            await Task.yield()
            if !Task.isCancelled, focus == nil { focus = slots.first?.id }
        }
        // The window can be shown again with the same view.
        .onChange(of: activity) { _, now in
            if now == .key, focus == nil { focus = slots.first?.id }
        }
        .onDisappear { entries.removeAll() }
    }

    static let serverChangedText = "The server or its pin changed. If you did not change it, cancel."

    private func connect() { submit(&entries, remember) }

    private var isFilled: Bool { slots.allSatisfy { entries[$0.id]?.isEmpty == false } }

    private var fields: some View {
        VStack(alignment: .leading, spacing: 14) {
            ForEach(slots, id: \.id.rawValue) { slot in
                VStack(alignment: .leading, spacing: 6) {
                    Text(verbatim: DisplayText.sanitize(slot.label))
                        .font(.caption.weight(.semibold))
                        .accessibilityHidden(true)
                    if let explanation = explanations[slot.id] {
                        Text(verbatim: explanation)
                            .font(.caption)
                            .foregroundStyle(StatusColor.quiet)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    SecureField(text: binding(for: slot.id), prompt: nil) {
                        Text(verbatim: DisplayText.sanitize(slot.label))
                    }
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.large)
                    .focused($focus, equals: slot.id)
                    // The keyboard starts in the field, past the text above it.
                    .accessibilityHint(Text(verbatim: explanations[slot.id] ?? ""))
                    if slot.persistencePolicy == .allowed {
                        Toggle("Remember in the Keychain", isOn: Binding(
                            get: { remember.contains(slot.id) },
                            set: { if $0 { remember.insert(slot.id) } else { remember.remove(slot.id) } }
                        ))
                        .toggleStyle(.checkbox)
                        .accessibilityLabel(Text(verbatim: "Remember in the Keychain, " + DisplayText.sanitize(slot.label)))
                    }
                    if let message = session.result.slots[slot.id] { refusal(message) }
                }
            }
        }
        // Room for the focus ring, which the scroll view would cut off.
        .padding(4)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func binding(for slot: CredentialSlotID) -> Binding<String> {
        Binding(get: { entries[slot] ?? "" }, set: { entries[slot] = $0 })
    }

    private func refusal(_ message: UIMessage) -> some View {
        Text(verbatim: message.text)
            .font(.caption)
            .foregroundStyle(StatusColor.bad)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Whose sign-in the popover shows, and the way back to the list.
struct PopoverPromptHeader: View {
    /// Sanitized for display.
    let name: String
    let line: String
    let back: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Button(action: back) { Image(systemName: "chevron.left") }
                .accessibilityLabel("Back to all profiles")
                .help("Back to all profiles")
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: name)
                    .font(.headline)
                    .lineLimit(2)
                    .accessibilityAddTraits(.isHeader)
                Text(verbatim: line)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(StatusColor.warning)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }
}
