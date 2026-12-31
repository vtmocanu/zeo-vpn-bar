import SwiftUI
import VPNCore

/// Prompt numbers are unique within an attempt, not across profiles.
struct GatewayChallengeIdentity: Hashable {
    let profileID: ProfileID
    let attemptID: AttemptID
    let promptID: ChallengePromptID
}

/// The main window's view of a server's question. Answers belong only to this
/// view's (profile, attempt, prompt) identity.
struct GatewayChallengeView: View {
    let model: AppModel
    let form: GatewayChallengeDisplay
    private let identity: PromptIdentity
    @State private var session: PromptSession
    @State private var window: PromptWindow
    @FocusState private var focus: GatewayAuthFieldName?

    init(model: AppModel, profileID: ProfileID, attemptID: AttemptID, form: GatewayChallengeDisplay) {
        self.model = model
        self.form = form
        let identity = PromptIdentity.challenge(profileID, attemptID, form.promptID)
        self.identity = identity
        let window = PromptWindow()
        let session = PromptSession(surface: .window) { window.endEditing() }
        session.show(identity)
        _window = State(initialValue: window)
        _session = State(initialValue: session)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Requested by the VPN server", systemImage: "network")
                .font(.subheadline.weight(.semibold))
            Text(form.isSecondFactor ? "Second factor" : "Sign in")
                .font(.headline)
            if let key = session.key {
                // Emptying makes new fields: nothing of the old ones is kept.
                GatewayChallengeEntry(model: model, session: session, promptKey: key, form: form, focus: $focus).id(key)
            }
        }
        .background(PromptWindowReader(window: window))
        // Only here: fields that were emptied do not take the cursor again.
        .onAppear {
            session.show(identity)
            model.watch(session)
        }
        // After a yield, as in the prompt for passwords.
        .task {
            await Task.yield()
            if !Task.isCancelled, focus == nil { focus = Self.emptyField(of: form, entries: [:]) }
        }
        .onDisappear { session.show(nil) }
    }

    /// The first field to type in that is still empty.
    static func emptyField(of form: GatewayChallengeDisplay, entries: [GatewayAuthFieldName: String]) -> GatewayAuthFieldName? {
        form.fields.first { field in
            if case .select = field.kind { return false }
            return entries[field.name, default: ""].isEmpty
        }?.name
    }
}

/// The main window's fields and buttons for one key of the prompt. Every text
/// answer stays in text-control state until it is submitted.
private struct GatewayChallengeEntry: View {
    let model: AppModel
    let session: PromptSession
    let promptKey: PromptSession.Key
    let form: GatewayChallengeDisplay
    let focus: FocusState<GatewayAuthFieldName?>.Binding
    @State private var entries: [GatewayAuthFieldName: String] = [:]
    @State private var selections: [GatewayAuthFieldName: UInt8] = [:]
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            GatewayChallengeFields(form: form, entries: $entries, selections: $selections, focus: focus)
            if let message = session.notice?.text ?? session.result.refusal?.text ?? problem {
                Text(verbatim: message).foregroundStyle(StatusColor.bad)
            }
            HStack {
                Button("Submit", action: submit)
                    .disabled(session.isSubmitting)
                Button("Cancel") { model.cancelTyped(from: promptKey, in: session) }
            }
        }
        .onDisappear { clearEntries() }
    }

    private func submit() {
        var error: ChallengeEntryError?
        model.submitAnswers(&entries, selections: selections, for: form, from: promptKey, in: session, error: &error)
        problem = error?.text
    }

    private func clearEntries() {
        ChallengeEntry.clear(&entries)
        selections.removeAll()
    }
}

/// The server's text and the fields it asks for. The main window and the popover
/// both show them with this view: nothing else may draw text from a server.
struct GatewayChallengeFields: View {
    let form: GatewayChallengeDisplay
    @Binding var entries: [GatewayAuthFieldName: String]
    @Binding var selections: [GatewayAuthFieldName: UInt8]
    let focus: FocusState<GatewayAuthFieldName?>.Binding
    /// For the narrow popover, which hides the labels of the controls.
    var labelsAbove = false

    var body: some View {
        if let text = form.message { gatewayText(text) }
        if let text = form.banner { gatewayText(text) }
        if let text = form.error { gatewayText(text).foregroundStyle(StatusColor.bad) }
        ForEach(form.fields, id: \.name) { field in
            if labelsAbove {
                VStack(alignment: .leading, spacing: 6) {
                    gatewayText(field.displayLabel)
                        .font(.caption.weight(.semibold))
                        // The control says it.
                        .accessibilityHidden(true)
                    fieldEntry(field)
                }
            } else {
                fieldEntry(field)
            }
        }
    }

    private func gatewayText(_ text: GatewayDisplayText) -> some View {
        Text(verbatim: text.value)
            .accessibilityLabel(Text(verbatim: text.value))
    }

    @ViewBuilder
    private func fieldEntry(_ field: GatewayChallengeDisplay.Field) -> some View {
        switch field.kind {
        case .text:
            TextField(text: binding(for: field.name)) { gatewayText(field.displayLabel) }
                .focused(focus, equals: field.name)
                .onSubmit(returnPressed)
                .accessibilityLabel(Text(verbatim: field.displayLabel.value))
        case .password:
            SecureField(text: binding(for: field.name)) { gatewayText(field.displayLabel) }
                .focused(focus, equals: field.name)
                .onSubmit(returnPressed)
                .accessibilityLabel(Text(verbatim: field.displayLabel.value))
        case .select(let options):
            Picker(selection: Binding(
                get: { selections[field.name] ?? options.first?.index ?? 0 },
                set: { selections[field.name] = $0 }
            )) {
                ForEach(options, id: \.index) { option in
                    Text(verbatim: option.displayLabel.value)
                        .accessibilityLabel(Text(verbatim: option.displayLabel.value))
                        .tag(option.index)
                }
            } label: { gatewayText(field.displayLabel) }
            .accessibilityLabel(Text(verbatim: field.displayLabel.value))
        }
    }

    private func binding(for name: GatewayAuthFieldName) -> Binding<String> {
        Binding(get: { entries[name, default: ""] }, set: { entries[name] = $0 })
    }

    /// Return goes to the next empty field. It never sends: the answers include
    /// what is chosen in the lists.
    private func returnPressed() {
        if let empty = GatewayChallengeView.emptyField(of: form, entries: entries) { focus.wrappedValue = empty }
    }
}
