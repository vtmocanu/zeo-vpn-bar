import SwiftUI
import VPNCore

/// Prompt numbers are unique within an attempt, not across profiles.
struct GatewayChallengeIdentity: Hashable {
    let profileID: ProfileID
    let attemptID: AttemptID
    let promptID: ChallengePromptID
}

/// Answers belong only to this view's (profile, attempt, prompt) identity.
/// Every text answer stays in text-control state until it is submitted.
struct GatewayChallengeView: View {
    let model: AppModel
    let profileID: ProfileID
    let attemptID: AttemptID
    let form: GatewayChallengeDisplay
    @State private var entries: [GatewayAuthFieldName: String] = [:]
    @State private var selections: [GatewayAuthFieldName: UInt8] = [:]
    @State private var submitting = false
    @State private var message: String?
    @FocusState private var focus: GatewayAuthFieldName?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Requested by the VPN server", systemImage: "network")
                .font(.subheadline.weight(.semibold))
            Text(form.isSecondFactor ? "Second factor" : "Sign in")
                .font(.headline)
            if let text = form.message { gatewayText(text) }
            if let text = form.banner { gatewayText(text) }
            if let text = form.error { gatewayText(text).foregroundStyle(StatusColor.bad) }
            ForEach(form.fields, id: \.name) { field in
                fieldEntry(field)
            }
            if let message { Text(verbatim: message).foregroundStyle(StatusColor.bad) }
            HStack {
                Button("Submit", action: submit)
                    .disabled(submitting)
                Button("Cancel") {
                    clearEntries()
                    Task {
                        message = await model.cancelChallenge(
                            profileID: profileID, attemptID: attemptID, promptID: form.promptID
                        )?.text
                    }
                }
            }
        }
        // One turn later, as in the prompt for passwords.
        .task {
            await Task.yield()
            if !Task.isCancelled, focus == nil { focus = Self.emptyField(of: form, entries: [:]) }
        }
        .onDisappear { clearEntries() }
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
                .focused($focus, equals: field.name)
                .onSubmit(returnPressed)
                .accessibilityLabel(Text(verbatim: field.displayLabel.value))
        case .password:
            SecureField(text: binding(for: field.name)) { gatewayText(field.displayLabel) }
                .focused($focus, equals: field.name)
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

    /// The first field to type in that is still empty.
    static func emptyField(of form: GatewayChallengeDisplay, entries: [GatewayAuthFieldName: String]) -> GatewayAuthFieldName? {
        form.fields.first { field in
            if case .select = field.kind { return false }
            return entries[field.name, default: ""].isEmpty
        }?.name
    }

    /// Return goes to the next empty field. It never sends: the answers include
    /// what is chosen in the lists, and typed ones survive a lock of the screen.
    private func returnPressed() {
        if let empty = Self.emptyField(of: form, entries: entries) { focus = empty }
    }

    private func submit() {
        guard !submitting else { return }
        var error: ChallengeEntryError?
        guard let response = ChallengeEntry.take(form: form, entries: &entries, selections: selections, error: &error) else {
            message = error?.text
            return
        }
        clearEntries()
        guard let task = model.submitChallenge(
            profileID: profileID, attemptID: attemptID, promptID: form.promptID, response: response
        ) else {
            message = "That sign-in prompt has already ended. Nothing was sent."
            return
        }
        submitting = true
        message = nil
        // The result belongs to this view's state storage. A new prompt gets
        // a new identity, so an old completion cannot overwrite its message.
        Task {
            message = await task.value?.text
            submitting = false
        }
    }

    private func clearEntries() {
        ChallengeEntry.clear(&entries)
        selections.removeAll()
    }
}
