import SwiftUI
import VPNCore
import VPNRuntime

/// One profile: connection control, status, credentials, and edit/delete.
struct ProfileDetailView: View {
    let model: AppModel
    let profile: VPNProfile
    let onEdit: () -> Void
    @State private var confirmingDelete = false

    private var state: ProfileRuntimeState { model.runtimeStates[profile.id] ?? .disconnected }

    /// Display names by profile, for a route another profile holds.
    private var profileNames: [ProfileID: String] { RouteOwnerNames.of(model.profiles) }

    var body: some View {
        let name = DisplayText.sanitize(profile.displayName)
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text(verbatim: name)
                    .font(.title2)
                    .accessibilityLabel(Text(verbatim: name))
                Text(verbatim: UIText.backend(profile.backend) + " · " + endpointSummary)
                    .foregroundStyle(.secondary)
                Text(verbatim: RuntimeText.state(state))
                ReconnectStatusView(model: model, profileID: profile.id)
                ConnectControlView(model: model, profile: profile)
                if let message = model.profileMessages[profile.id] {
                    Text(verbatim: message.text)
                        .foregroundStyle(.red)
                }
                AttemptSection(model: model, profileID: profile.id, state: state)
                if let details = model.connectionDetails[profile.id], details.attemptID != nil {
                    let display = ConnectionDetailsDisplay(details, profileNames: profileNames)
                    ConnectionDetailsView(details: display)
                    DiagnosticsView(lines: display.diagnostics)
                }
                #if ZEOVPN_ROUTE_SLICE
                if let details = model.connectionDetails[profile.id], details.attemptID == nil, let ended = details.endedNetwork {
                    EndedRouteView(ended: EndedRouteDisplay(ended, profileNames: profileNames))
                }
                #endif
                LeaseCleanupSection(model: model, profileID: profile.id, state: state)
                CredentialsSection(model: model, profileID: profile.id)
                HStack {
                    Button("Edit…", action: onEdit)
                    Button("Delete…", role: .destructive) { confirmingDelete = true }
                }
                .disabled(model.profileEditingBlock != nil)
                if let block = model.profileEditingBlock {
                    Text(verbatim: block.text)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .confirmationDialog(Text(verbatim: "Delete " + name + "?"), isPresented: $confirmingDelete) {
            Button("Delete Profile", role: .destructive) { Task { await model.deleteProfile(profile.id) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Any connection is stopped, and its saved credentials and helper lease are removed.")
        }
    }

    private var endpointSummary: String {
        let first = profile.endpoints.first.map { "\($0.host):\($0.port)" } ?? ""
        let more = profile.endpoints.count - 1
        return more > 0 ? first + " and \(more) more" : first
    }
}

struct ConnectControlView: View {
    let model: AppModel
    let profile: VPNProfile

    var body: some View {
        switch model.connectControl(for: profile) {
        case .notInstalled(let backend):
            Text(verbatim: "The " + UIText.backend(backend) + " engine is not installed in this build, so this profile cannot connect.")
                .foregroundStyle(.secondary)
        case .connect:
            Button("Connect") { Task { await model.connect(profile.id) } }
        case .disconnect:
            Button("Disconnect") { Task { await model.disconnect(profile.id) } }
        case .cancel:
            Button("Cancel") { Task { await model.disconnect(profile.id) } }
        case .unavailable(let reason):
            Text(verbatim: reason.text)
                .foregroundStyle(.secondary)
        }
    }
}

/// The retry that waits or runs, or why the last sequence stopped. Connect
/// stays available beside it and replaces the retry.
struct ReconnectStatusView: View {
    let model: AppModel
    let profileID: ProfileID

    var body: some View {
        switch model.shownReconnect(profileID) {
        case .waiting?, .trying?:
            HStack {
                // Counts the wait down; every second reads the model's clock.
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    if let status = model.shownReconnect(profileID) {
                        Text(verbatim: ReconnectText.status(status, at: model.reconnectNow().continuous))
                    }
                }
                // With an attempt, the connection control offers Cancel.
                if model.runtimeStates[profileID]?.attemptID == nil {
                    Button("Cancel") { Task { await model.disconnect(profileID) } }
                        .accessibilityLabel("Cancel reconnecting")
                }
            }
        case .stopped(let reason)?:
            Text(verbatim: ReconnectText.note(reason))
                .foregroundStyle(.secondary)
        case nil:
            EmptyView()
        }
    }
}

/// Credential prompts and attempt-level recovery actions.
struct AttemptSection: View {
    let model: AppModel
    let profileID: ProfileID
    let state: ProfileRuntimeState

    var body: some View {
        switch state {
        case .waitingForAuthentication(let attemptID, .credentials):
            CredentialPromptView(model: model, profileID: profileID, attemptID: attemptID)
                .id(CredentialPromptIdentity(profileID: profileID, attemptID: attemptID))
        case .waitingForAuthentication(let attemptID, .engineChallenge(let form)):
            GatewayChallengeView(model: model, profileID: profileID, attemptID: attemptID,
                                 form: GatewayChallengeDisplay(form))
                .id(GatewayChallengeIdentity(profileID: profileID, attemptID: attemptID, promptID: form.promptID))
        case .waitingForCredentialAccess:
            // No secret fields here: a locked Keychain is not a rejection.
            VStack(alignment: .leading, spacing: 6) {
                Text("Waiting for Keychain. Unlock this Mac, then try again.")
                HStack {
                    Button("Try Again") { Task { await model.retryCredentialAccess(profileID) } }
                    Button("Cancel") { Task { await model.disconnect(profileID) } }
                }
            }
        case .connectedWithPersistenceWarning:
            VStack(alignment: .leading, spacing: 6) {
                Text("Connected, but a credential could not be saved. The previously saved value is unchanged.")
                Button("Retry Save") { Task { await model.retryCredentialSave(profileID) } }
            }
        case .failed(.authenticationRejected):
            if model.offersReplacement(profileID) {
                Button("Replace Saved Credential…") { Task { await model.replaceSavedCredential(profileID) } }
            }
        default:
            EmptyView()
        }
    }
}

/// A live profile whose helper lease was not released.
struct LeaseCleanupSection: View {
    let model: AppModel
    let profileID: ProfileID
    let state: ProfileRuntimeState

    var body: some View {
        if let lines = model.leaseCleanupLines(profileID, state: state) {
            VStack(alignment: .leading, spacing: 6) {
                Text(verbatim: lines.headline)
                ForEach(Array(lines.details.enumerated()), id: \.offset) { _, detail in
                    Text(verbatim: detail)
                        .foregroundStyle(.secondary)
                }
                Button("Retry Cleanup") { Task { await model.retryCleanup(profileID) } }
            }
        }
    }
}

/// Saved-credential status per engine-declared slot. With no engine, there
/// are no slots and nothing is shown.
struct CredentialsSection: View {
    let model: AppModel
    let profileID: ProfileID

    var body: some View {
        let slots = model.credentialSlots[profileID] ?? []
        if !slots.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("Credentials")
                    .font(.headline)
                ForEach(slots, id: \.id.rawValue) { slot in
                    let display = model.slotDisplay(profileID, slot.id)
                    HStack {
                        Text(verbatim: DisplayText.sanitize(slot.label))
                        Text(verbatim: display.text)
                            .foregroundStyle(.secondary)
                        if display.offersForget {
                            Button(display == .state(.saved) ? "Forget" : "Retry Forget") {
                                Task { await model.forget(profileID, slot.id) }
                            }
                        }
                    }
                }
            }
        }
        ForEach(model.forgottenSlotsWithoutDescriptor(profileID), id: \.rawValue) { slot in
            let key = CredentialKey(profileID: profileID, slotID: slot)
            if let status = model.forgetFailures[key] {
                HStack {
                    Text(verbatim: "A previously saved credential could not be removed. " + UIText.keychain(status: status))
                    Button("Retry Forget") { Task { await model.forget(profileID, slot) } }
                }
            }
        }
    }
}

/// Slot names repeat across profiles and attempts, so typed text and the
/// Remember choice belong to this pair and are dropped when it changes.
struct CredentialPromptIdentity: Hashable {
    let profileID: ProfileID
    let attemptID: AttemptID
}

/// One secure field per prompted slot. Remember starts off unless this is a
/// replacement, and is hidden for slots that may not be remembered.
struct CredentialPromptView: View {
    let model: AppModel
    let profileID: ProfileID
    let attemptID: AttemptID

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Enter credentials")
                .font(.headline)
            ForEach(model.promptedSlots(profileID, of: attemptID), id: \.id.rawValue) { slot in
                SecretSlotEntryView(model: model, profileID: profileID, attemptID: attemptID, slot: slot)
            }
            Button("Cancel") { Task { await model.disconnect(profileID) } }
        }
    }
}

struct SecretSlotEntryView: View {
    let model: AppModel
    let profileID: ProfileID
    let attemptID: AttemptID
    let slot: CredentialSlotDescriptor
    /// View-local; never stored in a model.
    @State private var entry = ""
    @State private var remember: Bool

    init(model: AppModel, profileID: ProfileID, attemptID: AttemptID, slot: CredentialSlotDescriptor) {
        self.model = model
        self.profileID = profileID
        self.attemptID = attemptID
        self.slot = slot
        _remember = State(initialValue: model.remembersByDefault(attemptID, slot))
    }

    var body: some View {
        HStack {
            SecureField(text: $entry) {
                Text(verbatim: DisplayText.sanitize(slot.label))
            }
            if slot.persistencePolicy == .allowed {
                Toggle("Remember", isOn: $remember)
            }
            Button("Submit") {
                let limit = SecretEntry.maximumBytes(for: slot)
                guard let secret = SecretEntry.take(&entry, maximumBytes: limit) else {
                    model.secretTooLong(profileID)
                    return
                }
                model.submitCredential(
                    profileID: profileID,
                    attemptID: attemptID,
                    slotID: slot.id,
                    secret: secret,
                    remember: remember && slot.persistencePolicy == .allowed
                )
            }
            .disabled(entry.isEmpty)
        }
        .onDisappear {
            SecretEntry.clear(&entry)
        }
    }
}
