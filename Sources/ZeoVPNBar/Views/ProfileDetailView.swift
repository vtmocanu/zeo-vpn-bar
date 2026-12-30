import SwiftUI
import VPNCore
import VPNRuntime

/// One profile: its status card, then what the tunnel reports, its saved
/// credentials, and edit/delete.
struct ProfileDetailView: View {
    let model: AppModel
    let profile: VPNProfile
    let onEdit: () -> Void
    @State private var confirmingDelete = false

    private var state: ProfileRuntimeState { model.runtimeStates[profile.id] ?? .disconnected }
    private var details: RuntimeConnectionDetails? {
        ProfileStatusDisplay.current(model.connectionDetails[profile.id], for: state)
    }

    /// Display names by profile, for a route another profile holds.
    private var profileNames: [ProfileID: String] { RouteOwnerNames.of(model.profiles) }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            header
            statusCard
                .background(ProfilePageProbe(
                    model: model,
                    content: .init(
                        profileID: profile.id, state: state, stop: model.shownReconnect(profile.id)?.stop,
                        isRepairing: details?.isReconnecting == true
                    )
                ))
            if let warning = model.certificateWarning(for: profile) {
                CertificateWarningView(warning: warning)
                    .background(CertificateWarningProbe(model: model, content: .init(
                        profileID: profile.id, certificate: AppModel.clientIdentity(profile.backendExtension), warning: warning
                    )))
            }
            PopupSwitch(model: model, profileID: profile.id).id(profile.id)
            if let details {
                let display = ConnectionDetailsDisplay(details, profileNames: profileNames)
                ConnectionDetailsView(details: display)
                #if ZEOVPN_ROUTE_SLICE
                ForEach(model.sharedAddresses(of: profile.id)) { SharedAddressesView(shared: $0).pageCard() }
                #endif
                DiagnosticsView(lines: display.diagnostics).pageCard()
            }
            #if ZEOVPN_ROUTE_SLICE
            // Read from the model: `details` is nil once the attempt ended.
            if let last = model.connectionDetails[profile.id], last.attemptID == nil, let ended = last.endedNetwork {
                EndedRouteView(ended: EndedRouteDisplay(ended, profileNames: profileNames)).pageCard()
            }
            #endif
            CredentialsSection(model: model, profileID: profile.id)
            Button("Delete…", role: .destructive) { confirmingDelete = true }
                .disabled(model.profileEditingBlock != nil)
                .padding(.top, 8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .confirmationDialog(
            Text(verbatim: "Delete " + DisplayText.sanitize(profile.displayName) + "?"), isPresented: $confirmingDelete
        ) {
            Button("Delete Profile", role: .destructive) { Task { await model.deleteProfile(profile.id) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Any connection is stopped, then its saved credentials, client certificate copy and helper lease are cleaned up. If a cleanup step fails, the profile stays under Pending deletion until it finishes. This cannot be undone.")
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text(verbatim: DisplayText.sanitize(profile.displayName))
                    .font(.title.bold())
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                Button("Edit…", action: onEdit)
                    .disabled(model.profileEditingBlock != nil || model.renaming.contains(profile.id))
            }
            Text(verbatim: ProfileSummary.text(profile))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let block = model.profileEditingBlock {
                Text(verbatim: block.text)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var statusCard: some View {
        StatusCardView(
            display: StatusCardDisplay(
                state: state, control: model.connectControl(for: profile), details: details,
                reconnect: model.shownReconnect(profile.id), message: model.profileMessages[profile.id],
                offersReplacement: model.offersReplacement(profile.id)
            ),
            perform: { action in Task { await perform(action) } },
            retryTitle: { ReconnectStatusView(model: model, profileID: profile.id) },
            content: {
                AttemptSection(model: model, profileID: profile.id, state: state)
                LeaseCleanupSection(model: model, profileID: profile.id, state: state)
            }
        )
    }

    private func perform(_ action: StatusCardDisplay.Action) async {
        switch action {
        case .connect, .tryAgain: await model.connect(profile.id)
        case .disconnect, .cancel, .cancelReconnect: await model.disconnect(profile.id)
        case .retryCredentialAccess: await model.retryCredentialAccess(profile.id)
        case .retrySave: await model.retryCredentialSave(profile.id)
        case .replaceSavedCredential: await model.replaceSavedCredential(profile.id)
        }
    }
}

/// Whether the menu bar popup lists the profile while it is idle. Saved at once.
struct PopupSwitch: View {
    static let title = "Show in menu bar popup"
    static let note = "When off, this VPN is hidden from the popup while it is idle."

    let model: AppModel
    let profileID: ProfileID
    @State private var failure: UIMessage?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            // Follows the stored value, also after a failed change.
            Toggle(Self.title, isOn: Binding(
                get: { model.localPreferences?.isHiddenInPopup(profileID) != true },
                set: { shows in Task { failure = await model.setHiddenInPopup(!shows, for: profileID) } }
            ))
            .disabled(model.localPreferences == nil)
            .accessibilityHint(Self.note)
            Text(verbatim: Self.note)
                .font(.caption)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            if let failure {
                Text(verbatim: SettingsDisplay.saveProblem(failure))
                    .foregroundStyle(StatusColor.bad)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
        .pageCard()
    }
}

/// The retry that waits or runs. A waiting one counts down; every second
/// reads the model's clock.
struct ReconnectStatusView: View {
    let model: AppModel
    let profileID: ProfileID

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            if let status = model.shownReconnect(profileID), status.tryNumber != nil {
                Text(verbatim: ReconnectText.status(status, at: model.reconnectNow().continuous))
            }
        }
    }
}

/// The prompt an attempt waits for. A locked Keychain is not a rejection, so
/// it shows no secret field; the status card has its text and buttons.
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
        let undeclared = model.forgottenSlotsWithoutDescriptor(profileID)
        if !slots.isEmpty || !undeclared.isEmpty {
            VStack(alignment: .leading, spacing: 10) {
                Text("Credentials")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                ForEach(slots, id: \.id.rawValue) { slot in
                    let display = model.slotDisplay(profileID, slot.id)
                    HStack(alignment: .firstTextBaseline) {
                        Text(verbatim: DisplayText.sanitize(slot.label))
                        Text(verbatim: display.text)
                            .foregroundStyle(.secondary)
                        Spacer(minLength: 0)
                        if display.offersForget {
                            Button(display == .state(.saved) ? "Forget" : "Retry Forget") {
                                Task { await model.forget(profileID, slot.id) }
                            }
                        }
                    }
                }
                ForEach(undeclared, id: \.rawValue) { slot in
                    let key = CredentialKey(profileID: profileID, slotID: slot)
                    if let status = model.forgetFailures[key] {
                        HStack(alignment: .firstTextBaseline) {
                            Text(verbatim: "A previously saved credential could not be removed. " + UIText.keychain(status: status))
                            Spacer(minLength: 0)
                            Button("Retry Forget") { Task { await model.forget(profileID, slot) } }
                        }
                    }
                }
            }
            .pageCard()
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
