import PrivilegedIPC
import SwiftUI
import VPNCore
import VPNRuntime

/// One profile: its status card, then what the tunnel reports, its saved
/// credentials, and edit/delete.
struct ProfileDetailView: View {
    let model: AppModel
    let profile: VPNProfile
    let onEdit: () -> Void
    var onImport: () -> Void = {}
    /// Opens the editor with this name added and nothing saved.
    var onAddName: ((DNSDomain) -> Void)?
    @State private var confirmingDelete = false
    @State private var keyReview: ServerKeyReview?
    @State private var namesReview: NamesApprovalReview?

    private var state: ProfileRuntimeState { model.runtimeStates[profile.id] ?? .disconnected }
    private var details: RuntimeConnectionDetails? {
        ProfileStatusDisplay.current(model.connectionDetails[profile.id], for: state)
    }

    private func display(of details: RuntimeConnectionDetails) -> ConnectionDetailsDisplay {
        var display = ConnectionDetailsDisplay(details)
        display.cards = details.network.map {
            RouteCardsDisplay($0, metadata: details.metadata, shared: model.sharedAddresses(of: profile.id),
                              largeShare: model.largeShare(of: profile.id)?.text,
                              savedNames: profile.networkPolicyExtension?.extraDomains ?? [],
                              asksGateway: profile.networkPolicyExtension?.usesGatewayNames ?? true, profileNames: profileNames)
        }
        return display
    }

    @State private var otherDNS: (question: OtherDNSQuestion, display: OtherDNSDisplay?)?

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
                        profileID: profile.id, certificate: model.clientCertificate(of: profile), warning: warning
                    )))
            }
            if profile.backend == .openVPN {
                OpenVPNProfileSection(model: model, profileID: profile.id, importAgain: onImport)
            }
            if let approval = model.namesApprovals[profile.id], !approval.isEmpty || approval.asksForNewConnection(model.namesNeedNewConnection(for: profile.id)) {
                NamesApprovalCard(model: model, profile: profile, state: approval) {
                    namesReview = NamesApprovalReview(model: model, profile: profile)
                }
                .id(profile.id)
            }
            if let warning = model.noRouteWarning(for: profile) { CertificateWarningView(warning: warning) }
            PopupSwitch(model: model, profileID: profile.id).id(profile.id)
            if let details {
                let display = display(of: details)
                // Without the VPN's names in place there is no question, and
                // with them this view shows their card, so the task has a view.
                let question = OtherDNSQuestion(details)
                ConnectionDetailsView(details: display, addName: canEdit ? onAddName : nil).task(id: question) {
                    guard let question else { return }
                    let answer = await question.answer()
                    guard !Task.isCancelled else { return }
                    otherDNS = (question, answer)
                }
                if let otherDNS, otherDNS.question == question, let found = otherDNS.display { RouteCardView(card: found.card) }
                DiagnosticsView(lines: display.diagnostics).pageCard()
            }
            // Read from the model: `details` is nil once the attempt ended.
            if let last = model.connectionDetails[profile.id], last.attemptID == nil, let ended = last.endedNetwork {
                EndedRouteView(ended: EndedRouteDisplay(ended, profileNames: profileNames))
            }
            if let checks = model.checks, checks.profiles.contains(profile.id) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Checks")
                        .font(.headline)
                        .accessibilityAddTraits(.isHeader)
                    CheckListView(model: checks, scope: .profile(profile.id))
                    CheckNote("To add or change checks, edit this VPN and open Checks.")
                }
            }
            CredentialsSection(model: model, profileID: profile.id)
            Button("Delete…", role: .destructive) { confirmingDelete = true }
                .disabled(model.profileEditingBlock != nil)
                .padding(.top, 8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .task(id: NamesApprovalMoment(profileID: profile.id, state: state, dns: details?.network?.dns, hold: details?.network?.dnsHold, proposal: details?.network?.dnsProposal,
                                        start: model.namesApprovals[profile.id]?.reconnect.flatMap { model.namesStart($0, for: profile.id) },
                                        isCleanedUp: model.connectionDetails[profile.id]?.endedNetwork?.cleanupConfirmed)) {
            await model.reloadNamesApproval(profile.id)
        }
        .sheet(item: $namesReview) { review in
            NamesApprovalView(review: review)
                .modifier(QuitQuestionSheet(model: model))
        }
        .sheet(item: $keyReview) { review in
            ServerKeyReviewView(review: review, onClose: { keyReview = nil }, editProfile: onEdit)
                .modifier(QuitQuestionSheet(model: model))
        }
        .confirmationDialog(
            Text(verbatim: "Delete " + DisplayText.sanitize(profile.displayName) + "?"), isPresented: $confirmingDelete
        ) {
            Button("Delete Profile", role: .destructive) { Task { await model.deleteProfile(profile.id) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: UIText.deletion(profile.backend))
        }
    }

    private var canEdit: Bool { model.profileEditingBlock == nil && !model.renaming.contains(profile.id) }

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text(verbatim: DisplayText.sanitize(profile.displayName))
                    .font(.title.bold())
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                Button("Edit…", action: onEdit)
                    .disabled(!canEdit)
            }
            Text(verbatim: ProfileSummary.text(profile))
                .foregroundStyle(StatusColor.quiet)
                .fixedSize(horizontal: false, vertical: true)
            if let block = model.profileEditingBlock {
                Text(verbatim: block.text)
                    .foregroundStyle(StatusColor.quiet)
            }
        }
    }

    private var statusCard: some View {
        StatusCardView(
            display: StatusCardDisplay(
                state: state, control: model.connectControl(for: profile), details: details,
                reconnect: model.shownReconnect(profile.id), message: model.profileMessages[profile.id],
                offersReplacement: model.offersReplacement(profile.id), offersKeyReview: model.offersKeyReview(profile),
                warning: model.healthWarning(for: profile.id), connectionNotices: model.openVPNNotices(for: profile)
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
        case .reviewServerKey: keyReview = ServerKeyReview(model: model, profile: profile)
        }
    }
}

/// A change of any part can change what waits for an approval.
private struct NamesApprovalMoment: Equatable {
    let profileID: ProfileID
    let state: ProfileRuntimeState
    let dns: EngineNetworkReport.DNSState?
    let hold: EngineNetworkReport.DNSHold?
    let proposal: DNSProposalDigest?
    /// How the names of the last yes go on.
    let start: NamesStart?
    let isCleanedUp: Bool?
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
                .foregroundStyle(StatusColor.quiet)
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
                if let headline = lines.headline { Text(verbatim: headline).fixedSize(horizontal: false, vertical: true) }
                Button("Retry Cleanup") { Task { await model.retryCleanup(profileID) } }
                if !lines.details.isEmpty {
                    DisclosureGroup("Details") {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(lines.details.enumerated()), id: \.offset) { _, detail in
                                Text(verbatim: detail)
                                    .foregroundStyle(StatusColor.quiet)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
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
        let slots = model.credentialSlots[profileID, default: []] + model.unaskedSlots[profileID, default: []]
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
                            .foregroundStyle(StatusColor.quiet)
                        Spacer(minLength: 0)
                        if display.offersForget {
                            Button(display.forgetTitle) {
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
