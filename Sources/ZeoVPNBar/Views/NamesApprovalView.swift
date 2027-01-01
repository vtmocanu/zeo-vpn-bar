import SwiftUI
import VPNCore

/// Shows exactly what one approval covers. Return never approves.
struct NamesApprovalView: View {
    let review: NamesApprovalReview
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            switch review.phase {
            case .reading: progress("Reading what this VPN asks for…")
            case .asking(let proposal, let note): question(proposal, note: note)
            case .confirming(let proposal):
                question(proposal, note: nil)
                progress("Waiting for your confirmation…")
            case .sending(let proposal):
                question(proposal, note: nil)
                progress("Saving the approval…")
            case .approved(let proposal): Text(verbatim: NamesApprovalText.approved(proposal, work: review.namesWork, start: review.namesStart, changed: review.policyChanged))
            case .nothingWaits: Text(verbatim: NamesApprovalText.nothingWaits)
            case .ended: Text(verbatim: NamesApprovalText.ended).foregroundStyle(StatusColor.warning)
            case .unavailable: Text(verbatim: NamesApprovalText.unavailable).foregroundStyle(StatusColor.bad)
            case .unknown: Text(verbatim: NamesApprovalText.unknown).foregroundStyle(StatusColor.warning)
            }
            HStack {
                Spacer()
                Button(offersCancel ? "Cancel" : "Close", role: .cancel) { close() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isSending)
                if case .asking = review.phase {
                    Button(NamesApprovalText.approve) { Task { await review.approve() } }
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(24)
        .frame(width: 520, alignment: .leading)
        .onExitCommand { if !isSending { close() } }
        .interactiveDismissDisabled()
        .task { await review.start() }
        .onDisappear { review.close() }
    }

    private var isSending: Bool { if case .sending = review.phase { true } else { false } }

    private var offersCancel: Bool {
        switch review.phase {
        case .reading, .asking, .confirming, .sending: true
        case .approved, .nothingWaits, .ended, .unavailable, .unknown: false
        }
    }

    private func close() {
        review.close()
        dismiss()
    }

    private func progress(_ text: String) -> some View {
        HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text(verbatim: text)
        }
    }

    @ViewBuilder
    private func question(_ proposal: NamesProposal, note: NamesApprovalReview.Note?) -> some View {
        Text(verbatim: NamesApprovalText.title(review.vpnName))
            .font(.title2.bold())
            .accessibilityAddTraits(.isHeader)
        if let note { Text(verbatim: NamesApprovalText.note(note)).foregroundStyle(StatusColor.warning) }
        if !proposal.isInUse, proposal.reason == .gateways { Text(verbatim: NamesApprovalText.otherServer).foregroundStyle(StatusColor.warning) }
        if !proposal.isInUse, proposal.reason == .takenBack { Text(verbatim: NamesApprovalText.takenBack) }
        Text(verbatim: NamesApprovalText.meaning)
        Text(verbatim: NamesApprovalText.howToDecide)
        if review.isUnlisted {
            Text(verbatim: NamesApprovalText.unlisted).foregroundStyle(StatusColor.warning)
        } else if let scope = NamesApprovalText.scope(proposal.names) {
            Text(verbatim: scope)
        }
        if let note = review.rulesNote { Text(verbatim: NamesApprovalText.rules(note)).foregroundStyle(StatusColor.warning) }
        ForEach(NamesApprovalText.new(review.new, hasEarlier: review.hasEarlier, isInUse: proposal.isInUse), id: \.self) { line in
            Text(verbatim: line).foregroundStyle(review.new.isEmpty ? Color.primary : StatusColor.warning)
        }
        // A long list scrolls, so that the buttons stay on a small screen. It
        // gets less room when more is said above and below it.
        CappedHeight(maximum: review.new.isEmpty && review.ending.isEmpty ? 300 : 230) {
            ViewThatFits(in: .vertical) {
                lists(proposal)
                ScrollView { lists(proposal) }
            }
        }
        .editorCard()
        if !review.ending.isEmpty { Text(verbatim: NamesApprovalText.ending).foregroundStyle(StatusColor.warning) }
        if !proposal.isInUse { Text(verbatim: NamesApprovalText.whenTheyStart(changed: review.policyChanged)) }
        EditorNote(NamesApprovalText.howToConfirm)
    }

    private func lists(_ proposal: NamesProposal) -> some View { ApprovedNamesList(names: proposal.names, new: review.new, ending: review.ending) }
}

/// Every server and name, each in full, the new ones first.
struct ApprovedNamesList: View {
    struct Line: Equatable {
        let text: String
        let isNew: Bool
    }

    let names: ApprovedNames
    var new = NewInProposal()
    var ending: [DNSDomain] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            part("DNS servers", Self.lines(names.servers, new: new.servers, text: \.rawValue))
            part("Names the VPN asks for", Self.lines(names.gatewayNames, new: new.names, text: \.rawValue))
            part("Added names", Self.lines(names.addedNames, new: new.names, text: \.rawValue))
            part("VPN servers", Self.lines(names.gateways, new: new.gateways) { "\($0.host):\($0.port)" })
            part("Keys that identify these VPN servers", Self.lines(names.keys, new: new.keys, text: \.rawValue))
            part("Fingerprint of the imported file's certificate rules", Self.lines(names.rules, new: new.rules, text: \.rawValue))
            part("Approved now, but not in this list", Self.lines(ending, new: [], text: \.rawValue))
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// Each group stays in its own order.
    static func lines<Entry: Hashable>(_ entries: [Entry], new: Set<Entry>, text: (Entry) -> String) -> [Line] {
        (entries.filter(new.contains) + entries.filter { !new.contains($0) }).map { Line(text: text($0), isNew: new.contains($0)) }
    }

    @ViewBuilder
    private func part(_ title: String, _ lines: [Line]) -> some View {
        if !lines.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: "\(title) (\(lines.count))")
                    .font(.caption)
                    .foregroundStyle(StatusColor.quiet)
                    .accessibilityAddTraits(.isHeader)
                ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        if line.isNew {
                            Text(verbatim: NamesApprovalText.newMark)
                                .font(.caption.bold())
                                .foregroundStyle(StatusColor.warning)
                        }
                        Text(verbatim: DisplayText.sanitize(line.text))
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
    }
}

/// On the profile's page: what waits, what is approved, and the way back.
struct NamesApprovalCard: View {
    let model: AppModel
    let profile: VPNProfile
    let state: NamesApprovalState
    let review: () -> Void
    @State private var confirmsTakeBack = false
    @State private var isWorking = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(verbatim: NamesApprovalText.cardTitle)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            if let waiting = NamesApprovalText.waiting(state, work: model.namesWork(for: profile.id)) {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(verbatim: waiting)
                        .foregroundStyle(state.waiting?.isInUse == true ? Color.primary : StatusColor.warning)
                    Spacer(minLength: 0)
                    Button(NamesApprovalText.review, action: review)
                        .accessibilityLabel("Review the names and DNS servers")
                }
            }
            if state.isUnreadable {
                line(NamesApprovalText.unreadable, StatusColor.warning, NamesApprovalText.checkAgain) { await model.reloadNamesApproval(profile.id) }
                // The only way out when the helper's own record is damaged.
                Button(NamesApprovalText.takeBack) { confirmsTakeBack = true }
                    .disabled(isWorking)
                    .accessibilityLabel("Take back the approval")
            }
            if state.asksForNewConnection(model.namesNeedNewConnection(for: profile.id)) {
                Text(verbatim: NamesApprovalText.needsNewConnection).foregroundStyle(StatusColor.warning)
            }
            // Not beside a question: its answer comes first.
            if state.waiting == nil, let start = state.shownHint.flatMap({ model.namesStart($0, for: profile.id) }), let text = NamesApprovalText.start(start, changed: model.policyChangedSinceConnect(profile.id)) {
                Text(verbatim: text).foregroundStyle(start == .starting ? Color.primary : StatusColor.warning)
            }
            if let problem = state.takeBackProblem {
                if problem == .cleaningUp {
                    // Only looks: the user can have approved something new since.
                    line(NamesApprovalText.cleaningUp, StatusColor.warning, NamesApprovalText.checkAgain) { await model.reloadNamesApproval(profile.id) }
                } else {
                    line(NamesApprovalText.takeBackFailed, StatusColor.bad, NamesApprovalText.takeBackAgain) {
                        await model.takeBackNamesApproval(profile.id)
                    }
                }
            }
            ForEach(Array(state.kept.enumerated()), id: \.offset) { index, kept in
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(verbatim: NamesApprovalText.kept(kept, isOnly: state.kept.count == 1))
                    Spacer(minLength: 0)
                    // One button: the helper takes back all of them together.
                    if index == 0 {
                        Button(NamesApprovalText.takeBack) { confirmsTakeBack = true }
                            .disabled(isWorking)
                            .accessibilityLabel(state.kept.count == 1 ? "Take back the approval" : "Take back all approvals")
                    }
                }
                DisclosureGroup("What you approved") { ApprovedNamesList(names: kept.names) }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .pageCard()
        .confirmationDialog(
            Text(verbatim: NamesApprovalText.takeBackTitle(DisplayText.sanitize(profile.displayName))), isPresented: $confirmsTakeBack
        ) {
            Button("Take Back", role: .destructive) {
                run { await model.takeBackNamesApproval(profile.id) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: NamesApprovalText.takeBackMeaning)
        }
    }

    /// A problem and the way to try it again.
    private func line(_ text: String, _ color: Color, _ title: String, action: @escaping @MainActor () async -> Void) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(verbatim: text).foregroundStyle(color)
            Spacer(minLength: 0)
            Button(title) { run(action) }.disabled(isWorking)
        }
    }

    private func run(_ action: @escaping @MainActor () async -> Void) {
        isWorking = true
        Task {
            await action()
            isWorking = false
        }
    }
}
