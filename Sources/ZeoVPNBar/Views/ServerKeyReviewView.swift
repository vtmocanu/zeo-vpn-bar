import SwiftUI

/// Shows the old and the new key of a server. Return never approves.
struct ServerKeyReviewView: View {
    let review: ServerKeyReview
    let onClose: () -> Void
    let editProfile: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            switch review.phase {
            case .looking, .saving:
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(verbatim: review.phase == .looking ? "Looking at the server's key…" : "Saving…")
                }
            case .failed(let failure):
                Text(verbatim: UIText.serverKeyLook(failure))
            case .refused(let message):
                Text(verbatim: message.text).foregroundStyle(StatusColor.bad)
            case .sameKey:
                Text(verbatim: ServerKeyReview.sameKey)
            case .changed(let report):
                changed(ServerKeyQuestion(report: report, purpose: .connect))
            }
            HStack {
                Spacer()
                Button(offersCancel ? "Cancel" : "Close", role: .cancel) { close() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(review.phase == .saving)
                if review.canApprove {
                    Button("Trust and Connect") {
                        let saving = review.approve()
                        Task { if await saving.value { onClose() } }
                    }
                } else if offersEdit {
                    Button("Edit Profile") { close(); editProfile() }
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(24)
        .frame(width: 520, alignment: .leading)
        .onExitCommand { if review.phase != .saving { close() } }
        .interactiveDismissDisabled()
        .onAppear { review.start() }
        .onDisappear { review.cancel() }
    }

    private var offersCancel: Bool { review.phase == .looking || review.phase == .saving || review.canApprove }

    private var offersEdit: Bool {
        switch review.phase {
        case .looking, .saving, .sameKey: false
        case .failed, .refused, .changed: true
        }
    }

    private func close() {
        review.cancel()
        onClose()
    }

    @ViewBuilder
    private func changed(_ question: ServerKeyQuestion) -> some View {
        Text(verbatim: ServerKeyReview.title)
            .font(.title2.bold())
            .accessibilityAddTraits(.isHeader)
        Text(verbatim: question.opinion).fontWeight(.medium)
            .foregroundStyle(question.needsComparison ? StatusColor.warning : Color.primary)
        ServerKeyFacts(question: question, savedPin: review.savedPin.rawValue)
        EditorNote(ServerKeyReview.intent)
        if review.canApprove {
            EditorNote(ServerKeyQuestion.sharedKeyNote)
            EditorNote(ServerKeyReview.approvalNote)
        } else {
            Text(verbatim: ServerKeyReview.notTrusted)
        }
    }
}
