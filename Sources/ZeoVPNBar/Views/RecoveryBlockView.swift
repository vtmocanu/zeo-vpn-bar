import SwiftUI

/// Draws one ``RecoveryBlock``.
struct RecoveryBlockView: View {
    let block: RecoveryBlock
    let perform: (RecoveryBlock.Action) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(verbatim: block.title)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            ForEach(block.body, id: \.self) { text in
                Text(verbatim: text)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) { buttons }
                VStack(alignment: .leading, spacing: 8) { buttons }
            }
            if let note = block.note {
                Text(verbatim: note)
                    .font(.callout)
                    .foregroundStyle(StatusColor.quiet)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .pageCard()
        .accessibilityElement(children: .contain)
        .accessibilityLabel(Text(verbatim: block.title))
    }

    @ViewBuilder
    private var buttons: some View {
        ForEach(block.actions, id: \.self) { action in
            if action.repairs {
                Button(action.title) { perform(action) }
                    .buttonStyle(.borderedProminent)
            } else if action == .discardCleanupRecords {
                Button(role: .destructive) { perform(action) } label: {
                    Text(verbatim: action.title).foregroundStyle(StatusColor.bad)
                }
            } else {
                Button(action.title) { perform(action) }
            }
        }
    }
}

struct CleanupRecordsBanner: View {
    let model: AppModel
    @State private var confirmingDiscard = false

    var body: some View {
        RecoveryBlockView(block: .cleanupRecords) { action in
            switch action {
            case .restoreCleanupRecords: Task { await model.restoreCleanupRecords() }
            case .discardCleanupRecords: confirmingDiscard = true
            default: break
            }
        }
        .confirmationDialog("Discard the cleanup records?", isPresented: $confirmingDiscard) {
            Button("Discard Cleanup Records", role: .destructive) { Task { await model.discardCleanupRecords() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Pending profile deletions and helper lease records in them are lost. Saved credentials of deleted profiles may stay in the Keychain, and helper leases may stay until the helper is removed.")
        }
    }
}

struct RetainedCopyBanner: View {
    let model: AppModel

    var body: some View {
        if let block = RecoveryBlock.retainedCopy(profiles: model.retainedProfilesCopy, cleanupRecords: model.retainedManifestCopy) {
            RecoveryBlockView(block: block) { action in
                switch action {
                case .removeProfilesCopy: Task { await model.removeRetainedProfilesCopy() }
                case .removeCleanupRecordsCopy: Task { await model.removeRetainedManifestCopy() }
                default: break
                }
            }
        }
    }
}

struct UnreadableStoreView: View {
    let model: AppModel
    let message: UIMessage

    var body: some View {
        RecoveryPage(introduction: nil) {
            RecoveryBlockView(block: .unreadable(message.text)) { _ in Task { await model.loadStores() } }
        }
    }
}

/// The page that replaces the whole window while the profiles cannot be used.
struct RecoveryPage<Content: View>: View {
    let introduction: String?
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle")
                        .font(.largeTitle)
                        .foregroundStyle(StatusColor.warning)
                        .accessibilityHidden(true)
                    Text("Your profiles need attention")
                        .font(.largeTitle.bold())
                        .accessibilityAddTraits(.isHeader)
                    if let introduction {
                        Text(verbatim: introduction)
                            .foregroundStyle(StatusColor.quiet)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                content
            }
            .frame(maxWidth: 680, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
    }
}
