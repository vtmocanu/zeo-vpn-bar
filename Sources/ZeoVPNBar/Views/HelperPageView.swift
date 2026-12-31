import SwiftUI

extension HelperPageDisplay {
    @MainActor
    init(model: AppModel) {
        self.init(
            status: model.helperStatus, blockingRemoval: model.profilesBlockingHelperRemoval(),
            leaseRecords: model.helperRemovalIncompleteNames() ?? [], message: model.helperMessage?.text,
            hold: model.cleanupHold
        )
    }
}

/// The helper's state as a card with its next step. The buttons, their
/// questions and the last action's error are the shared ``HelperControls``.
struct HelperPageView: View {
    let model: AppModel

    var body: some View {
        let display = HelperPageDisplay(model: model)
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Helper")
                    .font(.title.bold())
                    .accessibilityAddTraits(.isHeader)
                Text(verbatim: HelperPageDisplay.introduction)
                    .foregroundStyle(StatusColor.quiet)
                    .fixedSize(horizontal: false, vertical: true)
            }
            VStack(alignment: .leading, spacing: 10) {
                Text(verbatim: display.title)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(display.tone == .neutral ? Color.primary : display.tone.color)
                    .accessibilityAddTraits(.isHeader)
                Text(verbatim: display.body)
                    .fixedSize(horizontal: false, vertical: true)
                HelperControls(model: model, actions: display.actions, leading: display.leading, marksRemoval: true)
            }
            .toneCard(display.tone)
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Helper status")
            if let note = display.note {
                Text(verbatim: note)
                    .foregroundStyle(StatusColor.quiet)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The Helper item in the sidebar: its state, and a mark while the last
/// action's error stands.
struct HelperSidebarRow: View {
    let display: HelperPageDisplay
    @Environment(\.backgroundProminence) private var prominence

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 1) {
                Text("Helper")
                    .fontWeight(.medium)
                Text(verbatim: display.sidebar)
                    .font(.caption)
                    .foregroundStyle(StatusColor.quiet)
            }
            .lineLimit(2)
            Spacer(minLength: 0)
            if display.sidebarShowsError {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(prominence == .increased ? Color.primary : StatusColor.bad)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Helper")
        .accessibilityValue(Text(verbatim: display.sidebar + (display.sidebarShowsError ? ", the last action failed" : "")))
    }
}

/// The one line on a profile's page while the helper stands in the way of
/// connecting.
struct HelperNotice: View {
    let text: String
    let open: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(verbatim: text)
                .fixedSize(horizontal: false, vertical: true)
            Button("Open Helper", action: open)
        }
        .accessibilityElement(children: .contain)
    }
}
