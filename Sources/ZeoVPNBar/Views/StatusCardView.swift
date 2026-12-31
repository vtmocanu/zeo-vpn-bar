import SwiftUI
import VPNCore

extension StatusCardDisplay.Tone {
    var color: Color {
        switch self {
        case .neutral: return StatusColor.quiet
        case .working: return StatusColor.working
        case .needsUser: return StatusColor.warning
        case .good: return StatusColor.good
        case .bad: return StatusColor.bad
        }
    }
}

/// Draws a ``StatusCardDisplay``. `retryTitle` replaces the title while it
/// follows an automatic reconnect; `content` holds a prompt or an owed cleanup.
struct StatusCardView<RetryTitle: View, Content: View>: View {
    let display: StatusCardDisplay
    let perform: (StatusCardDisplay.Action) -> Void
    @ViewBuilder let retryTitle: RetryTitle
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // The buttons go below a title that leaves them no room.
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    title
                    Spacer(minLength: 12)
                    buttons
                }
                VStack(alignment: .leading, spacing: 10) {
                    title
                    buttons
                }
            }
            ForEach(display.body, id: \.self) { text in
                Text(verbatim: text)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(display.notices, id: \.text) { notice in
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(verbatim: notice.text)
                        .foregroundStyle(color(notice.kind))
                        .fixedSize(horizontal: false, vertical: true)
                    if let action = notice.action { button(action) }
                }
            }
            content
        }
        .toneCard(display.tone, dashed: isRecovering)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Status")
    }

    private var isRecovering: Bool { display.mark == .recovering }

    private var title: some View {
        HStack(spacing: 10) {
            StatusMarkView(mark: display.mark)
            Group {
                if display.titleFollowsRetry {
                    retryTitle
                } else {
                    Text(verbatim: display.title)
                }
            }
            .font(.title3.weight(.semibold))
            .foregroundStyle(display.tone == .neutral ? Color.primary : display.tone.color)
            .accessibilityAddTraits(.isHeader)
        }
    }

    private var buttons: some View {
        HStack(spacing: 8) {
            ForEach(display.actions, id: \.self) { button($0) }
        }
    }

    @ViewBuilder
    private func button(_ action: StatusCardDisplay.Action) -> some View {
        let label = Button(action.title) { perform(action) }
            .accessibilityLabel(Text(verbatim: action.accessibilityLabel))
        if action == display.actions.first, action.leads {
            label.buttonStyle(.borderedProminent)
        } else {
            label
        }
    }

    private func color(_ kind: StatusCardDisplay.Notice.Kind) -> Color {
        switch kind {
        case .note: return StatusColor.quiet
        case .warning: return StatusColor.warning
        case .error: return StatusColor.bad
        }
    }
}

extension View {
    /// The tinted box of a card that shows a state.
    func toneCard(_ tone: StatusCardDisplay.Tone, dashed: Bool = false) -> some View {
        padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(tone.color.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
            .overlay {
                RoundedRectangle(cornerRadius: 12)
                    .strokeBorder(tone.color.opacity(0.4), style: StrokeStyle(lineWidth: 1, dash: dashed ? [4, 3] : []))
            }
    }

    /// The bordered box around one group of a page.
    func pageCard() -> some View {
        padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator))
    }
}
