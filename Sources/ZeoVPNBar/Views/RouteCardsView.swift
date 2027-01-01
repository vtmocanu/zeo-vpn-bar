import SwiftUI
import VPNCore

/// The two cards, side by side where both fit.
struct RouteCardsView: View {
    let cards: RouteCardsDisplay
    /// Nil where nothing can be edited.
    var addNames: (() -> Void)?

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 16) { both }
            VStack(spacing: 16) { both }
        }
    }

    @ViewBuilder
    private var both: some View {
        // The ideal width decides what fits, not that of the longest line.
        RouteCardView(card: cards.routes).frame(minWidth: 0, idealWidth: 300, maxWidth: .infinity)
        RouteCardView(card: cards.names, addNames: addNames).frame(minWidth: 0, idealWidth: 300, maxWidth: .infinity)
    }
}

struct RouteCardView: View {
    let card: RouteCardsDisplay.Card
    var addNames: (() -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text(verbatim: card.title)
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                if let summary = card.summary {
                    Text(verbatim: summary)
                        .font(.callout)
                        .foregroundStyle(StatusColor.quiet)
                }
            }
            if let problem = card.problem { Text(verbatim: problem).foregroundStyle(StatusColor.bad) }
            if let state = card.state { Text(verbatim: state) }
            ForEach(Array(card.parts.enumerated()), id: \.offset) { _, part in
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: part.title)
                        .font(.subheadline.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                    ForEach(Array(part.lines.enumerated()), id: \.offset) { _, line in
                        Text(verbatim: line)
                            .font(.callout)
                            .textSelection(.enabled)
                    }
                    notes(part.notes)
                }
            }
            if let unused = card.unused { self.unused(unused) }
            if !card.notes.isEmpty { VStack(alignment: .leading, spacing: 3) { notes(card.notes) } }
        }
        .fixedSize(horizontal: false, vertical: true)
        .pageCard()
    }

    private func unused(_ unused: UnusedNamesDisplay) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(verbatim: UnusedNamesDisplay.title)
                .font(.subheadline.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            ForEach(unused.rows) { row in
                Text(verbatim: UnusedNamesDisplay.text(row.name))
                    .font(.callout)
                    .textSelection(.enabled)
                if let note = row.note { notes([note]) }
            }
            notes(unused.notes)
            if let addNames, unused.rows.contains(where: \.canAdd) {
                Button("Add Names…", action: addNames)
                    .controlSize(.small)
                    .accessibilityLabel("Add names that the gateway sent")
            }
        }
    }

    private func notes(_ notes: [String]) -> some View {
        ForEach(Array(notes.enumerated()), id: \.offset) { _, note in
            Text(verbatim: note)
                .font(.caption)
                .foregroundStyle(StatusColor.quiet)
        }
    }
}

/// What the last ended attempt reported, and any cleanup warning.
struct EndedRouteView: View {
    let ended: EndedRouteDisplay

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let warning = ended.cleanupWarning {
                Text(verbatim: warning)
                    .foregroundStyle(StatusColor.warning)
                    .fixedSize(horizontal: false, vertical: true)
                    .pageCard()
            }
            if let cards = ended.cards { RouteCardsView(cards: cards) }
        }
    }
}
