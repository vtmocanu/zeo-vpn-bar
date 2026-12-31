import SwiftUI

struct ConnectionDetailsView: View {
    let details: ConnectionDetailsDisplay

    var body: some View {
        // Nothing at all while there is nothing to show, so the page has no gap.
        if hasHost || hasCards || !details.receivedRows.isEmpty {
            VStack(alignment: .leading, spacing: 16) {
                if hasHost { host.pageCard() }
                #if ZEOVPN_ROUTE_SLICE
                if let cards = details.cards { RouteCardsView(cards: cards) }
                #endif
                if !details.receivedRows.isEmpty { received.pageCard() }
            }
        }
    }

    private var hasHost: Bool { details.interface != nil || !details.hostRows.isEmpty }

    private var hasCards: Bool {
        #if ZEOVPN_ROUTE_SLICE
        return details.cards != nil
        #else
        return false
        #endif
    }

    private var host: some View {
        VStack(alignment: .leading, spacing: 10) {
            heading("Connection details")
            if !details.hostRows.isEmpty {
                note(details.hostsApplied ? "Host address and MTU applied" : "Host settings received")
            }
            if let healthNote = details.healthNote { note(healthNote) }
            grid {
                if let interface = details.interface {
                    VStack(alignment: .leading, spacing: 2) {
                        label("Interface")
                        Text(verbatim: interface.value)
                            .font(.body.monospaced())
                            .accessibilityLabel(Text(verbatim: interface.value))
                    }
                }
                rows(details.hostRows)
            }
        }
    }

    private var received: some View {
        VStack(alignment: .leading, spacing: 10) {
            heading("Reported by the VPN gateway")
            #if ZEOVPN_ROUTE_SLICE
            if !hasCards { Text("Waiting for the helper's report on routes and DNS.").font(.subheadline) }
            #else
            Text("Received, not applied").font(.subheadline)
            note("Routes and DNS are recorded only. They do not configure this Mac's routing or name resolution.")
            #endif
            // The cards have the rest.
            grid { rows(hasCards ? details.receivedRows.filter { ConnectionDetailsDisplay.addressRows.contains($0.id) } : details.receivedRows) }
            if details.overflow, !hasCards { note("Additional received entries were omitted by the engine.") }
        }
    }

    private func heading(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.headline)
            .accessibilityAddTraits(.isHeader)
    }

    private func note(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.caption)
            .foregroundStyle(StatusColor.quiet)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func label(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.caption)
            .foregroundStyle(StatusColor.quiet)
    }

    /// As many columns as fit.
    private func grid(@ViewBuilder _ content: () -> some View) -> some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: 16, alignment: .topLeading)],
                  alignment: .leading, spacing: 12, content: content)
    }

    private func rows(_ rows: [ConnectionDisplayRow]) -> some View {
        ForEach(rows, id: \.id) { row in
            VStack(alignment: .leading, spacing: 2) {
                label(row.title)
                if row.values.isEmpty { Text("None received").foregroundStyle(StatusColor.quiet) }
                ForEach(Array(row.values.enumerated()), id: \.offset) { _, value in
                    Text(verbatim: value.value)
                        .font(.body.monospaced())
                        .accessibilityLabel(Text(verbatim: value.value))
                }
            }
        }
    }
}
