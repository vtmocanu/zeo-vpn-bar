import SwiftUI

struct ConnectionDetailsView: View {
    let details: ConnectionDetailsDisplay

    var body: some View {
        // Nothing at all while there is nothing to show, so the page has no gap.
        if hasHost || hasRouteReport || !details.receivedRows.isEmpty {
            VStack(alignment: .leading, spacing: 16) {
                if hasHost { host.pageCard() }
                #if ZEOVPN_ROUTE_SLICE
                if let network = details.network { RouteReportView(report: network).pageCard() }
                #endif
                if !details.receivedRows.isEmpty { received.pageCard() }
            }
        }
    }

    private var hasHost: Bool { details.interface != nil || !details.hostRows.isEmpty }

    private var hasRouteReport: Bool {
        #if ZEOVPN_ROUTE_SLICE
        return details.network != nil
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
            if hasRouteReport {
                Text("Received route policy and DNS").font(.subheadline)
                note("As the gateway sent them. What applies is reported above.")
            } else {
                Text("Received, not applied").font(.subheadline)
                note("Routes and DNS are recorded only. They do not configure this Mac's routing or name resolution.")
            }
            grid { rows(details.receivedRows) }
            if details.overflow { note("Additional received entries were omitted by the engine.") }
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
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func label(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.caption)
            .foregroundStyle(.secondary)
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
                if row.values.isEmpty { Text("None received").foregroundStyle(.secondary) }
                ForEach(Array(row.values.enumerated()), id: \.offset) { _, value in
                    Text(verbatim: value.value)
                        .font(.body.monospaced())
                        .accessibilityLabel(Text(verbatim: value.value))
                }
            }
        }
    }
}

#if ZEOVPN_ROUTE_SLICE
/// The helper's route report: counts, skipped prefixes, DNS state and skips, failure.
struct RouteReportView: View {
    let report: RouteReportDisplay

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: report.applied)
            if let failure = report.failure { Text(verbatim: failure).foregroundStyle(.red) }
            if let leftOut = report.leftOut { Text(verbatim: leftOut) }
            if !report.skipped.isEmpty {
                Text("Skipped").font(.subheadline)
                ForEach(Array(report.skipped.enumerated()), id: \.offset) { _, line in Text(verbatim: line) }
            }
            if let dns = report.dnsNotApplied { Text(verbatim: dns).font(.caption) }
            if let state = report.dnsState { Text(verbatim: state).font(.caption) }
            ForEach(Array(report.dnsSkipped.enumerated()), id: \.offset) { _, line in Text(verbatim: line).font(.caption) }
        }
    }
}

/// The last ended attempt's route facts and any cleanup warning.
struct EndedRouteView: View {
    let ended: EndedRouteDisplay

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let warning = ended.cleanupWarning { Text(verbatim: warning).foregroundStyle(.orange) }
            if let report = ended.report { RouteReportView(report: report) }
        }
    }
}
#endif
