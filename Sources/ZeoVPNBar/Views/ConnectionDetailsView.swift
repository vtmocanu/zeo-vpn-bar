import SwiftUI

struct ConnectionDetailsView: View {
    let details: ConnectionDetailsDisplay

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Connection details").font(.headline)
            if let interface = details.interface {
                HStack {
                    Text("Interface")
                    Text(verbatim: interface.value)
                        .accessibilityLabel(Text(verbatim: interface.value))
                }
            }
            if details.isReconnecting { Text("Reconnecting…") }
            if !details.hostRows.isEmpty {
                Text(details.hostsApplied ? "Host address and MTU applied" : "Host settings received")
                    .font(.subheadline)
                rows(details.hostRows)
            }
            #if ZEOVPN_ROUTE_SLICE
            if let network = details.network { RouteReportView(report: network) }
            #endif
            if !details.receivedRows.isEmpty {
                #if ZEOVPN_ROUTE_SLICE
                if details.network != nil {
                    Text("Received route policy and DNS").font(.subheadline)
                    Text("As the gateway sent them. What applies is reported above.")
                        .font(.caption)
                } else {
                    receivedHeading
                }
                #else
                receivedHeading
                #endif
                rows(details.receivedRows)
            }
            if details.overflow { Text("Additional received entries were omitted by the engine.").font(.caption) }
        }
    }

    @ViewBuilder private var receivedHeading: some View {
        Text("Received, not applied").font(.subheadline)
        Text("Routes and DNS are recorded only. They do not configure this Mac's routing or name resolution.")
            .font(.caption)
    }

    private func rows(_ rows: [ConnectionDisplayRow]) -> some View {
        ForEach(rows, id: \.id) { row in
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: row.title)
                if row.values.isEmpty { Text("None received").foregroundStyle(.secondary) }
                ForEach(Array(row.values.enumerated()), id: \.offset) { _, value in
                    Text(verbatim: value.value)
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
