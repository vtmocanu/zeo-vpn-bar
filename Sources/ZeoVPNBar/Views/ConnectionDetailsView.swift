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
            if !details.receivedRows.isEmpty {
                Text("Received, not applied").font(.subheadline)
                Text("Routes and DNS are recorded only. They do not configure this Mac's routing or name resolution.")
                    .font(.caption)
                rows(details.receivedRows)
            }
            if details.overflow { Text("Additional received entries were omitted by the engine.").font(.caption) }
        }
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
