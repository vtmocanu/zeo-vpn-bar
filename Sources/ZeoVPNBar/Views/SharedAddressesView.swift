#if ZEOVPN_ROUTE_SLICE
import SwiftUI

/// The addresses this profile and one other connected VPN both have routes for.
struct SharedAddressesView: View {
    let shared: SharedAddressesDisplay

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: shared.title)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            ForEach(Array(shared.lines.enumerated()), id: \.offset) { _, line in Text(verbatim: line) }
            ForEach(shared.notes, id: \.self) { note in
                Text(verbatim: note)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}
#endif
