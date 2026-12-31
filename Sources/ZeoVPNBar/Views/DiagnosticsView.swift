import SwiftUI

struct DiagnosticsView: View {
    let lines: [GatewayDisplayText]

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Diagnostics").font(.headline)
            Text("Current attempt only. These lines clear when the attempt ends.").font(.caption)
            if lines.isEmpty { Text("No diagnostic lines received.").foregroundStyle(StatusColor.quiet) }
            ForEach(Array(lines.suffix(16).enumerated()), id: \.offset) { _, line in
                Text(verbatim: line.value)
                    .accessibilityLabel(Text(verbatim: line.value))
            }
        }
    }
}
