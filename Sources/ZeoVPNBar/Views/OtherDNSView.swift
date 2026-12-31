#if ZEOVPN_ROUTE_SLICE
import SwiftUI
import VPNCore
import VPNRuntime

/// Reads this Mac's DNS settings when the page opens and when the VPN's names
/// change; never on a timer. Shows nothing without a finding.
struct OtherDNSView: View {
    private struct Question: Equatable {
        let attemptID: AttemptID?
        let names: [DNSDomain]
    }

    let details: RuntimeConnectionDetails
    @State private var shown: (question: Question, display: OtherDNSDisplay?)?

    private var question: Question? {
        OtherDNSDisplay.names(details).map { Question(attemptID: details.attemptID, names: $0) }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let shown, shown.question == question, let display = shown.display { RouteCardView(card: display.card) }
        }
        .task(id: question) {
            guard let question else { return }
            let inventory = await Task.detached { DNSInventory.read() }.value
            guard !Task.isCancelled else { return }
            shown = (question, OtherDNSDisplay(inventory, names: question.names))
        }
    }
}
#endif
