import PrivilegedIPC
import VPNCore

/// The search names that the gateway sent and Zeo does not use (PRD #4). The
/// user can take one over as a name of their own; nothing here uses it.
struct UnusedNamesDisplay: Equatable, Sendable {
    static let title = "Also sent by the gateway, not used"
    static let more = "The gateway sent more names than the app keeps."

    struct Row: Equatable, Sendable, Identifiable {
        let name: DNSDomain
        /// Why there is nothing to add; nil beside the button.
        let note: String?
        var canAdd: Bool { note == nil }
        var id: String { name.rawValue }
    }

    let rows: [Row]
    let notes: [String]

    /// Nil when the gateway sent none. `saved` are the names that the profile
    /// has now, which the present connection need not use yet.
    init?(_ metadata: EngineNetworkMetadata, report: EngineNetworkReport, saved: [DNSDomain]) {
        guard !metadata.unusedSearchDomains.isEmpty else { return nil }
        let skipped = Set(report.dnsSkippedDomains.map(\.domain))
        let sent = report.usesGatewayNames ? metadata.splitDNSDomains + [metadata.defaultDomain].compactMap(\.self) : []
        // A name that the user has taken out again is still in the report.
        let current = (sent + report.addedDomains.filter(saved.contains)).filter { !skipped.contains($0) }
        let waits = report.dnsHold.map { [.notApproved, .approvalExpired, .approvalChanged].contains($0) } ?? false
        rows = metadata.unusedSearchDomains.map { name in
            let note: String? = if saved.contains(name) {
                if !report.addedDomains.contains(name) { "Added by you. It counts from the next connection." }
                else if waits { "Added by you. It waits for your approval." }
                else { "Added by you." }
            } else if let over = current.first(where: { Self.covers($0, name) }) {
                "Already covered by " + Self.text(over) + "."
            } else if let over = saved.first(where: { Self.covers($0, name) }) {
                "Covered by " + Self.text(over) + " from the next connection."
            } else if !NetworkPolicy.canAnswer(name) {
                "Zeo cannot add this name."
            } else {
                nil
            }
            return Row(name: name, note: note)
        }
        notes = metadata.moreUnusedSearchDomains ? [Self.more] : []
    }

    static func text(_ name: DNSDomain) -> String { GatewayDisplayText(name.rawValue, maximumCharacters: DNSDomain.maximumBytes).value }

    private static func covers(_ wide: DNSDomain, _ name: DNSDomain) -> Bool { name == wide || name.rawValue.hasSuffix("." + wide.rawValue) }
}
