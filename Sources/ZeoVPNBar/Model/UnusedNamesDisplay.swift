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
    /// has now, which the present connection need not use yet, and `asksGateway`
    /// its switch for the gateway's names as it is saved.
    init?(_ metadata: EngineNetworkMetadata, report: EngineNetworkReport, saved: [DNSDomain], asksGateway: Bool) {
        guard !metadata.unusedSearchDomains.isEmpty else { return nil }
        let skipped = Dictionary(report.dnsSkippedDomains.map { ($0.domain, $0.reason) }, uniquingKeysWith: { first, _ in first })
        // Switched off since this connect, they cover nothing at the next one.
        let sent = report.usesGatewayNames && asksGateway ? metadata.splitDNSDomains + [metadata.defaultDomain].compactMap(\.self) : []
        // A name that the user has taken out again is still in the report.
        let asked = sent + report.addedDomains.filter(saved.contains)
        // The helper leaves nothing unnamed that is not in use, but only once
        // the names are in place at all. After a reconnect with other names
        // the report can still be the one from before.
        let used = report.dns == .configured && !report.dnsChangedSinceConnect ? asked.filter { skipped[$0] == nil } : []
        // Without the ones that this VPN cannot answer whatever the user does.
        let wanted = (asked + saved).filter { skipped[$0] == nil || skipped[$0] == .notApproved }
        let waits = report.dnsHold.map { [.notApproved, .approvalExpired, .approvalChanged].contains($0) } ?? false
        rows = metadata.unusedSearchDomains.map { name in
            let note: String? = if saved.contains(name) {
                if !report.addedDomains.contains(name) { "Added by you. The next connection asks for it." }
                else if waits || skipped[name] == .notApproved { "Added by you. It waits for your approval." }
                else { "Added by you." }
            } else if let over = used.first(where: { Self.covers($0, name) }) {
                "Already covered by " + Self.text(over) + "."
            } else if let over = wanted.first(where: { Self.covers($0, name) }) {
                // No promise: that name can wait, be held or be off.
                "Below " + Self.text(over) + ", which " + (sent.contains(over) ? "the gateway sent as a name to use." : "you added.")
            } else if !NetworkPolicy.canAnswer(name) || DNSDomain.typed(name.rawValue) == nil {
                "Zeo cannot add this name."
            } else if saved.count >= NetworkPolicy.maximumExtraDomains {
                "This VPN already has \(NetworkPolicy.maximumExtraDomains) names that you added, the most it can have."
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
