#if ZEOVPN_ROUTE_SLICE
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// DNS settings beside Zeo's that list a connected VPN's names (PRD #4, M7).
/// It says what is configured, not which entry macOS uses or who wrote it.
struct OtherDNSDisplay: Equatable, Sendable {
    static let maximumLines = 8
    static let scope = "Compared with the names this VPN's gateway sent. Names you added yourself can be missing."
    static let note = "Zeo does not change these settings. The guide “Replacing your own DNS setup” says how to remove a setup you no longer need."

    let card: RouteCardsDisplay.Card

    /// Nil when everything was read and nothing was found.
    init?(_ inventory: DNSInventory, names: [DNSDomain]) {
        let overlaps = inventory.overlaps(names)
        var lines = overlaps.prefix(Self.maximumLines).map { overlap in
            let line = "Another DNS configuration lists " + Self.text(overlap.domain.rawValue)
            return overlap.servers.isEmpty ? line + ". No server address was read." : line + " with " + Self.servers(overlap.servers) + "."
        }
        if overlaps.count > Self.maximumLines { lines.append("and \(overlaps.count - Self.maximumLines) more") }
        if !inventory.localServers.isEmpty {
            lines.append("macOS lists a loopback DNS server (\(inventory.localServers.map(\.rawValue).joined(separator: ", "))).")
        }
        let isFound = !lines.isEmpty
        if !inventory.isComplete { lines.append("Not all DNS settings of this Mac could be read.") }
        guard !lines.isEmpty else { return nil }
        card = .init(title: "Other DNS settings on this Mac", parts: [.init(title: "Found", lines: lines)], notes: isFound ? [Self.scope, Self.note] : [])
    }

    /// The names the gateway sent, without those the helper reports as left
    /// out, and the one it reports as in use. The helper does not send the full
    /// list, so a name that only the user added can be missing. Nil while the
    /// VPN's names are not in place.
    static func names(_ details: RuntimeConnectionDetails?) -> [DNSDomain]? {
        guard let details, let report = details.network, report.dns == .configured else { return nil }
        let sent = details.metadata.map { $0.splitDNSDomains + [$0.defaultDomain].compactMap(\.self) } ?? []
        let skipped = Set(report.dnsSkippedDomains.map(\.domain))
        let names = Set(sent).subtracting(skipped).union([report.dnsPlan?.firstMatchDomain].compactMap(\.self))
        return names.sorted { $0.rawValue < $1.rawValue }
    }

    private static func servers(_ servers: [String]) -> String {
        (servers.count == 1 ? "server " : "servers ") + servers.map(text).joined(separator: ", ")
    }

    private static func text(_ text: String) -> String { GatewayDisplayText(text, maximumCharacters: DNSDomain.maximumBytes).value }
}
#endif
