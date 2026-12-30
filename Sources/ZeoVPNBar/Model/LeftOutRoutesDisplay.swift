import VPNCore

/// What a profile's gateway reported at its last connection since the app
/// started. Kept in memory only.
struct ReportedNetwork: Equatable, Sendable {
    let routes: [IPPrefix]
    let dnsServers: [IPAddressLiteral]

    init(_ metadata: EngineNetworkMetadata) {
        routes = metadata.ipv4SplitInclude + metadata.ipv6SplitInclude
        dnsServers = metadata.dnsServers
    }

    init(routes: [IPPrefix], dnsServers: [IPAddressLiteral]) {
        self.routes = routes
        self.dnsServers = dnsServers
    }

    /// The reported routes with a switch: no default or nearly default
    /// route, which a split-routing profile never carries.
    var switchable: [IPPrefix] {
        routes.filter { $0.length >= ($0.address.family == .ipv4 ? 8 : 16) && NetworkPolicy.canLeaveOut($0) }
    }
}

/// The editor's list of routes, each on (this VPN may carry it) or off. It
/// shows what the user chose, never what the helper installed.
struct LeftOutRoutesDisplay: Equatable, Sendable {
    struct Row: Equatable, Sendable, Identifiable {
        let route: IPPrefix
        let isOn: Bool
        let note: String?
        var id: String { route.rawValue }
    }

    let rows: [Row]
    /// Where the list comes from, or why it is short or empty.
    let source: String
    let warnings: [String]

    /// Whether this build's helper can leave routes out.
    static var isAvailable: Bool {
        #if ZEOVPN_ROUTE_SLICE
        true
        #else
        false
        #endif
    }

    static let meaning = "On: this VPN may carry the route. Off: its addresses are left out of this VPN, also from its wider routes. "
        + "They may then use another VPN, or your normal network outside any VPN, or have no route at all."

    /// `shown` are routes that keep their row whatever was reported: the ones
    /// saved as left out when the editor opened.
    init(reported: ReportedNetwork?, shown: Set<IPPrefix>, leftOut: Set<IPPrefix>, isAvailable: Bool = Self.isAvailable) {
        let known = Set(reported?.switchable ?? [])
        let off = NetworkPolicy.inAddressOrder(Array(leftOut))
        rows = NetworkPolicy.inAddressOrder(Array(known.union(shown).union(leftOut))).map { route in
            let isOn = !leftOut.contains(route)
            let note: String?
            if isOn, let wider = off.first(where: { $0.contains(route) }) {
                note = "Left out too: it lies inside \(wider.rawValue), which is off"
            } else if isOn, leftOut.contains(where: { route.contains($0) }) {
                note = "Allowed without the smaller routes inside it that are off"
            } else if reported != nil, !known.contains(route) {
                note = "Not reported at the last connection"
            } else {
                note = nil
            }
            return Row(route: route, isOn: isOn, note: note)
        }
        source = if !isAvailable {
            "This version of the app cannot leave routes out. The routes switched off here are kept, and have no effect."
        } else if reported == nil {
            "Connect once to see the routes this VPN reports. The list is empty again each time the app starts; routes you switched off stay."
        } else if known.isEmpty {
            "The last connection reported no route that can be switched off."
        } else {
            "Last reported by the VPN."
        }
        var warnings: [String] = []
        if isAvailable, let reported, !leftOut.isEmpty {
            if !known.isEmpty, known.allSatisfy({ route in leftOut.contains { $0.contains(route) } }) {
                warnings.append("All routes shown here are excluded.")
            }
            for server in reported.dnsServers where leftOut.contains(where: { Self.isNeeded($0, by: server) }) {
                warnings.append("The DNS server \(server.rawValue) needs a route that is off. Names of this VPN may then not be found.")
            }
        }
        self.warnings = warnings
    }

    /// The helper guards an IPv4 server together with the address beside it,
    /// so both have to go through the VPN.
    private static func isNeeded(_ route: IPPrefix, by server: IPAddressLiteral) -> Bool {
        if route.contains(server) { return true }
        guard server.family == .ipv4 else { return false }
        var beside = server.bytes
        beside[3] ^= 1
        guard let address = IPAddressLiteral(rawValue: beside.map(String.init).joined(separator: ".")) else { return false }
        return route.contains(address)
    }
}
