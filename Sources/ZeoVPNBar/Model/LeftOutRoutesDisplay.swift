import VPNCore
import VPNRuntime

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
        routes.filter { NetworkPolicy.isSplitRoute($0) && NetworkPolicy.canLeaveOut($0) }
    }
}

/// The editor's list of routes, each on (this VPN may carry it) or off. It
/// shows what the user chose, never what the helper installed.
struct LeftOutRoutesDisplay: Equatable, Sendable {
    struct Row: Equatable, Sendable, Identifiable {
        let route: IPPrefix
        let isOn: Bool
        let note: String?
        /// Beside the switch itself, not behind the info button (PRD #4,
        /// 2026-12-30): where the traffic of a route that is off can go.
        let offMeaning: String?
        var id: String { route.rawValue }
    }

    /// A route the user added; it can only be removed.
    struct AddedRow: Equatable, Sendable, Identifiable {
        let route: IPPrefix
        let note: String?
        var id: String { route.rawValue }
    }

    let rows: [Row]
    let added: [AddedRow]
    /// Where the list comes from, or why it is short or empty.
    let source: String
    let addedMeaning: String
    /// The longer explanations of the list and its switches.
    let routesInfo: [String]
    /// Directly under the list, while no reported route is left and the user
    /// added none.
    let allOff: String?
    let warnings: [String]

    /// Whether the helper can leave routes out.
    static var isAvailable: Bool {
        true
    }

    static let meaning = "Each route below has its own switch. On: this VPN may carry the route. Off: its addresses are left out of this VPN, also from its wider routes. "
        + "They may then use another VPN, or your normal network outside any VPN, or have no route at all."

    static let off = "Off: its traffic may use another VPN or your normal network."
    /// Under the switch for the VPN's own routes when that is off.
    static let notAdded = "Addresses you do not add may use another VPN or your normal network."

    static let addedBeside = "Routes to use beside the ones the VPN reports."
    static let addedAlone = "Only added routes are requested."
    static let addedLimits = "A route that is off, or that the VPN excludes, still wins. "
        + "The VPN's server decides what it lets through. A route to one of the VPN's DNS servers can make names work that you already approved."

    /// Says where the traffic goes, not that local devices can be reached.
    static let localNetworks = "A private local network of ordinary size with the same addresses can take a route from this VPN, also while it is connected. "
        + "That traffic may then go outside the VPN. Zeo tries to put the route back when the network is gone."

    static var addedInfo: [String] { isAvailable ? [addedLimits, localNetworks] : [addedLimits] }

    static let untilConnected = "The list is empty again each time the app starts. Routes you switched off stay in it."

    static let useGatewayRoutes = "Use the routes this VPN reports"
    static let gatewayRoutesOff = "Off: this VPN carries only the routes you add below. All other addresses that it reports no longer go through it. "
        + "They may then use another VPN, or your normal network outside any VPN, or have no route at all. What the VPN excludes stays excluded."
    static let noRoute = "As set here, this VPN gets no route at its next connection, so nothing would go through it and its names would not work. Add a route, or use the ones it reports."

    static let everything = "Everything through this VPN"
    static let everythingPlanned = "Planned, not available yet."

    /// When a change counts. Nil in a build where routes have no effect.
    static func applies(whileConnected: Bool, isAvailable: Bool = Self.isAvailable) -> String? {
        guard isAvailable else { return nil }
        return whileConnected ? "Changes apply the next time this VPN connects. To apply them now, save, then disconnect and connect again."
            : "Changes apply the next time this VPN connects."
    }

    /// `shown` are routes that keep their row whatever was reported: the ones
    /// saved as left out when the editor opened. The user's own `servers` take
    /// the place of the reported ones, and are known without a connection.
    init(reported: ReportedNetwork?, shown: Set<IPPrefix>, leftOut: Set<IPPrefix>, added: Set<IPPrefix> = [],
         servers: [IPAddressLiteral] = [], usesGatewayRoutes: Bool = true, usesDNS: Bool = true, isAvailable: Bool = Self.isAvailable) {
        // Without the VPN's routes only the ones that are off still count.
        let known = usesGatewayRoutes ? Set(reported?.switchable ?? []) : []
        let off = NetworkPolicy.inAddressOrder(Array(leftOut))
        rows = NetworkPolicy.inAddressOrder(Array(known.union(shown).union(leftOut))).map { route in
            let isOn = !leftOut.contains(route)
            let note: String?
            if isOn, let wider = off.first(where: { $0.contains(route) }) {
                note = "Left out too: it lies inside \(wider.rawValue), which is off"
            } else if isOn, usesGatewayRoutes, leftOut.contains(where: { route.contains($0) }) {
                note = "Allowed without the smaller routes inside it that are off"
            } else if !usesGatewayRoutes {
                note = isOn ? "Not asked for: the routes this VPN reports are not used" : "Also left out of the routes you add"
            } else if reported != nil, !known.contains(route) {
                note = "Not reported at the last connection"
            } else {
                note = nil
            }
            return Row(route: route, isOn: isOn, note: note, offMeaning: isAvailable && !isOn ? Self.off : nil)
        }
        self.added = NetworkPolicy.inAddressOrder(Array(added)).map { route in
            let note: String? = if let wider = off.first(where: { $0.contains(route) }) {
                "Left out: it lies inside \(wider.rawValue), which is off"
            } else if off.contains(where: { route.contains($0) }) {
                "Asked for without the smaller routes inside it that are off"
            } else if usesGatewayRoutes, reported?.routes.contains(route) == true {
                "The VPN reports this route too"
            } else { nil }
            return AddedRow(route: route, note: note)
        }
        addedMeaning = usesGatewayRoutes ? Self.addedBeside : Self.addedAlone
        routesInfo = (!usesGatewayRoutes ? [Self.gatewayRoutesOff] : reported == nil ? [Self.meaning, Self.untilConnected] : [Self.meaning])
            + (isAvailable ? [Self.localNetworks] : [])
        source = if !isAvailable {
            "This version of the app cannot change routes. What is set here is kept, and has no effect."
        } else if !usesGatewayRoutes {
            Self.notAdded
        } else if reported == nil {
            "Connect once to see the routes this VPN reports."
        } else if known.isEmpty {
            "The last connection reported no route that can be switched off."
        } else {
            "Last reported by the VPN."
        }
        // A row can be on and still be left out, by a wider one that is off.
        allOff = if isAvailable, !known.isEmpty, added.isEmpty, known.allSatisfy({ route in leftOut.contains { $0.contains(route) } }) {
            rows.allSatisfy { !$0.isOn } ? "All of these routes are off." : "Every reported route shown here is off or left out."
        } else { nil }
        var warnings: [String] = []
        let servers = servers.isEmpty ? reported?.dnsServers ?? [] : servers
        if isAvailable, !leftOut.isEmpty {
            // Without any name to publish, no DNS server is asked.
            for server in servers where usesDNS && leftOut.contains(where: { Self.isNeeded($0, by: server) }) {
                warnings.append("The DNS server \(server.rawValue) needs a route that is off. Names of this VPN may then not be found.")
            }
        }
        if isAvailable, !usesGatewayRoutes {
            let left = added.filter { route in !off.contains { $0.contains(route) } }
            let hasNone = RouteOverlap.leavesNoRoute(added: added, leftOut: leftOut)
            if hasNone {
                warnings.append(Self.noRoute)
            } else if usesDNS {
                for server in servers where !Self.addresses(for: server).allSatisfy({ address in left.contains { $0.contains(address) } }) {
                    warnings.append("No route you added leads to the DNS server \(server.rawValue) and the address beside it. Names of this VPN may then not be found.")
                }
            }
        }
        self.warnings = warnings
    }

    /// The helper guards an IPv4 server together with the address beside it,
    /// so both have to go through the VPN.
    private static func isNeeded(_ route: IPPrefix, by server: IPAddressLiteral) -> Bool {
        addresses(for: server).contains { route.contains($0) }
    }

    private static func addresses(for server: IPAddressLiteral) -> [IPAddressLiteral] {
        guard server.family == .ipv4 else { return [server] }
        var beside = server.bytes
        beside[3] ^= 1
        return [server] + [IPAddressLiteral(rawValue: beside.map(String.init).joined(separator: "."))].compactMap(\.self)
    }
}
