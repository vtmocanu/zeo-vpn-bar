/// What the user changed about the networks a profile's gateway reports.
///
/// It only ever holds a change: a profile without one has no policy at all,
/// and its stored form is the one of a profile that never had any.
public struct NetworkPolicy: Equatable, Sendable {
    /// The stored version of a policy that only leaves routes out. It stays
    /// what it was, so an older app can still read such a profile.
    public static let leavingOutSchemaVersion: UInt16 = 1
    /// The stored version of a policy with added routes and no DNS setting.
    public static let addingRoutesSchemaVersion: UInt16 = 2
    /// The stored version of a policy with added names or own DNS servers.
    public static let addingNamesSchemaVersion: UInt16 = 3
    /// The stored version of a policy that does not use what the gateway
    /// reports.
    public static let schemaVersion: UInt16 = 4
    /// The stored version of a policy with own hostnames (PRD #147).
    public static let hostsSchemaVersion: UInt16 = 5
    /// Every version this app reads.
    public static let schemaVersions = [leavingOutSchemaVersion, addingRoutesSchemaVersion, addingNamesSchemaVersion, schemaVersion, hostsSchemaVersion]
    public static let maximumExcludedRoutes = 64
    public static let maximumIncludedRoutes = 64
    public static let maximumExtraDomains = 32
    /// As many as a gateway can send.
    public static let maximumDNSServers = EngineNetworkMetadata.maximumDNSServers

    /// The members of the payload in a stored version.
    public static func payloadKeys(schemaVersion version: UInt16) -> [String] {
        if version >= hostsSchemaVersion { return ["dns", "hosts", "routes"] }
        return version >= addingNamesSchemaVersion ? ["dns", "routes"] : ["routes"]
    }

    /// The members of `dns`, where a stored version has it.
    public static func dnsKeys(schemaVersion version: UInt16) -> [String] {
        version >= schemaVersion ? ["extraDomains", "servers", "usePushedDomains"] : ["extraDomains", "servers"]
    }

    /// The members of `routes` in a stored version, or nil for an unknown one.
    public static func routesKeys(schemaVersion version: UInt16) -> [String]? {
        switch version {
        case leavingOutSchemaVersion: ["exclude"]
        case addingRoutesSchemaVersion, addingNamesSchemaVersion: ["exclude", "include"]
        case schemaVersion, hostsSchemaVersion: ["exclude", "include", "usePushed"]
        default: nil
        }
    }

    public enum ValidationError: Error, Equatable, Sendable {
        case nothingChanged
        case tooManyExcludedRoutes
        case duplicateExcludedRoute
        /// See ``NetworkPolicy/canLeaveOut(_:)``.
        case unsupportedExcludedRoute
        case tooManyIncludedRoutes
        case duplicateIncludedRoute
        /// See ``NetworkPolicy/canAdd(_:)``.
        case unsupportedIncludedRoute
        /// The same range is both added and left out.
        case contradictingRoute
        case tooManyExtraDomains
        case duplicateExtraDomain
        /// See ``NetworkPolicy/canAnswer(_:)``.
        case unsupportedExtraDomain
        case tooManyDNSServers
        case duplicateDNSServer
        /// See ``NetworkPolicy/canAsk(_:)``.
        case unsupportedDNSServer
    }

    /// Ranges this profile must not carry, in address order. Leaving a range
    /// out takes it from every route of the profile, wider ones included.
    public let excludedRoutes: [IPPrefix]

    /// Ranges this profile asks for beside the ones its gateway reports, in
    /// address order. What the gateway or the user leaves out still wins.
    public let includedRoutes: [IPPrefix]

    /// Names this profile's DNS servers answer beside the ones its gateway
    /// reports, each with everything below it, in alphabetical order.
    public let extraDomains: [DNSDomain]

    /// The DNS servers this profile uses in place of the ones its gateway
    /// sends, in the user's order. Empty: the gateway's.
    public let dnsServers: [IPAddressLiteral]

    /// Whether this profile asks for the routes its gateway reports. If not,
    /// it asks only for `includedRoutes`; what the gateway leaves out still
    /// wins.
    public let usesGatewayRoutes: Bool

    /// Whether this profile's DNS servers answer the names its gateway
    /// reports. If not, they answer only `extraDomains`.
    public let usesGatewayNames: Bool

    /// The user's own hostnames for this VPN, in the order of their names.
    /// Nothing publishes them yet.
    public let hostEntries: [HostEntry]

    public init(excludedRoutes: [IPPrefix], includedRoutes: [IPPrefix] = [], extraDomains: [DNSDomain] = [],
                dnsServers: [IPAddressLiteral] = [], usesGatewayRoutes: Bool = true, usesGatewayNames: Bool = true,
                hostEntries: [HostEntry] = []) throws {
        guard !excludedRoutes.isEmpty || !includedRoutes.isEmpty || !extraDomains.isEmpty || !dnsServers.isEmpty
                || !usesGatewayRoutes || !usesGatewayNames || !hostEntries.isEmpty else { throw ValidationError.nothingChanged }
        // A VPN's name never leads to this Mac; only one for all networks may.
        guard hostEntries.allSatisfy({ $0.address.bytes[0] != 127 }) else { throw HostEntry.Refusal.loopbackAddress }
        self.hostEntries = try HostEntryList(hostEntries).entries
        self.usesGatewayRoutes = usesGatewayRoutes
        self.usesGatewayNames = usesGatewayNames
        self.excludedRoutes = try Self.validated(excludedRoutes)
        self.includedRoutes = try Self.validatedIncluded(includedRoutes)
        guard Set(excludedRoutes).isDisjoint(with: includedRoutes) else { throw ValidationError.contradictingRoute }
        self.extraDomains = try Self.validatedExtra(extraDomains)
        self.dnsServers = try Self.validatedServers(dnsServers)
    }

    /// The version this policy is stored in: the oldest one that can hold it.
    public var storedSchemaVersion: UInt16 {
        if !hostEntries.isEmpty { return Self.hostsSchemaVersion }
        if !usesGatewayRoutes || !usesGatewayNames { return Self.schemaVersion }
        if !extraDomains.isEmpty || !dnsServers.isEmpty { return Self.addingNamesSchemaVersion }
        return includedRoutes.isEmpty ? Self.leavingOutSchemaVersion : Self.addingRoutesSchemaVersion
    }

    /// The policy that leaves out `routes`, adds `added` and `names`, uses
    /// `servers` and holds `hosts`, with or without what the gateway reports,
    /// or nil when it would change nothing.
    public static func leavingOut(_ routes: [IPPrefix], adding added: [IPPrefix], names: [DNSDomain], servers: [IPAddressLiteral],
                                  usesGatewayRoutes: Bool = true, usesGatewayNames: Bool = true, hosts: [HostEntry] = []) throws -> Self? {
        routes.isEmpty && added.isEmpty && names.isEmpty && servers.isEmpty && usesGatewayRoutes && usesGatewayNames && hosts.isEmpty ? nil
            : try Self(excludedRoutes: routes, includedRoutes: added, extraDomains: names, dnsServers: servers,
                       usesGatewayRoutes: usesGatewayRoutes, usesGatewayNames: usesGatewayNames, hostEntries: hosts)
    }

    /// Link-local, multicast and broadcast ranges. The system keeps routes to
    /// them on every interface, so no range that touches them can be proven
    /// off a tunnel. No split route ever carries them either.
    private static let systemRanges = ["169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fe80::/10", "ff00::/8"]
        .compactMap(IPPrefix.init(rawValue:))

    /// Whether a profile may leave `route` out. A default route may not: it
    /// touches the system's ranges.
    public static func canLeaveOut(_ route: IPPrefix) -> Bool { !systemRanges.contains { $0.overlaps(route) } }

    /// Whether a route is narrow enough for split routing: anything wider is
    /// a default route, or nearly one.
    public static func isSplitRoute(_ route: IPPrefix) -> Bool { route.length >= (route.address.family == .ipv4 ? 8 : 16) }

    /// Whether a profile may ask for `route` itself.
    public static func canAdd(_ route: IPPrefix) -> Bool { isSplitRoute(route) && canLeaveOut(route) }

    /// IPv4 first, then by address, then the wider range first.
    public static func inAddressOrder(_ routes: [IPPrefix]) -> [IPPrefix] {
        routes
            .map { (route: $0, key: [$0.address.bitWidth] + $0.address.bytes + [$0.length]) }
            .sorted { $0.key.lexicographicallyPrecedes($1.key) }
            .map(\.route)
    }

    /// Checks a list that may be empty and puts it in address order. The
    /// helper applies the same check to the list it is sent.
    public static func validated(_ routes: [IPPrefix]) throws -> [IPPrefix] {
        guard routes.count <= maximumExcludedRoutes else { throw ValidationError.tooManyExcludedRoutes }
        guard Set(routes).count == routes.count else { throw ValidationError.duplicateExcludedRoute }
        guard routes.allSatisfy(canLeaveOut) else { throw ValidationError.unsupportedExcludedRoute }
        return inAddressOrder(routes)
    }

    /// The same for a list of added routes.
    public static func validatedIncluded(_ routes: [IPPrefix]) throws -> [IPPrefix] {
        guard routes.count <= maximumIncludedRoutes else { throw ValidationError.tooManyIncludedRoutes }
        guard Set(routes).count == routes.count else { throw ValidationError.duplicateIncludedRoute }
        guard routes.allSatisfy(canAdd) else { throw ValidationError.unsupportedIncludedRoute }
        return inAddressOrder(routes)
    }

    /// Whether a profile may ask that its DNS servers answer `name`. A single
    /// label would take a whole top level domain, and the special names
    /// belong to this Mac, its local network or the reverse lookups.
    public static func canAnswer(_ name: DNSDomain) -> Bool {
        name.rawValue.contains(".") && !name.isSpecialPurpose && !name.rawValue.hasSuffix(".arpa")
    }

    /// The same for a list of added names.
    public static func validatedExtra(_ names: [DNSDomain]) throws -> [DNSDomain] {
        guard names.count <= maximumExtraDomains else { throw ValidationError.tooManyExtraDomains }
        guard Set(names).count == names.count else { throw ValidationError.duplicateExtraDomain }
        guard names.allSatisfy(canAnswer) else { throw ValidationError.unsupportedExtraDomain }
        return names.sorted { $0.rawValue < $1.rawValue }
    }

    /// Whether a profile may name `server` as its DNS server: an ordinary
    /// IPv4 address. A VPN's DNS is published for IPv4 servers only.
    public static func canAsk(_ server: IPAddressLiteral) -> Bool {
        server.family == .ipv4 && AssignableAddress.isAssignable(server)
    }

    /// The same for a list of DNS servers; their order stays.
    public static func validatedServers(_ servers: [IPAddressLiteral]) throws -> [IPAddressLiteral] {
        guard servers.count <= maximumDNSServers else { throw ValidationError.tooManyDNSServers }
        guard Set(servers).count == servers.count else { throw ValidationError.duplicateDNSServer }
        guard servers.allSatisfy(canAsk) else { throw ValidationError.unsupportedDNSServer }
        return servers
    }
}
