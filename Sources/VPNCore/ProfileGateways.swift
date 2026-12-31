/// The servers a profile lists and the keys it accepts from them: any of the
/// keys from any of the servers. An approval of VPN names holds for all.
/// An OpenVPN profile has the rules for its servers' certificates in place of
/// keys: one entry, and never a key beside it.
public struct ProfileGateways: Equatable, Sendable {
    public static let maximumEndpoints = 16
    public static let maximumKeys = 4
    /// Of all host names together, so that the largest start request still
    /// fits its frame. A profile above it has no list: each server is asked
    /// for alone, and no approval is shortened.
    public static let maximumHostBytes = 1_280

    public let endpoints: [VPNEndpoint]
    public let keys: [ServerCheck]

    /// Nil outside the bounds or for a repeated one.
    public init?(endpoints: [VPNEndpoint], checks keys: [ServerCheck]) {
        guard (1...Self.maximumEndpoints).contains(endpoints.count), Set(endpoints).count == endpoints.count,
              (1...Self.maximumKeys).contains(keys.count), Set(keys).count == keys.count,
              keys.count == 1 || keys.allSatisfy(\.isPin),
              endpoints.reduce(0, { $0 + $1.host.utf8.count }) <= Self.maximumHostBytes else { return nil }
        self.endpoints = endpoints; self.keys = keys
    }

    public init?(endpoints: [VPNEndpoint], keys: [ServerPin]) { self.init(endpoints: endpoints, checks: keys.map(ServerCheck.pin)) }

    public func covers(_ endpoint: VPNEndpoint, _ key: ServerCheck) -> Bool { endpoints.contains(endpoint) && keys.contains(key) }

    /// Whether a connection can be the profile's: a gateway can send a client
    /// on to another port of a listed host, but never to another host or key.
    public func admits(_ endpoint: VPNEndpoint, _ key: ServerCheck) -> Bool {
        keys.contains(key) && endpoints.contains { $0.host == endpoint.host }
    }

    /// Only what `current` still has. Nil when no server or no key is left.
    public func narrowed(to current: ProfileGateways) -> ProfileGateways? {
        ProfileGateways(endpoints: endpoints.filter(current.endpoints.contains), checks: keys.filter(current.keys.contains))
    }
}

extension EngineConnectURL {
    /// Nil for a host that no profile could have.
    public var endpoint: VPNEndpoint? { try? VPNEndpoint(host: host, port: Int(port)) }
}
