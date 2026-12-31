/// The servers a profile lists and the keys it accepts from them: any of the
/// keys from any of the servers. An approval of VPN names holds for all.
public struct ProfileGateways: Equatable, Sendable {
    /// A profile's own 16, and the one a connection was sent on to.
    public static let maximumEndpoints = 17
    public static let maximumKeys = 4

    public let endpoints: [VPNEndpoint]
    public let keys: [ServerPin]

    /// Nil outside the bounds or for a repeated one.
    public init?(endpoints: [VPNEndpoint], keys: [ServerPin]) {
        guard (1...Self.maximumEndpoints).contains(endpoints.count), Set(endpoints).count == endpoints.count,
              (1...Self.maximumKeys).contains(keys.count), Set(keys).count == keys.count else { return nil }
        self.endpoints = endpoints; self.keys = keys
    }

    /// The profile's, with the server of this connection: a gateway can send
    /// a client on to another port. Nil when the profile does not have `key`.
    public init?(endpoints: [VPNEndpoint], keys: [ServerPin], connectedTo endpoint: VPNEndpoint, key: ServerPin) {
        guard keys.contains(key) else { return nil }
        self.init(endpoints: endpoints.contains(endpoint) ? endpoints : endpoints + [endpoint], keys: keys)
    }

    public func covers(_ endpoint: VPNEndpoint, _ key: ServerPin) -> Bool { endpoints.contains(endpoint) && keys.contains(key) }

    /// Only what `current` still has. Nil when no server or no key is left.
    public func narrowed(to current: ProfileGateways) -> ProfileGateways? {
        ProfileGateways(endpoints: endpoints.filter(current.endpoints.contains), keys: keys.filter(current.keys.contains))
    }
}

extension EngineConnectURL {
    /// Nil for a host that no profile could have.
    public var endpoint: VPNEndpoint? { try? VPNEndpoint(host: host, port: Int(port)) }
}
