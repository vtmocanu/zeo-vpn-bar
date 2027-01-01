/// What a connection accepted its server by. Two kinds never equal each other,
/// so an approval for one never covers the other.
public enum ServerCheck: Hashable, Sendable {
    /// OpenConnect: the one key the server had.
    case pin(ServerPin)
    /// OpenVPN: the profile's rules for the server's certificate. More than
    /// one key can satisfy them. The runner refuses a start whose settings
    /// have other rules, and connects only to a server that follows them.
    case openVPNTrust(OpenVPNTrustDigest)

    /// Each kind has its own prefix, so one text names one kind.
    public init?(rawValue: String) {
        if let pin = ServerPin(rawValue: rawValue), pin.rawValue == rawValue {
            self = .pin(pin)
        } else if let digest = OpenVPNTrustDigest(rawValue: rawValue) {
            self = .openVPNTrust(digest)
        } else {
            return nil
        }
    }

    public var rawValue: String {
        switch self {
        case .pin(let pin): pin.rawValue
        case .openVPNTrust(let digest): digest.rawValue
        }
    }

    public var isPin: Bool { if case .pin = self { true } else { false } }
}
