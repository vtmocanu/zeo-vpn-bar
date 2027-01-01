/// A name that the user gives an address of their own (PRD #147).
///
/// The app, the command line and the helper check an entry with this type. It
/// holds only what is right by its form; whether it fits the profiles that
/// exist now is `refusal(in:servers:)`, which is asked again when they change.
public struct HostEntry: Hashable, Sendable {
    /// For one VPN, or for all networks.
    public enum Scope: Sendable {
        case vpn
        case global
    }

    public enum Refusal: Error, Equatable, Sendable {
        case notAName
        case nameWithoutDot
        /// `localhost`, `.local` and `.arpa`.
        case specialName
        case notAnAddress
        /// Link-local, multicast, broadcast and the range of all zeros.
        case unusableAddress
        /// Only a name for all networks can lead to this Mac itself.
        case loopbackAddress
        /// The name of a VPN server, or a name above one.
        case serverName
        /// The address of a VPN server.
        case serverAddress
    }

    public let name: DNSDomain
    /// IPv4.
    public let address: IPAddressLiteral

    /// `name` and `address` as someone types them.
    public init(name: String, address: String) throws(Refusal) {
        // A name stands for itself only, so no `*.` as in the names of a VPN.
        var text = Substring(name.drop { $0 == " " })
        while text.hasSuffix(" ") { text.removeLast() }
        guard !text.hasPrefix("*."), let domain = DNSDomain.typed(String(text)) else { throw .notAName }
        guard domain.rawValue.contains(".") else { throw .nameWithoutDot }
        guard !domain.isSpecialPurpose, !domain.rawValue.hasSuffix(".arpa") else { throw .specialName }
        var digits = Substring(address.drop { $0 == " " })
        while digits.hasSuffix(" ") { digits.removeLast() }
        guard let literal = IPAddressLiteral(rawValue: String(digits)), literal.family == .ipv4 else { throw .notAnAddress }
        let bytes = literal.bytes
        // 224 and above is multicast, reserved and the broadcast address.
        guard bytes[0] != 0, bytes[0] < 224, !(bytes[0] == 169 && bytes[1] == 254) else { throw .unusableAddress }
        self.name = domain
        self.address = literal
    }

    /// Why this entry cannot count, with the servers of every profile.
    public func refusal(in scope: Scope, servers: [VPNEndpoint]) -> Refusal? {
        if scope == .vpn, address.bytes[0] == 127 { return .loopbackAddress }
        let hosts = servers.map { $0.host.lowercased() }
        if hosts.contains(where: { $0 == name.rawValue || $0.hasSuffix("." + name.rawValue) }) { return .serverName }
        // Also a server that is written as IPv4 inside IPv6.
        let mapped = [UInt8](repeating: 0, count: 10) + [0xFF, 0xFF] + address.bytes
        if hosts.contains(where: { $0 == address.rawValue || IPAddressLiteral(rawValue: $0)?.bytes == mapped }) { return .serverAddress }
        return nil
    }
}

/// The entries of one VPN, or those for all networks, in the order of their
/// names.
public struct HostEntryList: Equatable, Sendable {
    /// For each VPN, and for all networks.
    public static let maximumEntries = 16
    /// Of all lists that count at the same time. macOS keeps a record for each.
    public static let maximumEntriesInUse = 32

    public enum Refusal: Error, Equatable, Sendable {
        case tooMany
        case duplicateName
    }

    public let entries: [HostEntry]

    public init(_ entries: [HostEntry]) throws(Refusal) {
        guard entries.count <= Self.maximumEntries else { throw .tooMany }
        guard Set(entries.map(\.name)).count == entries.count else { throw .duplicateName }
        self.entries = entries.sorted { $0.name.rawValue < $1.name.rawValue }
    }
}
