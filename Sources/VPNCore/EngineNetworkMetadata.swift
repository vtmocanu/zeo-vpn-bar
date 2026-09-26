import Foundation

public enum EngineNetworkMetadataError: Error, Equatable, Sendable {
    case noAddress
    case invalidIPv4Assignment
    case invalidIPv6Assignment
    case invalidMTU
    case invalidDNSServer
    case addressEqualsGateway
    case tooManyEntries
    case familyMismatch
}

/// A pushed IPv4 host address and its contiguous netmask.
public struct IPv4Assignment: Equatable, Sendable {
    public let address: IPAddressLiteral
    public let netmask: IPAddressLiteral

    public init(address: IPAddressLiteral, netmask: IPAddressLiteral) throws {
        guard address.family == .ipv4,
              netmask.family == .ipv4,
              AssignableAddress.isAssignable(address),
              Self.isContiguous(netmask.bytes)
        else {
            throw EngineNetworkMetadataError.invalidIPv4Assignment
        }
        self.address = address
        self.netmask = netmask
    }

    /// Ones followed by zeros, with at least one leading one.
    private static func isContiguous(_ bytes: [UInt8]) -> Bool {
        let mask = bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard mask != 0 else { return false }
        let inverted = ~mask
        return inverted & (inverted &+ 1) == 0
    }
}

/// A pushed IPv6 host address and its prefix length (1...128).
public struct IPv6Assignment: Equatable, Sendable {
    public let address: IPAddressLiteral
    public let prefixLength: UInt8

    public init(address: IPAddressLiteral, prefixLength: UInt8) throws {
        guard address.family == .ipv6,
              (1...128).contains(prefixLength),
              AssignableAddress.isAssignable(address)
        else {
            throw EngineNetworkMetadataError.invalidIPv6Assignment
        }
        self.address = address
        self.prefixLength = prefixLength
    }
}

/// The network settings a gateway pushed for one tunnel, validated
/// structurally. Cross-engine checks (another tunnel's address, another
/// interface's address) belong to the helper.
///
/// "Wire" means these exact key names in the `engine.status` result and in the
/// runner `up` and `metadata` frames, sorted by UTF-8 bytes.
public struct EngineNetworkMetadata: Equatable, Sendable {
    public static let wireKeys = [
        "defaultDomain", "dnsServers", "gatewayAddress", "ipv4", "ipv4SplitExclude",
        "ipv4SplitInclude", "ipv6", "ipv6SplitExclude", "ipv6SplitInclude", "mtu", "overflow", "splitDNSDomains",
    ]
    public static let ipv4Keys = ["address", "netmask"]
    public static let ipv6Keys = ["address", "prefixLength"]
    public static let maximumDNSServers = 3
    public static let maximumSplitDNSDomains = 32
    public static let maximumPrefixesPerList = 64
    public static let mtuRange: ClosedRange<UInt16> = 576...9_000
    public static let minimumIPv6MTU: UInt16 = 1_280

    /// At least one of the two is present.
    public let ipv4: IPv4Assignment?
    public let ipv6: IPv6Assignment?
    /// 576...9,000, and at least 1,280 when an IPv6 address is assigned.
    public let mtu: UInt16
    /// At most 3; never unspecified, multicast or the limited broadcast.
    public let dnsServers: [IPAddressLiteral]
    public let defaultDomain: DNSDomain?
    /// At most 32.
    public let splitDNSDomains: [DNSDomain]
    /// At most 64 each, family-checked.
    public let ipv4SplitInclude: [IPPrefix]
    public let ipv4SplitExclude: [IPPrefix]
    public let ipv6SplitInclude: [IPPrefix]
    public let ipv6SplitExclude: [IPPrefix]
    public let gatewayAddress: IPAddressLiteral
    /// Set when the engine had more entries than these bounds and dropped them.
    public let overflow: Bool

    public init(
        ipv4: IPv4Assignment?,
        ipv6: IPv6Assignment?,
        mtu: UInt16,
        dnsServers: [IPAddressLiteral],
        defaultDomain: DNSDomain?,
        splitDNSDomains: [DNSDomain],
        ipv4SplitInclude: [IPPrefix],
        ipv4SplitExclude: [IPPrefix],
        ipv6SplitInclude: [IPPrefix],
        ipv6SplitExclude: [IPPrefix],
        gatewayAddress: IPAddressLiteral,
        overflow: Bool
    ) throws {
        guard ipv4 != nil || ipv6 != nil else { throw EngineNetworkMetadataError.noAddress }
        guard ipv4?.address != gatewayAddress, ipv6?.address != gatewayAddress else {
            throw EngineNetworkMetadataError.addressEqualsGateway
        }
        guard Self.mtuRange.contains(mtu), ipv6 == nil || mtu >= Self.minimumIPv6MTU else {
            throw EngineNetworkMetadataError.invalidMTU
        }
        guard dnsServers.count <= Self.maximumDNSServers,
              splitDNSDomains.count <= Self.maximumSplitDNSDomains,
              [ipv4SplitInclude, ipv4SplitExclude, ipv6SplitInclude, ipv6SplitExclude].allSatisfy({
                  $0.count <= Self.maximumPrefixesPerList
              })
        else {
            throw EngineNetworkMetadataError.tooManyEntries
        }
        guard dnsServers.allSatisfy(Self.isUsableDNSServer) else {
            throw EngineNetworkMetadataError.invalidDNSServer
        }
        guard (ipv4SplitInclude + ipv4SplitExclude).allSatisfy({ $0.address.family == .ipv4 }),
              (ipv6SplitInclude + ipv6SplitExclude).allSatisfy({ $0.address.family == .ipv6 })
        else {
            throw EngineNetworkMetadataError.familyMismatch
        }

        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.mtu = mtu
        self.dnsServers = dnsServers
        self.defaultDomain = defaultDomain
        self.splitDNSDomains = splitDNSDomains
        self.ipv4SplitInclude = ipv4SplitInclude
        self.ipv4SplitExclude = ipv4SplitExclude
        self.ipv6SplitInclude = ipv6SplitInclude
        self.ipv6SplitExclude = ipv6SplitExclude
        self.gatewayAddress = gatewayAddress
        self.overflow = overflow
    }

    private static func isUsableDNSServer(_ address: IPAddressLiteral) -> Bool {
        let bytes = address.bytes
        switch address.family {
        case .ipv4:
            return bytes != [0, 0, 0, 0] && bytes != [255, 255, 255, 255] && !(224...239).contains(bytes[0])
        case .ipv6:
            return bytes.contains(where: { $0 != 0 }) && bytes[0] != 0xFF
        }
    }
}

/// The structural rule for a pushed host address: not unspecified, loopback,
/// multicast, limited broadcast, link-local, class E or IPv4-mapped.
enum AssignableAddress {
    static func isAssignable(_ address: IPAddressLiteral) -> Bool {
        let bytes = address.bytes
        switch address.family {
        case .ipv4:
            let first = bytes[0]
            return first != 0
                && first != 127
                && !(224...255).contains(first)
                && !(first == 169 && bytes[1] == 254)
        case .ipv6:
            let unspecified = bytes.allSatisfy { $0 == 0 }
            let loopback = bytes.dropLast().allSatisfy { $0 == 0 } && bytes[15] == 1
            let multicast = bytes[0] == 0xFF
            let linkLocal = bytes[0] == 0xFE && bytes[1] & 0xC0 == 0x80
            let mapped = bytes[0..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xFF && bytes[11] == 0xFF
            return !(unspecified || loopback || multicast || linkLocal || mapped)
        }
    }
}
