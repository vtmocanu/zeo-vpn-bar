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
    /// An overflow bit outside the known kinds, which no wire form could carry.
    case unknownOverflowKind
    /// An unused search name that is there twice or is used, or the mark for
    /// more of them beside a list that is not full.
    case invalidUnusedSearchDomains
    /// An offer of all traffic for a family without an address, or beside
    /// routes that were cut off.
    case invalidTrafficOffer
}

/// Whether the server offered to carry all traffic of one address family. A
/// fact about what it sent: no route follows from it.
public enum AllTrafficOffer: String, CaseIterable, Sendable {
    /// A route for every address of the family, as one or as its two halves,
    /// or the server's word for it.
    case explicit
    /// No list of routes at all, where the protocol says that this means
    /// everything.
    case byProtocol
    /// The server sent what it carries, and that is not everything. Also a
    /// family without an address.
    case none
    /// What was sent does not tell, or something of it is lost. No offer.
    case unclear

    public var isOffered: Bool { self == .explicit || self == .byProtocol }

    /// Whether these routes cover every address of the family.
    public static func coversEverything(_ routes: [IPPrefix], _ family: IPAddressLiteral.Family) -> Bool {
        let (whole, halves): (String, Set<String>) = switch family {
        case .ipv4: ("0.0.0.0/0", ["0.0.0.0/1", "128.0.0.0/1"])
        case .ipv6: ("::/0", ["::/1", "8000::/1"])
        }
        let sent = Set(routes.map(\.rawValue))
        return sent.contains(whole) || sent.isSuperset(of: halves)
    }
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

/// What an engine dropped because the gateway pushed more than
/// ``EngineNetworkMetadata``'s bounds. Empty when nothing was dropped.
public struct EngineNetworkOverflow: OptionSet, Hashable, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    /// More DNS servers than ``EngineNetworkMetadata/maximumDNSServers``, or
    /// the pushed-option scan that counts them hit its bound.
    public static let dnsServers = Self(rawValue: 1 << 0)
    /// More split DNS domains than ``EngineNetworkMetadata/maximumSplitDNSDomains``.
    public static let splitDNSDomains = Self(rawValue: 1 << 1)
    /// A split include or exclude list, of either family, was truncated: the
    /// received routes are incomplete.
    public static let routePrefixes = Self(rawValue: 1 << 2)
    /// More than one search suffix; only the first is used. The others are
    /// in ``EngineNetworkMetadata/unusedSearchDomains``.
    public static let searchDomains = Self(rawValue: 1 << 3)

    /// Every known kind.
    public static let known: Self = [.dnsServers, .splitDNSDomains, .routePrefixes, .searchDomains]

    /// Every kind with its wire token, sorted by token bytes.
    public static let wireTokens: [(kind: Self, token: String)] = [
        (.dnsServers, "dnsServers"), (.routePrefixes, "routePrefixes"),
        (.searchDomains, "searchDomains"), (.splitDNSDomains, "splitDNSDomains"),
    ]

    /// The set's tokens, sorted by bytes.
    public var tokens: [String] { Self.wireTokens.filter { contains($0.kind) }.map(\.token) }

    /// The set named by strictly sorted, unique, known tokens; nil otherwise.
    public init?(tokens: [String]) {
        var set: Self = []
        var previous: String?
        for token in tokens {
            guard previous.map({ Array($0.utf8).lexicographicallyPrecedes(Array(token.utf8)) }) ?? true,
                  let kind = Self.wireTokens.first(where: { $0.token == token })?.kind else { return nil }
            set.insert(kind)
            previous = token
        }
        self = set
    }
}

/// The network settings a gateway pushed for one tunnel, validated
/// structurally. Cross-engine checks (another tunnel's address, another
/// interface's address) belong to the helper.
///
/// "Wire" means these exact key names in the `engine.status` result of a
/// session with routes and in the runner `up` and `metadata` frames, sorted by
/// UTF-8 bytes. A plain v2 status has ``plainWireKeys``.
public struct EngineNetworkMetadata: Equatable, Sendable {
    public static let wireKeys = [
        "allTrafficIPv4", "allTrafficIPv6", "defaultDomain", "dnsServers", "gatewayAddress", "ipv4", "ipv4SplitExclude",
        "ipv4SplitInclude", "ipv6", "ipv6SplitExclude", "ipv6SplitInclude", "moreUnusedSearchDomains", "mtu",
        "overflow", "splitDNSDomains", "unusedSearchDomains",
    ]
    /// What an app or helper from before ``unusedSearchDomains`` reads.
    public static let plainWireKeys = wireKeys.filter {
        !["allTrafficIPv4", "allTrafficIPv6", "moreUnusedSearchDomains", "unusedSearchDomains"].contains($0)
    }
    public static let ipv4Keys = ["address", "netmask"]
    public static let ipv6Keys = ["address", "prefixLength"]
    public static let maximumDNSServers = 3
    public static let maximumSplitDNSDomains = 32
    public static let maximumUnusedSearchDomains = 32
    /// All of them together. They are only shown, and a full status of a VPN
    /// with every other list at its longest still has to fit into one frame.
    public static let maximumUnusedSearchDomainBytes = 1_024
    public static let maximumPrefixesPerList = 64
    public static let mtuRange: ClosedRange<UInt16> = 576...9_000
    public static let minimumIPv6MTU: UInt16 = 1_280

    /// At least one of the two is present.
    public let ipv4: IPv4Assignment?
    public let ipv6: IPv6Assignment?
    /// 576...9,000, and at least 1,280 when an IPv6 address is assigned.
    public let mtu: UInt16
    /// At most 3; never unspecified, multicast or the limited broadcast.
    public private(set) var dnsServers: [IPAddressLiteral]
    public private(set) var defaultDomain: DNSDomain?
    /// At most 32.
    public private(set) var splitDNSDomains: [DNSDomain]
    /// At most 64 each, family-checked.
    public private(set) var ipv4SplitInclude: [IPPrefix]
    public let ipv4SplitExclude: [IPPrefix]
    public private(set) var ipv6SplitInclude: [IPPrefix]
    public let ipv6SplitExclude: [IPPrefix]
    public let gatewayAddress: IPAddressLiteral
    /// What the engine dropped because the gateway pushed more entries than
    /// these bounds; empty when nothing was dropped.
    public private(set) var overflow: EngineNetworkOverflow
    /// Search names that the gateway sent and nothing uses, in its order: not
    /// the default domain, no split name, each once, as many as
    /// ``hasRoom(for:beside:)`` lets in. For display only; no plan and no
    /// approval reads them.
    public let unusedSearchDomains: [DNSDomain]
    /// The gateway sent more of them than are kept.
    public let moreUnusedSearchDomains: Bool
    /// What the server offered for each family. For display only; no plan and
    /// no approval reads them.
    public private(set) var allTrafficIPv4: AllTrafficOffer
    public private(set) var allTrafficIPv6: AllTrafficOffer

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
        overflow: EngineNetworkOverflow,
        unusedSearchDomains: [DNSDomain] = [],
        moreUnusedSearchDomains: Bool = false,
        allTrafficIPv4: AllTrafficOffer = .unclear,
        allTrafficIPv6: AllTrafficOffer = .unclear
    ) throws {
        // An unknown bit would encode as no token and reach the helper as [].
        guard EngineNetworkOverflow.known.isSuperset(of: overflow) else { throw EngineNetworkMetadataError.unknownOverflowKind }
        guard ipv4 != nil || ipv6 != nil else { throw EngineNetworkMetadataError.noAddress }
        guard ipv4?.address != gatewayAddress, ipv6?.address != gatewayAddress else {
            throw EngineNetworkMetadataError.addressEqualsGateway
        }
        guard Self.mtuRange.contains(mtu), ipv6 == nil || mtu >= Self.minimumIPv6MTU else {
            throw EngineNetworkMetadataError.invalidMTU
        }
        guard dnsServers.count <= Self.maximumDNSServers,
              splitDNSDomains.count <= Self.maximumSplitDNSDomains,
              unusedSearchDomains.count <= Self.maximumUnusedSearchDomains,
              Self.bytes(of: unusedSearchDomains) <= Self.maximumUnusedSearchDomainBytes,
              [ipv4SplitInclude, ipv4SplitExclude, ipv6SplitInclude, ipv6SplitExclude].allSatisfy({
                  $0.count <= Self.maximumPrefixesPerList
              })
        else {
            throw EngineNetworkMetadataError.tooManyEntries
        }
        let unused = Set(unusedSearchDomains)
        guard unused.count == unusedSearchDomains.count, unused.isDisjoint(with: splitDNSDomains),
              defaultDomain.map({ !unused.contains($0) }) ?? true,
              // One was left out only when it had no room.
              !moreUnusedSearchDomains || !Self.hasRoom(for: DNSDomain.maximumBytes, beside: unusedSearchDomains)
        else {
            throw EngineNetworkMetadataError.invalidUnusedSearchDomains
        }
        for (offer, hasAddress) in [(allTrafficIPv4, ipv4 != nil), (allTrafficIPv6, ipv6 != nil)] where offer.isOffered {
            guard hasAddress, !overflow.contains(.routePrefixes) else { throw EngineNetworkMetadataError.invalidTrafficOffer }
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
        self.unusedSearchDomains = unusedSearchDomains
        self.moreUnusedSearchDomains = moreUnusedSearchDomains
        self.allTrafficIPv4 = allTrafficIPv4
        self.allTrafficIPv6 = allTrafficIPv6
    }

    /// Whether one more unused search name of that many bytes is kept.
    public static func hasRoom(for bytes: Int, beside names: [DNSDomain]) -> Bool {
        names.count < maximumUnusedSearchDomains && self.bytes(of: names) + bytes <= maximumUnusedSearchDomainBytes
    }

    private static func bytes(of names: [DNSDomain]) -> Int { names.reduce(0) { $0 + $1.rawValue.utf8.count } }

    /// The same settings with the DNS servers of the profile's policy in place
    /// of the gateway's, and without the gateway's routes or names if the
    /// policy does not use them; otherwise exactly these. The gateway's
    /// excludes stay, and so does the mark of a cut route list, which can
    /// have lost excludes.
    public func using(dnsServersOf policy: [IPAddressLiteral], gatewayRoutes: Bool = true, gatewayNames: Bool = true) throws -> Self {
        var used = self
        if !policy.isEmpty {
            used.dnsServers = try NetworkPolicy.validatedServers(policy)
            used.overflow.remove(.dnsServers)
        }
        if !gatewayRoutes {
            used.ipv4SplitInclude = []
            used.ipv6SplitInclude = []
        }
        if !gatewayNames {
            used.defaultDomain = nil
            used.splitDNSDomains = []
            used.overflow.remove(.splitDNSDomains)
        }
        return used
    }

    /// The same settings with other offers. One that these settings cannot
    /// have, without an address of its family or with a cut list of routes, is
    /// unclear, as the initializer would refuse it.
    public func offering(ipv4: AllTrafficOffer, ipv6: AllTrafficOffer) -> Self {
        var value = self
        func possible(_ offer: AllTrafficOffer, _ hasAddress: Bool) -> AllTrafficOffer {
            offer.isOffered && (!hasAddress || overflow.contains(.routePrefixes)) ? .unclear : offer
        }
        value.allTrafficIPv4 = possible(ipv4, self.ipv4 != nil)
        value.allTrafficIPv6 = possible(ipv6, self.ipv6 != nil)
        return value
    }

    /// For comparisons: another offer alone is no other setting.
    public func withoutOffers() -> Self {
        var value = self
        (value.allTrafficIPv4, value.allTrafficIPv6) = (.unclear, .unclear)
        return value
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
