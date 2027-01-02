import Darwin
import VPNCore

/// What the server's settings amount to, for the helper and for the user.
public struct OpenVPNNetworkReport: Equatable, Sendable {
    public private(set) var metadata: EngineNetworkMetadata
    /// The server sent a route that is too wide to be applied, or wants to
    /// carry all traffic. Whether it offered that is in the metadata, for each
    /// family; this is also true for half of the addresses.
    public private(set) var hasWideRoute: Bool
    /// No route is applied but those to the VPN's own networks, and none was
    /// unreadable. One that was too wide may have come: see `hasWideRoute`.
    public let hasOnlyOwnNetworks: Bool
    /// Routes that could not be read, for example with a name in place of an
    /// address. The others are applied.
    public let unreadableRoutes: Int
    /// Proxy settings and WINS servers that were left out.
    public let otherOmissions: Int
    /// The server wants IPv4, IPv6 or DNS outside the VPN blocked. Not applied.
    public let wantsBlocking: Bool

    /// Whether nothing differs but what the server offers about all traffic. A
    /// route too wide to be applied, or the wish to carry everything, is part of
    /// the offer: it changes no route.
    func hasSameSettings(as other: Self) -> Bool {
        var (mine, others) = (self, other)
        (mine.metadata, others.metadata) = (metadata.withoutOffers(), other.metadata.withoutOffers())
        (mine.hasWideRoute, others.hasWideRoute) = (false, false)
        return mine == others
    }
}

/// Collects one set of settings from the library's calls. A value that has no
/// valid form refuses the set; more values than the limits are dropped and
/// marked as such.
struct NetworkCollector {
    /// The library's default when neither side names a size.
    static let defaultMTU: UInt16 = 1_500

    private let gateway: IPAddressLiteral
    private let host: String?
    private var ipv4: IPv4Assignment?
    private var ipv6: IPv6Assignment?
    private var ownNetworks: [IPPrefix] = []
    private var mtu = Self.defaultMTU
    private var included: [IPPrefix] = []
    private var excluded: [IPPrefix] = []
    private var dnsServers: [IPAddressLiteral] = []
    private var domains: [DNSDomain] = []
    private var overflow: EngineNetworkOverflow = []
    private var hasWideRoute = false
    /// Those of length 0 and 1, at most six: only they can be everything.
    private var wideRoutes: Set<IPPrefix> = []
    private var redirected: Set<IPAddressLiteral.Family> = []
    /// A family with an exclusion that is too wide to be kept.
    private var wideExclusions: Set<IPAddressLiteral.Family> = []
    private var unreadableRoutes = 0
    /// The first one of each kind. One is enough to end the connection.
    private var unreadableIPv4Exclusion: String?
    private var unreadableIPv6Exclusion: String?
    private var otherOmissions = 0
    private var wantsBlocking = false

    /// `host` is the server's name in the settings.
    init(gateway: IPAddressLiteral, host: String? = nil) {
        self.gateway = gateway
        self.host = host
    }

    func isServer(_ address: String) -> Bool { address == gateway.rawValue }

    mutating func address(_ text: String, prefix: Int, isIPv6: Bool) -> Bool {
        guard let address = IPAddressLiteral(rawValue: text), (address.family == .ipv6) == isIPv6,
              let length = UInt8(exactly: prefix), let network = Self.network(of: address, length: length)
        else { return false }
        switch address.family {
        case .ipv4:
            guard ipv4 == nil, let mask = IPAddressLiteral(rawValue: ConfigurationWriter.ipv4Netmask(length)),
                  let value = try? IPv4Assignment(address: address, netmask: mask) else { return false }
            ipv4 = value
        case .ipv6:
            guard ipv6 == nil, let value = try? IPv6Assignment(address: address, prefixLength: length) else { return false }
            ipv6 = value
        }
        ownNetworks.append(network)
        return true
    }

    mutating func route(_ text: String, prefix: Int, isIPv6: Bool, isExcluded: Bool) -> Bool {
        guard let value = IPPrefix(rawValue: "\(text)/\(prefix)"), (value.address.family == .ipv6) == isIPv6 else {
            return false
        }
        // A route to everything, or to a large part of it, is the same wish as
        // redirect-gateway. The helper takes no wider route than this.
        if value.length < (isIPv6 ? 16 : 8) {
            if isExcluded {
                wideExclusions.insert(value.address.family)
            } else {
                hasWideRoute = true
                if value.length <= 1 { wideRoutes.insert(value) }
            }
            return true
        }
        insert(value, into: isExcluded ? \.excluded : \.included)
        return true
    }

    /// The library names only a family that the tunnel has an address of.
    mutating func defaultRoute(ipv4: Bool, ipv6: Bool) {
        hasWideRoute = true
        if ipv4 { redirected.insert(.ipv4) }
        if ipv6 { redirected.insert(.ipv6) }
    }

    /// Never by the protocol: a server without a word about it offers nothing.
    /// A lost route can be an exception of the offer, so then it is unclear.
    /// So is one with an exclusion that the metadata does not name, because it
    /// lies in no route that is applied. The way to the server is no such loss:
    /// the helper keeps it outside anyway.
    private func offer(_ family: IPAddressLiteral.Family, hasAddress: Bool) -> AllTrafficOffer {
        guard hasAddress else { return .none }
        guard unreadableRoutes == 0, !overflow.contains(.routePrefixes), !wideExclusions.contains(family) else { return .unclear }
        let isLost = excluded.contains { range in
            range.address.family == family && !(range.address == gateway && range.length == gateway.bitWidth)
                && !included.contains { $0.contains(range) }
        }
        guard redirected.contains(family) || AllTrafficOffer.coversEverything(Array(wideRoutes), family) else { return .none }
        return isLost ? .unclear : .explicit
    }

    mutating func dnsServer(_ text: String) -> Bool {
        guard let value = IPAddressLiteral(rawValue: text) else { return false }
        guard !dnsServers.contains(value) else { return true }
        if dnsServers.count < EngineNetworkMetadata.maximumDNSServers { dnsServers.append(value) } else { overflow.insert(.dnsServers) }
        return true
    }

    /// A name that is not a plain domain is left out and marked: it could
    /// never be answered, and it is no reason to lose the connection.
    mutating func dnsDomain(_ text: String) {
        let trimmed = text.hasSuffix(".") ? String(text.dropLast()) : text
        guard let value = DNSDomain(rawValue: trimmed.lowercased()) else {
            overflow.insert(.splitDNSDomains)
            return
        }
        guard !domains.contains(value) else { return }
        if domains.count < EngineNetworkMetadata.maximumSplitDNSDomains { domains.append(value) } else { overflow.insert(.splitDNSDomains) }
    }

    mutating func setMTU(_ value: Int) -> Bool {
        guard let value = UInt16(exactly: value), EngineNetworkMetadata.mtuRange.contains(value) else { return false }
        mtu = value
        return true
    }

    /// The texts are the server's. `isPlain` when nothing else can be meant by
    /// them than one exclusion with this address and this mask.
    mutating func unreadRoute(_ address: String, mask: String, isIPv6: Bool, isExcluded: Bool, isPlain: Bool = true) {
        unreadableRoutes += 1
        guard isExcluded else { return }
        let isOneAddress = ["", "default", "255.255.255.255"].contains(mask)
        let range = isOneAddress ? address : address + " " + mask
        if isIPv6 {
            unreadableIPv6Exclusion = unreadableIPv6Exclusion ?? range
            return
        }
        // The helper keeps the way to the server outside the VPN anyway.
        if isPlain, isOneAddress, [gateway.rawValue, host?.lowercased()].contains(address.lowercased()) { return }
        unreadableIPv4Exclusion = unreadableIPv4Exclusion ?? range
    }

    /// What the server keeps out of a route of its own that is applied, and
    /// that could not be read: without it the traffic would go into the VPN.
    /// Nil when it changes nothing, because no such route is applied.
    var unreadableExclusion: String? {
        func isApplied(_ family: IPAddressLiteral.Family) -> Bool {
            included.contains { $0.address.family == family && !ownNetworks.contains($0) }
        }
        if let unreadableIPv4Exclusion, isApplied(.ipv4) { return unreadableIPv4Exclusion }
        if let unreadableIPv6Exclusion, isApplied(.ipv6) { return unreadableIPv6Exclusion }
        return nil
    }

    mutating func omittedDNS() { overflow.insert(.dnsServers) }
    mutating func omittedDomain() { overflow.insert(.splitDNSDomains) }
    mutating func omittedOther() { otherOmissions += 1 }
    mutating func omittedBlock() { wantsBlocking = true }

    mutating func report() throws -> OpenVPNNetworkReport {
        // The tunnel's own network is a route like any other here. With it the
        // list is never empty, and an empty one could be read as "everything".
        let hasOnlyOwnNetworks = included.allSatisfy(ownNetworks.contains) && unreadableRoutes == 0
        for network in ownNetworks where network.length > 0 { insert(network, into: \.included) }
        let excluded = effectiveExclusions()
        let metadata = try EngineNetworkMetadata(
            ipv4: ipv4, ipv6: ipv6, mtu: mtu, dnsServers: dnsServers, defaultDomain: nil, splitDNSDomains: domains,
            ipv4SplitInclude: included.filter { $0.address.family == .ipv4 },
            ipv4SplitExclude: excluded.filter { $0.address.family == .ipv4 },
            ipv6SplitInclude: included.filter { $0.address.family == .ipv6 },
            ipv6SplitExclude: excluded.filter { $0.address.family == .ipv6 },
            gatewayAddress: gateway, overflow: overflow,
            allTrafficIPv4: offer(.ipv4, hasAddress: ipv4 != nil), allTrafficIPv6: offer(.ipv6, hasAddress: ipv6 != nil)
        )
        return OpenVPNNetworkReport(
            metadata: metadata, hasWideRoute: hasWideRoute, hasOnlyOwnNetworks: hasOnlyOwnNetworks,
            unreadableRoutes: unreadableRoutes, otherOmissions: otherOmissions, wantsBlocking: wantsBlocking)
    }

    /// In OpenVPN the narrower route wins. The helper takes every excluded
    /// range out of every included one, so the ranges are changed to mean the
    /// same there: one inside no included range is dropped, and one with
    /// narrower included ranges inside is split around them.
    private mutating func effectiveExclusions() -> [IPPrefix] {
        let limit = EngineNetworkMetadata.maximumPrefixesPerList
        var result: [IPPrefix] = []
        for range in excluded where included.contains(where: { $0.contains(range) }) {
            let holes = included.filter { $0.length > range.length && range.contains($0) }
            var parts: [IPPrefix] = []
            Self.split(range, around: holes, limit: limit, into: &parts)
            for part in parts where !result.contains(part) {
                guard result.count(where: { $0.address.family == part.address.family }) < limit else {
                    // Without all of them, traffic would go the wrong way.
                    overflow.insert(.routePrefixes)
                    return result
                }
                result.append(part)
            }
        }
        return result
    }

    /// Stops after one part more than `limit`, so that a server cannot ask for
    /// much work.
    private static func split(_ range: IPPrefix, around holes: [IPPrefix], limit: Int, into parts: inout [IPPrefix]) {
        guard parts.count <= limit, !holes.contains(where: { $0.contains(range) }) else { return }
        let inside = holes.filter { range.contains($0) }
        guard !inside.isEmpty else {
            parts.append(range)
            return
        }
        for half in halves(of: range) { split(half, around: inside, limit: limit, into: &parts) }
    }

    private static func halves(of range: IPPrefix) -> [IPPrefix] {
        var upper = range.address.bytes
        upper[Int(range.length) / 8] |= 0x80 >> UInt8(range.length % 8)
        return [range.address.bytes, upper].compactMap { prefix($0, range.address.family, length: range.length + 1) }
    }

    private mutating func insert(_ value: IPPrefix, into list: WritableKeyPath<Self, [IPPrefix]>) {
        guard !self[keyPath: list].contains(value) else { return }
        let sameFamily = self[keyPath: list].count { $0.address.family == value.address.family }
        guard sameFamily < EngineNetworkMetadata.maximumPrefixesPerList else {
            overflow.insert(.routePrefixes)
            return
        }
        self[keyPath: list].append(value)
    }

    static func network(of address: IPAddressLiteral, length: UInt8) -> IPPrefix? {
        guard length <= address.bitWidth else { return nil }
        var bytes = address.bytes
        for bit in Int(length)..<Int(address.bitWidth) { bytes[bit / 8] &= ~(0x80 >> UInt8(bit % 8)) }
        return prefix(bytes, address.family, length: length)
    }

    private static func prefix(_ bytes: [UInt8], _ family: IPAddressLiteral.Family, length: UInt8) -> IPPrefix? {
        let family = family == .ipv4 ? AF_INET : AF_INET6
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(family, bytes, &text, socklen_t(text.count)) != nil else { return nil }
        return IPPrefix(rawValue: "\(String(decoding: text.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self))/\(length)")
    }
}
