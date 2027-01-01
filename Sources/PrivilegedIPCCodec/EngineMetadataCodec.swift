import Foundation
import PrivilegedIPC
import VPNCore

/// The wire form of ``EngineNetworkMetadata``, shared by the `engine.status`
/// result and the tunnel runner's `up` and `metadata` frames.
///
/// Every key in ``EngineNetworkMetadata/wireKeys`` is always present; an absent
/// assignment or domain is `null`. Decoding enforces the exact key sets, the
/// JSON types and every value grammar, then the structural rules of
/// ``EngineNetworkMetadata/init(ipv4:ipv6:mtu:dnsServers:defaultDomain:splitDNSDomains:ipv4SplitInclude:ipv4SplitExclude:ipv6SplitInclude:ipv6SplitExclude:gatewayAddress:overflow:)``.
///
/// `overflow` has one form per boundary (see ``OverflowForm``).
public enum EngineMetadataCodec {
    public enum OverflowForm: Sendable {
        /// Runner frames and the `engine.status` of a session with routes: a
        /// strictly sorted array of ``EngineNetworkOverflow`` tokens, and the
        /// search names that are not used and the offers of all traffic;
        /// anything else is refused.
        case kinds
        /// The `engine.status` of a plain v2 session: a Boolean, true when any
        /// kind is set, and no unused names or offers, so an app that reads only the
        /// aggregate decodes every helper reply. Decoding cannot tell which kind it was: true becomes the conservative
        /// ``EngineNetworkOverflow/routePrefixes``, which no route or DNS
        /// plan accepts.
        case aggregate
    }

    public static func payload(_ metadata: EngineNetworkMetadata, overflow form: OverflowForm) -> JSONValue {
        var members: [String: JSONValue] = [
            "defaultDomain": metadata.defaultDomain.map { .string($0.rawValue) } ?? .null,
            "dnsServers": .array(metadata.dnsServers.map { .string($0.rawValue) }),
            "gatewayAddress": .string(metadata.gatewayAddress.rawValue),
            "ipv4": metadata.ipv4.map { assignment in
                .object([
                    "address": .string(assignment.address.rawValue),
                    "netmask": .string(assignment.netmask.rawValue),
                ])
            } ?? .null,
            "ipv4SplitExclude": prefixes(metadata.ipv4SplitExclude),
            "ipv4SplitInclude": prefixes(metadata.ipv4SplitInclude),
            "ipv6": metadata.ipv6.map { assignment in
                .object([
                    "address": .string(assignment.address.rawValue),
                    "prefixLength": .number(String(assignment.prefixLength)),
                ])
            } ?? .null,
            "ipv6SplitExclude": prefixes(metadata.ipv6SplitExclude),
            "ipv6SplitInclude": prefixes(metadata.ipv6SplitInclude),
            "mtu": CodecScalars.numberToken(metadata.mtu),
            "overflow": overflowPayload(metadata.overflow, form),
            "splitDNSDomains": .array(metadata.splitDNSDomains.map { .string($0.rawValue) }),
        ]
        if form == .kinds {
            members["unusedSearchDomains"] = .array(metadata.unusedSearchDomains.map { .string($0.rawValue) })
            members["moreUnusedSearchDomains"] = .bool(metadata.moreUnusedSearchDomains)
            members["allTrafficIPv4"] = .string(metadata.allTrafficIPv4.rawValue)
            members["allTrafficIPv6"] = .string(metadata.allTrafficIPv6.rawValue)
        }
        return .object(members)
    }

    /// The metadata a wire value carries, or nil when any key, type, grammar or
    /// structural rule fails.
    public static func decode(_ value: JSONValue, overflow form: OverflowForm) -> EngineNetworkMetadata? {
        guard value.objectKeys == Set(form == .kinds ? EngineNetworkMetadata.wireKeys : EngineNetworkMetadata.plainWireKeys),
              let gatewayAddress = value.member("gatewayAddress").flatMap(literal),
              let mtu = value.member("mtu").flatMap(CodecScalars.uint16(from:)),
              let overflow = value.member("overflow").flatMap({ decodeOverflow($0, form) }),
              let dnsServers = value.member("dnsServers").flatMap({ list($0, literal) }),
              let splitDNSDomains = value.member("splitDNSDomains").flatMap({ list($0, domain) }),
              let ipv4SplitInclude = value.member("ipv4SplitInclude").flatMap({ list($0, prefix) }),
              let ipv4SplitExclude = value.member("ipv4SplitExclude").flatMap({ list($0, prefix) }),
              let ipv6SplitInclude = value.member("ipv6SplitInclude").flatMap({ list($0, prefix) }),
              let ipv6SplitExclude = value.member("ipv6SplitExclude").flatMap({ list($0, prefix) }),
              let defaultDomain = value.member("defaultDomain").flatMap({ nullable($0, domain) }),
              let ipv4 = value.member("ipv4").flatMap({ nullable($0, ipv4Assignment) }),
              let ipv6 = value.member("ipv6").flatMap({ nullable($0, ipv6Assignment) })
        else {
            return nil
        }
        var unused: [DNSDomain] = [], more = false, offers = (ipv4: AllTrafficOffer.unclear, ipv6: AllTrafficOffer.unclear)
        if form == .kinds {
            guard let names = value.member("unusedSearchDomains").flatMap({ list($0, domain) }),
                  case .bool(let mark)? = value.member("moreUnusedSearchDomains"),
                  let ipv4Offer = value.member("allTrafficIPv4").flatMap(offer),
                  let ipv6Offer = value.member("allTrafficIPv6").flatMap(offer) else { return nil }
            (unused, more, offers) = (names, mark, (ipv4Offer, ipv6Offer))
        }
        return try? EngineNetworkMetadata(
            ipv4: ipv4,
            ipv6: ipv6,
            mtu: mtu,
            dnsServers: dnsServers,
            defaultDomain: defaultDomain,
            splitDNSDomains: splitDNSDomains,
            ipv4SplitInclude: ipv4SplitInclude,
            ipv4SplitExclude: ipv4SplitExclude,
            ipv6SplitInclude: ipv6SplitInclude,
            ipv6SplitExclude: ipv6SplitExclude,
            gatewayAddress: gatewayAddress,
            overflow: overflow,
            unusedSearchDomains: unused,
            moreUnusedSearchDomains: more,
            allTrafficIPv4: offers.ipv4,
            allTrafficIPv6: offers.ipv6
        )
    }

    private static func offer(_ value: JSONValue) -> AllTrafficOffer? {
        CodecScalars.string(from: value).flatMap(AllTrafficOffer.init(rawValue:))
    }

    // MARK: Helpers

    private static func overflowPayload(_ overflow: EngineNetworkOverflow, _ form: OverflowForm) -> JSONValue {
        switch form {
        case .kinds: .array(overflow.tokens.map { .string($0) })
        case .aggregate: .bool(!overflow.isEmpty)
        }
    }

    private static func decodeOverflow(_ value: JSONValue, _ form: OverflowForm) -> EngineNetworkOverflow? {
        switch (form, value) {
        case (.kinds, .array(let elements)):
            guard elements.count <= EngineNetworkOverflow.wireTokens.count,
                  let tokens = list(value, CodecScalars.string(from:)) else { return nil }
            return EngineNetworkOverflow(tokens: tokens)
        case (.aggregate, .bool(let any)):
            return any ? .routePrefixes : []
        default:
            return nil
        }
    }

    private static func prefixes(_ prefixes: [IPPrefix]) -> JSONValue {
        .array(prefixes.map { .string($0.rawValue) })
    }

    private static func literal(_ value: JSONValue) -> IPAddressLiteral? {
        CodecScalars.string(from: value).flatMap(IPAddressLiteral.init(rawValue:))
    }

    private static func domain(_ value: JSONValue) -> DNSDomain? {
        CodecScalars.string(from: value).flatMap(DNSDomain.init(rawValue:))
    }

    private static func prefix(_ value: JSONValue) -> IPPrefix? {
        CodecScalars.string(from: value).flatMap(IPPrefix.init(rawValue:))
    }

    private static func ipv4Assignment(_ value: JSONValue) -> IPv4Assignment? {
        guard value.objectKeys == Set(EngineNetworkMetadata.ipv4Keys),
              let address = value.member("address").flatMap(literal),
              let netmask = value.member("netmask").flatMap(literal)
        else {
            return nil
        }
        return try? IPv4Assignment(address: address, netmask: netmask)
    }

    private static func ipv6Assignment(_ value: JSONValue) -> IPv6Assignment? {
        guard value.objectKeys == Set(EngineNetworkMetadata.ipv6Keys),
              let address = value.member("address").flatMap(literal),
              let length = value.member("prefixLength").flatMap(CodecScalars.uint16(from:)),
              length <= UInt16(UInt8.max)
        else {
            return nil
        }
        return try? IPv6Assignment(address: address, prefixLength: UInt8(length))
    }

    /// Every element decoded, or nil when the value is not an array or any
    /// element fails.
    private static func list<Element>(_ value: JSONValue, _ element: (JSONValue) -> Element?) -> [Element]? {
        guard case .array(let elements) = value else { return nil }
        var decoded: [Element] = []
        decoded.reserveCapacity(elements.count)
        for raw in elements {
            guard let item = element(raw) else { return nil }
            decoded.append(item)
        }
        return decoded
    }

    /// `.some(nil)` for JSON null, `.some(value)` for a valid value, nil when
    /// invalid.
    private static func nullable<Element>(_ value: JSONValue, _ element: (JSONValue) -> Element?) -> Element?? {
        if case .null = value { return .some(nil) }
        guard let decoded = element(value) else { return nil }
        return .some(decoded)
    }
}
