import Foundation

public enum NetworkSpikeDNSMatch: Sendable { case base, nested, emptyDefault, omitted }
/// `noSearch`: `SearchDomains` omitted, with the undocumented
/// `SupplementalMatchDomainsNoSearch` key set to 1 (lane only, never the product shape).
/// `nested`: `SearchDomains` with the nested domain, as a user's own setting would be written.
public enum NetworkSpikeSearch: Sendable { case omitted, empty, noSearch, nested }
public enum NetworkSpikeDNSFamily: Sendable { case ipv4, ipv6 }
public enum NetworkSpikeHost: Sendable {
    case first, second
    public var ipv4: String { self == .first ? "192.0.2.10" : "192.0.2.11" }
    public var ipv6: String { self == .first ? "2001:db8::10" : "2001:db8::11" }
}

public struct NetworkSpikeDNSConfiguration: Sendable {
    public let server: NetworkSpikeDNSServer
    public let family: NetworkSpikeDNSFamily
    public let match: NetworkSpikeDNSMatch
    public let order: UInt32
    public let matchOrder: UInt32
    public let search: NetworkSpikeSearch
    public let interface: NetworkSpikeInterfaceIdentity?
    /// The product's resolver entry: no SearchOrder or SearchDomains, and
    /// SupplementalMatchOrders fixed at 100000. Only measurement 9 uses it.
    public let productShape: Bool
    /// A separate candidate, never the product shape itself: the scoped
    /// product entry plus `ConfirmedServiceID` naming the service of the exact
    /// key it is written under (an undocumented configd trust input).
    public let confirmedService: Bool

    public init(server: NetworkSpikeDNSServer = .first, family: NetworkSpikeDNSFamily = .ipv4,
                match: NetworkSpikeDNSMatch = .base, order: UInt32 = 20_000, matchOrder: UInt32? = nil,
                search: NetworkSpikeSearch = .omitted, interface: NetworkSpikeInterfaceIdentity? = nil, productShape: Bool = false,
                confirmedService: Bool = false) throws {
        let matchOrder = productShape ? 100_000 : matchOrder ?? order
        guard matchOrder > 0, matchOrder <= 1_000_000, order > 0, order <= 1_000_000, interface == nil || (interface?.kind == .tunnel && interface?.index != 0),
              !productShape || (match == .base && [.omitted, .nested].contains(search)), search != .nested || productShape, search != .noSearch || match == .base,
              !confirmedService || (productShape && interface != nil) else {
            throw NetworkSpikeOwnershipError.bounds
        }
        self.server = server; self.family = family; self.match = match; self.order = order; self.matchOrder = matchOrder; self.search = search; self.interface = interface
        self.productShape = productShape; self.confirmedService = confirmedService
    }

    public func domain(nonce: NetworkSpikeNonce) -> String {
        (match == .nested ? "lab." : "") + nonce.label + ".a.test"
    }
    /// The explicit search domain, when there is one.
    public func searchDomain(nonce: NetworkSpikeNonce) -> String? { search == .nested ? "lab." + nonce.label + ".a.test" : nil }

    public func dictionary(nonce: NetworkSpikeNonce) -> [String: Any] {
        let address = family == .ipv4 ? server.ipv4.map(String.init).joined(separator: ".")
            : (server == .first ? "2001:db8::53" : "2001:db8::54")
        if productShape {
            var value: [String: Any] = ["ServerAddresses": [address], "SupplementalMatchDomains": [domain(nonce: nonce)], "SupplementalMatchOrders": [matchOrder]]
            if let interface { value["InterfaceName"] = interface.name }
            if let search = searchDomain(nonce: nonce) { value["SearchDomains"] = [search] }
            return value
        }
        var value: [String: Any] = ["ServerAddresses": [address], "SearchOrder": order]
        if match != .omitted {
            value["SupplementalMatchDomains"] = [match == .emptyDefault ? "" : domain(nonce: nonce)]
            value["SupplementalMatchOrders"] = [matchOrder]
        }
        switch search {
        case .omitted: break
        case .empty: value["SearchDomains"] = [String]()
        case .noSearch: value["SupplementalMatchDomainsNoSearch"] = 1
        case .nested: break // Only in the product shape, above.
        }
        if let interface { value["InterfaceName"] = interface.name }
        return value
    }
}

public enum NetworkSpikeStoreValue: Sendable {
    case dns(NetworkSpikeDNSConfiguration)
    case ipv4(interface: NetworkSpikeInterfaceIdentity, host: NetworkSpikeHost)
    public var entity: NetworkSpikeStoreEntity {
        switch self { case .dns: .dns; case .ipv4: .ipv4 }
    }
    /// `slot` is the slot of the key the value is written under; a trusted
    /// entry needs it to name that key's own service.
    public func dictionary(nonce: NetworkSpikeNonce, slot: UInt8? = nil) throws -> [String: Any] {
        switch self {
        case .dns(let configuration):
            var value = configuration.dictionary(nonce: nonce)
            if configuration.confirmedService {
                guard let slot, slot < 8 else { throw NetworkSpikeOwnershipError.storeSlot }
                value["ConfirmedServiceID"] = NetworkSpikeStoreIdentity.serviceID(nonce: nonce, slot: slot)
            }
            return value
        case .ipv4(let interface, let host):
            guard interface.kind == .tunnel, interface.index != 0 else { throw NetworkSpikeOwnershipError.interface }
            // No Router or OverridePrimary can be expressed by this value.
            return ["InterfaceName": interface.name, "Addresses": [host.ipv4], "SubnetMasks": ["255.255.255.255"]]
        }
    }
}
