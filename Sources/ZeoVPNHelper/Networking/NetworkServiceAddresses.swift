import Darwin
import Foundation
import SystemConfiguration
import VPNCore

/// The addresses of this Mac's DNS servers and routers, which a tunnel must
/// not get as its own address. Throws when they cannot be told; an empty set
/// means that there are none.
protocol NetworkServiceReader: Sendable {
    func addresses() throws(NetworkServiceAddresses.Unreadable) -> Set<IPAddressLiteral>
}

/// Reads the system configuration only; it never sees a route.
struct SystemNetworkServiceReader: NetworkServiceReader {
    func addresses() throws(NetworkServiceAddresses.Unreadable) -> Set<IPAddressLiteral> {
        // One call, so all values are from the same moment. Without a match
        // the result is an empty dictionary, not nil.
        guard let store = SCDynamicStoreCreate(nil, "zeovpn-helper-services" as CFString, nil, nil),
              let values = SCDynamicStoreCopyMultiple(store, nil, NetworkServiceAddresses.patterns as CFArray) as? [String: Any]
        else { throw .settings }
        return try NetworkServiceAddresses.collect(values)
    }
}

struct UnknownNetworkServiceReader: NetworkServiceReader {
    func addresses() throws(NetworkServiceAddresses.Unreadable) -> Set<IPAddressLiteral> { throw .settings }
}

enum NetworkServiceAddresses {
    /// Which kind of entry could not be read. It never carries an address or
    /// the name of a service.
    enum Unreadable: Error, Equatable, CaseIterable {
        case settings, globalDNS, globalRouter, serviceDNS, serviceRouter

        var diagnostic: String {
            let entry = switch self {
            case .settings: "the network settings"
            case .globalDNS: "the DNS servers in use"
            case .globalRouter: "the router in use"
            case .serviceDNS: "the DNS servers of an active network connection"
            case .serviceRouter: "the router of an active network connection"
            }
            return "helper: could not read \(entry) of this Mac, so the tunnel address could not be checked"
        }
    }

    static let patterns = [
        "State:/Network/Global/(DNS|IPv4|IPv6)",
        "(State|Setup):/Network/Service/[^/]+/(DNS|IPv4|IPv6)",
    ]

    /// Collects from one snapshot, by key:
    /// - the global DNS servers and routers;
    /// - for each active service (one with a State address entry) the DNS
    ///   servers and routers of State and of Setup, since macOS uses both;
    /// - the State DNS servers of every other service, such as another VPN
    ///   program's.
    /// An entry of the first two kinds that cannot be read throws. One of
    /// the third is left out: it must not block every connection.
    static func collect(_ values: [String: Any]) throws(Unreadable) -> Set<IPAddressLiteral> {
        var services: Set<String> = [], active: Set<String> = []
        for key in values.keys {
            let parts = key.split(separator: "/").map(String.init)
            guard parts.count == 5, parts[2] == "Service" else { continue }
            services.insert(parts[3])
            if parts[0] == "State:", parts[4] != "DNS" { active.insert(parts[3]) }
        }

        var result = try servers(values["State:/Network/Global/DNS"], or: .globalDNS)
        for family in ["IPv4", "IPv6"] {
            guard let value = values["State:/Network/Global/" + family] else { continue }
            guard let entry = value as? [String: Any] else { throw .globalRouter }
            // Whose router it is; its own addresses are in its State entry.
            let primary = entry["PrimaryService"] as? String
            let own = primary.map { ownAddresses(values["State:/Network/Service/\($0)/\(family)"]) } ?? []
            if let neighbour = try router(entry, or: .globalRouter), !own.contains(neighbour) { result.insert(neighbour) }
        }
        for service in services {
            let isActive = active.contains(service)
            let state = "State:/Network/Service/\(service)/", setup = "Setup:/Network/Service/\(service)/"
            do {
                result.formUnion(try servers(values[state + "DNS"], or: .serviceDNS))
            } catch {
                if isActive { throw error }
            }
            guard isActive else { continue }
            result.formUnion(try servers(values[setup + "DNS"], or: .serviceDNS))
            for family in ["IPv4", "IPv6"] {
                let own = ownAddresses(values[state + family])
                for value in [values[state + family], values[setup + family]].compactMap({ $0 }) {
                    guard let entry = value as? [String: Any] else { throw .serviceRouter }
                    if let neighbour = try router(entry, or: .serviceRouter), !own.contains(neighbour) {
                        result.insert(neighbour)
                    }
                }
            }
        }
        return result
    }

    private static func servers(_ value: Any?, or failure: Unreadable) throws(Unreadable) -> Set<IPAddressLiteral> {
        guard let value else { return [] }
        guard let entry = value as? [String: Any] else { throw failure }
        guard let raw = entry["ServerAddresses"] else { return [] }
        guard let texts = raw as? [String] else { throw failure }
        var result: Set<IPAddressLiteral> = []
        for text in texts {
            guard let literal = address(text) else { throw failure }
            result.insert(literal)
        }
        return result
    }

    private static func router(_ entry: [String: Any], or failure: Unreadable) throws(Unreadable) -> IPAddressLiteral? {
        guard let raw = entry["Router"] else { return nil }
        guard let text = raw as? String, let literal = address(text) else { throw failure }
        return literal
    }

    /// A tunnel program may enter its own address as its router, and the
    /// entry can outlive the program. That is no neighbour; while the address
    /// is on an interface, the interface check refuses it.
    private static func ownAddresses(_ value: Any?) -> Set<IPAddressLiteral> {
        let texts = (value as? [String: Any])?["Addresses"] as? [String] ?? []
        return Set(texts.compactMap(address))
    }

    /// Any spelling the system accepts, in its canonical form and without
    /// the zone of a link-local IPv6 address.
    static func address(_ text: String) -> IPAddressLiteral? {
        let parts = text.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        if parts.count == 1, let literal = IPAddressLiteral(rawValue: text) { return literal }
        var bytes = in6_addr()
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_pton(AF_INET6, parts[0], &bytes) == 1,
              inet_ntop(AF_INET6, &bytes, &output, socklen_t(output.count)) != nil,
              let literal = IPAddressLiteral(rawValue: String(cString: output)),
              parts.count == 1 || (LocalNetworks.isLinkLocal(literal) && !parts[1].isEmpty)
        else { return nil }
        return literal
    }
}
