import Foundation
import Darwin

public enum NetworkSpikeResolverScope: Equatable, Sendable {
    case any
    case interface(NetworkSpikeInterfaceIdentity)
    case unscoped(excluding: [NetworkSpikeInterfaceIdentity])
}

/// Reduces scutil --dns in memory. Reports never carry its original text.
public struct NetworkSpikeResolverSnapshot: Sendable {
    private let blocks: [[String]]
    public init(_ text: String) {
        blocks = text.components(separatedBy: "resolver #").map { block in
            block.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        }
    }
    public func contains(domain: String?, server: String) -> Bool { count(domain: domain, server: server) > 0 }
    /// Matching resolver blocks across every section of the dump, including
    /// the scoped-query section, so one entry can appear more than once.
    /// With an interface, only blocks whose `if_index` line names exactly
    /// that index and interface count.
    public func count(domain: String?, server: String, interface: NetworkSpikeInterfaceIdentity? = nil) -> Int {
        blocks.filter { lines in
            let scoped = interface.map { expected in lines.contains { line in
                let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                return fields.count == 2 && fields[0] == "if_index" && fields[1] == "\(expected.index) (\(expected.name))"
            } } ?? true
            let nameserver = lines.contains { line in
                let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                return fields.count == 2 && fields[0].hasPrefix("nameserver[") && fields[1] == server
            }
            let match = domain == nil || lines.contains { line in
                let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                return fields.count == 2 && fields[0] == "domain" && fields[1] == domain
            }
            return nameserver && match && scoped
        }.count
    }
    /// Whether the dump renders the entry with the expected scope. `.unscoped`
    /// needs a matching block without any `if_index` line, and no matching
    /// block whose `if_index` is an excluded index or cannot be parsed; it is
    /// not "any block".
    public func renders(domain: String, server: String, scope: NetworkSpikeResolverScope) -> Bool {
        switch scope {
        case .any: return count(domain: domain, server: server) > 0
        case .interface(let interface): return count(domain: domain, server: server, interface: interface) > 0
        case .unscoped(let excluded):
            // Exclusion is conservative, unlike the strict positive match: a
            // matching block on any excluded index disqualifies whatever name
            // it prints, and an if_index that cannot be parsed proves nothing.
            let indices = Set(excluded.map(\.index))
            var plain = false
            for lines in blocks {
                let fields = lines.map { $0.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) } }
                guard fields.contains(where: { $0.count == 2 && $0[0].hasPrefix("nameserver[") && $0[1] == server }),
                      fields.contains(where: { $0.count == 2 && $0[0] == "domain" && $0[1] == domain }) else { continue }
                let scopes = fields.filter { $0.first == "if_index" }
                if scopes.isEmpty { plain = true; continue }
                for scope in scopes {
                    guard scope.count == 2, let first = scope[1].split(separator: " ").first, let index = UInt32(first),
                          String(index) == first, !indices.contains(index) else { return false }
                }
            }
            return plain
        }
    }
    public func containsSpikeState(nonces: [NetworkSpikeNonce], interfaces: Set<String>) -> Bool {
        let names = Set(nonces.map { $0.label }).union(interfaces.map { $0.lowercased() })
        for lines in blocks {
            for line in lines {
                let tokens = line.lowercased().split { !$0.isLetter && !$0.isNumber && $0 != "-" }.map(String.init)
                if tokens.contains(where: names.contains) { return true }
                let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                guard fields.count == 2, fields[0].hasPrefix("nameserver[") else { continue }
                let address = String(fields[1].split(separator: "%").first ?? "")
                var v4 = in_addr(), v6 = in6_addr()
                if inet_pton(AF_INET, address, &v4) == 1 {
                    let bytes = withUnsafeBytes(of: v4) { Array($0) }
                    if [NetworkSpikeDNSServer.first.ipv4, NetworkSpikeDNSServer.second.ipv4].contains(bytes) { return true }
                } else if inet_pton(AF_INET6, address, &v6) == 1 {
                    let bytes = withUnsafeBytes(of: v6) { Array($0) }
                    if [NetworkSpikeDNSServer.first.ipv6, NetworkSpikeDNSServer.second.ipv6].contains(bytes) { return true }
                }
            }
        }
        return false
    }
    public func searches(_ domain: String) -> Bool {
        blocks.contains { lines in lines.contains { line in
            let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            return fields.count == 2 && fields[0].hasPrefix("search domain[") && fields[1] == domain
        } }
    }
}
