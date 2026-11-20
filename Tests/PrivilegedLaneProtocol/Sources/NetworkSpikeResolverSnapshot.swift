import Foundation
import Darwin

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
