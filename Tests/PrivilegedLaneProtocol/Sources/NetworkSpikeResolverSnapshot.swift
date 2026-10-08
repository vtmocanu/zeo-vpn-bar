import Foundation

/// Reduces scutil --dns in memory. Reports never carry its original text.
public struct NetworkSpikeResolverSnapshot: Sendable {
    private let blocks: [[String]]
    public init(_ text: String) {
        blocks = text.components(separatedBy: "resolver #").map { block in
            block.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        }
    }
    public func contains(domain: String?, server: String) -> Bool {
        blocks.contains { lines in
            let nameserver = lines.contains { line in
                let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                return fields.count == 2 && fields[0].hasPrefix("nameserver[") && fields[1] == server
            }
            let match = domain == nil || lines.contains { line in
                let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                return fields.count == 2 && fields[0] == "domain" && fields[1] == domain
            }
            return nameserver && match
        }
    }
    public func searches(_ domain: String) -> Bool {
        blocks.contains { lines in lines.contains { line in
            let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            return fields.count == 2 && fields[0].hasPrefix("search domain[") && fields[1] == domain
        } }
    }
}
