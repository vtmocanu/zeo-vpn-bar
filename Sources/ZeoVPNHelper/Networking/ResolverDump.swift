import Darwin
import Foundation

/// A strict reading of one complete `scutil --dns` dump, for rendering
/// evidence. Unlike the lane's tolerant resolver snapshot, any line it cannot
/// account for makes the whole dump unreadable: an unknown section or key, a
/// malformed or repeated field, an index gap, a scope flag that contradicts
/// its section, or a dump that does not end where a complete one would.
/// Reports carry only the bounded reason, never the dump's text.
public struct ResolverDump: Equatable, Sendable {
    public static let maximumBytes = 1_048_576

    public enum Section: Equatable, Sendable {
        /// "DNS configuration": the resolvers that ordinary lookups use.
        case ordinary
        /// "DNS configuration (for scoped queries)".
        case scoped
    }

    /// A printed server address, normalized to the system formatter's text.
    public enum Nameserver: Equatable, Sendable {
        case ipv4(String)
        case ipv6(String)
        /// An IPv6 address with an interface zone: it names a server on that
        /// interface only, so it never equals an unzoned address.
        case zonedIPv6(address: String, zone: String)
    }

    public struct Interface: Equatable, Sendable {
        public let index: UInt32
        public let name: String
    }

    public struct Resolver: Equatable, Sendable {
        public let section: Section
        public let number: Int
        /// The match domain. Search domains are kept apart and never match.
        public let domain: String?
        public let searchDomains: [String]
        /// In index order.
        public let nameservers: [Nameserver]
        /// Nil when the dump prints no port line.
        public let port: UInt16?
        public let interface: Interface?
        public let flags: Set<String>
    }

    public enum Unreadable: Error, Equatable, Sendable {
        case empty
        case oversized
        case invalidUTF8
        /// The final line has no terminating newline, or a section has no
        /// resolvers, or a resolver has no fields.
        case truncated
        case unknownSection
        case unknownKey
        /// A line outside the grammar, or a value that does not parse.
        case malformed
        /// A single-valued or diagnostic field printed twice in one resolver,
        /// or a section header printed twice.
        case repeated
        /// Resolver numbers, or nameserver or search-domain indices, that do
        /// not run without gaps or repeats from their first value.
        case numbering
        /// A Scoped flag in the ordinary section, its absence in the scoped
        /// section, or a service-specific flag anywhere.
        case inconsistentScope
    }

    public let resolvers: [Resolver]

    private static let headers: [String: Section] = [
        "DNS configuration": .ordinary,
        "DNS configuration (for scoped queries)": .scoped,
    ]
    private static let diagnosticKeys: Set<String> = ["reach", "order", "timeout", "options"]

    public static func parse(_ bytes: [UInt8]) -> Result<ResolverDump, Unreadable> {
        guard !bytes.isEmpty else { return .failure(.empty) }
        guard bytes.count <= maximumBytes else { return .failure(.oversized) }
        // A NUL would end the C string the address parser sees, hiding what follows it.
        guard !bytes.contains(0) else { return .failure(.malformed) }
        guard let text = String(bytes: bytes, encoding: .utf8) else { return .failure(.invalidUTF8) }
        guard bytes.last == UInt8(ascii: "\n") else { return .failure(.truncated) }
        var parser = Parser()
        do throws(Unreadable) { return .success(.init(resolvers: try parser.run(text))) } catch { return .failure(error) }
    }

    private struct Draft {
        let section: Section
        let number: Int
        var fieldCount = 0
        var domain: String?
        var search: [Int: String] = [:]
        var servers: [Int: Nameserver] = [:]
        var port: UInt16?
        var interface: Interface?
        var flags: Set<String>?
        var diagnostics: Set<String> = []

        func finish() throws(Unreadable) -> Resolver {
            guard fieldCount > 0 else { throw .truncated }
            guard Set(search.keys) == Set(0..<search.count), Set(servers.keys) == Set(0..<servers.count) else { throw .numbering }
            let flags = flags ?? []
            if flags.contains("Service specific") { throw .inconsistentScope }
            guard flags.contains("Scoped") == (section == .scoped) else { throw .inconsistentScope }
            return Resolver(section: section, number: number, domain: domain,
                            searchDomains: (0..<search.count).map { search[$0]! },
                            nameservers: (0..<servers.count).map { servers[$0]! },
                            port: port, interface: interface, flags: flags)
        }
    }

    private struct Parser {
        var resolvers: [Resolver] = []
        var sections: [Section] = []
        var draft: Draft?

        mutating func run(_ text: String) throws(Unreadable) -> [Resolver] {
            for raw in text.split(separator: "\n", omittingEmptySubsequences: false).dropLast() {
                let line = String(raw)
                if line.allSatisfy({ $0 == " " }) { continue }
                if line.first == " " { try field(line) } else { try header(line) }
            }
            try close()
            try requireResolvers()
            guard sections.first == .ordinary else { throw .malformed }
            return resolvers
        }

        private mutating func close() throws(Unreadable) {
            if let draft { resolvers.append(try draft.finish()) }
            draft = nil
        }

        /// No fixture shows an explicit empty section, so a header without a resolver is incomplete.
        private func requireResolvers() throws(Unreadable) {
            if let section = sections.last, !resolvers.contains(where: { $0.section == section }) { throw .truncated }
        }

        private mutating func header(_ line: String) throws(Unreadable) {
            try close()
            if let section = ResolverDump.headers[line] {
                try requireResolvers()
                guard !sections.contains(section) else { throw .repeated }
                sections.append(section); return
            }
            if line.hasPrefix("DNS configuration") { throw .unknownSection }
            guard line.hasPrefix("resolver #"), let section = sections.last else { throw .malformed }
            guard let number = decimal(line.dropFirst("resolver #".count)), number > 0 else { throw .malformed }
            let previous = resolvers.last(where: { $0.section == section })?.number ?? 0
            guard number == previous + 1 else { throw .numbering }
            draft = Draft(section: section, number: number)
        }

        private mutating func field(_ line: String) throws(Unreadable) {
            guard var current = draft else { throw .malformed }
            let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { throw .malformed }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            guard !key.isEmpty, !value.isEmpty, parts[1].first == " " else { throw .malformed }
            current.fieldCount += 1
            if let index = try indexed(key, "nameserver") {
                guard current.servers[index] == nil else { throw .numbering }
                current.servers[index] = try nameserver(value)
            } else if let index = try indexed(key, "search domain") {
                guard current.search[index] == nil else { throw .numbering }
                current.search[index] = try domain(value)
            } else {
                switch key {
                case "domain":
                    guard current.domain == nil else { throw .repeated }
                    current.domain = try domain(value)
                case "port":
                    guard current.port == nil else { throw .repeated }
                    guard let port = decimal(Substring(value)), (1...65_535).contains(port) else { throw .malformed }
                    current.port = UInt16(port)
                case "if_index":
                    guard current.interface == nil else { throw .repeated }
                    current.interface = try interface(value)
                case "flags":
                    guard current.flags == nil else { throw .repeated }
                    let tokens = value.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
                    guard !tokens.contains(where: \.isEmpty), Set(tokens).count == tokens.count else { throw .malformed }
                    current.flags = Set(tokens)
                case _ where ResolverDump.diagnosticKeys.contains(key):
                    guard current.diagnostics.insert(key).inserted else { throw .repeated }
                default:
                    throw .unknownKey
                }
            }
            draft = current
        }

        /// `name[n]` with a decimal index; nil when the key is another key.
        private func indexed(_ key: String, _ name: String) throws(Unreadable) -> Int? {
            guard key.hasPrefix(name + "["), key.hasSuffix("]") else { return nil }
            guard let index = decimal(key.dropFirst(name.count + 1).dropLast()) else { throw .malformed }
            return index
        }

        private func domain(_ value: String) throws(Unreadable) -> String {
            guard !value.contains(where: { $0.isWhitespace }) else { throw .malformed }
            return value
        }

        private func nameserver(_ value: String) throws(Unreadable) -> Nameserver {
            let parts = value.split(separator: "%", omittingEmptySubsequences: false)
            guard parts.count <= 2 else { throw .malformed }
            if parts.count == 1, let text = normalized(value, family: AF_INET) { return .ipv4(text) }
            guard let address = normalized(String(parts[0]), family: AF_INET6) else { throw .malformed }
            guard parts.count == 2 else { return .ipv6(address) }
            let zone = String(parts[1])
            guard !zone.isEmpty, zone.utf8.count <= Int(IFNAMSIZ),
                  zone.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "_" || $0 == "-") })
            else { throw .malformed }
            return .zonedIPv6(address: address, zone: zone)
        }

        private func interface(_ value: String) throws(Unreadable) -> Interface {
            let parts = value.split(separator: " ", omittingEmptySubsequences: false)
            guard parts.count == 2, let index = decimal(parts[0]), index > 0, index <= Int(UInt32.max),
                  parts[1].hasPrefix("("), parts[1].hasSuffix(")") else { throw .malformed }
            let name = parts[1].dropFirst().dropLast()
            guard !name.isEmpty, name.utf8.count < Int(IFNAMSIZ),
                  name.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else { throw .malformed }
            return Interface(index: UInt32(index), name: String(name))
        }
    }
}

/// Decimal digits without a leading zero (zero itself excepted), within Int.
private func decimal(_ text: Substring) -> Int? {
    guard !text.isEmpty, text.utf8.allSatisfy({ (48...57).contains($0) }), text == "0" || text.first != "0" else { return nil }
    return Int(text)
}

/// The system formatter's text for an address the system parser accepts.
private func normalized(_ text: String, family: Int32) -> String? {
    var storage = [UInt8](repeating: 0, count: family == AF_INET ? 4 : 16)
    let parsed = text.withCString { source in storage.withUnsafeMutableBytes { inet_pton(family, source, $0.baseAddress) } }
    guard parsed == 1 else { return nil }
    var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    guard storage.withUnsafeBytes({ inet_ntop(family, $0.baseAddress, &output, socklen_t(output.count)) }) != nil else { return nil }
    return String(decoding: output.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
}

extension ResolverDump {
    /// The ordinary section's resolvers, as the "DNS configured"
    /// checkpoint's rendering evidence. Scoped-query resolvers never count.
    /// Nil when a printed address has no canonical literal.
    var renderedResolvers: [DNSConfiguredCheckpoint.RenderedResolver]? {
        var rendered: [DNSConfiguredCheckpoint.RenderedResolver] = []
        for resolver in resolvers where resolver.section == .ordinary {
            let servers = resolver.nameservers.map { server -> DNSConfiguredCheckpoint.RenderedResolver.PrintedServer in
                switch server {
                case .ipv4(let text), .ipv6(let text): .address(text)
                case .zonedIPv6: .zoned
                }
            }
            do {
                if let block = try DNSConfiguredCheckpoint.RenderedResolver.printed(
                    domain: resolver.domain, servers: servers, port: resolver.port, interfaceIndex: resolver.interface?.index) {
                    rendered.append(block)
                }
            } catch { return nil }
        }
        return rendered
    }
}
