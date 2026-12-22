import CryptoKit
import Foundation
import PrivilegedIPC
import VPNCore

/// Route slice S9a: the scoped resolver a lease would publish, as a
/// dynamic-store `DNS` entity. Nothing here writes the store; the publisher
/// comes only after the resolver's confinement is measured (S9m).
struct ResolverEntry: Equatable, Sendable {
    /// One constant order for every helper entry. Two route-slice engines
    /// can publish at once (one per fixture activation entry); their
    /// entries tie only on a shared or nested domain, which the activation
    /// record does not refuse, and the fixture's two slots never share one
    /// (a.fixture.test, b.fixture.test).
    static let matchOrder = 100_000

    let servers: [IPAddressLiteral]
    let matchDomains: [DNSDomain]
    /// The tunnel interface the queries are bound to, when the measured
    /// confinement mechanism requires it; nil omits the member.
    let interfaceName: TunnelInterfaceName?

    init(servers: [IPAddressLiteral], matchDomains: [DNSDomain], interfaceName: TunnelInterfaceName?) throws(ResolverEntryError) {
        guard (1...RouteSliceDNSPlan.maximumServers).contains(servers.count), Set(servers).count == servers.count,
              (1...RouteSliceDNSPlan.maximumDomains).contains(matchDomains.count), Set(matchDomains).count == matchDomains.count
        else { throw .invalid }
        self.servers = servers
        self.matchDomains = matchDomains
        self.interfaceName = interfaceName
    }

    /// The store value. No search domains: measurement 3 found that short
    /// names still expand through the match domains without them.
    var storeValue: [String: Any] {
        var value: [String: Any] = [
            "ServerAddresses": servers.map(\.rawValue),
            "SupplementalMatchDomains": matchDomains.map(\.rawValue),
            "SupplementalMatchOrders": Array(repeating: Self.matchOrder, count: matchDomains.count),
        ]
        if let interfaceName { value["InterfaceName"] = interfaceName.rawValue }
        return value
    }

    /// Reads a store value back into an entry, accepting only the exact
    /// members this type writes; anything else is nil.
    init?(storeValue value: [String: Any]) {
        let allowed: Set<String> = ["ServerAddresses", "SupplementalMatchDomains", "SupplementalMatchOrders", "InterfaceName"]
        // Bounds before any parsing or allocation: a hostile value may hold
        // huge arrays or strings. Counting through NSArray does not copy.
        func count(_ key: String) -> Int? { (value[key] as? NSArray)?.count }
        guard value.count <= allowed.count, Set(value.keys).isSubset(of: allowed),
              let serverCount = count("ServerAddresses"), (1...RouteSliceDNSPlan.maximumServers).contains(serverCount),
              let domainCount = count("SupplementalMatchDomains"), (1...RouteSliceDNSPlan.maximumDomains).contains(domainCount),
              count("SupplementalMatchOrders") == domainCount,
              let servers = value["ServerAddresses"] as? [String], let domains = value["SupplementalMatchDomains"] as? [String],
              let orders = value["SupplementalMatchOrders"] as? [Int],
              (1...RouteSliceDNSPlan.maximumServers).contains(servers.count),
              (1...RouteSliceDNSPlan.maximumDomains).contains(domains.count), orders.count == domains.count,
              orders.allSatisfy({ $0 == Self.matchOrder }),
              servers.allSatisfy({ $0.utf8.count <= 45 }), domains.allSatisfy({ $0.utf8.count <= DNSDomain.maximumBytes })
        else { return nil }
        let parsedServers = servers.compactMap { text in IPAddressLiteral(rawValue: text).flatMap { $0.rawValue == text ? $0 : nil } }
        let parsedDomains = domains.compactMap(DNSDomain.init(rawValue:))
        var interface: TunnelInterfaceName?
        if let raw = value["InterfaceName"] {
            guard let text = raw as? String, text.utf8.count <= 16, let name = TunnelInterfaceName(rawValue: text) else { return nil }
            interface = name
        }
        guard parsedServers.count == servers.count, parsedDomains.count == domains.count,
              let entry = try? ResolverEntry(servers: parsedServers, matchDomains: parsedDomains, interfaceName: interface)
        else { return nil }
        self = entry
    }

    /// A canonical digest of the value, for the journal: it proves equality
    /// with what was written, never ownership.
    var digest: String {
        var text = "servers=" + servers.map(\.rawValue).joined(separator: ",")
        text += ";domains=" + matchDomains.map(\.rawValue).joined(separator: ",")
        text += ";order=\(Self.matchOrder);interface=" + (interfaceName?.rawValue ?? "")
        return SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

enum ResolverEntryError: Error, Equatable {
    case invalid
}

/// A helper resolver key: a fixed prefix and an opaque per-publication token,
/// so the key carries no profile name, host or lease identifier.
struct ResolverKey: Hashable, Sendable {
    static let prefix = "State:/Network/Service/io.github.vtmocanu.zeo-vpn-bar.dns."
    static let suffix = "/DNS"

    let token: String

    init?(token: String) {
        guard token.utf8.count == 32, token.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
        else { return nil }
        self.token = token
    }

    init?(rawValue: String) {
        guard rawValue.hasPrefix(Self.prefix), rawValue.hasSuffix(Self.suffix) else { return nil }
        self.init(token: String(rawValue.dropFirst(Self.prefix.count).dropLast(Self.suffix.count)))
    }

    var rawValue: String { Self.prefix + token + Self.suffix }

    /// A fresh random token for one publication.
    static func random() -> ResolverKey {
        var generator = SystemRandomNumberGenerator()
        let token = (0..<16).map { _ in String(format: "%02x", UInt8.random(in: 0...255, using: &generator)) }.joined()
        return ResolverKey(token: token)!
    }
}

enum ResolverStoreError: Error, Equatable {
    /// The key already exists (a temporary add never replaces).
    case exists
    /// configd restarted: every temporary value is gone and this session can
    /// no longer act. The engine ends (fail closed); nothing is re-added.
    case sessionInvalid
    /// This session was closed; closing is terminal.
    case closed
    /// One call failed; the session and its values remain.
    case unavailable
}

/// The seam over one dynamic-store session for one engine's resolver. The
/// production session (S9b) is the only store writer; tests use a fake.
protocol ResolverStoreSession: AnyObject, Sendable {
    /// Adds a temporary value that goes away when this session closes,
    /// unless another session updated it. Never replaces an existing key.
    func addTemporary(_ key: ResolverKey, _ entry: ResolverEntry) throws(ResolverStoreError)
    /// The key's current value: nil when absent; `.unreadable` when present
    /// but not an entry this type writes.
    func read(_ key: ResolverKey) throws(ResolverStoreError) -> ResolverStoreValue
    func remove(_ key: ResolverKey) throws(ResolverStoreError)
    /// Every key with the helper's resolver prefix.
    func helperKeys() throws(ResolverStoreError) -> [ResolverKey]
    /// Terminal and idempotent: later calls fail with `.closed`.
    func close()
}

enum ResolverStoreValue: Equatable, Sendable {
    case absent
    case entry(ResolverEntry)
    /// Present but not an exact helper entry: never deleted on ownership grounds.
    case unreadable
}
