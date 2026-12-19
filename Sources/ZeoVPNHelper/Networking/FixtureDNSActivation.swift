import Foundation
import StrictJSON
import VPNCore

/// M3 D1c: the default-off record that lets one supervised fixture run
/// publish scoped DNS. Without a valid, unexpired record that matches an
/// attempt exactly, publication stays held. Pure: the caller reads the file
/// (root-owned, regular, no symlink; D2) and passes its bytes and the clock.
///
/// The record names what the fixture's addressing plan guarantees: the
/// profile, the endpoint the connection reached, the server pin that
/// connection actually matched, the exact resolver servers and domains, and
/// the `/31` partners known unused. Names must sit under the reserved `test`
/// top-level domain, so a record can never point system DNS at a real zone.
struct FixtureDNSActivation: Equatable, Sendable {
    static let maximumBytes = 4096
    static let maximumLifetimeSeconds: Int64 = 2 * 60 * 60
    static let maximumEntries = 2
    static let maximumDomains = 4

    struct Entry: Equatable, Sendable {
        let profileID: ProfileID
        let endpoint: VPNEndpoint
        let serverPin: ServerPin
        let servers: [IPAddressLiteral]
        let domains: [DNSDomain]
        /// Each listed server's `/31` partner, one per server.
        let unusedPartners: Set<IPAddressLiteral>
    }

    /// The broker process that wrote the record and holds its lock. The
    /// record counts only while this exact process lives (M3 D2c-1).
    struct Owner: Equatable, Sendable {
        /// Binds the record to one approved run; evidence only, never probed.
        let runID: UUID
        let pid: Int32
        let startSeconds: Int64
        let startMicroseconds: Int32
    }

    let expiresAt: Int64
    let owner: Owner
    let entries: [Entry]

    enum Refusal: Error, Equatable, Sendable {
        case tooLarge
        case malformed
        case unsupportedVersion
        case expired
        case expiryTooFar
        case invalidEntry
    }

    /// Parses and bounds-checks a record against the current time.
    static func parse(_ data: Data, now: Int64) throws(Refusal) -> FixtureDNSActivation {
        guard data.count <= maximumBytes else { throw .tooLarge }
        guard let document = try? JSONScanner.parse(data, maxDepth: 5), case .object(let root) = document else { throw .malformed }
        // Version first, so an older record reads as unsupported, not malformed.
        guard case .number(let versionToken)? = root["version"], integerValue(from: versionToken) == 2 else {
            throw .unsupportedVersion
        }
        guard Set(root.keys) == ["version", "expiresAt", "owner", "entries"], let owner = owner(root["owner"]) else { throw .malformed }
        guard case .number(let expiryToken)? = root["expiresAt"], let expiry = integerValue(from: expiryToken).map(Int64.init),
              case .array(let rawEntries)? = root["entries"]
        else { throw .malformed }
        guard expiry > now else { throw .expired }
        guard expiry - now <= maximumLifetimeSeconds else { throw .expiryTooFar }
        guard (1...maximumEntries).contains(rawEntries.count) else { throw .invalidEntry }
        let entries = try rawEntries.map { (raw) throws(Refusal) -> Entry in try entry(raw) }
        // Across the record: one entry per profile, no server in two entries,
        // and no declared-unused partner that any entry authorizes as a server.
        let allServers = Set(entries.flatMap(\.servers))
        guard Set(entries.map(\.profileID)).count == entries.count,
              allServers.count == entries.reduce(0, { $0 + $1.servers.count }),
              entries.allSatisfy({ $0.unusedPartners.isDisjoint(with: allServers) })
        else { throw .invalidEntry }
        return FixtureDNSActivation(expiresAt: expiry, owner: owner, entries: entries)
    }

    /// The entry authorizing exactly this attempt's publication, if any.
    /// Servers and domains compare as sets; everything else exactly.
    func authorizing(profileID: ProfileID, endpoint: VPNEndpoint, matchedPin: ServerPin,
                     servers: [IPAddressLiteral], domains: [DNSDomain], now: Int64) -> Entry? {
        guard now < expiresAt else { return nil }
        return entries.first {
            $0.profileID == profileID && $0.endpoint == endpoint && $0.serverPin == matchedPin
                && Set($0.servers) == Set(servers) && servers.count == $0.servers.count
                && Set($0.domains) == Set(domains) && domains.count == $0.domains.count
        }
    }

    private static func entry(_ raw: JSONValue) throws(Refusal) -> Entry {
        guard case .object(let fields) = raw,
              Set(fields.keys) == ["profileID", "endpoint", "serverPin", "servers", "domains", "unusedPartners"],
              case .string(let profileText)? = fields["profileID"], let profileID = ProfileID(rawValue: profileText),
              profileID.rawValue == profileText,
              case .object(let endpointFields)? = fields["endpoint"], Set(endpointFields.keys) == ["host", "port"],
              case .string(let host)? = endpointFields["host"],
              case .number(let portToken)? = endpointFields["port"], let port = integerValue(from: portToken),
              let endpoint = try? VPNEndpoint(host: host, port: port), endpoint.host == host,
              case .string(let pinText)? = fields["serverPin"], let pin = ServerPin(rawValue: pinText),
              let servers = strings(fields["servers"]).map({ $0.compactMap(IPAddressLiteral.init(rawValue:)) }),
              let domains = strings(fields["domains"]).map({ $0.compactMap(DNSDomain.init(rawValue:)) }),
              let partners = strings(fields["unusedPartners"]).map({ $0.compactMap(IPAddressLiteral.init(rawValue:)) })
        else { throw .invalidEntry }
        // Every element parsed canonically, nothing repeated, within bounds.
        guard strings(fields["servers"])?.count == servers.count, servers.map(\.rawValue) == strings(fields["servers"]),
              domains.map(\.rawValue) == strings(fields["domains"]),
              partners.map(\.rawValue) == strings(fields["unusedPartners"]),
              (1...LeaseJournalSnapshot.maximumGuardsPerEngine).contains(servers.count), Set(servers).count == servers.count,
              (1...maximumDomains).contains(domains.count), Set(domains).count == domains.count,
              Set(partners).count == partners.count
        else { throw .invalidEntry }
        guard servers.allSatisfy({ $0.family == .ipv4 }),
              domains.allSatisfy({ $0.rawValue.hasSuffix(".test") })
        else { throw .invalidEntry }
        // One partner per server, and none of them a listed server.
        let expected = Set(servers.compactMap(ResolverGuardPlan.partner(of:)))
        guard Set(partners) == expected, expected.isDisjoint(with: servers) else { throw .invalidEntry }
        return Entry(profileID: profileID, endpoint: endpoint, serverPin: pin, servers: servers, domains: domains,
                     unusedPartners: Set(partners))
    }

    private static func owner(_ value: JSONValue?) -> Owner? {
        guard case .object(let fields)? = value, Set(fields.keys) == ["runID", "pid", "startSeconds", "startMicroseconds"],
              case .string(let runText)? = fields["runID"], let runID = UUID(uuidString: runText), runID.uuidString.lowercased() == runText,
              case .number(let pidToken)? = fields["pid"], let pid = integerValue(from: pidToken), (1...Int(Int32.max)).contains(pid),
              case .number(let secondsToken)? = fields["startSeconds"], let seconds = integerValue(from: secondsToken), seconds >= 1,
              case .number(let microsToken)? = fields["startMicroseconds"], let micros = integerValue(from: microsToken),
              (0...999_999).contains(micros)
        else { return nil }
        return Owner(runID: runID, pid: Int32(pid), startSeconds: Int64(seconds), startMicroseconds: Int32(micros))
    }

    private static func strings(_ value: JSONValue?) -> [String]? {
        guard case .array(let items)? = value else { return nil }
        var result: [String] = []
        for item in items {
            guard case .string(let text) = item else { return nil }
            result.append(text)
        }
        return result
    }
}
