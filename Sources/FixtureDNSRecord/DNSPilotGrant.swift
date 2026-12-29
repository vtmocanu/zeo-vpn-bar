import Foundation
import StrictJSON
import VPNCore

/// What one real profile's connection may publish as scoped DNS, exactly:
/// the profile, the endpoint it reached, the server pin that connection
/// matched, the resolver servers and the match domains.
///
/// The helper writes one as a proposal when only an approval is missing; the
/// administrative writer shows it to the user and puts the same subject into
/// a `DNSPilotGrant`.
public struct DNSPilotSubject: Equatable, Sendable {
    public static let maximumServers = 3
    public static let maximumDomains = 64

    public let profileID: ProfileID
    public let endpoint: VPNEndpoint
    public let serverPin: ServerPin
    public let servers: [IPAddressLiteral]
    /// The match domains the gateway asked for.
    public let domains: [DNSDomain]
    /// Names the user added to an approval, answered by the same servers.
    /// Never part of what a connection asks for, so a proposal has none.
    public let extraDomains: [DNSDomain]

    public var allDomains: [DNSDomain] { domains + extraDomains }

    /// Nil outside the bounds, for a repeated or IPv6 server, a repeated
    /// domain, or an added name that is a single label, special-purpose or
    /// anywhere below `arpa`.
    public init?(profileID: ProfileID, endpoint: VPNEndpoint, serverPin: ServerPin, servers: [IPAddressLiteral], domains: [DNSDomain],
                 extraDomains: [DNSDomain] = []) {
        guard (1...Self.maximumServers).contains(servers.count), Set(servers).count == servers.count,
              servers.allSatisfy({ $0.family == .ipv4 }),
              !domains.isEmpty, domains.count + extraDomains.count <= Self.maximumDomains,
              Set(domains + extraDomains).count == domains.count + extraDomains.count,
              extraDomains.allSatisfy({ $0.rawValue.contains(".") && !$0.isSpecialPurpose && !$0.rawValue.hasSuffix(".arpa") })
        else { return nil }
        self.profileID = profileID; self.endpoint = endpoint; self.serverPin = serverPin
        self.servers = servers; self.domains = domains; self.extraDomains = extraDomains
    }

    /// The same request with these added names in place of any it has.
    public func adding(_ extra: [DNSDomain]) -> DNSPilotSubject? {
        DNSPilotSubject(profileID: profileID, endpoint: endpoint, serverPin: serverPin, servers: servers, domains: domains, extraDomains: extra)
    }

    /// Whether this approves what `other`'s connection asks for. Servers and
    /// domains compare as sets; everything else exactly. Added names are the
    /// approval's own and are not compared.
    public func covers(_ other: DNSPilotSubject) -> Bool {
        profileID == other.profileID && endpoint == other.endpoint && serverPin == other.serverPin
            && Set(servers) == Set(other.servers) && Set(domains) == Set(other.domains)
    }

    init?(_ raw: JSONValue) {
        guard case .object(let fields) = raw, Set(fields.keys).subtracting(["extraDomains"]) == ["profileID", "endpoint", "serverPin", "servers", "domains"],
              case .string(let profileText)? = fields["profileID"], let profileID = ProfileID(rawValue: profileText),
              profileID.rawValue == profileText,
              case .object(let endpointFields)? = fields["endpoint"], Set(endpointFields.keys) == ["host", "port"],
              case .string(let host)? = endpointFields["host"],
              case .number(let portToken)? = endpointFields["port"], let port = integerValue(from: portToken),
              let endpoint = try? VPNEndpoint(host: host, port: port), endpoint.host == host,
              case .string(let pinText)? = fields["serverPin"], let pin = ServerPin(rawValue: pinText), pin.rawValue == pinText,
              let serverTexts = Self.strings(fields["servers"]), let domainTexts = Self.strings(fields["domains"]),
              // Absent when there are none, never empty: one spelling.
              let extraTexts = fields["extraDomains"] == nil ? [] : Self.strings(fields["extraDomains"]),
              fields["extraDomains"] == nil || !extraTexts.isEmpty
        else { return nil }
        // Only canonical spellings: what the user was shown is what is meant.
        let servers = serverTexts.compactMap(IPAddressLiteral.init(rawValue:)), domains = domainTexts.compactMap(DNSDomain.init(rawValue:))
        let extra = extraTexts.compactMap(DNSDomain.init(rawValue:))
        guard servers.map(\.rawValue) == serverTexts, domains.map(\.rawValue) == domainTexts, extra.map(\.rawValue) == extraTexts else { return nil }
        self.init(profileID: profileID, endpoint: endpoint, serverPin: pin, servers: servers, domains: domains, extraDomains: extra)
    }

    var fields: [String: Any] {
        var fields: [String: Any] = [
            "profileID": profileID.rawValue, "endpoint": ["host": endpoint.host, "port": endpoint.port] as [String: Any],
            "serverPin": serverPin.rawValue, "servers": servers.map(\.rawValue), "domains": domains.map(\.rawValue),
        ]
        if !extraDomains.isEmpty { fields["extraDomains"] = extraDomains.map(\.rawValue) }
        return fields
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

/// The user's approval for real profiles to publish scoped DNS during the
/// pilot, default off. Root-owned; without a valid, unexpired grant of the
/// lease owner's own user that covers an attempt exactly, publication stays
/// held. Pure: the caller reads the file and passes its bytes and the clock.
/// Separate from `FixtureDNSActivation`, whose rules it does not change.
public struct DNSPilotGrant: Equatable, Sendable {
    public static let maximumBytes = 32 * 1024
    public static let maximumLifetimeSeconds: Int64 = 30 * 24 * 60 * 60
    public static let maximumEntries = 2

    public enum Refusal: Error, Equatable, Sendable {
        case tooLarge
        case malformed
        case unsupportedVersion
        case expired
        case expiryTooFar
        /// Issued in the future: the clock went back.
        case notYetValid
        case invalidEntry
    }

    /// New for every approval, so a replaced grant never continues a publication.
    public let id: UUID
    public let uid: UInt32
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let entries: [DNSPilotSubject]

    /// Nil for root, a lifetime outside the bounds, or entries that are none,
    /// too many or repeat a profile.
    public init?(id: UUID, uid: UInt32, issuedAt: Int64, expiresAt: Int64, entries: [DNSPilotSubject]) {
        let (lifetime, overflow) = expiresAt.subtractingReportingOverflow(issuedAt)
        guard uid != 0, issuedAt > 0, !overflow, (1...Self.maximumLifetimeSeconds).contains(lifetime),
              (1...Self.maximumEntries).contains(entries.count), Set(entries.map(\.profileID)).count == entries.count
        else { return nil }
        self.id = id; self.uid = uid; self.issuedAt = issuedAt; self.expiresAt = expiresAt; self.entries = entries
    }

    public static func parse(_ data: Data, now: Int64) throws(Refusal) -> DNSPilotGrant {
        guard data.count <= maximumBytes else { throw .tooLarge }
        guard let document = try? JSONScanner.parse(data, maxDepth: 5), case .object(let root) = document else { throw .malformed }
        guard case .number(let version)? = root["version"], integerValue(from: version) == 1 else { throw .unsupportedVersion }
        guard Set(root.keys) == ["version", "id", "uid", "issuedAt", "expiresAt", "entries"],
              case .string(let idText)? = root["id"], let id = UUID(uuidString: idText), id.uuidString.lowercased() == idText,
              case .number(let uidToken)? = root["uid"], let uid = integerValue(from: uidToken).flatMap(UInt32.init(exactly:)),
              case .number(let issuedToken)? = root["issuedAt"], let issued = integerValue(from: issuedToken).map(Int64.init),
              case .number(let expiryToken)? = root["expiresAt"], let expiry = integerValue(from: expiryToken).map(Int64.init),
              case .array(let rawEntries)? = root["entries"]
        else { throw .malformed }
        guard (1...maximumEntries).contains(rawEntries.count) else { throw .invalidEntry }
        let entries = rawEntries.compactMap(DNSPilotSubject.init)
        guard entries.count == rawEntries.count, Set(entries.map(\.profileID)).count == entries.count else { throw .invalidEntry }
        let (lifetime, overflow) = expiry.subtractingReportingOverflow(issued)
        guard !overflow, lifetime <= maximumLifetimeSeconds else { throw .expiryTooFar }
        guard issued <= now else { throw .notYetValid }
        guard now < expiry else { throw .expired }
        guard let grant = DNSPilotGrant(id: id, uid: uid, issuedAt: issued, expiresAt: expiry, entries: entries) else { throw .malformed }
        return grant
    }

    public func encoded() throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "version": 1, "id": id.uuidString.lowercased(), "uid": uid, "issuedAt": issuedAt, "expiresAt": expiresAt,
            "entries": entries.map(\.fields),
        ] as [String: Any], options: [.sortedKeys, .withoutEscapingSlashes])
    }

    public enum Decision: Equatable, Sendable {
        case authorized
        /// No entry for this profile, or the grant is another user's.
        case notGranted
        /// The profile is approved, but this connection differs from what was.
        case changed
    }

    /// Whether this grant lets `uid`'s attempt publish exactly `subject`.
    public func decision(for subject: DNSPilotSubject, uid: UInt32) -> Decision {
        guard uid == self.uid, let entry = entries.first(where: { $0.profileID == subject.profileID }) else { return .notGranted }
        return entry.covers(subject) ? .authorized : .changed
    }

    /// The names the user added for exactly this attempt; nil unless authorized.
    public func extraDomains(for subject: DNSPilotSubject, uid: UInt32) -> [DNSDomain]? {
        guard decision(for: subject, uid: uid) == .authorized else { return nil }
        return entries.first { $0.profileID == subject.profileID }?.extraDomains
    }
}

/// Whether two match domains would compete for a name: equal, or one below
/// the other on a label boundary. Both are canonical (`DNSDomain`).
public enum DNSDomainOverlap {
    public static func overlaps(_ a: DNSDomain, _ b: DNSDomain) -> Bool {
        a == b || a.rawValue.hasSuffix("." + b.rawValue) || b.rawValue.hasSuffix("." + a.rawValue)
    }
}
