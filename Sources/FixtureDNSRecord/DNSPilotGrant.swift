import Foundation
import StrictJSON
import VPNCore

/// What one real profile's connection may publish as scoped DNS, exactly:
/// the profile, the endpoint it reached, what that connection accepted the
/// server by, the resolver servers and the match domains.
///
/// The helper writes one as a proposal when only an approval is missing; the
/// administrative writer shows it to the user and puts the same subject into
/// a `DNSPilotGrant`. A grant and its proposal know only pins: an OpenVPN
/// profile is approved in the app alone.
public struct DNSPilotSubject: Equatable, Sendable {
    public static let maximumServers = 3
    public static let maximumDomains = 64

    public let profileID: ProfileID
    public let endpoint: VPNEndpoint
    public let serverCheck: ServerCheck
    public let servers: [IPAddressLiteral]
    /// The match domains the gateway asked for.
    public let domains: [DNSDomain]
    /// Names the user entered in the profile that the gateway did not ask
    /// for, answered by the same servers. A connection asks for them; an
    /// approval lets it, but publishes none that is no longer asked for.
    public let profileDomains: [DNSDomain]
    /// Names the user added to an approval, answered by the same servers
    /// whether the profile asks for them or not, so one can be in both lists.
    /// Never part of what a connection asks for, so a proposal has none.
    public let extraDomains: [DNSDomain]

    /// Every name once.
    public var allDomains: [DNSDomain] { domains + profileDomains + extraDomains.filter { !profileDomains.contains($0) } }

    /// Nil outside the bounds, for a repeated or IPv6 server, a domain that
    /// is repeated in one list or is both the gateway's and the user's, no
    /// domain that a connection asks for, or a name of the user's that no
    /// profile may ask for.
    public init?(profileID: ProfileID, endpoint: VPNEndpoint, serverCheck: ServerCheck, servers: [IPAddressLiteral], domains: [DNSDomain],
                 profileDomains: [DNSDomain] = [], extraDomains: [DNSDomain] = []) {
        let asked = domains + profileDomains
        guard (1...Self.maximumServers).contains(servers.count), Set(servers).count == servers.count,
              servers.allSatisfy({ $0.family == .ipv4 }),
              !asked.isEmpty, Set(asked).count == asked.count, Set(domains + extraDomains).count == domains.count + extraDomains.count,
              Set(asked + extraDomains).count <= Self.maximumDomains,
              (profileDomains + extraDomains).allSatisfy(NetworkPolicy.canAnswer)
        else { return nil }
        self.profileID = profileID; self.endpoint = endpoint; self.serverCheck = serverCheck
        self.servers = servers; self.domains = domains
        self.profileDomains = profileDomains; self.extraDomains = extraDomains
    }

    public init?(profileID: ProfileID, endpoint: VPNEndpoint, serverPin: ServerPin, servers: [IPAddressLiteral], domains: [DNSDomain],
                 profileDomains: [DNSDomain] = [], extraDomains: [DNSDomain] = []) {
        self.init(profileID: profileID, endpoint: endpoint, serverCheck: .pin(serverPin), servers: servers, domains: domains,
                  profileDomains: profileDomains, extraDomains: extraDomains)
    }

    /// The same request with these added names in place of any it has.
    public func adding(_ extra: [DNSDomain]) -> DNSPilotSubject? {
        DNSPilotSubject(profileID: profileID, endpoint: endpoint, serverCheck: serverCheck, servers: servers, domains: domains,
                        profileDomains: profileDomains, extraDomains: extra)
    }

    /// Whether this approves everything that `other`'s connection asks for.
    /// The profile's names must all be approved, as the profile's or as added
    /// ones; a name approved and no longer asked for changes nothing. They
    /// are never taken for the gateway's, nor the other way round.
    public func covers(_ other: DNSPilotSubject) -> Bool {
        matches(other) && Set(other.profileDomains).isSubset(of: profileDomains + extraDomains)
    }

    /// The same without the user's names. Servers and the gateway's domains
    /// compare as sets; everything else exactly.
    func matches(_ other: DNSPilotSubject) -> Bool {
        profileID == other.profileID && endpoint == other.endpoint && serverCheck == other.serverCheck
            && Set(servers) == Set(other.servers) && Set(domains) == Set(other.domains)
    }

    /// The names beside the gateway's that `wanted`'s connection may publish
    /// under this approval: the approved ones of those its profile asks for,
    /// then the approval's own. A name of the profile that is not approved is
    /// only left out, so that it does not stop the DNS that works. Nil when
    /// anything else differs, or when no name would be left at all.
    func approvedNames(for wanted: DNSPilotSubject) -> [DNSDomain]? {
        guard matches(wanted) else { return nil }
        let own = wanted.profileDomains.filter { (profileDomains + extraDomains).contains($0) }
        let names = own + extraDomains.filter { !own.contains($0) }
        return wanted.domains.isEmpty && names.isEmpty ? nil : names
    }

    init?(_ raw: JSONValue) {
        guard case .object(let fields) = raw, Set(fields.keys).subtracting(["extraDomains", "profileDomains"]) == ["profileID", "endpoint", "serverPin", "servers", "domains"],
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
              fields["extraDomains"] == nil || !extraTexts.isEmpty,
              let profileTexts = fields["profileDomains"] == nil ? [] : Self.strings(fields["profileDomains"]),
              fields["profileDomains"] == nil || !profileTexts.isEmpty
        else { return nil }
        // Only canonical spellings: what the user was shown is what is meant.
        let servers = serverTexts.compactMap(IPAddressLiteral.init(rawValue:)), domains = domainTexts.compactMap(DNSDomain.init(rawValue:))
        let extra = extraTexts.compactMap(DNSDomain.init(rawValue:)), own = profileTexts.compactMap(DNSDomain.init(rawValue:))
        guard servers.map(\.rawValue) == serverTexts, domains.map(\.rawValue) == domainTexts, extra.map(\.rawValue) == extraTexts,
              own.map(\.rawValue) == profileTexts else { return nil }
        self.init(profileID: profileID, endpoint: endpoint, serverPin: pin, servers: servers, domains: domains,
                  profileDomains: own, extraDomains: extra)
    }

    /// The same bytes for the same subject.
    public var canonicalBytes: Data? { try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes]) }

    var fields: [String: Any] {
        var fields: [String: Any] = [
            "profileID": profileID.rawValue, "endpoint": ["host": endpoint.host, "port": endpoint.port] as [String: Any],
            "serverPin": serverCheck.rawValue, "servers": servers.map(\.rawValue), "domains": domains.map(\.rawValue),
        ]
        if !profileDomains.isEmpty { fields["profileDomains"] = profileDomains.map(\.rawValue) }
        if !extraDomains.isEmpty { fields["extraDomains"] = extraDomains.map(\.rawValue) }
        return fields
    }

    static func strings(_ value: JSONValue?) -> [String]? {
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
    /// too many, repeat a profile or have no pin.
    public init?(id: UUID, uid: UInt32, issuedAt: Int64, expiresAt: Int64, entries: [DNSPilotSubject]) {
        let (lifetime, overflow) = expiresAt.subtractingReportingOverflow(issuedAt)
        guard uid != 0, issuedAt > 0, !overflow, (1...Self.maximumLifetimeSeconds).contains(lifetime),
              (1...Self.maximumEntries).contains(entries.count), Set(entries.map(\.profileID)).count == entries.count,
              entries.allSatisfy(\.serverCheck.isPin)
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

    /// Whether this grant lets `uid`'s attempt publish all of `subject`.
    public func decision(for subject: DNSPilotSubject, uid: UInt32) -> Decision {
        guard uid == self.uid, let entry = entries.first(where: { $0.profileID == subject.profileID }) else { return .notGranted }
        return entry.covers(subject) ? .authorized : .changed
    }

    /// The names beside the gateway's that this attempt may publish, as
    /// `DNSPilotSubject.approvedNames(for:)` finds them. Nil also for another
    /// user's grant or a profile it does not name.
    public func extraDomains(for subject: DNSPilotSubject, uid: UInt32) -> [DNSDomain]? {
        guard uid == self.uid, let entry = entries.first(where: { $0.profileID == subject.profileID }) else { return nil }
        return entry.approvedNames(for: subject)
    }
}

/// Whether two match domains would compete for a name: equal, or one below
/// the other on a label boundary. Both are canonical (`DNSDomain`).
public enum DNSDomainOverlap {
    public static func overlaps(_ a: DNSDomain, _ b: DNSDomain) -> Bool {
        a == b || a.rawValue.hasSuffix("." + b.rawValue) || b.rawValue.hasSuffix("." + a.rawValue)
    }
}
