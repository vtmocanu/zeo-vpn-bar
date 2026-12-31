import Foundation
import StrictJSON
import VPNCore

/// What one user decided in the app about one VPN's names: what they said yes
/// to, or that they took it back. A yes has no end; it stops counting when
/// the connection asks for something else.
///
/// Root-owned, one file per user and profile, written by the helper alone.
/// Once there is one, an administrator's `DNSPilotGrant` no longer counts for
/// that user and profile, whichever way the decision went. Pure: the caller
/// reads the file and passes its bytes.
public struct DNSApproval: Equatable, Sendable {
    public static let maximumBytes = 32 * 1024
    public static let maximumYeses = 8

    /// One set of DNS servers and names, for all servers and keys that the
    /// profile listed when the user said yes.
    public struct Yes: Equatable, Sendable {
        public let servers: [IPAddressLiteral]
        public let domains: [DNSDomain]
        public let profileDomains: [DNSDomain]
        public let gateways: ProfileGateways
        public let approvedAt: Int64

        /// Nil for a connection that is not one of `gateways`, no time, or a
        /// subject with names that no connection asked for.
        public init?(_ subject: DNSPilotSubject, gateways: ProfileGateways, approvedAt: Int64) {
            guard approvedAt > 0, subject.extraDomains.isEmpty, gateways.covers(subject.endpoint, subject.serverPin) else { return nil }
            self.init(servers: subject.servers, domains: subject.domains, profileDomains: subject.profileDomains, gateways: gateways, approvedAt: approvedAt)
        }

        private init(servers: [IPAddressLiteral], domains: [DNSDomain], profileDomains: [DNSDomain], gateways: ProfileGateways, approvedAt: Int64) {
            self.servers = servers; self.domains = domains; self.profileDomains = profileDomains; self.gateways = gateways; self.approvedAt = approvedAt
        }

        /// The same DNS servers and names of the gateway: a new yes replaces it.
        public func isSameList(as other: DNSPilotSubject) -> Bool {
            Set(servers) == Set(other.servers) && Set(domains) == Set(other.domains)
        }

        /// Whether `wanted`'s connection may publish any name under it.
        public func covers(_ wanted: DNSPilotSubject) -> Bool { extraDomains(for: wanted) != nil }

        /// By the same rule as an administrator's grant.
        func extraDomains(for wanted: DNSPilotSubject) -> [DNSDomain]? { subject(at: wanted)?.approvedNames(for: wanted) }

        /// This yes as one for `wanted`'s own server and key; nil when it does
        /// not hold for them.
        private func subject(at wanted: DNSPilotSubject) -> DNSPilotSubject? {
            guard gateways.covers(wanted.endpoint, wanted.serverPin) else { return nil }
            return DNSPilotSubject(profileID: wanted.profileID, endpoint: wanted.endpoint, serverPin: wanted.serverPin, servers: servers,
                                   domains: domains, profileDomains: profileDomains)
        }

        func narrowed(to current: ProfileGateways) -> Yes? {
            gateways.narrowed(to: current).map { Yes(servers: servers, domains: domains, profileDomains: profileDomains, gateways: $0, approvedAt: approvedAt) }
        }

        /// Read back through the subject's own rules, as a connection of the
        /// first server and key.
        init?(_ raw: JSONValue, profileID: ProfileID) {
            guard case .object(let fields) = raw, Set(fields.keys) == ["approvedAt", "domains", "endpoints", "keys", "profileDomains", "servers"],
                  case .number(let timeToken)? = fields["approvedAt"], let time = integerValue(from: timeToken).map(Int64.init),
                  case .array(let rawEndpoints)? = fields["endpoints"], rawEndpoints.count <= ProfileGateways.maximumEndpoints,
                  let keyTexts = DNSPilotSubject.strings(fields["keys"]), let serverTexts = DNSPilotSubject.strings(fields["servers"]),
                  let domainTexts = DNSPilotSubject.strings(fields["domains"]), let ownTexts = DNSPilotSubject.strings(fields["profileDomains"])
            else { return nil }
            let endpoints = rawEndpoints.compactMap { raw -> VPNEndpoint? in
                guard case .object(let fields) = raw, Set(fields.keys) == ["host", "port"], case .string(let host)? = fields["host"],
                      case .number(let portToken)? = fields["port"], let port = integerValue(from: portToken),
                      let endpoint = try? VPNEndpoint(host: host, port: port), endpoint.host == host else { return nil }
                return endpoint
            }
            let keys = keyTexts.compactMap(ServerPin.init(rawValue:)), servers = serverTexts.compactMap(IPAddressLiteral.init(rawValue:))
            let domains = domainTexts.compactMap(DNSDomain.init(rawValue:)), own = ownTexts.compactMap(DNSDomain.init(rawValue:))
            // Only canonical spellings: what the user was shown is what is meant.
            guard endpoints.count == rawEndpoints.count, keys.map(\.rawValue) == keyTexts, servers.map(\.rawValue) == serverTexts,
                  domains.map(\.rawValue) == domainTexts, own.map(\.rawValue) == ownTexts,
                  let gateways = ProfileGateways(endpoints: endpoints, keys: keys),
                  let subject = DNSPilotSubject(profileID: profileID, endpoint: gateways.endpoints[0], serverPin: gateways.keys[0],
                                                servers: servers, domains: domains, profileDomains: own) else { return nil }
            self.init(subject, gateways: gateways, approvedAt: time)
        }

        var fields: [String: Any] {
            ["approvedAt": approvedAt, "domains": domains.map(\.rawValue), "keys": gateways.keys.map(\.rawValue),
             "endpoints": gateways.endpoints.map { ["host": $0.host, "port": Int($0.port)] as [String: Any] },
             "profileDomains": profileDomains.map(\.rawValue), "servers": servers.map(\.rawValue)]
        }
    }

    public enum Decision: Equatable, Sendable {
        /// The newest first, one for each set of servers and names. Empty
        /// when the profile lists none of their servers or keys any more.
        case approved([Yes])
        case takenBack
    }

    public let uid: UInt32
    public let profileID: ProfileID
    public let decidedAt: Int64
    public let decision: Decision

    /// Nil for root, no time, or too many yeses.
    public init?(uid: UInt32, profileID: ProfileID, decidedAt: Int64, decision: Decision) {
        guard uid != 0, decidedAt > 0 else { return nil }
        if case .approved(let yeses) = decision {
            guard yeses.count <= Self.maximumYeses else { return nil }
        }
        self.uid = uid; self.profileID = profileID; self.decidedAt = decidedAt; self.decision = decision
    }

    public static func fileName(uid: UInt32, profileID: ProfileID) -> String { "approval-\(uid)-\(profileID.rawValue).json" }

    public var yeses: [Yes] { if case .approved(let yeses) = decision { yeses } else { [] } }

    /// With one more yes, in place of the one for the same servers and names.
    /// Nil when there is no room: none is ever dropped for it.
    public func adding(_ yes: Yes, for subject: DNSPilotSubject) -> DNSApproval? {
        let kept = yeses.filter { !$0.isSameList(as: subject) }
        guard let next = DNSApproval(uid: uid, profileID: profileID, decidedAt: yes.approvedAt, decision: .approved([yes] + kept)),
              let data = try? next.encoded(), data.count <= Self.maximumBytes else { return nil }
        return next
    }

    /// Without the servers and keys that the profile no longer lists.
    public func narrowed(to current: ProfileGateways) -> DNSApproval {
        guard case .approved(let yeses) = decision else { return self }
        return DNSApproval(uid: uid, profileID: profileID, decidedAt: decidedAt, decision: .approved(yeses.compactMap { $0.narrowed(to: current) })) ?? self
    }

    /// Nil for anything but an exact, canonical record of this user and profile.
    public static func parse(_ data: Data, uid: UInt32, profileID: ProfileID) -> DNSApproval? {
        guard data.count <= maximumBytes, let document = try? JSONScanner.parse(data, maxDepth: 6), case .object(let root) = document,
              case .number(let version)? = root["version"], integerValue(from: version) == 1,
              case .number(let uidToken)? = root["uid"], integerValue(from: uidToken).flatMap(UInt32.init(exactly:)) == uid,
              case .string(let profileText)? = root["profileID"], profileText == profileID.rawValue,
              case .number(let timeToken)? = root["decidedAt"], let time = integerValue(from: timeToken).map(Int64.init),
              case .string(let word)? = root["decision"]
        else { return nil }
        let keys: Set = ["version", "uid", "profileID", "decidedAt", "decision"]
        switch word {
        case "approved":
            guard Set(root.keys) == keys.union(["yeses"]), case .array(let raw)? = root["yeses"], raw.count <= maximumYeses else { return nil }
            let yeses = raw.compactMap { Yes($0, profileID: profileID) }
            // Two for one list would leave it open which one counts.
            guard yeses.count == raw.count, Set(yeses.map { Set($0.servers.map(\.rawValue) + $0.domains.map(\.rawValue)) }).count == yeses.count else { return nil }
            return DNSApproval(uid: uid, profileID: profileID, decidedAt: time, decision: .approved(yeses))
        case "takenBack":
            guard Set(root.keys) == keys else { return nil }
            return DNSApproval(uid: uid, profileID: profileID, decidedAt: time, decision: .takenBack)
        default: return nil
        }
    }

    public func encoded() throws -> Data {
        var root: [String: Any] = ["version": 1, "uid": uid, "profileID": profileID.rawValue, "decidedAt": decidedAt]
        switch decision {
        case .approved(let yeses): root["decision"] = "approved"; root["yeses"] = yeses.map(\.fields)
        case .takenBack: root["decision"] = "takenBack"
        }
        return try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    /// The names beside the gateway's that `wanted`'s connection may publish.
    /// Nil when it was taken back, or when no yes covers the connection.
    public func extraDomains(for wanted: DNSPilotSubject) -> [DNSDomain]? {
        guard wanted.profileID == profileID else { return nil }
        return yeses.first { $0.covers(wanted) }?.extraDomains(for: wanted)
    }
}
