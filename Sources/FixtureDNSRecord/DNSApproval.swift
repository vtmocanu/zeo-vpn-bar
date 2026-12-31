import Foundation
import StrictJSON
import VPNCore

/// What one user decided in the app about one VPN's names: an approval of
/// exactly what the helper proposed, or that an approval was taken back. It
/// has no end; it stops counting when the connection asks for something else.
///
/// Root-owned, one file per user and profile, written by the helper alone.
/// Once there is one, an administrator's `DNSPilotGrant` no longer counts for
/// that user and profile, whichever way the decision went. Pure: the caller
/// reads the file and passes its bytes.
public struct DNSApproval: Equatable, Sendable {
    public static let maximumBytes = 32 * 1024

    public enum Decision: Equatable, Sendable {
        case approved(DNSPilotSubject)
        case takenBack
    }

    public let uid: UInt32
    public let profileID: ProfileID
    public let decidedAt: Int64
    public let decision: Decision

    /// Nil for root, no time, another profile's connection, or a subject with
    /// names that no connection asked for.
    public init?(uid: UInt32, profileID: ProfileID, decidedAt: Int64, decision: Decision) {
        guard uid != 0, decidedAt > 0 else { return nil }
        if case .approved(let subject) = decision {
            guard subject.profileID == profileID, subject.extraDomains.isEmpty else { return nil }
        }
        self.uid = uid; self.profileID = profileID; self.decidedAt = decidedAt; self.decision = decision
    }

    public static func fileName(uid: UInt32, profileID: ProfileID) -> String { "approval-\(uid)-\(profileID.rawValue).json" }

    /// Nil for anything but an exact, canonical record of this user and profile.
    public static func parse(_ data: Data, uid: UInt32, profileID: ProfileID) -> DNSApproval? {
        guard data.count <= maximumBytes, let document = try? JSONScanner.parse(data, maxDepth: 4), case .object(let root) = document,
              case .number(let version)? = root["version"], integerValue(from: version) == 1,
              case .number(let uidToken)? = root["uid"], integerValue(from: uidToken).flatMap(UInt32.init(exactly:)) == uid,
              case .string(let profileText)? = root["profileID"], profileText == profileID.rawValue,
              case .number(let timeToken)? = root["decidedAt"], let time = integerValue(from: timeToken).map(Int64.init),
              case .string(let word)? = root["decision"]
        else { return nil }
        let keys: Set = ["version", "uid", "profileID", "decidedAt", "decision"]
        switch word {
        case "approved":
            guard Set(root.keys) == keys.union(["subject"]), let subject = root["subject"].flatMap(DNSPilotSubject.init) else { return nil }
            return DNSApproval(uid: uid, profileID: profileID, decidedAt: time, decision: .approved(subject))
        case "takenBack":
            guard Set(root.keys) == keys else { return nil }
            return DNSApproval(uid: uid, profileID: profileID, decidedAt: time, decision: .takenBack)
        default: return nil
        }
    }

    public func encoded() throws -> Data {
        var root: [String: Any] = ["version": 1, "uid": uid, "profileID": profileID.rawValue, "decidedAt": decidedAt]
        switch decision {
        case .approved(let subject): root["decision"] = "approved"; root["subject"] = subject.fields
        case .takenBack: root["decision"] = "takenBack"
        }
        return try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    /// The names beside the gateway's that `wanted`'s connection may publish,
    /// by the same rule as an administrator's grant. Nil when it was taken
    /// back, or when the connection differs from what was approved.
    public func extraDomains(for wanted: DNSPilotSubject) -> [DNSDomain]? {
        guard case .approved(let subject) = decision else { return nil }
        return subject.approvedNames(for: wanted)
    }
}
