import Foundation
import StrictJSON

/// What one connection would publish if the user approved it. The helper
/// writes it beside the grant, root-only, when the pilot is armed and only an
/// approval is missing. It authorizes nothing: the administrative writer shows
/// it, and binds the approval to exactly the bytes it showed.
public struct DNSPilotProposal: Equatable, Sendable {
    public static let maximumBytes = 16 * 1024

    /// The user whose connection asked.
    public let uid: UInt32
    public let proposedAt: Int64
    public let subject: DNSPilotSubject

    /// Nil also for an OpenVPN profile: only the app approves its names.
    public init?(uid: UInt32, proposedAt: Int64, subject: DNSPilotSubject) {
        guard uid != 0, subject.serverCheck.isPin, proposedAt > 0, subject.extraDomains.isEmpty else { return nil }
        self.uid = uid; self.proposedAt = proposedAt; self.subject = subject
    }

    /// One file per profile, so a reconnect replaces its own proposal only.
    public static func fileName(for profileID: String) -> String { "proposal-\(profileID).json" }

    /// Nil for anything but an exact, canonical record.
    public static func parse(_ data: Data) -> DNSPilotProposal? {
        guard data.count <= maximumBytes, let document = try? JSONScanner.parse(data, maxDepth: 4), case .object(let root) = document,
              Set(root.keys) == ["version", "uid", "proposedAt", "subject"],
              case .number(let version)? = root["version"], integerValue(from: version) == 1,
              case .number(let uidToken)? = root["uid"], let uid = integerValue(from: uidToken).flatMap(UInt32.init(exactly:)),
              case .number(let timeToken)? = root["proposedAt"], let time = integerValue(from: timeToken).map(Int64.init),
              let subject = root["subject"].flatMap(DNSPilotSubject.init)
        else { return nil }
        return DNSPilotProposal(uid: uid, proposedAt: time, subject: subject)
    }

    public func encoded() throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "version": 1, "uid": uid, "proposedAt": proposedAt, "subject": subject.fields,
        ] as [String: Any], options: [.sortedKeys, .withoutEscapingSlashes])
    }
}
