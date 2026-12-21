import Foundation
import StrictJSON

/// The desktop user's fixture setup state (`setup-state.json`, written by the
/// fixture setup): exactly `profileA` and `profileB`, two different profile
/// IDs. The scoped-DNS case (PRD #4 M3 D2c-3) requires them to equal the
/// IDs the manifest bound, character for character.
public enum FixtureSetupState {
    public static let fileName = "setup-state.json"
    public static let maximumBytes = 4_096

    public enum Failure: Error, Equatable, Sendable {
        case malformed
        case keys
        case notCanonical
        case sameProfile
        case mismatch
    }

    /// Checks the file's bytes against the manifest's bound IDs.
    public static func verify(_ bytes: [UInt8], against bound: ManifestFixtureDNS) throws(Failure) {
        guard bytes.count <= maximumBytes, case .object(let fields)? = try? StrictJSONBridge.parse(bytes) else {
            throw .malformed
        }
        guard Set(fields.keys) == ["profileA", "profileB"],
              case .string(let a)? = fields["profileA"], case .string(let b)? = fields["profileB"] else { throw .keys }
        guard ManifestFixtureDNS.isCanonicalProfileID(a), ManifestFixtureDNS.isCanonicalProfileID(b) else {
            throw .notCanonical
        }
        guard a != b else { throw .sameProfile }
        guard a == bound.profileA, b == bound.profileB else { throw .mismatch }
    }
}

/// One line of the fixture's standard output after both readiness lines.
public enum FixtureOutputLine: Equatable, Sendable {
    /// A gateway event for one slot, relayed to the runner.
    case event(kind: String, slot: String)
    /// A query the slot's in-tunnel responder answered: its nonce label only.
    case dnsQuery(slot: String, nonce: String)
    /// The fixture's last line, with its fixed stop reason.
    case stopped(reason: String)
    /// Anything else, including a second readiness line or a refusal.
    case unexpected

    public static let eventKinds: Set<String> = ["login-accepted", "login-refused", "tunnel-open", "tunnel-closed",
                                                  "attempt-limit"]
    public static let stopReasons: Set<String> = ["requested", "end-of-input", "lifetime", "attempt-limit", "failed"]
    /// The reason a fixture stopped by closing its standard input gives.
    public static let endOfInput = "end-of-input"

    /// `n` and 16 lowercase hexadecimal digits, checked again here: the
    /// broker never relays a name part the fixture chose beyond this.
    public static func isNonce(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        return bytes.count == 17 && bytes[0] == UInt8(ascii: "n")
            && bytes.dropFirst().allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    /// Classifies one line, without its newline.
    public static func classify(_ line: [UInt8]) -> FixtureOutputLine {
        guard line.count <= FixtureReadiness.maximumLineBytes,
              case .object(let fields)? = try? StrictJSONBridge.parse(line) else { return .unexpected }
        switch Set(fields.keys) {
        case ["event", "slot"]:
            guard case .string(let kind)? = fields["event"], eventKinds.contains(kind),
                  case .string(let slot)? = fields["slot"], FixtureDNSSlot.all.contains(where: { $0.name == slot }) else {
                return .unexpected
            }
            return .event(kind: kind, slot: slot)
        case ["event", "nonce", "slot"]:
            guard case .string("dns-query")? = fields["event"], case .string(let nonce)? = fields["nonce"],
                  isNonce(nonce), case .string(let slot)? = fields["slot"],
                  FixtureDNSSlot.all.contains(where: { $0.name == slot }) else { return .unexpected }
            return .dnsQuery(slot: slot, nonce: nonce)
        case ["event", "reason"]:
            guard case .string("stopped")? = fields["event"], case .string(let reason)? = fields["reason"],
                  stopReasons.contains(reason) else { return .unexpected }
            return .stopped(reason: reason)
        default:
            return .unexpected
        }
    }
}
