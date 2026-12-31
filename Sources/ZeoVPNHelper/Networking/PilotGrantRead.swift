#if ZEOVPN_ROUTE_SLICE
import FixtureDNSRecord
import Foundation

/// Whether a DNS pilot grant stands. Every result except `.active` denies
/// publication. Unlike a fixture activation it names no owner process: it
/// ends by its expiry, or when the user revokes it.
enum PilotGrantRead: Equatable, Sendable {
    /// There is no administrator's folder. The app can still ask the user.
    case notArmed
    /// Armed, with no grant yet.
    case absent
    case refused(FixtureActivationRead.Refusal)
    /// Unreadable as a grant, or outside its validity.
    case invalid(DNSPilotGrant.Refusal)
    case active(DNSPilotGrant)

    /// Whether a new approval by the user is what is missing: none yet, one
    /// that ended, or one for something else. A store or record that cannot
    /// be trusted is never answered with a proposal.
    var approvable: Bool {
        switch self {
        case .notArmed, .absent, .active, .invalid(.expired): true
        case .refused, .invalid: false
        }
    }

    static func evaluate(_ file: FixtureActivationFile?, now: Int64) -> PilotGrantRead {
        switch file {
        case nil: return .notArmed
        case .absent?: return .absent
        case .refused(let refusal)?: return .refused(refusal)
        case .bytes(let data)?:
            do { return .active(try DNSPilotGrant.parse(data, now: now)) } catch { return .invalid(error) }
        }
    }
}
#endif
