#if ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import FixtureDNSRecord

/// M3 D2c-1: the activation file as the lease store read it.
enum FixtureActivationFile: Equatable, Sendable {
    /// No fixture directory, or no activation file in it.
    case absent
    case bytes(Data)
    case refused(FixtureActivationRead.Refusal)
}

/// M3 D2c-1: whether a fixture DNS activation stands. Every result except
/// `.active` denies publication.
enum FixtureActivationRead: Equatable, Sendable {
    case absent
    case refused(Refusal)
    /// The record's owner process is gone, exiting, a zombie, not root, or
    /// not the process that started at the recorded time.
    case ownerGone
    case active(FixtureDNSActivation)

    enum Refusal: Equatable, Sendable {
        case wrongType
        case wrongOwner
        case wrongMode
        case linked
        case tooLarge
        case io
        /// The journal or the store is degraded or unverified.
        case degraded
        case parse(FixtureDNSActivation.Refusal)
    }

    static func evaluate(_ file: FixtureActivationFile, now: Int64, probe: any FixtureOwnerProbe) -> FixtureActivationRead {
        switch file {
        case .absent: return .absent
        case .refused(let refusal): return .refused(refusal)
        case .bytes(let data):
            let activation: FixtureDNSActivation
            do { activation = try FixtureDNSActivation.parse(data, now: now) } catch { return .refused(.parse(error)) }
            return probe.isAlive(activation.owner) ? .active(activation) : .ownerGone
        }
    }
}

protocol FixtureOwnerProbe: Sendable {
    func isAlive(_ owner: FixtureDNSActivation.Owner) -> Bool
}

/// The kernel's view of the owner: exactly this PID, started at exactly the
/// recorded time, running as the expected user, neither a zombie nor exiting.
struct ProcessOwnerProbe: FixtureOwnerProbe {
    /// The helper's probe: the owner must be root.
    static let production = ProcessOwnerProbe(expectedUID: 0)

    let expectedUID: uid_t

    func isAlive(_ owner: FixtureDNSActivation.Owner) -> Bool {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(owner.pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return false }
        return info.pbi_pid == UInt32(owner.pid) && info.pbi_uid == expectedUID
            && info.pbi_status != UInt32(SZOMB) && info.pbi_flags & UInt32(PROC_FLAG_INEXIT) == 0
            && info.pbi_start_tvsec == UInt64(owner.startSeconds) && info.pbi_start_tvusec == UInt64(owner.startMicroseconds)
    }
}
#endif
