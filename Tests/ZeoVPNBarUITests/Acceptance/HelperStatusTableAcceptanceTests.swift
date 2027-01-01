import PrivilegedIPC
import Testing
@testable import ZeoVPNBarUI

/// Brief D3: every row of the helper-status table, checked over the full
/// cross product of observations against an oracle transcribed from the brief
/// (not from the resolver), plus each status's action set.
@Suite("Acceptance: helper status table")
struct HelperStatusTableAcceptanceTests {
    static let registrations: [HelperRegistrationObservation?] = [nil, .notRegistered, .enabled, .requiresApproval, .notFound, .unknown]

    static let probes: [HelperProbeOutcome?] = [nil, .unreachableOrUntrusted, .malformedResponse, .requestIDMismatch]
        + PrivilegedIPCErrorCode.allCases.map { .protocolError($0) }
        + HelperMode.allCases.flatMap { mode in [UInt16(0), 1, 7].flatMap {
            [.healthy(mode: mode, activeLeaseCount: $0), .outdated(mode: mode, activeLeaseCount: $0)]
        } }

    /// The D3 table, row by row.
    static func oracle(_ registration: HelperRegistrationObservation?, _ probe: HelperProbeOutcome?) -> HelperStatus {
        switch registration {
        case nil: return .notIncludedInThisBuild
        case .notRegistered: return .notInstalled
        case .requiresApproval: return .approvalRequired
        case .notFound: return .notInstalled
        case .unknown: return .unavailable
        case .enabled:
            switch probe {
            case .unreachableOrUntrusted: return .unreachableOrUntrusted
            case .protocolError(.noCommonProtocolVersion), .protocolError(.protocolVersionMismatch): return .incompatible
            case .healthy(.quiescing, _), .outdated(.quiescing, _): return .paused
            case .outdated(.active, let count): return .outdated(activeLeaseCount: count)
            case .healthy(.active, let count): return .ready(activeLeaseCount: count)
            // "other protocol error"; a malformed or mismatched reply; and
            // registration enabled with no probe (never ready on `.enabled` alone).
            case nil, .protocolError, .malformedResponse, .requestIDMismatch: return .unavailable
            }
        }
    }

    static func oracleActions(_ status: HelperStatus) -> [HelperAction] {
        switch status {
        case .notIncludedInThisBuild, .removing: return []
        case .ready: return [.removeHelper]
        case .outdated: return [.openSystemSettings, .checkAgain, .removeHelper]
        case .paused: return [.resumeHelper, .removeHelper]
        case .removalIncomplete: return [.retryRemoval, .removeAnyway]
        case .removalNeedsAttention(.retryLimitReached), .removalNeedsAttention(.permanentCleanupFailure),
             .removalNeedsAttention(.manualRecovery):
            return [.resumeHelper, .checkAgain]
        case .notInstalled: return [.installHelper]
        case .approvalRequired: return [.openSystemSettings, .checkAgain]
        case .incompatible: return [.openSystemSettings, .checkAgain]
        case .unreachableOrUntrusted: return [.openSystemSettings, .checkAgain]
        // Issue #29: derived from unreachable reads over time, never by resolve.
        case .notResponding: return [.openSystemSettings, .checkAgain]
        case .unavailable: return [.checkAgain]
        }
    }

    @Test("every observation resolves to the D3 status, with its action set, and only ready allows privileged actions")
    func crossProduct() {
        var seen: Set<String> = []
        var cells = 0
        for registration in Self.registrations {
            for probe in Self.probes {
                cells += 1
                let status = HelperStatus.resolve(registration: registration, probe: probe)
                let expected = Self.oracle(registration, probe)
                #expect(status == expected, "registration \(String(describing: registration)) probe \(String(describing: probe))")
                #expect(status.actions == Self.oracleActions(expected))
                let isReady = registration == .enabled && { if case .healthy(.active, _)? = probe { return true } else { return false } }()
                #expect(status.allowsPrivilegedActions == isReady)
                #expect(!status.summary.isEmpty)
                seen.insert(String(describing: status).components(separatedBy: "(").first!)
            }
        }
        #expect(cells == Self.registrations.count * Self.probes.count)
        #expect(cells > 100)
        // Every status the table names was produced at least once.
        #expect(seen == ["notIncludedInThisBuild", "notInstalled", "approvalRequired", "unreachableOrUntrusted", "incompatible", "outdated", "unavailable", "paused", "ready"])
    }

    @Test("a healthy probe never rescues a non-enabled registration, and nil registration always means not in this build")
    func healthyProbeCannotEscalate() {
        let healthy = HelperProbeOutcome.healthy(mode: .active, activeLeaseCount: 1)
        for registration in Self.registrations where registration != .enabled {
            #expect(!HelperStatus.resolve(registration: registration, probe: healthy).allowsPrivilegedActions)
        }
        #expect(HelperStatus.resolve(registration: nil, probe: healthy) == .notIncludedInThisBuild)
        #expect(HelperStatus.resolve(registration: .unknown, probe: healthy) == .unavailable)
    }

    @Test("ready reports the active lease count; not-in-this-build says editing is available and connecting is not")
    func summaries() {
        #expect(HelperStatus.ready(activeLeaseCount: 1).summary.contains("1 active lease"))
        #expect(HelperStatus.ready(activeLeaseCount: 7).summary.contains("7 active leases"))
        let notIncluded = HelperStatus.notIncludedInThisBuild.summary
        #expect(notIncluded.contains("not part of this build"))
        #expect(notIncluded.contains("editing is available"))
        #expect(notIncluded.contains("connecting is not"))
        #expect(HelperStatus.paused.summary.contains("paused"))
    }
}
