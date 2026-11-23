#if DEBUG
import Darwin
import Foundation

/// The standalone route-slice test lane (PRD #4 S7). It is a separate build,
/// compiled with `ZEOVPN_ROUTE_SLICE` into its own scratch path and staged
/// from its own path, so the normal lane never carries slice code and never
/// runs its cases. It spawns the lane's own helper driver directly and never
/// installs or registers the helper.
let laneRouteSliceBuild: Bool = {
#if ZEOVPN_ROUTE_SLICE
    true
#else
    false
#endif
}()

enum RouteSliceLaneGate {
    /// Entry roles a route-slice build refuses: every case outside S7. Child
    /// roles that only a parent case launches (the helper driver, the auth and
    /// live agents, the survivor) and the desktop self-test stay available;
    /// none of them is a case on its own.
    static let normalOnly: Set<LaneRole> = [
        .rootCases, .live, .liveTemplate, .publicPin, .routeStability, .isolationProbe,
        .networkSpike, .networkSpikePlan, .networkSpikePromptControl, .networkSpikeProgressControl,
        .networkSpikeVerify, .networkSpikeCleanup, .networkSpikeWorker, .networkSpikeClient,
    ]

    /// The S7 role exists only in a route-slice build; the normal-only roles
    /// only in a normal one.
    static func allowed(_ role: LaneRole, routeSliceBuild: Bool) -> Bool {
        if role == .routeSliceCases { return routeSliceBuild }
        return !(routeSliceBuild && normalOnly.contains(role))
    }

    static func selfTest() throws {
        for role in [LaneRole.rootCases, .live, .networkSpike, .networkSpikeWorker, .publicPin, .routeStability] {
            guard allowed(role, routeSliceBuild: false), !allowed(role, routeSliceBuild: true) else { throw GuardFailure.executableUnsafe }
        }
        guard allowed(.routeSliceCases, routeSliceBuild: true), !allowed(.routeSliceCases, routeSliceBuild: false) else {
            throw GuardFailure.executableUnsafe
        }
        for role in [LaneRole.helperKillDriver, .authAgent, .liveAgent, .selfTest, .survivor] {
            guard allowed(role, routeSliceBuild: true), allowed(role, routeSliceBuild: false) else { throw GuardFailure.executableUnsafe }
        }
        // This binary's own mode decides the entry gate.
        guard allowed(.routeSliceCases, routeSliceBuild: laneRouteSliceBuild) == laneRouteSliceBuild else { throw GuardFailure.executableUnsafe }
    }
}

/// The S7 cases run here, one at a time. None is implemented in this piece.
func runRouteSliceCases(invoking: InvokingIdentity, runner: URL, cancellation: LaneCancellation) throws {
    guard getuid() == 0, geteuid() == 0, laneRouteSliceBuild else { throw GuardFailure.rootRequired }
    report("route-slice-cases", "blocked", "case-implementation-pending")
}
#endif
