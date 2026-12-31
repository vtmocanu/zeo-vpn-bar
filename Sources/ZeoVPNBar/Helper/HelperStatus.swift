import HelperClient
import PrivilegedIPC
import VPNCore

/// The service-registration status the app observed for its bundled helper.
/// UI-owned so status resolution never names a platform type.
enum HelperRegistrationObservation: Equatable, Sendable {
    case notRegistered
    case enabled
    case requiresApproval
    case notFound
    /// A status this build does not know.
    case unknown
}

/// The outcome of negotiating with the helper and asking for its health.
enum HelperProbeOutcome: Equatable, Sendable {
    /// Any transport failure: missing, unreachable, or untrusted look the same.
    case unreachableOrUntrusted
    case protocolError(PrivilegedIPCErrorCode)
    case malformedResponse
    case requestIDMismatch
    case healthy(mode: HelperMode, activeLeaseCount: UInt16)
    /// It answers, but speaks no version on which a VPN can start.
    case outdated(mode: HelperMode, activeLeaseCount: UInt16)
}

/// One observation of the helper. A nil `registration` means the live helper
/// lane is not compiled into this build.
struct HelperObservation: Equatable, Sendable {
    let registration: HelperRegistrationObservation?
    let probe: HelperProbeOutcome?
}

/// What a registration request returned. The platform error is not kept: the
/// status read afterwards is what the UI shows.
enum HelperRegistrationResult: Equatable, Sendable {
    case submitted
    case failed
}

/// An action a helper status offers.
enum HelperAction: Equatable, Sendable {
    case installHelper
    case openSystemSettings
    case checkAgain
    /// Starts removal after a confirmation.
    case removeHelper
    /// Leaves the paused (quiescing) mode.
    case resumeHelper
    /// Runs removal again after app-side lease records were left.
    case retryRemoval
    /// Removes with app-side lease records left, after a confirmation. The
    /// helper-side unregister gate still applies.
    case removeAnyway

    var title: String {
        switch self {
        case .installHelper: return "Install Helper…"
        case .openSystemSettings: return "Open System Settings"
        case .checkAgain: return "Check Again"
        case .removeHelper: return "Remove Helper…"
        case .resumeHelper: return "Resume Helper"
        case .retryRemoval: return "Retry"
        case .removeAnyway: return "Remove Anyway…"
        }
    }
}

/// Why helper removal stopped until the user acts.
enum HelperRemovalProblem: Equatable, Sendable {
    /// Cleanup failed too many times in a row.
    case retryLimitReached
    /// The helper found lease state that a retry cannot clean up.
    case permanentCleanupFailure
    /// The helper refused to resume: it is degraded and needs manual recovery.
    case manualRecovery
}

/// The one actionable helper status the UI shows (PRD "Approve or deny the
/// helper"). Profile editing never depends on it; only `.ready` allows
/// privileged actions.
enum HelperStatus: Equatable, Sendable {
    case notIncludedInThisBuild
    case notInstalled
    case approvalRequired
    case unreachableOrUntrusted
    /// Registered and enabled, but every probe has failed as
    /// `unreachableOrUntrusted` for ``HelperUnresponsiveness/threshold``
    /// within one registration generation: most likely a helper left running
    /// from a replaced build. Diagnostic only: it offers no new action.
    case notResponding
    case incompatible
    /// An earlier version's helper: it cannot start a VPN, but can still end
    /// one, be paused, resumed and removed.
    case outdated(activeLeaseCount: UInt16)
    case unavailable
    case paused
    case ready(activeLeaseCount: UInt16)
    /// A removal is in progress.
    case removing
    /// The helper finished its cleanup but the app still holds lease records
    /// for these profiles, or nil when the records could not be read. The
    /// helper stays paused.
    case removalIncomplete(profiles: [ProfileID]?)
    case removalNeedsAttention(HelperRemovalProblem)

    static func resolve(registration: HelperRegistrationObservation?, probe: HelperProbeOutcome?) -> HelperStatus {
        guard let registration else { return .notIncludedInThisBuild }
        switch registration {
        // notFound can precede first registration, before a background-task
        // record exists. Offer registration so the service can validate its
        // bundled files; privileged actions still require enabled + health.
        case .notRegistered, .notFound:
            return .notInstalled
        case .requiresApproval:
            return .approvalRequired
        case .unknown:
            return .unavailable
        case .enabled:
            break
        }
        guard let probe else { return .unavailable }
        switch probe {
        case .unreachableOrUntrusted:
            return .unreachableOrUntrusted
        case .protocolError(.noCommonProtocolVersion), .protocolError(.protocolVersionMismatch):
            return .incompatible
        case .protocolError, .malformedResponse, .requestIDMismatch:
            return .unavailable
        case .healthy(let mode, let count):
            switch mode {
            case .quiescing: return .paused
            case .active: return .ready(activeLeaseCount: count)
            }
        case .outdated(.quiescing, _):
            return .paused
        case .outdated(.active, let count):
            return .outdated(activeLeaseCount: count)
        }
    }

    /// Lays a removal phase over the status read from the helper. Removing
    /// always wins, so no status read can re-enable Connect mid-removal. The
    /// other phases show only while the helper is paused, or, for a problem the
    /// removal actor still holds, ready; manual recovery shows only while it is
    /// paused. Any other status hides them.
    static func overlay(_ resolved: HelperStatus, phase: HelperRemovalPhase?) -> HelperStatus {
        switch (phase, resolved) {
        case (nil, _):
            return resolved
        case (.removing?, _):
            return .removing
        case (.incomplete(let profiles)?, .paused):
            return .removalIncomplete(profiles: profiles)
        case (.needsAttention(.manualRecovery)?, .paused):
            return .removalNeedsAttention(.manualRecovery)
        case (.needsAttention(.manualRecovery)?, _):
            return resolved
        case (.needsAttention(let problem)?, .paused), (.needsAttention(let problem)?, .ready),
             (.needsAttention(let problem)?, .outdated):
            return .removalNeedsAttention(problem)
        case (.incomplete?, _), (.needsAttention?, _):
            return resolved
        }
    }

    var allowsPrivilegedActions: Bool {
        if case .ready = self { return true }
        return false
    }

    var actions: [HelperAction] {
        switch self {
        case .notIncludedInThisBuild, .removing:
            return []
        case .ready:
            return [.removeHelper]
        case .outdated:
            return [.openSystemSettings, .checkAgain, .removeHelper]
        case .paused:
            return [.resumeHelper, .removeHelper]
        case .removalIncomplete:
            return [.retryRemoval, .removeAnyway]
        case .removalNeedsAttention:
            return [.resumeHelper, .checkAgain]
        case .notInstalled:
            return [.installHelper]
        case .approvalRequired:
            return [.openSystemSettings, .checkAgain]
        case .unreachableOrUntrusted, .notResponding, .incompatible:
            return [.openSystemSettings, .checkAgain]
        case .unavailable:
            return [.checkAgain]
        }
    }

    /// A short form for the menu.
    var title: String {
        switch self {
        case .notIncludedInThisBuild: return "Helper: not included in this build"
        case .notInstalled: return "Helper: not installed"
        case .approvalRequired: return "Helper: approval required"
        case .unreachableOrUntrusted: return "Helper: unreachable or untrusted"
        case .notResponding: return "Helper: not responding"
        case .incompatible, .outdated: return "Helper: incompatible version"
        case .unavailable: return "Helper: unavailable"
        case .paused: return "Helper: paused"
        case .ready: return "Helper: ready"
        case .removing: return "Helper: removing…"
        case .removalIncomplete: return "Helper: removal incomplete"
        case .removalNeedsAttention: return "Helper: removal needs attention"
        }
    }

    private static let startCurrentHelper = "turn Zeo VPN Bar off and on in System Settings > "
        + "General > Login Items & Extensions, or restart the Mac. Both can interrupt a VPN that is still connected. Then check again."

    var summary: String {
        switch self {
        case .notIncludedInThisBuild:
            return "The privileged helper is not part of this build. Profile editing is available; connecting is not."
        case .notInstalled:
            return "The privileged helper is not installed. Connecting needs it to manage network resources."
        case .approvalRequired:
            return "The privileged helper is waiting for approval in System Settings."
        case .unreachableOrUntrusted:
            return "The privileged helper is unreachable or not trusted."
        case .notResponding:
            return "The privileged helper is registered but has not answered. It may be an earlier build's helper "
                + "that is still running. Restarting the helper can interrupt a VPN tunnel that an earlier copy of "
                + "the app opened. To restart it, run sudo launchctl kickstart -k system/"
                + PeerCodeSigningRequirements.helperIdentifier
                + " (it keeps the registration and approval), turn Zeo VPN Bar off and on in System Settings > "
                + "General > Login Items & Extensions, or restart the Mac. Then check again."
        case .incompatible:
            return "The installed privileged helper is incompatible with this version of the app. "
                + "It may be an earlier version that is still running: " + Self.startCurrentHelper
        case .outdated:
            return "The privileged helper that is running belongs to an earlier version of the app, so connecting is not possible. "
                + "VPNs that it holds can still be disconnected. To start the right one, " + Self.startCurrentHelper
        case .unavailable:
            return "The privileged helper is unavailable."
        case .paused:
            return "The privileged helper is paused. Privileged actions are unavailable."
        case .ready(let count):
            return count == 1 ? "The privileged helper is ready (1 active lease)." : "The privileged helper is ready (\(count) active leases)."
        case .removing:
            return "Removing the privileged helper…"
        case .removalIncomplete(nil):
            return "The privileged helper finished its cleanup, but the app's helper lease records could not be read. The helper stays paused. Retry, or remove it anyway; any remaining records then finish cleaning up when the helper is reinstalled."
        case .removalIncomplete:
            return "The privileged helper finished its cleanup, but helper lease records remain for some profiles. The helper stays paused. Retry, or remove it anyway; their cleanup then finishes when the helper is reinstalled."
        case .removalNeedsAttention(.retryLimitReached):
            return "Helper removal needs attention: removal failed \(HelperRemoval.retryCap) times in a row. The helper stays paused. Resume it to keep using it."
        case .removalNeedsAttention(.permanentCleanupFailure):
            return "Helper removal needs attention: the helper found lease state it cannot clean up safely. The helper stays paused. Resume it to keep using it."
        case .removalNeedsAttention(.manualRecovery):
            return "The privileged helper is paused and could not resume: its records need manual recovery. Privileged actions are unavailable. Resume again once it is repaired."
        }
    }
}

/// One run of consecutive `unreachableOrUntrusted` reads of an enabled
/// registration: the phase generation it began under and when.
struct HelperUnresponsiveEpisode: Equatable, Sendable {
    let generation: UInt64
    /// The episode's first failed read, which is also its first counted read.
    let since: ContinuousClock.Instant
    /// Failed reads that counted: the first, then each at least
    /// ``HelperUnresponsiveness/spacing`` after the previous counted one.
    var countedReads: Int = 1
    /// When the last counted read happened.
    var lastCounted: ContinuousClock.Instant

    init(generation: UInt64, since: ContinuousClock.Instant) {
        self.generation = generation
        self.since = since
        lastCounted = since
    }

    /// The same episode, whatever reads it has counted since.
    func isSameEpisode(as other: HelperUnresponsiveEpisode) -> Bool {
        generation == other.generation && since == other.since
    }
}

/// Tells a registered helper that is still starting from one that does not
/// answer at all. Pure, so the threshold, the generation keying and the
/// resets are tested without a clock.
enum HelperUnresponsiveness {
    /// How long an episode must last. launchd starts a registered daemon in
    /// well under a second, but the helper's startup recovery and a heavily
    /// loaded or just-woken Mac can stretch that, and a helper that is
    /// really stuck does not recover by waiting, so the bound is generous.
    static let threshold: Duration = .seconds(60)
    /// The least gap between two counted failed reads.
    static let spacing: Duration = .seconds(5)
    /// Counted failed reads needed to confirm.
    static let requiredReads = 2

    /// Applies one published read. `resolved` is the read's own status;
    /// `removing` is whether a removal phase is set. A failed read (an
    /// unreachable probe of an enabled registration) starts an episode, as
    /// its first counted read, or continues the episode of the same
    /// generation; it counts when it comes at least `spacing` after the
    /// previous counted read. This read escalates to `notResponding` when the
    /// episode has at least `requiredReads` counted reads and is at least
    /// `threshold` old, so the confirming read is a fresh failed probe at or
    /// after the threshold. Any other read, a removal phase, or a new
    /// generation ends the episode. With `threshold` at least `spacing` (the
    /// production values), a read at the threshold always finds two counted
    /// reads: the start read and the threshold read itself, or one between.
    static func apply(
        _ resolved: HelperStatus,
        registration: HelperRegistrationObservation?,
        removing: Bool,
        episode: HelperUnresponsiveEpisode?,
        generation: UInt64,
        now: ContinuousClock.Instant,
        threshold: Duration = threshold,
        spacing: Duration = spacing
    ) -> (status: HelperStatus, episode: HelperUnresponsiveEpisode?) {
        guard resolved == .unreachableOrUntrusted, registration == .enabled, !removing else {
            return (resolved, nil)
        }
        guard var episode, episode.generation == generation else {
            return (resolved, HelperUnresponsiveEpisode(generation: generation, since: now))
        }
        if now - episode.lastCounted >= spacing {
            episode.countedReads += 1
            episode.lastCounted = now
        }
        let confirmed = episode.countedReads >= requiredReads && now - episode.since >= threshold
        return (confirmed ? .notResponding : resolved, episode)
    }
}

/// Where helper status comes from. The live source exists only when the live
/// helper lane is compiled; every other build uses ``HelperNotIncludedSource``.
protocol HelperStatusSource: Sendable {
    func observe() async -> HelperObservation
    func register() async -> HelperRegistrationResult
    @MainActor func openSystemSettings()
}

/// The source for builds without the live helper lane: it reports that the
/// helper is not part of the build and offers no action.
struct HelperNotIncludedSource: HelperStatusSource {
    func observe() async -> HelperObservation {
        HelperObservation(registration: nil, probe: nil)
    }

    func register() async -> HelperRegistrationResult {
        .failed
    }

    @MainActor func openSystemSettings() {}
}
