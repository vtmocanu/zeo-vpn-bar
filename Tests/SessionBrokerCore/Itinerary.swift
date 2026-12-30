import Foundation

/// The baseline a snapshot is compared with.
public enum Baseline: String, Sendable {
    /// Helper unregistered, app quit.
    case root = "R"
    /// Helper installed and ready, no profile connected.
    case app = "F"
}

/// Where an independent quiescence check runs: before R, before F, and with
/// the final snapshot.
public enum QuiescencePoint: String, Sendable {
    case root
    case app
    case final
}

/// What the runner does while the broker waits.
public enum WaitPurpose: String, Sendable {
    case appAndHelperInstall = "install"
    case fixtureChecks = "fixture-checks"
}

/// The scoped-DNS fixture case's own steps (PRD #4 M3 D2c-3).
public enum FixtureAction: String, Sendable {
    case start = "fixture-start"
    case activateDNS = "fixture-dns-activate"
    case withdrawDNS = "fixture-dns-withdraw"
    case stop = "fixture-stop"
}

/// One root step of a session, in the order the broker enforces.
public enum SessionStep: Equatable, Sendable {
    case quiescence(QuiescencePoint)
    case takeBaseline(Baseline)
    case lane(LaneInvocation)
    case verifyLane(LaneInvocation)
    case snapshot(Baseline)
    case wait(WaitPurpose)
    case fixture(FixtureAction)
    case cleanup

    /// The token a `next` command names. Unique within an itinerary.
    public var token: String {
        switch self {
        case .quiescence(let point): return "quiescence-" + point.rawValue
        case .takeBaseline(let b): return "baseline-" + b.tokenSuffix
        case .lane(let lane): return lane.stepToken
        case .verifyLane(let lane): return "verify-" + lane.id
        case .snapshot(let b): return "snapshot-" + b.tokenSuffix
        case .wait(let purpose): return "wait-" + purpose.rawValue
        case .fixture(let action): return action.rawValue
        case .cleanup: return "cleanup"
        }
    }

    /// The baseline this step's phase is judged against, once that baseline
    /// has been captured; whether it has is the cursor's to say. `untouched`
    /// before R: only read-only checks have run. `none` while the runner
    /// installs the app and helper, up to F: neither R (the helper may already
    /// be there) nor F (not yet captured) applies.
    public var phaseReference: PhaseReference {
        switch self {
        case .quiescence(.root): return .untouched
        case .takeBaseline(let b), .snapshot(let b): return .baseline(b)
        case .lane, .verifyLane: return .baseline(.root)
        case .quiescence(.app), .wait(.appAndHelperInstall): return .none
        case .quiescence(.final), .wait(.fixtureChecks), .fixture: return .baseline(.app)
        // `next cleanup` is accepted only after the final snapshot.
        case .cleanup: return .baseline(.app)
        }
    }
}

public enum PhaseReference: Equatable, Sendable {
    case untouched
    case baseline(Baseline)
    case none
}

/// What the broker compares the host with if the session ends now.
public enum RestorationReference: Equatable, Sendable {
    /// Nothing that changes the host has run yet.
    case untouched
    /// A baseline captured successfully earlier in this session.
    case captured(Baseline)
    /// No captured baseline applies: keep the recovery bundle and take the
    /// safety stop.
    case unknown
}

extension Baseline {
    var tokenSuffix: String { self == .root ? "root" : "app" }
}

/// The session's fixed step order, built once from the manifest.
public struct Itinerary: Equatable, Sendable {
    public let steps: [SessionStep]

    public init(manifest: SessionManifest) {
        var steps: [SessionStep] = [.quiescence(.root), .takeBaseline(.root)]
        for lane in manifest.lanes {
            steps.append(.lane(lane))
            steps.append(.verifyLane(lane))
        }
        steps.append(.snapshot(.root))
        steps.append(.wait(.appAndHelperInstall))
        steps.append(.quiescence(.app))
        steps.append(.takeBaseline(.app))
        if manifest.phases == .all {
            if manifest.fixtureDNS != nil {
                steps += [.fixture(.start), .fixture(.activateDNS), .wait(.fixtureChecks), .fixture(.withdrawDNS), .fixture(.stop)]
            } else {
                steps.append(.wait(.fixtureChecks))
            }
        }
        steps.append(.quiescence(.final))
        steps.append(.snapshot(.app))
        steps.append(.cleanup)
        self.steps = steps
    }
}

/// Why a session moves straight to cleanup.
public enum AbortReason: Equatable, Sendable {
    case requested
    /// The runner asked for a safety stop that keeps the evidence.
    case keepEvidence(String)
    case invalidCommand
    case oversizeLine
    case wrongStep(expected: String, got: String)
    case busy
    case endOfInput
    case finished
    case stepFailed(String)
}

/// Enforces the itinerary: only the next step's token runs, once, and never
/// while another step runs. Anything else aborts, and once aborted (or after
/// the last step) nothing else runs; the broker does its own cleanup.
public struct ItineraryCursor: Sendable {
    public enum Decision: Equatable, Sendable {
        case run(SessionStep)
        case abort(AbortReason)
    }

    public let itinerary: Itinerary
    public private(set) var nextIndex = 0
    public private(set) var running: SessionStep?
    public private(set) var aborted: AbortReason?
    /// Baselines whose capture step finished successfully. A baseline being
    /// captured, or whose capture failed, is not here.
    public private(set) var captured: Set<Baseline> = []

    public init(_ itinerary: Itinerary) { self.itinerary = itinerary }

    /// True once every step has run or the session aborted.
    public var isTerminal: Bool { aborted != nil || (running == nil && nextIndex == itinerary.steps.count) }

    /// The last step that started before the session ended or now.
    public var currentStep: SessionStep? {
        running ?? (nextIndex > 0 ? itinerary.steps[nextIndex - 1] : nil)
    }

    public mutating func accept(_ command: BrokerCommand) -> Decision {
        if let aborted { return .abort(aborted) }
        if case .abortKeepingEvidence(let code) = command { return abort(.keepEvidence(code)) }
        if running != nil { return abort(command == .endOfInput ? .endOfInput : .busy) }
        switch command {
        case .abort: return abort(.requested)
        case .abortKeepingEvidence(let code): return abort(.keepEvidence(code))
        case .invalid: return abort(.invalidCommand)
        case .oversize: return abort(.oversizeLine)
        case .endOfInput: return abort(.endOfInput)
        case .next(let token):
            guard nextIndex < itinerary.steps.count else { return abort(.finished) }
            let step = itinerary.steps[nextIndex]
            guard token == step.token else { return abort(.wrongStep(expected: step.token, got: token)) }
            nextIndex += 1
            running = step
            return .run(step)
        }
    }

    /// The running step ended. A capture step records its baseline only on
    /// success; any failed step aborts the session. Calling it with nothing
    /// running is a broker bug.
    public mutating func finishStep(succeeded: Bool = true) {
        guard let step = running else { preconditionFailure("finishStep with no running step") }
        running = nil
        guard succeeded else {
            if aborted == nil { aborted = .stepFailed(step.token) }
            return
        }
        if case .takeBaseline(let baseline) = step, aborted == nil { captured.insert(baseline) }
    }

    /// What restoration is checked against if the session ends now (after an
    /// abort, EOF or failure included). A capture in progress is unknown.
    public var restorationReference: RestorationReference {
        guard let step = currentStep else { return .untouched }
        if running != nil, case .takeBaseline = step { return .unknown }
        switch step.phaseReference {
        case .untouched: return .untouched
        case .none: return .unknown
        case .baseline(let baseline): return captured.contains(baseline) ? .captured(baseline) : .unknown
        }
    }

    private mutating func abort(_ reason: AbortReason) -> Decision {
        aborted = reason
        return .abort(reason)
    }
}
