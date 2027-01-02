import VPNCore

/// Which profiles still wait to be connected after a login, and until when.
/// They are started one after the other.
///
/// It only decides. It starts nothing, reads no clock and sets no timer: the
/// caller asks again every few seconds and at the given time.
struct LoginConnectPlan: Equatable, Sendable {
    enum Launch: Equatable, Sendable {
        case confirmedLogin
        /// Any other launch, and any doubt about it.
        case notConfirmed
    }

    /// Whether a waiting profile can start now.
    enum Readiness: Equatable, Sendable {
        case ready
        case notYet(Reason)
        /// It is gone, or already has an attempt.
        case out
    }

    enum Reason: Equatable, Sendable {
        case control(ConnectControl)
        case cleanupOwed
        /// Of another profile, also a deleted one. The helper may take no new
        /// connection until it is done.
        case otherCleanupOwed
        case noNetwork
        case tooLate
    }

    /// How far the profile is that was started last.
    enum Progress: Equatable, Sendable {
        /// The runtime has not answered; it can still refuse.
        case starting
        /// Signing in. The next one waits, so that a phone never gets two
        /// sign-in requests from here at once.
        case connecting
        /// Connected, ended, or waiting for something the user has to type.
        case settled
    }

    enum Step: Equatable, Sendable {
        /// Start this profile now, and not after `before`. It is out of the
        /// plan: no profile is started twice.
        case start(ProfileID, before: ContinuousClock.Instant)
        /// Nothing can start now. Ask again soon, at the latest at this time.
        case wait(until: ContinuousClock.Instant)
        /// Nothing waits any more. These were not started in time.
        case finished([NotConnected])
    }

    struct NotConnected: Equatable, Sendable {
        let profileID: ProfileID
        let reason: Reason
    }

    /// How long a profile waits to become ready once nothing else is starting.
    static let limit: Duration = .seconds(120)
    /// Nothing starts later than this after the launch, however long the
    /// profiles before it took. A Mac that slept meanwhile starts nothing.
    static let overallLimit: Duration = .seconds(600)

    private let end: ContinuousClock.Instant
    private(set) var deadline: ContinuousClock.Instant
    /// In the order of the profile list.
    private(set) var waiting: [ProfileID]
    private var running: ProfileID?

    /// Nil when nothing may start: the launch is not a confirmed login, or no
    /// profile has the option.
    init?(launch: Launch, launchedAt: ContinuousClock.Instant, profiles: [ProfileID]) {
        guard launch == .confirmedLogin, !profiles.isEmpty else { return nil }
        end = launchedAt.advanced(by: Self.overallLimit)
        deadline = launchedAt.advanced(by: Self.limit)
        waiting = profiles
    }

    mutating func step(
        at now: ContinuousClock.Instant, readiness: (ProfileID) -> Readiness, progress: (ProfileID) -> Progress
    ) -> Step {
        let current = waiting.map { (id: $0, readiness: readiness($0)) }.filter { $0.readiness != .out }
        waiting = current.map(\.id)
        if let running {
            switch progress(running) {
            case .starting where now < end, .connecting where now < end && !waiting.isEmpty:
                return .wait(until: end)
            case .starting, .connecting: break
            case .settled: deadline = min(end, max(deadline, now.advanced(by: Self.limit)))
            }
            self.running = nil
        }
        guard now < min(deadline, end) else {
            waiting = []
            return .finished(current.map { item in
                if case .notYet(let reason) = item.readiness { return NotConnected(profileID: item.id, reason: reason) }
                return NotConnected(profileID: item.id, reason: .tooLate)
            })
        }
        if let ready = current.first(where: { $0.readiness == .ready }) {
            waiting.removeAll { $0 == ready.id }
            running = ready.id
            return .start(ready.id, before: deadline)
        }
        return waiting.isEmpty ? .finished([]) : .wait(until: deadline)
    }

    /// The start did not happen, because cleanup is still owed or the network
    /// has gone: it waits
    /// again, first in line, for the rest of its time. False when the plan
    /// has given up on it meanwhile.
    @discardableResult
    mutating func putBack(_ profileID: ProfileID) -> Bool {
        guard running == profileID else { return false }
        running = nil
        waiting.insert(profileID, at: 0)
        return true
    }

    /// The user took over this profile or changed what it should do. One that
    /// was started already still holds back the next until it settles.
    mutating func withdraw(_ profileID: ProfileID) {
        waiting.removeAll { $0 == profileID }
    }
}

extension LoginConnectPlan.Reason {
    var text: String {
        let reason = switch self {
        case .control(.notInstalled(let backend)): "The \(UIText.backend(backend)) engine is not installed in this build."
        case .control(.unavailable(let reason)): reason.text
        case .cleanupOwed: UIMessage.runtime(.cleanupOwed).text
        case .otherCleanupOwed: "Cleanup of another connection has not finished."
        case .noNetwork: "There was no network connection."
        case .control, .tooLate: "The connection could not be started in time."
        }
        return "Did not connect at login. " + reason
    }
}
