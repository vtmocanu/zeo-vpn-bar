import VPNCore

/// Which profiles still wait to be connected after a login, and until when.
///
/// It only decides. It starts nothing, reads no clock and sets no timer: the
/// caller asks again when something changed and at the deadline.
struct LoginConnectPlan: Equatable, Sendable {
    enum Launch: Equatable, Sendable {
        case confirmedLogin
        /// Any other launch, and any doubt about it.
        case notConfirmed
    }

    enum Step: Equatable, Sendable {
        /// Start this profile now, then ask again. It is out of the plan: no
        /// profile is started twice.
        case start(ProfileID)
        /// Nothing can start now. Ask again after a change or at this time.
        case wait(until: ContinuousClock.Instant)
        /// Nothing waits any more. These were not started in time.
        case finished([NotConnected])
    }

    struct NotConnected: Equatable, Sendable {
        let profileID: ProfileID
        /// What the profile's control showed when the time was over.
        let control: ConnectControl
    }

    static let limit: Duration = .seconds(120)

    let deadline: ContinuousClock.Instant
    /// In the order of the profile list.
    private(set) var waiting: [ProfileID]

    /// Nil when nothing may start: the launch is not a confirmed login, or no
    /// profile has the option.
    init?(launch: Launch, launchedAt: ContinuousClock.Instant, profiles: [ProfileID]) {
        guard launch == .confirmedLogin, !profiles.isEmpty else { return nil }
        deadline = launchedAt.advanced(by: Self.limit)
        waiting = profiles
    }

    /// `control` is nil for a profile that no longer exists.
    ///
    /// Connect is offered only while the helper, the profile storage and the
    /// cleanup records are ready, so the control stands for all of them.
    mutating func step(at now: ContinuousClock.Instant, control: (ProfileID) -> ConnectControl?) -> Step {
        let controls = waiting.compactMap { id in control(id).map { (id: id, control: $0) } }
            // It already has an attempt, also one that is ending: out for good.
            .filter { ![.cancel, .disconnect, .unavailable(.busy)].contains($0.control) }
        waiting = controls.map(\.id)
        guard now < deadline else {
            waiting = []
            return .finished(controls.map { NotConnected(profileID: $0.id, control: $0.control) })
        }
        if let ready = controls.first(where: { $0.control == .connect }) {
            waiting.removeAll { $0 == ready.id }
            return .start(ready.id)
        }
        return waiting.isEmpty ? .finished([]) : .wait(until: deadline)
    }

    /// The user took over this profile or changed what it should do.
    mutating func withdraw(_ profileID: ProfileID) {
        waiting.removeAll { $0 == profileID }
    }

    mutating func withdrawAll() {
        waiting = []
    }
}

extension LoginConnectPlan.NotConnected {
    var text: String {
        let reason = switch control {
        case .notInstalled(let backend): "The \(UIText.backend(backend)) engine is not installed in this build."
        case .unavailable(let reason): reason.text
        case .connect, .cancel, .disconnect: "The connection could not be started in time."
        }
        return "Did not connect at login. " + reason
    }
}
