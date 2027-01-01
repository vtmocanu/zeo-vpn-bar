import VPNCore

/// The order in which the internet traffic moves to the chosen VPN and comes
/// back to it (PRD #5, M2c): test first, then move, then test again.
///
/// It only decides. The caller does what it returns and reports the answer
/// with the step's number, so that a late answer changes nothing. Nothing
/// calls it yet: the switch is offered to nobody.
struct InternetSwitch: Equatable, Sendable {
    struct Connection: Equatable, Sendable {
        let profileID: ProfileID
        let attemptID: AttemptID
    }

    enum Stop: Equatable, Sendable {
        /// The helper did not prepare or take the traffic.
        case refused
        /// Nothing answered through the VPN; the traffic did not move.
        case firstTestFailed
        /// It moved and was given back.
        case secondTestFailed
    }

    enum Phase: Equatable, Sendable {
        /// The user chose the normal connection.
        case normal
        /// A VPN is chosen and not connected.
        case waiting
        case preparing
        case testingFirst
        case taking
        case testingSecond
        case through
        /// Chosen and connected, and left on the normal connection until the
        /// user chooses again or the VPN connects anew.
        case stopped(Stop)
    }

    enum Effect: Equatable, Sendable {
        /// The route that lets the test use the tunnel before anything moves.
        case prepare(Connection, step: Int)
        case testThroughTunnel(Connection, step: Int)
        case take(Connection, step: Int)
        case testOrdinaryWay(Connection, step: Int)
        case giveBack(Connection)
        /// The traffic is on the VPN again after it had dropped.
        case sayReturned(ProfileID)
    }

    private(set) var chosen: ProfileID?
    private(set) var phase = Phase.normal
    private var connection: Connection?
    private var step = 0
    /// The traffic was on the chosen VPN and its connection ended.
    private var dropped = false
    var tests = true

    /// Nil takes the traffic back. Another VPN while one is in use changes
    /// nothing: the user goes back to the normal connection first.
    mutating func choose(_ profileID: ProfileID?, connected attemptID: AttemptID?) -> [Effect] {
        guard let profileID else { return reset() }
        switch phase {
        case .normal, .waiting, .stopped: break
        case .preparing, .testingFirst, .taking, .testingSecond, .through: return []
        }
        chosen = profileID
        dropped = false
        guard let attemptID else {
            connection = nil
            phase = .waiting
            return []
        }
        return begin(Connection(profileID: profileID, attemptID: attemptID))
    }

    mutating func connected(_ profileID: ProfileID, _ attemptID: AttemptID) -> [Effect] {
        let new = Connection(profileID: profileID, attemptID: attemptID)
        guard profileID == chosen, new != connection else { return [] }
        return begin(new)
    }

    mutating func ended(_ profileID: ProfileID, _ attemptID: AttemptID) -> [Effect] {
        guard connection == Connection(profileID: profileID, attemptID: attemptID) else { return [] }
        if phase == .through { dropped = true }
        connection = nil
        step += 1
        phase = .waiting
        return []
    }

    /// The answer to the step with this number: whether it worked.
    mutating func answered(step answeredStep: Int, worked: Bool) -> [Effect] {
        guard answeredStep == step, let connection else { return [] }
        switch phase {
        case .preparing:
            guard worked else { return stop(.refused, connection) }
            return next(.testingFirst) { .testThroughTunnel(connection, step: $0) }
        case .testingFirst:
            guard worked else { return stop(.firstTestFailed, connection) }
            return next(.taking) { .take(connection, step: $0) }
        case .taking:
            guard worked else { return stop(.refused, connection) }
            guard tests else { return arrived(connection) }
            return next(.testingSecond) { .testOrdinaryWay(connection, step: $0) }
        case .testingSecond:
            guard worked else { return stop(.secondTestFailed, connection) }
            return arrived(connection)
        case .normal, .waiting, .through, .stopped:
            return []
        }
    }

    /// "Use anyway", offered when the VPN may block only the test page.
    mutating func useAnyway() -> [Effect] {
        guard phase == .stopped(.firstTestFailed), let connection else { return [] }
        return next(.taking) { .take(connection, step: $0) }
    }

    /// The chosen profile was deleted, or profiles were restored.
    mutating func forget() -> [Effect] { reset() }

    private mutating func begin(_ new: Connection) -> [Effect] {
        connection = new
        // Without a test there is nothing to prepare for.
        guard tests else { return next(.taking) { .take(new, step: $0) } }
        return next(.preparing) { .prepare(new, step: $0) }
    }

    private mutating func next(_ phase: Phase, _ effect: (Int) -> Effect) -> [Effect] {
        step += 1
        self.phase = phase
        return [effect(step)]
    }

    private mutating func arrived(_ connection: Connection) -> [Effect] {
        step += 1
        phase = .through
        defer { dropped = false }
        return dropped ? [.sayReturned(connection.profileID)] : []
    }

    /// Whatever was asked of the helper is taken back.
    private mutating func stop(_ why: Stop, _ connection: Connection) -> [Effect] {
        step += 1
        phase = .stopped(why)
        return [.giveBack(connection)]
    }

    private mutating func reset() -> [Effect] {
        let asked: Connection? = switch phase {
        case .preparing, .testingFirst, .taking, .testingSecond, .through: connection
        case .normal, .waiting, .stopped: nil
        }
        step += 1
        (chosen, connection, dropped, phase) = (nil, nil, false, .normal)
        return asked.map { [.giveBack($0)] } ?? []
    }
}
