import VPNCore

/// The order in which the internet traffic moves to the chosen VPN and comes
/// back to it (PRD #5, M2c): test first, then move, then test again.
///
/// It only decides. The caller does what it returns and reports the answer
/// with the step's number, so that a late answer changes nothing. Nothing new
/// is asked of the helper before it has proven that what was asked before is
/// taken back. Nothing calls this yet: the switch is offered to nobody.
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
        /// Asked to take back; not proven yet.
        case givingBack
        /// Something may be left. Nothing else is asked until it is gone.
        case cleanupPending
        /// Chosen and connected, and left on the normal connection until the
        /// user chooses again or the VPN connects anew.
        case stopped(Stop)
    }

    enum Effect: Equatable, Sendable {
        /// The route that lets the test use the tunnel before anything moves.
        case prepare(Connection, step: Int)
        /// The caller looks the page's name up once and reports the address
        /// that answered rightly.
        case testThroughTunnel(Connection, InternetTestPage, step: Int)
        case take(Connection, step: Int)
        /// The same page at the same address, without a second lookup, asked
        /// in the ordinary way. It counts only if it went through the tunnel.
        case testOrdinaryWay(Connection, InternetTestPage, IPAddressLiteral, step: Int)
        case giveBack(Connection, step: Int)
        /// The traffic is on the VPN again after it had dropped.
        case sayReturned(ProfileID)
    }

    /// The page for the next switch; one that runs keeps its own.
    var page = InternetTestPage.apple
    private(set) var chosen: ProfileID?
    private(set) var phase = Phase.normal
    /// The chosen VPN's connection, if it has one.
    private var connection: Connection?
    /// The connection something was asked of the helper for.
    private var held: Connection?
    /// Attempts that ended or were replaced: a late word of one counts nothing.
    private var gone: Set<AttemptID> = []
    private var step = 0
    private var switchPage = InternetTestPage.off
    private var address: IPAddressLiteral?
    /// The helper has said that the traffic moved.
    private var moved = false
    /// It had moved when the connection ended.
    private var dropped = false
    /// Why it is being taken back.
    private var why: Stop?

    private var isAsking: Bool {
        switch phase {
        case .preparing, .testingFirst, .taking, .testingSecond, .through: true
        case .normal, .waiting, .givingBack, .cleanupPending, .stopped: false
        }
    }

    private var isTakingBack: Bool { phase == .givingBack || phase == .cleanupPending }

    /// Nil takes the traffic back. Another VPN while one is in use changes
    /// nothing: the user goes back to the normal connection first.
    mutating func choose(_ profileID: ProfileID?, connected attemptID: AttemptID?) -> [Effect] {
        if profileID != nil, isAsking { return [] }
        (chosen, why, dropped) = (profileID, nil, false)
        guard let profileID else {
            connection = nil
            if isAsking { return takeBack() }
            if !isTakingBack { phase = .normal }
            return []
        }
        connection = attemptID.flatMap { gone.contains($0) ? nil : Connection(profileID: profileID, attemptID: $0) }
        if isTakingBack { return [] }
        return beginIfConnected()
    }

    mutating func connected(_ profileID: ProfileID, _ attemptID: AttemptID) -> [Effect] {
        guard profileID == chosen, !gone.contains(attemptID), connection?.attemptID != attemptID else { return [] }
        if let old = connection { _ = ended(old.profileID, old.attemptID) }
        connection = Connection(profileID: profileID, attemptID: attemptID)
        switch phase {
        case .waiting, .stopped: return beginIfConnected()
        case .normal, .preparing, .testingFirst, .taking, .testingSecond, .through, .givingBack, .cleanupPending: return []
        }
    }

    mutating func ended(_ profileID: ProfileID, _ attemptID: AttemptID) -> [Effect] {
        gone.insert(attemptID)
        guard connection == Connection(profileID: profileID, attemptID: attemptID) else { return [] }
        connection = nil
        if moved { (moved, dropped) = (false, true) }
        // A clean-up that runs is still to be proven.
        if isTakingBack { return [] }
        step += 1
        held = nil
        phase = .waiting
        return []
    }

    /// The answer of the helper, or of the second test: whether it worked.
    mutating func answered(step answeredStep: Int, worked: Bool) -> [Effect] {
        guard answeredStep == step, let connection else { return [] }
        switch phase {
        case .preparing:
            guard worked else { return takeBack(because: .refused) }
            return next(.testingFirst) { .testThroughTunnel(connection, switchPage, step: $0) }
        case .taking:
            guard worked else { return takeBack(because: .refused) }
            moved = true
            guard switchPage != .off, let address else { return arrived(connection) }
            return next(.testingSecond) { .testOrdinaryWay(connection, switchPage, address, step: $0) }
        case .testingSecond:
            guard worked else { return takeBack(because: .secondTestFailed) }
            return arrived(connection)
        case .normal, .waiting, .testingFirst, .through, .givingBack, .cleanupPending, .stopped:
            return []
        }
    }

    /// The first test's answer: the address that answered rightly, or none.
    mutating func testedThroughTunnel(step answeredStep: Int, answeredFrom found: IPAddressLiteral?) -> [Effect] {
        guard answeredStep == step, phase == .testingFirst, let connection else { return [] }
        guard let found else { return takeBack(because: .firstTestFailed) }
        address = found
        return next(.taking) { .take(connection, step: $0) }
    }

    /// Whether the helper has proven that nothing of what was asked is left.
    mutating func gaveBack(step answeredStep: Int, proven: Bool) -> [Effect] {
        guard answeredStep == step, phase == .givingBack else { return [] }
        guard proven else {
            phase = .cleanupPending
            return []
        }
        held = nil
        if chosen == nil {
            phase = .normal
            return []
        }
        if let why, connection != nil {
            phase = .stopped(why)
            return []
        }
        return beginIfConnected()
    }

    mutating func retryGiveBack() -> [Effect] {
        guard phase == .cleanupPending else { return [] }
        return takeBack(because: why)
    }

    /// "Use anyway", offered when the VPN may block only the test page: this
    /// one switch is not tested at all.
    mutating func useAnyway() -> [Effect] {
        guard phase == .stopped(.firstTestFailed), let connection else { return [] }
        why = nil
        (switchPage, address, held) = (.off, nil, connection)
        return next(.taking) { .take(connection, step: $0) }
    }

    /// The chosen profile was deleted, or profiles were restored.
    mutating func forget() -> [Effect] { choose(nil, connected: nil) }

    private mutating func beginIfConnected() -> [Effect] {
        why = nil
        guard let connection else {
            phase = .waiting
            return []
        }
        (switchPage, address, held) = (page, nil, connection)
        // Without a test there is nothing to prepare for.
        guard switchPage != .off else { return next(.taking) { .take(connection, step: $0) } }
        return next(.preparing) { .prepare(connection, step: $0) }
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

    private mutating func takeBack(because reason: Stop? = nil) -> [Effect] {
        guard let held else { return [] }
        why = reason
        moved = false
        return next(.givingBack) { .giveBack(held, step: $0) }
    }
}
