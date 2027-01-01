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

    /// Why the helper took the traffic back by itself, as its status says it.
    enum GivenBack: Equatable, Sendable {
        case offerGone, routeLost, routesUnreadable, wayAroundLost, localRangeMissing
    }

    enum Stop: Equatable, Sendable {
        /// The helper did not prepare or take the traffic.
        case refused
        /// Nothing answered through the VPN; the traffic did not move.
        case firstTestFailed
        /// It moved and was given back.
        case secondTestFailed
        /// The helper took it back by itself, with the VPN still up.
        case givenBack(GivenBack)
    }

    enum Phase: Equatable, Sendable {
        /// The user chose the normal connection.
        case normal
        /// A VPN is chosen and not connected.
        case waiting
        /// The page's name is looked up; nothing is asked of the helper yet.
        case lookingUp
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
        /// One lookup of the page's name by the Mac's own DNS, before anything
        /// is asked of the helper. The caller reports only an address that
        /// ``InternetTestPage/canTest(_:attached:servers:)`` accepts.
        case lookUp(Connection, InternetTestPage, step: Int)
        /// The route that lets the test use the tunnel before anything moves.
        case prepare(Connection, IPAddressLiteral, step: Int)
        case testThroughTunnel(Connection, InternetTestPage, IPAddressLiteral, step: Int)
        /// `preparation` is the step of the ``prepare`` that the tested move
        /// uses up: the caller names the helper's request of that step, and the
        /// helper refuses if it is gone. Nil without a test.
        case take(Connection, preparation: Int?, step: Int)
        /// The same page at the same address, without a second lookup, asked
        /// in the ordinary way. It counts only if it went through the tunnel.
        case testOrdinaryWay(Connection, InternetTestPage, IPAddressLiteral, step: Int)
        case giveBack(Connection, step: Int)
        /// The helper is taking it back itself: report ``gaveBack`` with this
        /// step once its status proves that nothing is left.
        case awaitProof(Connection, step: Int)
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
    private var held: Connection? {
        didSet { if held != oldValue { holdings += 1 } }
    }
    /// Attempts that ended or were replaced: a late word of one counts nothing.
    private var gone: Set<AttemptID> = []
    private var step = 0
    private var switchPage = InternetTestPage.off
    private var address: IPAddressLiteral?
    private var preparation: Int?
    /// The attempt for which a gone preparation was already made anew.
    private var preparedAgain: AttemptID?
    /// The step of the move that was asked for last.
    private var taken: Int?
    /// The helper has said that the traffic moved.
    private var moved = false
    /// It had moved when the connection ended.
    private var dropped = false
    /// Why it is being taken back.
    private var why: Stop?

    private var isAsking: Bool {
        switch phase {
        case .lookingUp, .preparing, .testingFirst, .taking, .testingSecond, .through: true
        case .normal, .waiting, .givingBack, .cleanupPending, .stopped: false
        }
    }

    /// The profile the helper may hold a route for. For it, a health answer
    /// counts only if the system's ordinary way to that server is this tunnel:
    /// the route that only bound sockets use could answer a probe and nothing
    /// else. A round during which ``holdings`` changed counts nothing.
    var heldProfile: ProfileID? { held?.profileID }
    private(set) var holdings = 0

    private var isTakingBack: Bool { phase == .givingBack || phase == .cleanupPending }

    /// Nil takes the traffic back. Another VPN while one is in use changes
    /// nothing: the user goes back to the normal connection first.
    mutating func choose(_ profileID: ProfileID?, connected attemptID: AttemptID?) -> [Effect] {
        if profileID != nil, isAsking { return [] }
        (chosen, why, dropped, preparedAgain) = (profileID, nil, false, nil)
        guard let profileID else {
            connection = nil
            if isAsking, held != nil { return takeBack() }
            if !isTakingBack {
                step += 1
                phase = .normal
            }
            return []
        }
        connection = attemptID.flatMap { gone.contains($0) ? nil : Connection(profileID: profileID, attemptID: $0) }
        if isTakingBack { return [] }
        return beginIfConnected()
    }

    mutating func connected(_ profileID: ProfileID, _ attemptID: AttemptID) -> [Effect] {
        guard profileID == chosen, !gone.contains(attemptID), connection?.attemptID != attemptID else { return [] }
        let old = connection.map { ended($0.profileID, $0.attemptID) } ?? []
        connection = Connection(profileID: profileID, attemptID: attemptID)
        switch phase {
        case .waiting, .stopped: return old + beginIfConnected()
        case .normal, .lookingUp, .preparing, .testingFirst, .taking, .testingSecond, .through, .givingBack, .cleanupPending: return old
        }
    }

    mutating func ended(_ profileID: ProfileID, _ attemptID: AttemptID) -> [Effect] {
        gone.insert(attemptID)
        guard connection == Connection(profileID: profileID, attemptID: attemptID) else { return [] }
        connection = nil
        if moved { (moved, dropped) = (false, true) }
        // A clean-up that runs is still to be proven.
        if isTakingBack { return [] }
        // What was asked for this attempt can outlive it.
        if held != nil { return takeBack() }
        step += 1
        phase = .waiting
        return []
    }

    /// The helper's status says that it gave back what the move of this step
    /// had taken, the attempt still running, and whether something may be left.
    mutating func helperGaveBack(taken move: Int, because reason: GivenBack, cleanupPending: Bool) -> [Effect] {
        guard move == taken, let held else { return [] }
        switch phase {
        case .taking, .testingSecond, .through:
            why = .givenBack(reason)
            // Until the clean-up is proven, a drop is still a drop.
            guard !cleanupPending else {
                step += 1
                phase = .cleanupPending
                return [.awaitProof(held, step: step)]
            }
            step += 1
            (self.held, moved) = (nil, false)
            phase = .stopped(.givenBack(reason))
        case .normal, .waiting, .lookingUp, .preparing, .testingFirst, .givingBack, .cleanupPending, .stopped: break
        }
        return []
    }

    /// The answer of the helper, or of the second test: whether it worked.
    mutating func answered(step answeredStep: Int, worked: Bool) -> [Effect] {
        guard answeredStep == step, let connection else { return [] }
        switch phase {
        case .preparing:
            guard worked else { return takeBack(because: .refused) }
            let page = switchPage
            guard let address else { return [] }
            return next(.testingFirst) { .testThroughTunnel(connection, page, address, step: $0) }
        case .testingFirst:
            guard worked else { return takeBack(because: .firstTestFailed) }
            return move(connection, preparation: preparation)
        case .taking:
            guard worked else { return takeBack(because: .refused) }
            moved = true
            let page = switchPage
            guard page != .off, let address else { return arrived(connection) }
            return next(.testingSecond) { .testOrdinaryWay(connection, page, address, step: $0) }
        case .testingSecond:
            guard worked else { return takeBack(because: .secondTestFailed) }
            return arrived(connection)
        case .normal, .waiting, .lookingUp, .through, .givingBack, .cleanupPending, .stopped:
            return []
        }
    }

    /// The lookup's answer: an address to test with, or none.
    mutating func lookedUp(step answeredStep: Int, address found: IPAddressLiteral?) -> [Effect] {
        guard answeredStep == step, phase == .lookingUp, let connection else { return [] }
        guard let found else {
            // Nothing was asked of the helper, so nothing is taken back.
            step += 1
            phase = .stopped(.firstTestFailed)
            return []
        }
        (address, held, preparation) = (found, connection, step + 1)
        return next(.preparing) { .prepare(connection, found, step: $0) }
    }

    /// The helper refused the move because the preparation it names is gone:
    /// it ran out, or the path changed. That is no fault, so it is prepared
    /// anew, once for a connection.
    mutating func preparationGone(step answeredStep: Int) -> [Effect] {
        guard answeredStep == step, phase == .taking, preparation != nil, let connection else { return [] }
        guard preparedAgain != connection.attemptID else { return takeBack(because: .refused) }
        preparedAgain = connection.attemptID
        return takeBack()
    }

    /// Whether the helper has proven that nothing of what was asked is left. A
    /// later proof, from its status, counts too, also after the attempt ended.
    mutating func gaveBack(step answeredStep: Int, proven: Bool) -> [Effect] {
        guard answeredStep == step, isTakingBack else { return [] }
        guard proven else {
            phase = .cleanupPending
            return []
        }
        // A failure is the failure of the attempt it was asked for, not of
        // one that replaced it meanwhile.
        let failedHere = connection != nil && connection == held
        (held, moved) = (nil, false)
        if chosen == nil {
            phase = .normal
            return []
        }
        if let why, failedHere {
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
        (switchPage, address, preparation, held) = (.off, nil, nil, connection)
        return move(connection, preparation: nil)
    }

    /// The chosen profile was deleted, or profiles were restored.
    mutating func forget() -> [Effect] { choose(nil, connected: nil) }

    private mutating func beginIfConnected() -> [Effect] {
        why = nil
        guard let connection else {
            phase = .waiting
            return []
        }
        (switchPage, address, preparation, held) = (page, nil, nil, nil)
        let page = switchPage
        // Without a test there is nothing to look up or to prepare.
        guard page != .off else {
            held = connection
            return move(connection, preparation: nil)
        }
        return next(.lookingUp) { .lookUp(connection, page, step: $0) }
    }

    private mutating func move(_ connection: Connection, preparation: Int?) -> [Effect] {
        taken = step + 1
        return next(.taking) { .take(connection, preparation: preparation, step: $0) }
    }

    private mutating func next(_ phase: Phase, _ effect: (Int) -> Effect) -> [Effect] {
        step += 1
        self.phase = phase
        return [effect(step)]
    }

    private mutating func arrived(_ connection: Connection) -> [Effect] {
        step += 1
        phase = .through
        defer { (dropped, preparedAgain) = (false, nil) }
        return dropped ? [.sayReturned(connection.profileID)] : []
    }

    private mutating func takeBack(because reason: Stop? = nil) -> [Effect] {
        guard let held else { return [] }
        why = reason
        return next(.givingBack) { .giveBack(held, step: $0) }
    }
}
