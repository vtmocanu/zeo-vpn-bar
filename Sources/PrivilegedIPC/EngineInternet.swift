import VPNCore

// Internet through one VPN, by hand (PRD #5, M2b) and tested first (M2c). IPv4
// only: what happens to IPv6 is not decided, and gets a protocol number of its
// own.

/// `prepare` adds only the route on the tunnel that sockets bound to it use, so
/// that a test can go through the VPN before any traffic moves.
public enum InternetAction: String, CaseIterable, Sendable { case prepare, on, off }

/// `engine.internet`: this VPN takes this Mac's internet traffic, prepares to
/// be tested for it, or gives it back. Sessions with routes only.
public struct EngineInternetRequest: ~Copyable, Sendable {
    public static let operation = PrivilegedIPCOperation.engineInternet

    public struct NumberReservedForOff: Error {}
    /// A test address that is not with `prepare` or not IPv4, or a preparation
    /// that is not named by a later `on`.
    public struct Inconsistent: Error {}

    public let profileID: ProfileID
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    public let action: InternetAction
    public let number: InternetRequestNumber
    /// With `prepare` and only then. The helper refuses one that would not go
    /// through the tunnel once the traffic has moved. It goes into no log and
    /// no status.
    public let testAddress: IPAddressLiteral?
    /// With `on`: the preparation whose test it follows. Nil moves untested.
    public let preparation: InternetRequestNumber?
    private let capability: LeaseCapability

    /// The last number there is can only be an `off`, so that the traffic can
    /// always be given back, and the one before it no `prepare`.
    public init(profileID: ProfileID, leaseID: LeaseID, capability: consuming LeaseCapability, attemptID: AttemptID,
                action: InternetAction, number: InternetRequestNumber,
                testAddress: IPAddressLiteral? = nil, preparation: InternetRequestNumber? = nil) throws {
        guard number.allows(action) else { throw NumberReservedForOff() }
        guard (testAddress != nil) == (action == .prepare), testAddress.map({ $0.family == .ipv4 }) != false,
              preparation.map({ action == .on && $0 < number }) != false else { throw Inconsistent() }
        self.testAddress = testAddress; self.preparation = preparation
        self.profileID = profileID; self.leaseID = leaseID; self.attemptID = attemptID
        self.action = action; self.number = number
        self.capability = capability
    }

    public borrowing func withCapabilityBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try capability.withUnsafeBytes(body)
    }
}

/// The app counts its requests up, for each attempt from 1. The helper keeps
/// only the last one it took: the same number again starts nothing, a lower
/// one is refused. Only the answer `starting` takes a number; after
/// `unchanged` or a refusal it is still free. An `off` during an `on` is the
/// running request at once, and its result replaces that of the `on`, so an
/// app that reads a higher number than its own knows that it was replaced.
public struct InternetRequestNumber: RawRepresentable, Comparable, Hashable, Sendable {
    public static let first = InternetRequestNumber(value: 1)

    public let rawValue: UInt32

    private init(value: UInt32) { rawValue = value }

    public init?(rawValue: UInt32) {
        guard rawValue > 0 else { return nil }
        self.rawValue = rawValue
    }

    /// The last number is kept for an `off`, and the one before it for an `on`
    /// that can follow the last `prepare`.
    func allows(_ action: InternetAction) -> Bool {
        switch action {
        case .off: true
        case .on: rawValue < .max
        case .prepare: rawValue < .max - 1
        }
    }

    public static func < (left: Self, right: Self) -> Bool { left.rawValue < right.rawValue }
}

/// What became of the request, not of the traffic: that shows in the status.
public enum EngineInternetResult: Equatable, Sendable {
    /// The helper took the request and works on it, or did already when the
    /// same one came again.
    case starting
    /// The same request came again after its end; the status has its result.
    case ended
    /// It is as asked already.
    case unchanged
    case refused(Refusal)

    /// Known without a look at the routes. Closed reasons only.
    public enum Refusal: String, CaseIterable, Sendable {
        /// This helper has it switched off.
        case notOffered
        /// The request is for an earlier attempt, or the attempt has ended.
        case otherAttempt
        /// A request with a higher number came before.
        case lowerNumber
        /// Another VPN carries the traffic.
        case heldByAnother
        /// Another request runs. Never the answer to an `off` that is to stop
        /// an `on`.
        case busy
        /// An earlier clean-up is not proven yet.
        case cleanupPending
        /// The preparation an `on` names is gone, has expired, or is another:
        /// nothing was written.
        case preparationGone
    }
}

/// `network.internet` in the status of a VPN.
public struct EngineInternetReport: Equatable, Sendable {
    /// What the helper last proved. During an `on` it stays `none` until all
    /// routes are read back; during an `off` it stays `on` until the first one
    /// is taken away, and is `unknown` from then on.
    public enum State: String, CaseIterable, Sendable {
        /// This VPN does not carry the internet traffic.
        case none
        case on
        /// Prepared: the route for a test is read back, and no traffic moved.
        case testable
        /// It took the traffic, but whether all of it still goes that way
        /// cannot be told now.
        case unknown
        /// Something of it may be left. Stays until the clean-up is proven.
        case cleanupPending
    }

    /// How the last request that ended did so.
    public struct Ended: Equatable, Sendable {
        public enum Outcome: Equatable, Sendable {
            case done
            /// Nothing is left of it, and that is written down.
            case refused(Reason)
            /// It did not work, and not everything is proven to be gone.
            case cleanupPending
        }

        public let number: InternetRequestNumber
        public let outcome: Outcome

        public init(number: InternetRequestNumber, outcome: Outcome) { self.number = number; self.outcome = outcome }
    }

    /// Why an `on` that had started was taken back. Closed reasons only: no
    /// address and no name.
    public enum Reason: String, CaseIterable, Sendable {
        /// The VPN is not up, reconnects, or has another tunnel now.
        case notConnected
        /// This Mac has no default route on a real interface.
        case noNetwork
        /// The server does not offer to carry all traffic.
        case noOffer
        /// The server leaves ranges out.
        case serverLeavesOut
        /// The user leaves ranges out.
        case userLeavesOut
        case heldByAnother
        case cleanupPending
        /// No way to a VPN server or a DNS server of this Mac is proven that
        /// goes around every tunnel of Zeo.
        case noWayAround
        /// It is not proven that the router itself stays reachable outside the
        /// VPN.
        case routerNotProven
        /// More ways around would be needed than one VPN may hold.
        case tooManyWaysAround
        /// All VPNs together have as many routes and ways around as the helper
        /// keeps.
        case tooManyRoutes
        /// A local range, such as the attached network, has no route of its
        /// own, so its traffic would go into the VPN.
        case localRangeMissing
        /// Another program has one of the routes.
        case routeTaken
        case routesUnreadable
        /// A route could not be written, or was not there afterwards.
        case routeFailed
        /// The helper could not write down what it was about to do.
        case notRecorded
        case outOfTime
        /// The connection of the app that asked was gone before the end.
        case appGone
        /// An `off` stopped it.
        case replaced
        /// Traffic to the test address would not go through the tunnel after
        /// the move.
        case testAddressElsewhere
    }

    /// Why the helper gave the traffic back by itself, with the VPN still up.
    public enum GivenBack: String, CaseIterable, Sendable {
        /// After a reconnect the server does not offer it any more.
        case offerGone
        /// One of its routes was gone.
        case routeLost
        case routesUnreadable
        /// The way around to a VPN server or a DNS server was gone, or none
        /// could be made for a new one.
        case wayAroundLost
        /// A local range had no route of its own any more.
        case localRangeMissing
    }

    public let state: State
    /// The request that the helper works on.
    public let running: InternetRequestNumber?
    /// Never the running one: an old result cannot be taken for a new one.
    public let last: Ended?
    /// Stays until the next request or the end of the attempt, so that the
    /// app can say that the internet no longer goes through the VPN.
    public let givenBack: GivenBack?
    /// The `prepare` that an `on` may name. With `testable` and only then.
    public let prepared: InternetRequestNumber?

    /// A VPN that never was asked.
    public static let none = EngineInternetReport()

    private init() { state = .none; running = nil; last = nil; givenBack = nil; prepared = nil }

    public init(state: State, running: InternetRequestNumber?, last: Ended?, givenBack: GivenBack?,
                prepared: InternetRequestNumber? = nil) throws {
        if let running, let last, running <= last.number { throw EngineResultError.inconsistentStatus }
        if givenBack != nil {
            guard running == nil, state == .none || state == .cleanupPending else { throw EngineResultError.inconsistentStatus }
        }
        guard (prepared != nil) == (state == .testable) else { throw EngineResultError.inconsistentStatus }
        if let prepared {
            // A `prepare` that ended well, older than whatever runs, and one
            // that an `on` can still follow.
            guard let last, prepared.allows(.prepare), prepared < last.number || prepared == last.number && last.outcome == .done,
                  running.map({ prepared < $0 }) != false else { throw EngineResultError.inconsistentStatus }
        }
        self.state = state; self.running = running; self.last = last; self.givenBack = givenBack; self.prepared = prepared
    }

    /// For the next request. An app that was started again goes on from here;
    /// with a number of its own it would be refused for ever. Nil when there
    /// is none left for this action in this attempt; after an `on` there is
    /// always one for an `off`.
    public func nextNumber(for action: InternetAction) -> InternetRequestNumber? {
        guard let highest = running ?? last?.number else { return .first }
        let (next, over) = highest.rawValue.addingReportingOverflow(1)
        guard !over, let number = InternetRequestNumber(rawValue: next), number.allows(action) else { return nil }
        return number
    }
}
