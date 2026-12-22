import Darwin

/// Measurement 18: whether egress coverage held for a whole case, from the
/// routing-socket messages read while the capture ran. Pure; the lane reads
/// the socket and passes the events in.
///
/// The capture covers `captured`; `ignored` holds loopback and the helper's
/// own tunnels, whose routes and guards the case itself changes. Anything
/// that could move egress to a link the capture does not see is a breach:
/// the case then cannot be quiet. Unknown or unreadable input is a breach,
/// never ignored.
public struct NetworkSpikeEgressWatch: Equatable, Sendable {
    public enum Kind: Int32, Equatable, Sendable {
        case other = 0, routeSet, routeDelete, interface, addressAdd, addressDelete, unreadable
    }

    public struct Event: Equatable, Sendable {
        public let kind: Kind
        public let index: UInt32
        public let flags: Int32
        public init(kind: Kind, index: UInt32, flags: Int32) { self.kind = kind; self.index = index; self.flags = flags }
    }

    public enum Breach: String, Equatable, Sendable {
        /// A route added, changed or redirected onto an uncaptured or unknown interface.
        case uncapturedRoute
        /// A route deleted from a captured or unknown interface (other than a
        /// neighbour or cloned host entry), which could shift egress elsewhere.
        case routeDeleted
        /// A captured interface went down, or an uncaptured one came up.
        case interfaceChanged
        /// An uncaptured interface gained an address.
        case addressAdded
        /// A captured interface lost an address.
        case addressRemoved
        /// A message the reader could not parse.
        case unreadable
        /// The kernel dropped messages, or the reader ran out of room.
        case overflow
        /// The watch was not running for part of the case.
        case gap
    }

    /// Neighbour (ARP and ND) and cloned host entries come and go on a live
    /// link without changing which link carries egress.
    static let transientRouteFlags = Int32(RTF_LLINFO | RTF_WASCLONED)
    static let upFlags = Int32(IFF_UP | IFF_RUNNING)

    public let captured: Set<UInt32>
    public let ignored: Set<UInt32>
    /// Every breach seen, in order; empty while coverage held.
    public private(set) var breaches: [Breach] = []

    public init(captured: Set<UInt32>, ignored: Set<UInt32>) {
        self.captured = captured
        self.ignored = ignored
    }

    public var held: Bool { breaches.isEmpty }

    public mutating func observe(_ events: [Event], overflow: Bool) {
        if overflow { breaches.append(.overflow) }
        for event in events {
            if let breach = breach(event) { breaches.append(breach) }
        }
    }

    /// The reader stopped or failed: coverage is unknown from here.
    public mutating func lost() { breaches.append(.gap) }

    func breach(_ event: Event) -> Breach? {
        let known = event.index != 0
        let isIgnored = known && ignored.contains(event.index)
        let isCaptured = known && captured.contains(event.index)
        switch event.kind {
        case .other:
            return nil
        case .unreadable:
            return .unreadable
        case .routeSet:
            return isIgnored || isCaptured ? nil : .uncapturedRoute
        case .routeDelete:
            if isIgnored { return nil }
            if isCaptured, event.flags & Self.transientRouteFlags != 0 { return nil }
            // On an uncaptured link a deletion moves nothing onto it.
            if known, !isCaptured { return nil }
            return .routeDeleted
        case .interface:
            if isIgnored { return nil }
            let up = event.flags & Self.upFlags == Self.upFlags
            if isCaptured { return up ? nil : .interfaceChanged }
            return up || !known ? .interfaceChanged : nil
        case .addressAdd:
            return isIgnored || isCaptured ? nil : .addressAdded
        case .addressDelete:
            return isCaptured || !known ? .addressRemoved : nil
        }
    }
}
