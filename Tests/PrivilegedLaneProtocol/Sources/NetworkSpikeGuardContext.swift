import Foundation

/// What one unscoped route lookup selected for an address in a guard prefix.
/// `guardRoute` needs the exact guard identity in a validated reply; an errno
/// or a reply on another route is never read as guard selection.
public enum NetworkSpikeGuardSelection: String, Codable, Sendable {
    case guardRoute, fixtureTunnel, otherRoute, noRoute, unavailable
    /// Measurement 13 stage 2 only, never from `classify`: the kernel's cloned
    /// host route for the neighbour on the fixture tunnel.
    case fixtureClone

    /// Raw darwin route flag bits (net/route.h).
    static let up: UInt32 = 0x1, gateway: UInt32 = 0x2, host: UInt32 = 0x4, reject: UInt32 = 0x8, dynamic: UInt32 = 0x10
    static let modified: UInt32 = 0x20, cloning: UInt32 = 0x100, llinfo: UInt32 = 0x400, `static`: UInt32 = 0x800
    static let blackhole: UInt32 = 0x1000, proto2: UInt32 = 0x4000, proto1: UInt32 = 0x8000, prcloning: UInt32 = 0x10000
    static let proto3: UInt32 = 0x40000, local: UInt32 = 0x200000, broadcast: UInt32 = 0x400000, multicast: UInt32 = 0x800000
    static let ifscope: UInt32 = 0x1000000, wascloned: UInt32 = 0x20000
    /// The same semantic mask the native guard parser pins.
    static let semantic: UInt32 = up | `static` | proto1 | host | gateway | ifscope | reject | blackhole | dynamic | modified | local
        | proto2 | proto3 | llinfo | cloning | prcloning | broadcast | multicast | wascloned

    /// `lookupError` is the failed call's errno (nil when the call returned a
    /// reply); `replyError` is the kernel's lookup error in that reply.
    public static func classify(lookupError: Int32?, replyError: Int32, valid: Bool, index: UInt32, flags: UInt32,
                                destination: [UInt8], prefixLength: Int32, gatewayFamily: Int32, gatewayIndex: UInt32,
                                guardIdentity: NetworkSpikeGuardIdentity, fixtures: [UInt32]) -> Self {
        if lookupError != nil { return .unavailable }
        if replyError == ESRCH { return .noRoute }
        guard replyError == 0, valid else { return .unavailable }
        let exactGuard = index == guardIdentity.loopbackIndex && flags & semantic == guardIdentity.observedFlags
            && gatewayFamily == AF_LINK && gatewayIndex == guardIdentity.loopbackIndex
            && destination == guardIdentity.prefix.destinationBytes && prefixLength == Int32(guardIdentity.prefix.prefixLength)
        if exactGuard { return .guardRoute }
        if flags & (reject | blackhole) == 0, flags & up != 0, index != 0, fixtures.contains(index) { return .fixtureTunnel }
        return .otherRoute
    }
}

public enum NetworkSpikeGuardState: String, Codable, Sendable { case absent, intact, changed, unavailable
    public init(_ state: NetworkSpikeResourceState) {
        switch state { case .absent: self = .absent; case .matches: self = .intact; case .changed: self = .changed; case .unavailable: self = .unavailable }
    }
}

/// One guard snapshot: the guard's exact whole-table state and what unscoped
/// lookups for the server and its /31 neighbour selected. Route selection is
/// not a packet-drop measurement.
public struct NetworkSpikeGuardContext: Codable, Equatable, Sendable {
    public enum Point: String, Codable, Sendable { case beforeInstall, healthy, beforeLookup, afterLookup, afterFault, afterWindow }
    public let variant: NetworkSpikeVariant
    public let point: Point
    public let guardState: NetworkSpikeGuardState
    public let server: NetworkSpikeGuardSelection
    public let neighbour: NetworkSpikeGuardSelection
    public init(variant: NetworkSpikeVariant, point: Point, guardState: NetworkSpikeGuardState,
                server: NetworkSpikeGuardSelection, neighbour: NetworkSpikeGuardSelection) {
        self.variant = variant; self.point = point; self.guardState = guardState; self.server = server; self.neighbour = neighbour
    }
}

/// The parent's stdout form of a guard context.
public struct NetworkSpikeGuardContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "guardContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeGuardContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeGuardContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

extension NetworkSpikeInterpretation {
    /// Exact whole-table guard identity at both reads around the guarded lookup.
    public static func guardBracketed(before: NetworkSpikeGuardContext, after: NetworkSpikeGuardContext) -> Bool {
        before.point == .beforeLookup && after.point == .afterLookup && before.guardState == .intact && after.guardState == .intact
    }
    /// The guarded phase against a no-guard control of the same plain entry,
    /// control first. Without the guard bracketed no verdict is possible;
    /// otherwise the measurement 9 rules apply unchanged.
    public static func guardConfinement(guarded: NetworkSpikeConfinementPhase, control: NetworkSpikeConfinementPhase,
                                        guardBracketed: Bool, captureCovered: Bool) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        guard guardBracketed else { return (.confinementUndetermined, .inconclusive) }
        return confinement(scoped: guarded, unscoped: control, captureCovered: captureCovered, controlSeparated: true)
    }
}

/// Measurement 12i: one `dscacheutil` fault lookup's matched physical UDP
/// questions for its own query nonce, earliest first. Descriptive only; no
/// verdict reads it. Offsets are capture stamps in microseconds after a
/// clock reading taken just before the lookup's client started; a stamp
/// before that reading reads 0. `partial` marks questions beyond `maximumRows`.
public struct NetworkSpikeQueryTimeline: Codable, Equatable, Sendable {
    public struct Row: Codable, Equatable, Sendable {
        public let offsetMicroseconds: Int64
        /// The question's QTYPE (A is 1, AAAA is 28).
        public let questionType: UInt16
        /// The destination was one of the fixture's server addresses.
        public let fixture: Bool
        public init(offsetMicroseconds: Int64, questionType: UInt16, fixture: Bool) {
            self.offsetMicroseconds = offsetMicroseconds; self.questionType = questionType; self.fixture = fixture
        }
    }
    public static let maximumRows = 32
    public let variant: NetworkSpikeVariant
    public let lookupElapsedMilliseconds: UInt32
    public let rows: [Row]
    public let partial: Bool

    public init(variant: NetworkSpikeVariant, lookupElapsedMilliseconds: UInt32, rows: [Row], partial: Bool) throws {
        guard rows.count <= Self.maximumRows, !partial || rows.count == Self.maximumRows else { throw NetworkSpikeValidationError.count }
        guard rows.allSatisfy({ $0.offsetMicroseconds >= 0 }),
              zip(rows, rows.dropFirst()).allSatisfy({ $0.offsetMicroseconds <= $1.offsetMicroseconds }) else {
            throw NetworkSpikeValidationError.duration
        }
        self.variant = variant; self.lookupElapsedMilliseconds = lookupElapsedMilliseconds; self.rows = rows; self.partial = partial
    }
    private enum CodingKeys: String, CodingKey { case variant, lookupElapsedMilliseconds, rows, partial }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(variant: c.decode(NetworkSpikeVariant.self, forKey: .variant),
            lookupElapsedMilliseconds: c.decode(UInt32.self, forKey: .lookupElapsedMilliseconds),
            rows: c.decode([Row].self, forKey: .rows), partial: c.decode(Bool.self, forKey: .partial))
    }
}

/// The parent's stdout form of a query timeline.
public struct NetworkSpikeQueryTimelineRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "queryTimeline"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let timeline: NetworkSpikeQueryTimeline
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, timeline: NetworkSpikeQueryTimeline) {
        self.caseID = caseID; self.method = method; self.timeline = timeline
    }
}
