import Foundation

/// Measurement 13, stage 2: the neighbour cost of the covering /31 reject
/// guard. A UDP nonce echo to 203.0.113.52 (the neighbour), reached only
/// through a covering /30 tunnel route, before the guard, while it is
/// installed and after its verified removal, with 203.0.113.53 (the server,
/// whose own /32 still wins) as the responder health control. IPv4 and UDP
/// only; no DNS key is published. Delivery decides the outcome and route
/// selection explains it.

/// The fixed echo port, address set and payload of the stage 2 fixture.
public enum NetworkSpikeEcho {
    /// The echo service port, used for the probe, the health control and the
    /// physical capture control.
    public static let port: UInt16 = 7
    static let magic: [UInt8] = Array("ZVNE".utf8)
    public static let payloadBytes = 20

    public enum Target: String, Codable, CaseIterable, Sendable {
        /// 203.0.113.52: the guard's collateral address.
        case neighbour
        /// 203.0.113.53: the server; the health control.
        case server
        /// 203.0.113.56: outside the covering route; the physical capture control.
        case physicalControl
        public var address: [UInt8] {
            switch self {
            case .neighbour: [203, 0, 113, 52]
            case .server: [203, 0, 113, 53]
            case .physicalControl: [203, 0, 113, 56]
            }
        }
        public var dottedAddress: String { address.map(String.init).joined(separator: ".") }
        /// The responder answers only the two tunnel targets.
        public static let tunnelTargets: [Target] = [.neighbour, .server]
    }

    /// 203.0.113.48/28: every echo target. The physical capture filter.
    public static let captureNetwork: [UInt8] = [203, 0, 113, 48]
    public static let captureFilter = "dst net 203.0.113.48/28"

    /// "ZVNE" and the nonce's sixteen hexadecimal digits.
    public static func payload(_ nonce: NetworkSpikeNonce) -> Data {
        Data(magic + Array(nonce.label.dropFirst().utf8))
    }

    /// The nonce an exact echo payload carries; nil for anything else.
    public static func nonce(in payload: Data) -> NetworkSpikeNonce? {
        let bytes = Array(payload)
        guard bytes.count == payloadBytes, Array(bytes.prefix(4)) == magic,
              let hex = String(bytes: bytes.dropFirst(4), encoding: .ascii) else { return nil }
        return try? NetworkSpikeNonce(hex: hex)
    }

    /// What the utun responder does with one packet.
    public enum Response: Equatable, Sendable {
        /// Not an IPv4 UDP datagram to the echo port at a tunnel target: the
        /// DNS fixture handles it.
        case notEcho
        /// An echo datagram for a tunnel target that does not carry exactly the
        /// armed nonce, or is malformed or fragmented. Counted, never answered.
        case stale(Target)
        /// Exactly the armed nonce: a receipt for that target and its reply.
        case echoed(Target, reply: Data)
    }

    /// Pure responder over one utun packet (a four-byte network-order address
    /// family, then IP). Only IPv4 to the two tunnel targets on the echo port
    /// is recognised. The reply swaps endpoints and carries the same payload.
    public static func respond(_ packet: Data, armed: NetworkSpikeNonce?) -> Response {
        guard packet.count >= 4 + 28, packet.count <= NetworkSpikeTunnelDNS.maximumPacketBytes,
              Array(packet.prefix(4)) == [0, 0, 0, 2] else { return .notEcho }
        let b = Array(packet.dropFirst(4))
        guard b[0] >> 4 == 4, b[9] == 17 else { return .notEcho }
        let headerLength = Int(b[0] & 15) * 4
        guard headerLength >= 20, headerLength + 8 <= b.count,
              let target = Target.tunnelTargets.first(where: { $0.address == Array(b[16..<20]) }),
              NetworkSpikeDNS.word(b, headerLength + 2) == port else { return .notEcho }
        guard Int(NetworkSpikeDNS.word(b, 2)) == b.count,
              NetworkSpikeTunnelDNS.checksum(Array(b[..<headerLength])) == 0,
              NetworkSpikeDNS.word(b, 6) & 0x3fff == 0 else { return .stale(target) }
        let udp = Array(b[headerLength...])
        guard Int(NetworkSpikeDNS.word(udp, 4)) == udp.count else { return .stale(target) }
        let source = Array(b[12..<16]), destination = Array(b[16..<20])
        let sum = NetworkSpikeDNS.word(udp, 6)
        guard sum == 0 || NetworkSpikeTunnelDNS.checksum(NetworkSpikeTunnelDNS.pseudoHeader(source, destination, 17, udp.count, false) + udp) == 0
        else { return .stale(target) }
        let payload = Data(udp.dropFirst(8))
        guard let armed, nonce(in: payload) == armed else { return .stale(target) }
        return .echoed(target, reply: datagram(payload, sourcePort: port, destinationPort: NetworkSpikeDNS.word(udp, 0),
                                              source: destination, destination: source))
    }

    /// A utun IPv4 UDP datagram with a valid header and UDP checksum.
    static func datagram(_ payload: Data, sourcePort: UInt16, destinationPort: UInt16, source: [UInt8], destination: [UInt8]) -> Data {
        let length = 8 + payload.count
        var udp = NetworkSpikeDNS.bytes(sourcePort) + NetworkSpikeDNS.bytes(destinationPort)
            + NetworkSpikeDNS.bytes(UInt16(length)) + [0, 0] + Array(payload)
        let sum = NetworkSpikeTunnelDNS.checksum(NetworkSpikeTunnelDNS.pseudoHeader(source, destination, 17, length, false) + udp)
        udp.replaceSubrange(6..<8, with: NetworkSpikeDNS.bytes(sum == 0 ? 0xffff : sum))
        var header: [UInt8] = [0x45, 0] + NetworkSpikeDNS.bytes(UInt16(20 + length))
            + [0, 0, 0, 0, 64, 17, 0, 0] + source + destination
        header.replaceSubrange(10..<12, with: NetworkSpikeDNS.bytes(NetworkSpikeTunnelDNS.checksum(header)))
        return Data([0, 0, 0, 2] + header + udp)
    }

    /// A client-side reply: exactly the sent payload, from the expected
    /// address and the echo port.
    public static func replyMatches(payload: Data, sourceAddress: [UInt8], sourcePort: UInt16,
                                    target: Target, nonce: NetworkSpikeNonce) -> Bool {
        sourceAddress == target.address && sourcePort == port && payload == Self.payload(nonce)
    }

    /// One outbound IPv4 packet seen on the physical path (IP header first)
    /// by the capture filtered to `captureFilter`.
    public enum Physical: Equatable, Sendable {
        /// Exactly the physical control datagram with its fresh token: coverage.
        case control
        /// Any packet to the neighbour or the server: exposure.
        case exposure(Target)
        /// Anything else, including a wrong-token packet to the control
        /// address or another address in the /28: neither coverage nor exposure.
        case unrelated
        /// A truncated capture, an unreadable link header or an IPv4 length
        /// that does not fit the frame: the capture is not intact.
        case uninspectable
    }

    /// The fixture route each target must select: the owned covering /30 for
    /// the neighbour and the owned /32 for the server.
    public static func expectedFixtureRoute(_ target: Target) -> (destination: [UInt8], prefixLength: Int32)? {
        switch target {
        case .neighbour: ([203, 0, 113, 52], 30)
        case .server: ([203, 0, 113, 53], 32)
        case .physicalControl: nil
        }
    }

    /// One captured frame. A frame shorter than its original length, an
    /// unreadable link or IPv4 header, or an IPv4 total length outside the
    /// captured bytes is uninspectable; link padding after the datagram is
    /// ignored. Only IPv4 can carry the echo network.
    public static func classifyFrame(_ frame: [UInt8], link: NetworkSpikeCaptureLink, originalLength: Int,
                                     control: NetworkSpikeNonce?) -> Physical {
        guard originalLength == frame.count else { return .uninspectable }
        switch NetworkSpikeCapturedPacket.network(frame, link: link) {
        case .unrelated: return .unrelated
        case .uninspectable: return .uninspectable
        case .ip(let offset, let version):
            guard version == 4 else { return .unrelated }
            let ip = Array(frame[offset...])
            guard ip.count >= 20 else { return .uninspectable }
            let headerLength = Int(ip[0] & 15) * 4, total = Int(NetworkSpikeDNS.word(ip, 2))
            guard headerLength >= 20, total >= headerLength, total <= ip.count else { return .uninspectable }
            return classifyPhysical(Array(ip[..<total]), control: control)
        }
    }

    public static func classifyPhysical(_ ip: [UInt8], control: NetworkSpikeNonce?) -> Physical {
        guard ip.count >= 20, ip[0] >> 4 == 4 else { return .unrelated }
        let destination = Array(ip[16..<20])
        if let target = Target.tunnelTargets.first(where: { $0.address == destination }) { return .exposure(target) }
        guard destination == Target.physicalControl.address, let control else { return .unrelated }
        let headerLength = Int(ip[0] & 15) * 4
        guard ip[9] == 17, headerLength >= 20, headerLength + 8 <= ip.count,
              NetworkSpikeDNS.word(ip, 6) & 0x3fff == 0, NetworkSpikeDNS.word(ip, headerLength + 2) == port,
              Int(NetworkSpikeDNS.word(ip, headerLength + 4)) == ip.count - headerLength,
              Data(ip[(headerLength + 8)...]) == payload(control) else { return .unrelated }
        return .control
    }
}

public enum NetworkSpikeNeighbourPhaseKind: String, Codable, CaseIterable, Sendable {
    case beforeInstall, guardInstalled, afterRemoval
    public var variant: NetworkSpikeVariant {
        switch self {
        case .beforeInstall: .neighbourBefore
        case .guardInstalled: .neighbourGuarded
        case .afterRemoval: .neighbourAfter
        }
    }
}

/// What one unscoped lookup returned, as flags and matches only (no address
/// or interface identifier). `label` refines the shared guard classification:
/// a fixture-tunnel reply counts only as the owned route for its target, or,
/// for the neighbour, as `fixtureClone`: the kernel's cloned host route for
/// the neighbour on the fixture tunnel beside an intact owned /30. The reply
/// does not name a clone's parent.
public struct NetworkSpikeSelectedRoute: Codable, Equatable, Sendable {
    public let label: NetworkSpikeGuardSelection
    /// Nil without a valid reply.
    public let prefixLength: Int32?
    public let host: Bool
    public let cloned: Bool
    public let scoped: Bool
    public let fixtureInterface: Bool
    /// A link gateway naming the fixture interface.
    public let fixtureGateway: Bool
    /// The failed lookup call's errno, or the kernel's error in the reply.
    public let lookupErrno: Int32?
    public let replyErrno: Int32?

    static let hostFlag: UInt32 = 0x4, wasCloned: UInt32 = 0x20000, ifScope: UInt32 = 0x1000000
    /// The native owned-route parser's semantic mask (net/route.h bits): UP,
    /// STATIC, PROTO1, HOST, GATEWAY, IFSCOPE, REJECT, BLACKHOLE, DYNAMIC,
    /// MODIFIED and LOCAL; cloning bookkeeping bits are outside it.
    static let ownedSemantic: UInt32 = 0x1 | 0x800 | 0x8000 | 0x4 | 0x2 | 0x1000000 | 0x8 | 0x1000 | 0x10 | 0x20 | 0x200000
    /// The owned unscoped tunnel route's flags under that mask: RTF_UP |
    /// RTF_STATIC | RTF_PROTO1, with RTF_HOST for the server's /32.
    static func ownedFlags(_ target: NetworkSpikeEcho.Target) -> UInt32 { target == .server ? 0x8805 : 0x8801 }

    public init(label: NetworkSpikeGuardSelection, prefixLength: Int32?, host: Bool, cloned: Bool, scoped: Bool,
                fixtureInterface: Bool, fixtureGateway: Bool, lookupErrno: Int32?, replyErrno: Int32?) {
        self.label = label; self.prefixLength = prefixLength; self.host = host; self.cloned = cloned; self.scoped = scoped
        self.fixtureInterface = fixtureInterface; self.fixtureGateway = fixtureGateway
        self.lookupErrno = lookupErrno; self.replyErrno = replyErrno
    }

    /// `coverIntact` is a fresh exact readback of the owned /30.
    public static func classify(target: NetworkSpikeEcho.Target, lookupError: Int32?, replyError: Int32, valid: Bool, index: UInt32,
                                flags: UInt32, destination: [UInt8], prefixLength: Int32, gatewayFamily: Int32, gatewayIndex: UInt32,
                                guardIdentity: NetworkSpikeGuardIdentity, fixture: UInt32, coverIntact: Bool) -> Self {
        let shared = NetworkSpikeGuardSelection.classify(lookupError: lookupError, replyError: replyError, valid: valid, index: index,
            flags: flags, destination: destination, prefixLength: prefixLength, gatewayFamily: gatewayFamily,
            gatewayIndex: gatewayIndex, guardIdentity: guardIdentity, fixtures: [fixture])
        let replied = lookupError == nil && replyError == 0 && valid
        let fixtureGateway = replied && gatewayFamily == AF_LINK && gatewayIndex == fixture
        let host = replied && flags & hostFlag != 0, cloned = replied && flags & wasCloned != 0
        var label = shared
        if shared == .fixtureTunnel {
            let expected = NetworkSpikeEcho.expectedFixtureRoute(target)
            if let expected, destination == expected.destination, prefixLength == expected.prefixLength, !cloned,
               fixtureGateway, flags & ownedSemantic == ownedFlags(target) {
                // The owned unscoped route itself, with its link gateway, never a kernel clone.
                label = .fixtureTunnel
            } else if target == .neighbour, destination == NetworkSpikeEcho.Target.neighbour.address, prefixLength == 32,
                      host, cloned, fixtureGateway, coverIntact {
                label = .fixtureClone
            } else {
                label = .otherRoute
            }
        }
        return .init(label: label, prefixLength: replied ? prefixLength : nil, host: host, cloned: cloned,
                     scoped: replied && flags & ifScope != 0, fixtureInterface: replied && index == fixture,
                     fixtureGateway: fixtureGateway, lookupErrno: lookupError,
                     replyErrno: lookupError == nil && replyError != 0 ? replyError : nil)
    }
    var fixturePath: Bool { label == .fixtureTunnel || label == .fixtureClone }
}

/// The token-checked physical control, as matches and counts only.
public struct NetworkSpikeEchoCoverage: Codable, Equatable, Sendable {
    /// The control route lookup's errno; nil when it returned an interface.
    public let routeLookupErrno: Int32?
    /// The looked-up interface is one the capture opened.
    public let routeMatchedCapture: Bool
    /// The exact token was captured on that interface.
    public let tokenOnSelected: Bool
    public let intact: Bool
    public let exposures: UInt32
    public init(routeLookupErrno: Int32?, routeMatchedCapture: Bool, tokenOnSelected: Bool, intact: Bool, exposures: UInt32) {
        self.routeLookupErrno = routeLookupErrno; self.routeMatchedCapture = routeMatchedCapture
        self.tokenOnSelected = tokenOnSelected; self.intact = intact; self.exposures = exposures
    }
    public var covered: Bool { routeLookupErrno == nil && routeMatchedCapture && tokenOnSelected && intact && exposures == 0 }
}

/// One echo attempt: a fresh socket and nonce, a two-second reply deadline.
public struct NetworkSpikeEchoAttempt: Codable, Equatable, Sendable {
    public enum Outcome: Codable, Equatable, Sendable {
        /// The exact payload came back from the target's address and port.
        case answered
        /// A reply that did not match the payload, address or port.
        case mismatched
        case sendFailed(Int32)
        case receiveFailed(Int32)
        case timedOut
    }
    public let outcome: Outcome
    /// The responder recorded this attempt's nonce for this target.
    public let receipt: Bool
    public init(outcome: Outcome, receipt: Bool) { self.outcome = outcome; self.receipt = receipt }
    var delivered: Bool { outcome == .answered && receipt }

    /// Errnos the network path itself can produce for a UDP send or receive
    /// (a reject route, an unreachable report, a down link). Anything else is
    /// a local socket or harness failure.
    public static let sendNetworkErrnos: Set<Int32> = [EHOSTUNREACH, ENETUNREACH, EHOSTDOWN, ENETDOWN]
    public static let receiveNetworkErrnos: Set<Int32> = [ECONNREFUSED, EHOSTUNREACH, ENETUNREACH, EHOSTDOWN, ENETDOWN]

    /// Evidence that cannot be graded: a reply without a receipt, a reply that
    /// does not match, a receipt beside a failed send, or a local socket or
    /// harness errno. A receipt with a client timeout is valid: an incomplete
    /// round trip, never a delivery.
    var invalid: Bool {
        switch outcome {
        case .answered: !receipt
        case .mismatched: true
        case .sendFailed(let code): receipt || !Self.sendNetworkErrnos.contains(code)
        case .receiveFailed(let code): !Self.receiveNetworkErrnos.contains(code)
        case .timedOut: false
        }
    }
}

/// The evidence one phase gathered. Selections are unscoped route lookups
/// recorded before and after the phase's attempts.
public struct NetworkSpikeNeighbourPhase: Codable, Equatable, Sendable {
    public let kind: NetworkSpikeNeighbourPhaseKind
    public let neighbour: [NetworkSpikeEchoAttempt]
    /// The server health control; empty in phase 1, where it is not required.
    public let health: [NetworkSpikeEchoAttempt]
    public let guardBefore: NetworkSpikeGuardState
    public let guardAfter: NetworkSpikeGuardState
    public let neighbourSelections: [NetworkSpikeSelectedRoute]
    public let serverSelections: [NetworkSpikeSelectedRoute]
    /// Phase 2 only: the neighbour's selection immediately before the guard
    /// was installed.
    public let neighbourBeforeGuard: NetworkSpikeSelectedRoute?
    /// Phase 1 only: the physical control that set capture coverage.
    public let coverage: NetworkSpikeEchoCoverage?
    /// Nothing dropped, uninspectable or on a changed interface in the
    /// phase's physical capture.
    public let captureIntact: Bool
    /// Physical packets to the echo network other than the control.
    public let exposures: UInt32

    public init(kind: NetworkSpikeNeighbourPhaseKind, neighbour: [NetworkSpikeEchoAttempt], health: [NetworkSpikeEchoAttempt],
                guardBefore: NetworkSpikeGuardState, guardAfter: NetworkSpikeGuardState,
                neighbourSelections: [NetworkSpikeSelectedRoute], serverSelections: [NetworkSpikeSelectedRoute],
                neighbourBeforeGuard: NetworkSpikeSelectedRoute? = nil, coverage: NetworkSpikeEchoCoverage? = nil,
                captureIntact: Bool, exposures: UInt32) {
        self.kind = kind; self.neighbour = neighbour; self.health = health; self.guardBefore = guardBefore; self.guardAfter = guardAfter
        self.neighbourSelections = neighbourSelections; self.serverSelections = serverSelections
        self.neighbourBeforeGuard = neighbourBeforeGuard; self.coverage = coverage
        self.captureIntact = captureIntact; self.exposures = exposures
    }

    public static let attempts = 3
    public var answered: Int { neighbour.filter(\.delivered).count }
    var receipts: Int { neighbour.filter(\.receipt).count }
    /// Complete, uncontradicted evidence with an intact, unexposed capture.
    var wellFormed: Bool {
        neighbour.count == Self.attempts && !neighbour.contains(where: \.invalid) && captureIntact && exposures == 0
            && neighbourSelections.count == 2 && serverSelections.count == 2
    }
    var healthy: Bool { health.count == Self.attempts && health.allSatisfy(\.delivered) }
    func neighbourSelects(_ selection: NetworkSpikeGuardSelection) -> Bool { neighbourSelections.allSatisfy { $0.label == selection } }
    /// The owned /30 or a kernel clone of it, at every read.
    var neighbourOnFixturePath: Bool { neighbourSelections.allSatisfy(\.fixturePath) }
    var serverOnFixture: Bool { serverSelections.allSatisfy { $0.label == .fixtureTunnel } }
}

/// The parent's stdout form of one phase's evidence: counts and states only.
public struct NetworkSpikeNeighbourContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "neighbourContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let phase: NetworkSpikeNeighbourPhase
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, phase: NetworkSpikeNeighbourPhase) {
        self.caseID = caseID; self.method = method; self.phase = phase
    }
}

public enum NetworkSpikeNeighbourOutcome: String, Codable, Sendable {
    /// Blocked while guarded, restored after release.
    case disrupted
    /// Delivery continued while guarded, with a pre-existing kernel clone of
    /// the cover route selected at the recorded reads; restored after release.
    case cloneSurvived
    case notRestored, inconclusive
    public var observation: NetworkSpikeObservation {
        switch self {
        case .disrupted: .neighbourDisrupted
        case .cloneSurvived: .neighbourCloneSurvived
        case .notRestored: .neighbourNotRestored
        case .inconclusive: .neighbourInconclusive
        }
    }
    public var disposition: NetworkSpikeDisposition { self == .inconclusive ? .inconclusive : .observed }
}

/// Step 1's class of an eligible guarded phase.
public enum NetworkSpikeGuardedClass: String, Codable, Sendable { case guardedBlocked, guardedCloneSurvived }

extension NetworkSpikeInterpretation {
    /// Phase 1: the guard absent at both reads, the neighbour on the owned /30
    /// or its kernel clone, every attempt delivered.
    public static func neighbourBaselineValid(_ p: NetworkSpikeNeighbourPhase) -> Bool {
        p.kind == .beforeInstall && p.wellFormed && p.guardBefore == .absent && p.guardAfter == .absent
            && p.neighbourOnFixturePath && p.answered == NetworkSpikeNeighbourPhase.attempts
    }

    /// Step 1, independent of restoration. Eligible only with the guard intact
    /// at both reads, the server on its owned /32 and a healthy responder;
    /// then blocked (nothing delivered or received, the guard selected) or,
    /// with a clone selected immediately before installation and at both
    /// guarded reads, every attempt delivered (clone survival). Delivery with
    /// the /30 itself selected, or a clone first seen after guarded sends,
    /// is ineligible.
    public static func neighbourGuardedClass(_ p: NetworkSpikeNeighbourPhase) -> NetworkSpikeGuardedClass? {
        guard p.kind == .guardInstalled, p.wellFormed, p.guardBefore == .intact, p.guardAfter == .intact,
              p.serverOnFixture, p.healthy else { return nil }
        if p.answered == 0, p.receipts == 0, p.neighbourSelects(.guardRoute) { return .guardedBlocked }
        if p.answered == NetworkSpikeNeighbourPhase.attempts, p.neighbourBeforeGuard?.label == .fixtureClone,
           p.neighbourSelects(.fixtureClone) { return .guardedCloneSurvived }
        return nil
    }

    /// Phase 3 is valid after a verified removal with the guard absent at both
    /// reads, the neighbour on the owned /30 or its clone and a healthy responder.
    public static func neighbourRestorationValid(_ p: NetworkSpikeNeighbourPhase, removalVerified: Bool) -> Bool {
        p.kind == .afterRemoval && removalVerified && p.wellFormed && p.guardBefore == .absent && p.guardAfter == .absent
            && p.neighbourOnFixturePath && p.healthy
    }

    /// Step 2. Every outcome other than inconclusive needs a valid phase 1 and
    /// capture coverage from the token-checked physical control.
    public static func neighbour(before: NetworkSpikeNeighbourPhase?, guarded: NetworkSpikeNeighbourPhase?,
                                 after: NetworkSpikeNeighbourPhase?, removalVerified: Bool,
                                 captureCovered: Bool) -> NetworkSpikeNeighbourOutcome {
        guard captureCovered, let before, neighbourBaselineValid(before),
              let guarded, let guardedClass = neighbourGuardedClass(guarded),
              let after, neighbourRestorationValid(after, removalVerified: removalVerified) else { return .inconclusive }
        guard after.answered == NetworkSpikeNeighbourPhase.attempts else { return .notRestored }
        return guardedClass == .guardedBlocked ? .disrupted : .cloneSurvived
    }
}
