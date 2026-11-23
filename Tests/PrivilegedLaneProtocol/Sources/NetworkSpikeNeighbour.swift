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
    /// the neighbour and the owned /32 for the server. A fixture-tunnel
    /// selection naming any other route is another route, so an unexpected
    /// more specific row cannot stand in for the covering-route setup.
    public static func expectedFixtureRoute(_ target: Target) -> (destination: [UInt8], prefixLength: Int32)? {
        switch target {
        case .neighbour: ([203, 0, 113, 52], 30)
        case .server: ([203, 0, 113, 53], 32)
        case .physicalControl: nil
        }
    }
    public static func fixtureSelection(_ selection: NetworkSpikeGuardSelection, target: Target,
                                        destination: [UInt8], prefixLength: Int32) -> NetworkSpikeGuardSelection {
        guard selection == .fixtureTunnel else { return selection }
        guard let expected = expectedFixtureRoute(target), destination == expected.destination,
              prefixLength == expected.prefixLength else { return .otherRoute }
        return .fixtureTunnel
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
    public let neighbourSelections: [NetworkSpikeGuardSelection]
    public let serverSelections: [NetworkSpikeGuardSelection]
    /// Nothing dropped, uninspectable or on a changed interface in the
    /// phase's physical capture.
    public let captureIntact: Bool
    /// Physical packets to the echo network other than the control.
    public let exposures: UInt32

    public init(kind: NetworkSpikeNeighbourPhaseKind, neighbour: [NetworkSpikeEchoAttempt], health: [NetworkSpikeEchoAttempt],
                guardBefore: NetworkSpikeGuardState, guardAfter: NetworkSpikeGuardState,
                neighbourSelections: [NetworkSpikeGuardSelection], serverSelections: [NetworkSpikeGuardSelection],
                captureIntact: Bool, exposures: UInt32) {
        self.kind = kind; self.neighbour = neighbour; self.health = health; self.guardBefore = guardBefore; self.guardAfter = guardAfter
        self.neighbourSelections = neighbourSelections; self.serverSelections = serverSelections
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
    func neighbourSelects(_ selection: NetworkSpikeGuardSelection) -> Bool { neighbourSelections.allSatisfy { $0 == selection } }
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
    case disrupted, reachable, notRestored, inconclusive
    public var observation: NetworkSpikeObservation {
        switch self {
        case .disrupted: .neighbourDisrupted
        case .reachable: .neighbourReachable
        case .notRestored: .neighbourNotRestored
        case .inconclusive: .neighbourInconclusive
        }
    }
    public var disposition: NetworkSpikeDisposition { self == .inconclusive ? .inconclusive : .observed }
}

/// Step 1's class of an eligible guarded phase.
public enum NetworkSpikeGuardedClass: String, Codable, Sendable { case guardedBlocked, guardedDelivered }

extension NetworkSpikeInterpretation {
    /// Phase 1: the guard absent at both reads, the neighbour through the
    /// fixture tunnel, every attempt delivered.
    public static func neighbourBaselineValid(_ p: NetworkSpikeNeighbourPhase) -> Bool {
        p.kind == .beforeInstall && p.wellFormed && p.guardBefore == .absent && p.guardAfter == .absent
            && p.neighbourSelects(.fixtureTunnel) && p.answered == NetworkSpikeNeighbourPhase.attempts
    }

    /// Step 1, independent of restoration. Eligible only with the guard intact
    /// at both reads, the server through the fixture tunnel and a healthy
    /// responder; then blocked (nothing delivered or received, the guard
    /// selected) or delivered (every attempt, through the fixture tunnel).
    public static func neighbourGuardedClass(_ p: NetworkSpikeNeighbourPhase) -> NetworkSpikeGuardedClass? {
        guard p.kind == .guardInstalled, p.wellFormed, p.guardBefore == .intact, p.guardAfter == .intact,
              p.serverSelections.allSatisfy({ $0 == .fixtureTunnel }), p.healthy else { return nil }
        if p.answered == 0, p.receipts == 0, p.neighbourSelects(.guardRoute) { return .guardedBlocked }
        if p.answered == NetworkSpikeNeighbourPhase.attempts, p.neighbourSelects(.fixtureTunnel) { return .guardedDelivered }
        return nil
    }

    /// Phase 3 is valid after a verified removal with the guard absent at both
    /// reads, the neighbour through the fixture tunnel and a healthy responder.
    public static func neighbourRestorationValid(_ p: NetworkSpikeNeighbourPhase, removalVerified: Bool) -> Bool {
        p.kind == .afterRemoval && removalVerified && p.wellFormed && p.guardBefore == .absent && p.guardAfter == .absent
            && p.neighbourSelects(.fixtureTunnel) && p.healthy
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
        return guardedClass == .guardedBlocked ? .disrupted : .reachable
    }
}
