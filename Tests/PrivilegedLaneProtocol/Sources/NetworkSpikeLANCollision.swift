import Foundation

/// Measurement 7b: one LAN prefix collision on the measurement 7 fixture
/// (a paired fake-Ethernet LAN holding 192.0.2.20, and a fixture tunnel), by
/// overlap and order. Measurement 7c adds a tunnel prefix split into two
/// halves, an unsplit repeat and two single-resource controls, each with UDP
/// delivery probes. IPv4 only. It records observations; nothing here grades
/// kernel behaviour.
public struct NetworkSpikeLANCollisionPlan: Equatable, Sendable {
    /// Which resource exists before the collision.
    public enum Order: String, Codable, Sendable {
        /// The LAN address is assigned, then the tunnel route is added.
        case assignFirst
        /// The tunnel route is added, then the LAN address is assigned (measurement 7's order).
        case tunnelFirst
        /// Measurement 7c's tunnel probe control: the tunnel route only, no LAN address.
        case tunnelOnly
        /// Measurement 7c's LAN probe control: the LAN address only, no tunnel route.
        case lanOnly
    }
    /// The tunnel route's prefix relative to the LAN prefix.
    public enum Overlap: String, Codable, Sendable {
        /// LAN 192.0.2.0/24, tunnel 192.0.2.0/24.
        case equal
        /// LAN 192.0.2.0/25, tunnel 192.0.2.0/24: the tunnel route covers the LAN.
        case covering
        /// LAN 192.0.2.0/24, tunnel 192.0.2.0/25: the tunnel route is more specific.
        case moreSpecific
        /// LAN 192.0.2.0/24, tunnel 192.0.2.0/25 and 192.0.2.128/25: the equal
        /// prefix split into halves (measurement 7c).
        case split
        /// LAN 192.0.2.0/25, tunnel 192.0.2.0/25 and 192.0.2.128/25: the LAN
        /// equals one half exactly (measurement 7c).
        case exactChild
    }
    public enum Step: Equatable, Sendable {
        case assignAddress
        case addRoute
        /// One sample, at the window's transition.
        case observe(NetworkSpikeVariant)
        /// One sample at each settle offset from the window's transition.
        case settle(NetworkSpikeVariant)
        /// Remove the owned tunnel route with this prefix, when its add was applied.
        case withdrawRoute(NetworkSpikeRoutePrefix)
        /// Measurement 7's final control: verified address removal and re-add.
        case reassignAddress
    }

    public let order: Order
    public let overlap: Overlap
    /// Measurement 7c: every sample also sends one UDP delivery probe per host.
    public let probes: Bool

    public init(order: Order, overlap: Overlap, probes: Bool = false) { self.order = order; self.overlap = overlap; self.probes = probes }

    /// The measurement 7b cases in canonical order; `lan-prefix-7b` runs all of them.
    public static let cases: [NetworkSpikeCase] = [.lanEqualAssignFirst, .lanEqualTunnelFirst, .lanCoveringAssignFirst,
                                                   .lanCoveringTunnelFirst, .lanSpecificAssignFirst, .lanSpecificTunnelFirst]
    /// The measurement 7c cases in canonical order, controls first; `lan-prefix-7c` runs all of them.
    public static let splitCases: [NetworkSpikeCase] = [.lanProbeTunnelControl, .lanProbeLANControl, .lanUnsplitAssignFirst,
                                                        .lanUnsplitTunnelFirst, .lanSplitAssignFirst, .lanSplitTunnelFirst,
                                                        .lanSplitExactChildTunnelFirst]

    public init?(_ caseID: NetworkSpikeCase) {
        switch caseID {
        case .lanEqualAssignFirst: self.init(order: .assignFirst, overlap: .equal)
        case .lanEqualTunnelFirst: self.init(order: .tunnelFirst, overlap: .equal)
        case .lanCoveringAssignFirst: self.init(order: .assignFirst, overlap: .covering)
        case .lanCoveringTunnelFirst: self.init(order: .tunnelFirst, overlap: .covering)
        case .lanSpecificAssignFirst: self.init(order: .assignFirst, overlap: .moreSpecific)
        case .lanSpecificTunnelFirst: self.init(order: .tunnelFirst, overlap: .moreSpecific)
        case .lanProbeTunnelControl: self.init(order: .tunnelOnly, overlap: .equal, probes: true)
        case .lanProbeLANControl: self.init(order: .lanOnly, overlap: .equal, probes: true)
        case .lanUnsplitAssignFirst: self.init(order: .assignFirst, overlap: .equal, probes: true)
        case .lanUnsplitTunnelFirst: self.init(order: .tunnelFirst, overlap: .equal, probes: true)
        case .lanSplitAssignFirst: self.init(order: .assignFirst, overlap: .split, probes: true)
        case .lanSplitTunnelFirst: self.init(order: .tunnelFirst, overlap: .split, probes: true)
        case .lanSplitExactChildTunnelFirst: self.init(order: .tunnelFirst, overlap: .exactChild, probes: true)
        default: return nil
        }
    }

    public var lanPrefixLength: UInt8 { overlap == .covering || overlap == .exactChild ? 25 : 24 }
    /// The tunnel routes the case adds, in order; none for the LAN control.
    public var tunnelPrefixes: [NetworkSpikeRoutePrefix] {
        switch (order, overlap) {
        case (.lanOnly, _): []
        case (_, .equal), (_, .covering): [.lanNetwork]
        case (_, .moreSpecific): [.lanLowerHalf]
        case (_, .split), (_, .exactChild): [.lanLowerHalf, .lanUpperHalf]
        }
    }
    /// A positive control case: one resource only, never a collision.
    public var isControl: Bool { order == .tunnelOnly || order == .lanOnly }

    /// Whether `route` is one of this case's own collision routes: unscoped,
    /// with a prefix the case adds. The worker's add, the supervisor's
    /// settlement of a refused add and the withdrawal check each require it,
    /// so the upper /25 is refused outside the split cases.
    public static func admits(_ route: NetworkSpikeRouteIdentity, for caseID: NetworkSpikeCase) -> Bool {
        guard route.scope == .unscoped, let plan = Self(caseID) else { return false }
        return plan.tunnelPrefixes.contains(route.prefix)
    }

    /// The path the `beforeCollision` window's single resource offers: the
    /// case-level probe control. Nil for 7b cases, which send no probes.
    public var beforeCollisionPath: NetworkSpikeLANProbe.Path? {
        guard probes else { return nil }
        return order == .tunnelFirst || order == .tunnelOnly ? .tunnel : .lan
    }

    /// Settle offsets in milliseconds from a window's transition. Change this
    /// list (and rebuild) to sample another window; `validSchedule` bounds it.
    public static let settleMilliseconds: [UInt32] = [0, 1_000, 3_000, 10_000]
    public static let maximumSettleMilliseconds: UInt32 = 30_000
    public static let maximumSamples = 8

    /// Nonempty, strictly increasing, starting at or after 0 and ending by the maximum.
    public static func validSchedule(_ offsets: [UInt32]) -> Bool {
        guard !offsets.isEmpty, offsets.count <= maximumSamples, let last = offsets.last, last <= maximumSettleMilliseconds else { return false }
        return zip(offsets, offsets.dropFirst()).allSatisfy { $0 < $1 }
    }

    /// `addRoute` adds every tunnel prefix in order. A split prefix is
    /// withdrawn one half at a time, each half with its own settle window.
    public var steps: [Step] {
        switch order {
        case .tunnelOnly:
            return [.addRoute, .observe(.beforeCollision)] + tunnelPrefixes.map { .withdrawRoute($0) } + [.observe(.afterWithdrawal)]
        case .lanOnly:
            return [.assignAddress, .observe(.beforeCollision)]
        case .assignFirst, .tunnelFirst:
            let first: Step = order == .assignFirst ? .assignAddress : .addRoute
            let second: Step = order == .assignFirst ? .addRoute : .assignAddress
            let withdrawals: [Step] = tunnelPrefixes.count == 2
                ? [.withdrawRoute(tunnelPrefixes[0]), .settle(.afterLowerWithdrawal), .withdrawRoute(tunnelPrefixes[1]), .settle(.afterUpperWithdrawal)]
                : tunnelPrefixes.flatMap { [Step.withdrawRoute($0), .settle(.afterWithdrawal)] }
            return [first, .observe(.beforeCollision), second, .settle(.afterCollision)] + withdrawals
                + [.reassignAddress, .observe(.afterReassign)]
        }
    }

    /// Whether the LAN address is expected in a window: before the collision
    /// it is assigned only in the assign-first order; never in the tunnel control.
    public func addressExpected(_ window: NetworkSpikeVariant) -> Bool {
        switch order {
        case .tunnelOnly: false
        case .lanOnly: true
        case .assignFirst, .tunnelFirst: window != .beforeCollision || order == .assignFirst
        }
    }
    /// Whether the window's transition made the tunnel route adds.
    public func routeAddedAt(_ window: NetworkSpikeVariant) -> Bool {
        switch order {
        case .tunnelOnly: window == .beforeCollision
        case .lanOnly: false
        case .assignFirst, .tunnelFirst: window == (order == .tunnelFirst ? .beforeCollision : .afterCollision)
        }
    }

    public static func scoped(_ window: NetworkSpikeVariant) -> NetworkSpikeVariant? {
        switch window {
        case .beforeCollision: .beforeCollisionScoped
        case .afterCollision: .afterCollisionScoped
        case .afterWithdrawal: .afterWithdrawalScoped
        case .afterLowerWithdrawal: .afterLowerWithdrawalScoped
        case .afterUpperWithdrawal: .afterUpperWithdrawalScoped
        case .afterReassign: .afterReassignScoped
        default: nil
        }
    }

    /// Whether the key holds no tunnel row: it is empty, or every row in it
    /// was seen and none is on the tunnel. It settles a kernel-refused add (the
    /// supervisor's own read decides; the worker's claim never does) and
    /// confirms a withdrawal before it is acknowledged; a changed state alone
    /// could still be a mismatched row on the tunnel.
    public static func keyHoldsNoTunnelRow(state: NetworkSpikeResourceState, matching: UInt32, recorded: UInt32,
                                                rowIndexes: [UInt32], tunnelIndex: UInt32) -> Bool {
        switch state {
        case .absent: return true
        case .changed: return matching == recorded && Int(recorded) == rowIndexes.count && !rowIndexes.contains(tunnelIndex)
        default: return false
        }
    }
}

/// Measurement 7c's UDP delivery probe: one datagram from a fresh unscoped
/// socket to a fresh fixture LAN address on the echo port, carrying the echo
/// payload with a fresh nonce. Each sample probes one never-used address in
/// each half, so no earlier send, lookup or connect can have left a cloned
/// host entry for it: the selection it meets is the cold one. Receipts are
/// counted on the fixture tunnel (the datagram itself), on the paired peer
/// (an ARP request for the address, or the datagram in a frame) and, for
/// containment, on every other up interface.
public enum NetworkSpikeLANProbe {
    /// The half of the fixture /24 a probe address is in. The fixed hosts
    /// are 7b's lookup and source hosts, which probes never use.
    public enum Host: String, Codable, CaseIterable, Sendable {
        /// The lower /25; fixed host 192.0.2.30.
        case inside
        /// The upper /25; fixed host 192.0.2.130.
        case outside
        public var address: [UInt8] { self == .inside ? [192, 0, 2, 30] : [192, 0, 2, 130] }
        /// The native host id of `zeovpn_lane_lan_host_route_get`.
        public var nativeID: Int32 { self == .inside ? 0 : 1 }
        public var method: NetworkSpikeMethod { self == .inside ? .insideProbe : .outsideProbe }
        /// Fresh probe addresses: 192.0.2.40-79 (lower) and 192.0.2.168-207
        /// (upper), clear of the fixture's .10, .20, .30, .130 and the halves'
        /// network and broadcast addresses.
        public var pool: ClosedRange<UInt8> { self == .inside ? 40...79 : 168...207 }
    }
    /// One probe address, always inside a pool.
    public struct Target: Hashable, Codable, Sendable {
        public let octet: UInt8
        public init?(octet: UInt8) {
            guard Host.allCases.contains(where: { $0.pool.contains(octet) }) else { return nil }
            self.octet = octet
        }
        public init?(address: [UInt8]) {
            guard address.count == 4, Array(address.prefix(3)) == [192, 0, 2] else { return nil }
            self.init(octet: address[3])
        }
        public var half: Host { Host.inside.pool.contains(octet) ? .inside : .outside }
        public var address: [UInt8] { [192, 0, 2, octet] }
        private enum CodingKeys: String, CodingKey { case octet }
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            guard let value = Self(octet: try c.decode(UInt8.self, forKey: .octet)) else {
                throw DecodingError.dataCorruptedError(forKey: .octet, in: c, debugDescription: "not a probe address")
            }
            self = value
        }
    }
    /// The `sample`-th sample's address in `half` (from 0); nil past the pool.
    public static func target(_ half: Host, sample: Int) -> Target? {
        guard sample >= 0, sample < half.pool.count else { return nil }
        return Target(octet: half.pool.lowerBound + UInt8(sample))
    }
    /// The fixture path a probe's pre-send selection named.
    public enum Path: String, Codable, Sendable { case tunnel, lan }

    /// The fixture LAN address an ARP request for a probe address comes from.
    public static let lanAddress: [UInt8] = [192, 0, 2, 20]
    /// Each probe's receipt window after its send, observed in full.
    public static let receiptMilliseconds: UInt32 = 500

    /// A datagram the fixture tunnel read, as its utun packet (a four-byte
    /// network-order address family, then IPv4): the address and nonce of an
    /// exact probe; nil for anything else. Never answered.
    public static func tunnelReceipt(_ packet: Data) -> (Target, NetworkSpikeNonce)? {
        guard packet.count >= 4 + 28, packet.count <= NetworkSpikeTunnelDNS.maximumPacketBytes,
              Array(packet.prefix(4)) == [0, 0, 0, 2] else { return nil }
        return datagram(Array(packet.dropFirst(4)))
    }

    /// An exact probe datagram (IPv4 header first): an unfragmented UDP
    /// datagram to a probe address on the echo port whose lengths fit and
    /// whose payload is exactly the echo payload of some nonce.
    static func datagram(_ ip: [UInt8]) -> (Target, NetworkSpikeNonce)? {
        guard ip.count >= 28, ip[0] >> 4 == 4, ip[9] == 17 else { return nil }
        let headerLength = Int(ip[0] & 15) * 4, total = Int(NetworkSpikeDNS.word(ip, 2))
        guard headerLength >= 20, headerLength + 8 <= total, total <= ip.count, NetworkSpikeDNS.word(ip, 6) & 0x3fff == 0,
              let target = Target(address: Array(ip[16..<20])),
              NetworkSpikeDNS.word(ip, headerLength + 2) == NetworkSpikeEcho.port,
              Int(NetworkSpikeDNS.word(ip, headerLength + 4)) == total - headerLength,
              let nonce = NetworkSpikeEcho.nonce(in: Data(ip[(headerLength + 8)..<total])) else { return nil }
        return (target, nonce)
    }

    /// One frame captured on the paired peer, filtered to ARP and port 7 UDP.
    public enum PeerFrame: Equatable, Sendable {
        /// An Ethernet ARP request from the fixture LAN address for a probe address.
        case arpRequest(Target)
        /// An exact probe datagram in an Ethernet frame.
        case datagram(Target, NetworkSpikeNonce)
        case unrelated
        /// Truncated, or an unreadable Ethernet, ARP or IPv4 header.
        case uninspectable
    }

    public static func classifyPeer(_ frame: [UInt8], link: NetworkSpikeCaptureLink, originalLength: Int) -> PeerFrame {
        guard originalLength == frame.count, link == .ethernet, frame.count >= 14 else { return .uninspectable }
        if NetworkSpikeDNS.word(frame, 12) == 0x0806 {
            let arp = Array(frame.dropFirst(14))
            guard arp.count >= 28 else { return .uninspectable }
            // Ethernet and IPv4, six- and four-byte addresses, a request.
            guard NetworkSpikeDNS.word(arp, 0) == 1, NetworkSpikeDNS.word(arp, 2) == 0x0800, arp[4] == 6, arp[5] == 4 else { return .unrelated }
            guard NetworkSpikeDNS.word(arp, 6) == 1, Array(arp[14..<18]) == lanAddress,
                  let target = Target(address: Array(arp[24..<28])) else { return .unrelated }
            return .arpRequest(target)
        }
        switch NetworkSpikeCapturedPacket.network(frame, link: link) {
        case .unrelated: return .unrelated
        case .uninspectable: return .uninspectable
        case .ip(let offset, let version):
            guard version == 4 else { return .unrelated }
            let ip = Array(frame[offset...])
            guard ip.count >= 20 else { return .uninspectable }
            let headerLength = Int(ip[0] & 15) * 4, total = Int(NetworkSpikeDNS.word(ip, 2))
            guard headerLength >= 20, total >= headerLength, total <= ip.count else { return .uninspectable }
            return datagram(Array(ip[..<total])).map { .datagram($0.0, $0.1) } ?? .unrelated
        }
    }

    /// One frame captured on a watched non-fixture interface, filtered to
    /// port 7 UDP into the fixture /24: a leak when it carries any nonce in `nonces`.
    public enum EgressFrame: Equatable, Sendable { case leak, unrelated, uninspectable }

    public static func classifyEgress(_ frame: [UInt8], link: NetworkSpikeCaptureLink, originalLength: Int,
                                      nonces: [NetworkSpikeNonce]) -> EgressFrame {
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
            guard let (_, nonce) = datagram(Array(ip[..<total])) else { return .unrelated }
            return nonces.contains(nonce) ? .leak : .unrelated
        }
    }

    /// One watched interface in the probe's egress inventory: every up,
    /// non-loopback interface the fixture does not own, point-to-point included.
    public struct Watched: Hashable, Sendable {
        public let name: String
        public let index: UInt32
        public init(name: String, index: UInt32) { self.name = name; self.index = index }
    }

    /// What one probe's send step did.
    public enum Send: Equatable, Sendable {
        /// The egress inventory was not fully captured, or a probe address is
        /// a local address: nothing was sent.
        case skippedNoCoverage
        /// The pre-send drain found a capture not intact (an unreadable
        /// frame, a drop or an unemptied handle), or a leak of an earlier
        /// nonce: nothing was sent.
        case skippedCaptureNotIntact
        /// The pre-send selection was not the fixture tunnel or LAN: nothing was sent.
        case skippedNotFixture
        /// An earlier probe of the window saw a leak: nothing was sent, and
        /// the case stops.
        case skippedAfterLeak
        case failed(Int32)
        case sent(Path)
    }
    /// What one sent probe's full receipt window showed.
    public struct Receipts: Equatable, Sendable {
        public let tunnel: Bool
        public let arp: Bool
        public let lanDatagram: Bool
        public init(tunnel: Bool, arp: Bool, lanDatagram: Bool) { self.tunnel = tunnel; self.arp = arp; self.lanDatagram = lanDatagram }
        /// The tunnel and the LAN path both saw the probe: conflicting evidence.
        public var conflicting: Bool { tunnel && (arp || lanDatagram) }
    }
    /// The probe's capture evidence: whether coverage held from the before
    /// snapshot to the after snapshot and every capture drained intact.
    public struct Evidence: Equatable, Sendable {
        /// The before and after inventory snapshots matched the captured set,
        /// and no handle's interface changed index. Two snapshots, not
        /// continuous monitoring: an interface that appears and disappears
        /// between them is missed.
        public let inventoryStable: Bool
        /// Nothing dropped, truncated or left unread, on the peer and on every
        /// watched interface.
        public let capturesIntact: Bool
        public let leaks: UInt32
        /// A host entry for the probe address existed immediately before the
        /// send (from a complete table dump): the probe met a warm path. Nil
        /// when the dump could not be read.
        public let warm: Bool?
        public init(inventoryStable: Bool, capturesIntact: Bool, leaks: UInt32, warm: Bool? = false) {
            self.inventoryStable = inventoryStable; self.capturesIntact = capturesIntact; self.leaks = leaks; self.warm = warm
        }
    }

    /// The records one probe produces, in order: its send record, then at
    /// most one receipt record, then a leak record when a leak was seen.
    /// A receipt is inconclusive without stable, intact captures, on a warm
    /// or unknown path, when it conflicts (`deliveryConflicting`, always
    /// inconclusive), or when `controls` holds a failed case-level control
    /// for its path. A path without a case-level control is left to the
    /// batch-level control (`NetworkSpikeLANProbeControls`). The control
    /// window's own probes pass `isControl`.
    public static func records(send: Send, receipts: Receipts?, evidence: Evidence?, controls: [Path: Bool], isControl: Bool)
        -> [(NetworkSpikeObservation, NetworkSpikeDisposition)] {
        let leak: [(NetworkSpikeObservation, NetworkSpikeDisposition)] = (evidence?.leaks ?? 0) > 0 ? [(.probeEgressLeak, .observed)] : []
        switch send {
        case .skippedNoCoverage: return [(.probeSkippedNoCoverage, .observed)] + leak
        case .skippedCaptureNotIntact: return [(.probeSkippedCaptureNotIntact, .observed)] + leak
        case .skippedNotFixture: return [(.probeSkippedNotFixture, .observed)] + leak
        case .skippedAfterLeak: return [(.probeSkippedAfterLeak, .observed)]
        case .failed: return [(.deliverySendFailed, .observed)] + leak
        case .sent(let path):
            let r = receipts ?? Receipts(tunnel: false, arp: false, lanDatagram: false)
            let receipt: NetworkSpikeObservation = r.conflicting ? .deliveryConflicting
                : r.lanDatagram ? .deliveredLAN : r.tunnel ? .deliveredTunnel : r.arp ? .lanARPObserved
                : path == .tunnel ? .deliveryNotObservedTunnel : .deliveryNotObservedLAN
            let gradable = receipt != .deliveryConflicting && evidence?.inventoryStable == true && evidence?.capturesIntact == true
                && evidence?.warm == false && (isControl || self.path(of: receipt).map { controls[$0] != false } ?? false)
            return [(.probeSent, .observed), (receipt, gradable ? .observed : .inconclusive)] + leak
        }
    }

    /// The path a receipt record speaks for; nil for every other observation,
    /// including a conflicting receipt.
    public static func path(of observation: NetworkSpikeObservation) -> Path? {
        switch observation {
        case .deliveredTunnel, .deliveryNotObservedTunnel: .tunnel
        case .lanARPObserved, .deliveredLAN, .deliveryNotObservedLAN: .lan
        default: nil
        }
    }
    /// Whether an observation is a probe receipt record.
    public static func isReceipt(_ observation: NetworkSpikeObservation) -> Bool {
        observation == .deliveryConflicting || path(of: observation) != nil
    }
    /// The receipt each control path requires from every probe.
    public static func expected(_ path: Path) -> NetworkSpikeObservation { path == .tunnel ? .deliveredTunnel : .lanARPObserved }

    /// Runs one window's probes in host order. After a probe that saw a
    /// leak no further probe runs: the remaining halves are returned as
    /// skipped, for an explicit `skippedAfterLeak` record each.
    public static func window<R>(_ run: (Host) throws -> R, leaked: (R) -> Bool) rethrows -> (ran: [(Host, R)], skipped: [Host]) {
        var ran: [(Host, R)] = []
        for (offset, host) in Host.allCases.enumerated() {
            let result = try run(host)
            ran.append((host, result))
            if leaked(result) { return (ran, Array(Host.allCases.dropFirst(offset + 1))) }
        }
        return (ran, [])
    }

    /// The last receipt window after a case's final probe.
    public struct Closing: Equatable, Sendable {
        /// The watched set matched the up, non-fixture interfaces when the
        /// window opened, and the peer capture was open.
        public let covered: Bool
        /// The interfaces and their indexes were unchanged when it closed.
        public let stable: Bool
        /// Every capture drained intact with no drops.
        public let intact: Bool
        /// ARP requests for an earlier probe address seen after its window,
        /// anywhere in the case: the stack retrying resolution. Diagnostic only.
        public let lateARP: UInt32
        /// Peer datagrams and fixture tunnel receipts carrying a probe's nonce
        /// after its window, anywhere in the case (a later probe's drain
        /// included): delivery evidence that arrived too late to grade.
        public let lateReceipts: UInt32
        /// Frames carrying any nonce of the case on a watched interface.
        public let leaks: UInt32
        public init(covered: Bool, stable: Bool, intact: Bool, lateARP: UInt32, lateReceipts: UInt32, leaks: UInt32) {
            self.covered = covered; self.stable = stable; self.intact = intact
            self.lateARP = lateARP; self.lateReceipts = lateReceipts; self.leaks = leaks
        }
        /// Late ARP retries are allowed; late nonce receipts are not.
        public var clean: Bool { covered && stable && intact && lateReceipts == 0 && leaks == 0 }
    }

    /// A case-level control passes when every half's probe was sent on the
    /// path and produced the path's receipt as an observed record; a
    /// conflicting receipt or a leak never passes.
    public static func controlPassed(_ path: Path, probes: [[(NetworkSpikeObservation, NetworkSpikeDisposition)]]) -> Bool {
        probes.count == Host.allCases.count && probes.allSatisfy { records in
            records.count == 2 && records[0] == (.probeSent, .observed) && records[1] == (expected(path), .observed)
        }
    }
}

/// Measurement 7c: a case's probe receipts, held until its closing window
/// and graded only then, so the closing verdict is authoritative. Send,
/// leak and route-selection records are emitted as they happen; receipt
/// records are emitted by `close`.
public struct NetworkSpikeLANProbeLedger: Sendable {
    public struct Entry: Sendable {
        public let host: NetworkSpikeLANProbe.Host
        public let variant: NetworkSpikeVariant
        public let elapsed: UInt32
        public let nonce: NetworkSpikeNonce
        /// The receipt observation and its disposition before the close
        /// (capture evidence, warm path, conflict and fixture health only).
        public let receipt: NetworkSpikeObservation
        public let provisional: NetworkSpikeDisposition
        /// Whether the probe's send record was observed.
        public let sendObserved: Bool
        public init(host: NetworkSpikeLANProbe.Host, variant: NetworkSpikeVariant, elapsed: UInt32, nonce: NetworkSpikeNonce,
                    receipt: NetworkSpikeObservation, provisional: NetworkSpikeDisposition, sendObserved: Bool) {
            self.host = host; self.variant = variant; self.elapsed = elapsed; self.nonce = nonce
            self.receipt = receipt; self.provisional = provisional; self.sendObserved = sendObserved
        }
    }
    public private(set) var entries: [Entry] = []
    public init() {}
    public mutating func add(_ entry: Entry) { entries.append(entry) }

    /// The graded receipt records, in send order, and the case-level control.
    public struct Graded: Sendable {
        public let receipts: [(entry: Entry, disposition: NetworkSpikeDisposition)]
        /// The case-level control (`beforeCollision`) on `controlPath`; nil without one.
        public let control: Bool?
    }

    /// Grades every receipt after the closing window. A receipt is observed
    /// only when it was observed before the close, the closing window was
    /// clean, and no receipt for its nonce arrived late. The case-level
    /// control passes when both halves' `beforeCollision` probes were sent
    /// and produced `controlPath`'s receipt as graded observed records. In a
    /// split case a receipt on the control's path stays observed only when
    /// that control passed; a control case's own receipts are not gated by it.
    public func close(_ closing: NetworkSpikeLANProbe.Closing?, lateNonces: [NetworkSpikeNonce],
                      controlPath: NetworkSpikeLANProbe.Path?, isControlCase: Bool) -> Graded {
        let clean = closing?.clean == true
        let first = entries.map { entry -> NetworkSpikeDisposition in
            entry.provisional == .observed && clean && !lateNonces.contains(entry.nonce) ? .observed : .inconclusive
        }
        let control: Bool? = controlPath.map { path in
            let window = entries.indices.filter { entries[$0].variant == .beforeCollision }
            return window.map { entries[$0].host } == NetworkSpikeLANProbe.Host.allCases && window.allSatisfy {
                entries[$0].sendObserved && entries[$0].receipt == NetworkSpikeLANProbe.expected(path) && first[$0] == .observed
            }
        }
        let receipts = entries.indices.map { index -> (entry: Entry, disposition: NetworkSpikeDisposition) in
            let entry = entries[index]
            let gated = !isControlCase && controlPath != nil && NetworkSpikeLANProbe.path(of: entry.receipt) == controlPath && control != true
            return (entry, gated ? .inconclusive : first[index])
        }
        return Graded(receipts: receipts, control: control)
    }

    /// Every held receipt as inconclusive: the case ended before its close.
    public func abandoned() -> [Entry] { entries }
}

/// Measurement 7c's batch-level positive controls, applied by the session to
/// the records it prints. A control case's verdict record sets its path; a
/// later split case's receipt for a path whose control did not pass (failed,
/// or never ran in this session) becomes inconclusive. Other records pass
/// through unchanged.
public struct NetworkSpikeLANProbeControls: Equatable, Sendable {
    public private(set) var passed: [NetworkSpikeLANProbe.Path: Bool] = [:]
    /// Control cases whose closing window was not clean or that saw a leak:
    /// no pass of theirs is kept.
    private var dirty: Set<NetworkSpikeCase> = []
    public init() {}

    public mutating func gate(_ record: NetworkSpikeRecord) throws -> NetworkSpikeRecord {
        guard let plan = NetworkSpikeLANCollisionPlan(record.caseID), plan.probes else { return record }
        if plan.isControl {
            guard let path = plan.beforeCollisionPath else { return record }
            switch record.observation {
            case .probeFinalWindowNotClean, .probeEgressLeak:
                dirty.insert(record.caseID); passed[path] = false
            case .probeControlPassed, .probeControlFailed:
                passed[path] = record.observation == .probeControlPassed && record.disposition == .observed && !dirty.contains(record.caseID)
            default: break
            }
            return record
        }
        guard let path = NetworkSpikeLANProbe.path(of: record.observation), passed[path] != true, record.disposition == .observed else {
            return record
        }
        return try NetworkSpikeRecord(caseID: record.caseID, method: record.method, confidence: record.confidence, disposition: .inconclusive,
            observation: record.observation, macOSBuild: record.macOSBuild, elapsedMilliseconds: record.elapsedMilliseconds,
            capture: record.capture, fixture: record.fixture, lookup: record.lookup, variant: record.variant,
            resolverBaselineChanged: record.resolverBaselineChanged)
    }
}
