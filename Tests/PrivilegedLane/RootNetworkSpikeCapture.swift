#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// One case's memory-only capture. Samples are reduced immediately; no raw
/// frame, endpoint or interface name is included in its returned counters.
final class RootNetworkSpikeCapture {
    private let nonce: NetworkSpikeNonce
    private let matchDomains: [String]
    private let excluded: Set<String>
    private let interfaces: Set<String>
    /// Measurement 12g: a capture of exactly these lane-owned fixture tunnels, not the physical set.
    private let fixedInterfaces: Bool
    private var handles: [OpaquePointer] = []
    /// Each handle's interface name and index, recorded when it opened.
    private var handleInterfaces: [(name: String, index: UInt32)] = []
    /// Measurement 12d: whether the final drain in `counts` reached an empty
    /// read on every handle (frames left unread make the window incomplete).
    private(set) var finalDrained = false
    static let drainLimit = 256
    private var initialDrops: UInt64 = 0
    private var matched: UInt32 = 0, elsewhere: UInt32 = 0, controls: UInt32 = 0, other: UInt32 = 0, syns: UInt32 = 0, uninspectable: UInt32 = 0
    /// Physical TCP stream reduction, for windows that enable it.
    private var tcp: NetworkSpikeTCPStreamReducer?
    /// Timed fault evidence for the configured server, for fault windows.
    private var fault: NetworkSpikeTCPFaultReducer?
    private var finished = false
    /// Measurement 12d's TCP physical control matcher, when set.
    var tcpControl: NetworkSpikeTCPControlMatcher?
    /// Measurement 14: further query nonces matched like the primary one, so
    /// one continuous capture covers every probe and readiness name.
    private(set) var trackedNonces: [NetworkSpikeNonce] = []
    static let maximumTrackedNonces = 128
    /// This capture's tracked bound: measurement 14's default, or measurement 15's larger one.
    var trackedLimit = maximumTrackedNonces {
        didSet { trackedLimit = max(1, min(trackedLimit, NetworkSpikeMarkerLimits.trackedNonces)) }
    }
    /// Measurement 14 unpublished-name controls: matched questions for these
    /// nonces count here, never as exposure.
    private var controlNonces: [NetworkSpikeNonce] = []
    private(set) var unpublishedControlMatches: UInt32 = 0
    /// Measurement 14: matched physical UDP questions per nonce label
    /// (fixture, other destination) and the first one's capture stamp.
    private(set) var udpByLabel: [String: (fixture: UInt32, other: UInt32, firstStamp: Int64)] = [:]
    /// Measurement 15: each nonce label's earliest matched physical UDP
    /// capture stamps, at most `NetworkSpikeMarkerProbeRow.maximumTimes`;
    /// a further packet sets `udpStampsPartial`.
    private(set) var udpStampsByLabel: [String: [Int64]] = [:]
    /// Each label's latest matched physical UDP capture stamp, kept even once the earliest are partial.
    private(set) var udpLastStampByLabel: [String: Int64] = [:]
    /// Measurement 18: of each label's matched physical UDP questions, those
    /// sent to its fixture server, and the indices of the handles that saw
    /// any of them.
    private(set) var udpReadinessServerByLabel: [String: UInt32] = [:]
    private(set) var udpIndicesByLabel: [String: Set<UInt32>] = [:]
    /// Measurement 18: of each label's matched physical UDP questions, those
    /// sent to the clock-marker destination.
    private(set) var udpMarkerDestinationByLabel: [String: UInt32] = [:]
    /// Measurement 18: each control nonce's physical question stamps (the
    /// unmatched name's and the unpublished match-domain name's), the
    /// earliest `NetworkSpikeMarkerProbeRow.maximumTimes` kept.
    private(set) var controlStampsByLabel: [String: [Int64]] = [:]
    /// Measurement 18: of each label's matched TCP questions, those sent to its fixture server.
    var tcpReadinessServerByLabel: [String: UInt32] { tcp?.readinessServerByLabel ?? sealedTCPReadiness }
    private var sealedTCPReadiness: [String: UInt32] = [:]
    private(set) var udpStampsPartial = false
    /// Measurement 12i: the primary nonce's earliest matched physical UDP
    /// questions (capture stamp, QTYPE, fixture destination), at most
    /// `NetworkSpikeQueryTimeline.maximumRows`; a further one sets `questionsPartial`.
    private(set) var questions: [(stamp: Int64, questionType: UInt16, fixture: Bool)] = []
    private(set) var questionsPartial = false
    /// Matched reassembled TCP questions per nonce label, after `counts`.
    var tcpByLabel: [String: (fixture: UInt32, other: UInt32)] { tcp?.matchedByLabel ?? sealedTCPByLabel }
    private var sealedTCPByLabel: [String: (fixture: UInt32, other: UInt32)] = [:]
    func trackControl(_ nonce: NetworkSpikeNonce) throws {
        guard !controlNonces.contains(nonce), nonce != self.nonce, !trackedNonces.contains(nonce) else { throw RootNetworkSpikeFailure.worker }
        controlNonces.append(nonce)
    }
    func track(_ nonce: NetworkSpikeNonce) throws {
        guard !trackedNonces.contains(nonce), nonce != self.nonce else { return }
        guard trackedNonces.count < trackedLimit else { throw RootNetworkSpikeFailure.worker }
        trackedNonces.append(nonce)
        tcp?.track(nonce)
    }
    /// Matched physical UDP questions for the unmatched control name, so far.
    var controlMatches: UInt32 { controls }
    /// Indices of the captured physical interfaces, as recorded when each handle opened.
    var interfaceIndices: Set<UInt32> { Set(handleInterfaces.map(\.index)) }
    /// A captured interface's name now resolves to another index, or none.
    var indexChanged: Bool { handleInterfaces.contains { if_nametoindex($0.name) != $0.index } }

    init(nonce: NetworkSpikeNonce, matchDomains: [String], excluding ownedInterfaces: Set<String> = [], reduceTCP: Bool = false,
         faultServer: NetworkSpikeDNSServer? = nil, only: Set<String>? = nil) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        self.nonce = nonce; self.matchDomains = matchDomains; excluded = ownedInterfaces
        if reduceTCP { tcp = NetworkSpikeTCPStreamReducer(nonce: nonce, matchDomains: matchDomains) }
        if let faultServer { fault = NetworkSpikeTCPFaultReducer(server: faultServer, nonce: nonce, matchDomains: matchDomains) }
        fixedInterfaces = only != nil
        // A fixed capture names only interfaces the caller declared as its own.
        if let only { guard !only.isEmpty, only.isSubset(of: ownedInterfaces) else { throw RootNetworkSpikeFailure.worker } }
        interfaces = try only ?? RootNetworkSpikeBaseline.physicalInterfaceNames(excluding: ownedInterfaces)
        do {
            for interface in interfaces.sorted() {
                let opened = fixedInterfaces ? zeovpn_lane_capture_open_owned_tunnel(interface) : zeovpn_lane_capture_open(interface)
                guard let handle = opened else { throw RootNetworkSpikeFailure.worker }
                handles.append(handle)
                handleInterfaces.append((interface, if_nametoindex(interface)))
            }
            initialDrops = try drops()
        } catch { close(); throw error }
    }
    deinit { close() }

    /// Reads at most `drainLimit` frames per handle; true only when every
    /// handle reached an empty read.
    @discardableResult
    func sample() throws -> Bool {
        var buffer = [UInt8](repeating: 0, count: 1024)
        var drained = true
        for (position, handle) in handles.enumerated() {
            let index = handleInterfaces[position].index
            var empty = false
            for _ in 0..<Self.drainLimit {
                var count = 0
                var link: Int32 = 0
                var stamp: Int64 = 0
                let result = zeovpn_lane_capture_next(handle, &buffer, buffer.count, &count, &link, &stamp)
                if result == 0 { empty = true; break }
                guard result == 1, count >= 0, count <= buffer.count, let link = NetworkSpikeCaptureLink(rawValue: link) else {
                    throw RootNetworkSpikeFailure.worker
                }
                let frame = Data(buffer.prefix(count))
                let segment = NetworkSpikeCapturedPacket.tcp(frame, link: link)
                try tcp?.ingest(segment)
                tcpControl?.ingest(segment, index: index, at: stamp)
                try fault?.ingest(segment, at: stamp, interface: index)
                if !controlNonces.isEmpty {
                    let control = NetworkSpikeCapturedPacket.classifyQuestion(frame, link: link, nonces: controlNonces, matchDomains: matchDomains)
                    if control.observation == .matchedUDP || control.observation == .matchedUDPElsewhere {
                        try increment(&unpublishedControlMatches)
                        if let label = control.nonce?.label { noteControl(label, stamp) }
                        continue
                    }
                }
                let attributed = NetworkSpikeCapturedPacket.classifyQuestion(frame, link: link, nonces: [nonce] + trackedNonces,
                                                                            matchDomains: matchDomains)
                let classified = attributed.observation
                if classified == .controlUDP, let label = attributed.nonce?.label { noteControl(label, stamp) }
                if attributed.nonce == nonce, let questionType = attributed.questionType,
                   classified == .matchedUDP || classified == .matchedUDPElsewhere {
                    questions.append((stamp, questionType, classified == .matchedUDP))
                    questions.sort { $0.stamp < $1.stamp }
                    if questions.count > NetworkSpikeQueryTimeline.maximumRows { questions.removeLast(); questionsPartial = true }
                }
                if let label = attributed.nonce?.label, classified == .matchedUDP || classified == .matchedUDPElsewhere {
                    var entry = udpByLabel[label] ?? (0, 0, stamp)
                    if classified == .matchedUDP { entry.fixture &+= 1 } else { entry.other &+= 1 }
                    entry.firstStamp = min(entry.firstStamp, stamp)
                    udpByLabel[label] = entry
                    var stamps = udpStampsByLabel[label] ?? []
                    stamps.append(stamp)
                    stamps.sort()
                    if stamps.count > NetworkSpikeMarkerProbeRow.maximumTimes { stamps.removeLast(); udpStampsPartial = true }
                    udpStampsByLabel[label] = stamps
                    udpLastStampByLabel[label] = max(udpLastStampByLabel[label] ?? stamp, stamp)
                    udpIndicesByLabel[label, default: []].insert(index)
                    let destination = NetworkSpikeCapturedPacket.ipDestination(frame, link: link)
                    if destination == NetworkSpikeCapturedPacket.readinessServer { udpReadinessServerByLabel[label, default: 0] &+= 1 }
                    if destination == NetworkSpikeCapturedPacket.markerDestination { udpMarkerDestinationByLabel[label, default: 0] &+= 1 }
                }
                try fault?.ingestUDP(classified, at: stamp)
                switch classified {
                case .matchedUDP: try increment(&matched)
                case .matchedUDPElsewhere: try increment(&matched); try increment(&elsewhere)
                case .controlUDP: try increment(&controls)
                case .otherUDP: try increment(&other)
                case .tcpSYN: try increment(&syns)
                case .uninspectable: try increment(&uninspectable)
                case .unrelated: break
                }
            }
            if !empty { drained = false }
        }
        return drained
    }

    private func noteControl(_ label: String, _ stamp: Int64) {
        var stamps = controlStampsByLabel[label] ?? []
        stamps.append(stamp)
        stamps.sort()
        if stamps.count > NetworkSpikeMarkerProbeRow.maximumTimes { stamps.removeLast() }
        controlStampsByLabel[label] = stamps
    }

    /// Terminal: drains, seals the reducers and reports once. A fault window
    /// must pass its anchors and clock (nil when chronology is unavailable);
    /// any other window must not.
    func counts(ownedTunnelTCPSYNs: UInt32 = 0,
                fault input: (anchors: [(NetworkSpikeTCPAnchor, NetworkSpikeAnchorRole)], clock: NetworkSpikeFaultClock?)? = nil,
                selectedInterface: UInt32? = nil)
        throws -> NetworkSpikeCaptureCounts {
        guard !finished, (fault == nil) == (input == nil) else { throw RootNetworkSpikeFailure.worker }
        finished = true
        finalDrained = try sample()
        let streams = try tcp?.finish()
        sealedTCPByLabel = tcp?.matchedByLabel ?? [:]
        sealedTCPReadiness = tcp?.readinessServerByLabel ?? [:]
        let faultCounts = try input.flatMap { input in try fault?.finish(anchors: input.anchors, clock: input.clock, selectedInterface: selectedInterface) }
        let dropped = try drops()
        guard dropped >= initialDrops, dropped - initialDrops <= NetworkSpikeCaptureCounts.maximumCount else {
            throw RootNetworkSpikeFailure.worker
        }
        let current = fixedInterfaces ? interfaces : try RootNetworkSpikeBaseline.physicalInterfaceNames(excluding: excluded)
        return try NetworkSpikeCaptureCounts(matchedPhysicalUDPQueries: matched, matchedElsewherePhysicalUDPQueries: elsewhere, controlPhysicalUDPQueries: controls, otherPhysicalUDPQueries: other, physicalTCPSYNs: syns,
            ownedTunnelTCPSYNs: ownedTunnelTCPSYNs, droppedPackets: UInt32(dropped - initialDrops),
            uninspectablePackets: uninspectable, interfaceSetChanged: current != interfaces, tcp: streams, tcpFault: faultCounts)
    }

    /// Measurement 12d: the current held flow's physical classes, once `counts` sealed a fault window.
    var heldPhysical: NetworkSpikeHeldPhysicalCounts? { fault?.sealedHeld }

    func close() {
        for handle in handles { zeovpn_lane_capture_close(handle) }
        handles.removeAll()
        tcp = nil
        fault = nil
    }
    private func drops() throws -> UInt64 {
        var total: UInt64 = 0
        for handle in handles {
            var count: UInt64 = 0
            guard zeovpn_lane_capture_drops(handle, &count) == 0 else { throw RootNetworkSpikeFailure.worker }
            let (next, overflow) = total.addingReportingOverflow(count)
            guard !overflow else { throw RootNetworkSpikeFailure.worker }; total = next
        }
        return total
    }
    private func increment(_ count: inout UInt32) throws {
        guard count < NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
        count += 1
    }
}
#endif
