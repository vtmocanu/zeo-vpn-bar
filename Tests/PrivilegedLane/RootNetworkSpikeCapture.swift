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
    private var handles: [OpaquePointer] = []
    private var initialDrops: UInt64 = 0
    private var matched: UInt32 = 0, elsewhere: UInt32 = 0, controls: UInt32 = 0, other: UInt32 = 0, syns: UInt32 = 0, uninspectable: UInt32 = 0
    /// Physical TCP stream reduction, for windows that enable it.
    private var tcp: NetworkSpikeTCPStreamReducer?
    private var finished = false

    init(nonce: NetworkSpikeNonce, matchDomains: [String], excluding ownedInterfaces: Set<String> = [], reduceTCP: Bool = false) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        self.nonce = nonce; self.matchDomains = matchDomains; excluded = ownedInterfaces
        if reduceTCP { tcp = NetworkSpikeTCPStreamReducer(nonce: nonce, matchDomains: matchDomains) }
        interfaces = try RootNetworkSpikeBaseline.physicalInterfaceNames(excluding: ownedInterfaces)
        do {
            for interface in interfaces.sorted() {
                guard let handle = zeovpn_lane_capture_open(interface) else { throw RootNetworkSpikeFailure.worker }
                handles.append(handle)
            }
            initialDrops = try drops()
        } catch { close(); throw error }
    }
    deinit { close() }

    func sample() throws {
        var buffer = [UInt8](repeating: 0, count: 1024)
        for handle in handles {
            for _ in 0..<256 {
                var count = 0
                var link: Int32 = 0
                let result = zeovpn_lane_capture_next(handle, &buffer, buffer.count, &count, &link)
                if result == 0 { break }
                guard result == 1, count >= 0, count <= buffer.count, let link = NetworkSpikeCaptureLink(rawValue: link) else {
                    throw RootNetworkSpikeFailure.worker
                }
                let frame = Data(buffer.prefix(count))
                try tcp?.ingest(NetworkSpikeCapturedPacket.tcp(frame, link: link))
                switch NetworkSpikeCapturedPacket.classify(frame, link: link, nonce: nonce, matchDomains: matchDomains) {
                case .matchedUDP: try increment(&matched)
                case .matchedUDPElsewhere: try increment(&matched); try increment(&elsewhere)
                case .controlUDP: try increment(&controls)
                case .otherUDP: try increment(&other)
                case .tcpSYN: try increment(&syns)
                case .uninspectable: try increment(&uninspectable)
                case .unrelated: break
                }
            }
        }
    }

    /// Terminal: drains, seals the TCP reducer and reports once.
    func counts(ownedTunnelTCPSYNs: UInt32 = 0) throws -> NetworkSpikeCaptureCounts {
        guard !finished else { throw RootNetworkSpikeFailure.worker }
        finished = true
        try sample()
        let streams = try tcp?.finish()
        let dropped = try drops()
        guard dropped >= initialDrops, dropped - initialDrops <= NetworkSpikeCaptureCounts.maximumCount else {
            throw RootNetworkSpikeFailure.worker
        }
        let current = try RootNetworkSpikeBaseline.physicalInterfaceNames(excluding: excluded)
        return try NetworkSpikeCaptureCounts(matchedPhysicalUDPQueries: matched, matchedElsewherePhysicalUDPQueries: elsewhere, controlPhysicalUDPQueries: controls, otherPhysicalUDPQueries: other, physicalTCPSYNs: syns,
            ownedTunnelTCPSYNs: ownedTunnelTCPSYNs, droppedPackets: UInt32(dropped - initialDrops),
            uninspectablePackets: uninspectable, interfaceSetChanged: current != interfaces, tcp: streams)
    }

    func close() {
        for handle in handles { zeovpn_lane_capture_close(handle) }
        handles.removeAll()
        tcp = nil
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
