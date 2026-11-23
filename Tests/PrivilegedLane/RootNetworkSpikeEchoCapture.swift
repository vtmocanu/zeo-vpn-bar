#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// Measurement 13 stage 2: one memory-only physical capture of the echo
/// network (`dst net 203.0.113.48/28`) on every physical interface. Frames
/// are classified immediately and only counts are kept: the exact control
/// datagram by capturing interface (coverage), packets to the neighbour or
/// server (exposure), and truncated, unreadable or unread frames (integrity).
final class RootNetworkSpikeEchoCapture {
    struct Counts: Equatable {
        /// Exact control datagrams, by the capturing handle's interface index
        /// as recorded when the handle opened.
        let controlsByIndex: [UInt32: UInt32]
        let exposures: UInt32
        let uninspectable: UInt32
        let dropped: UInt32
        let interfaceSetChanged: Bool
        /// A captured interface's name now resolves to another index, or none.
        let indexChanged: Bool
        /// Every handle reached an empty read in the final bounded drain.
        let drained: Bool
        /// Nothing dropped, truncated, unreadable or left unread, and no
        /// interface or index change.
        var intact: Bool { uninspectable == 0 && dropped == 0 && !interfaceSetChanged && !indexChanged && drained }
        /// Coverage: the control was seen on the interface the route lookup
        /// selected, in an intact window with no exposure.
        func covered(selectedIndex: UInt32) -> Bool { intact && exposures == 0 && (controlsByIndex[selectedIndex] ?? 0) > 0 }
    }

    private struct Handle { let name: String; let index: UInt32; let pointer: OpaquePointer }
    private let control: NetworkSpikeNonce?
    private let excluded: Set<String>
    private let interfaces: Set<String>
    private var handles: [Handle] = []
    private var initialDrops: UInt64 = 0
    private var controls: [UInt32: UInt32] = [:]
    private var exposures: UInt32 = 0, uninspectable: UInt32 = 0
    private var finished = false
    static let drainLimit = 256

    /// `control` is the physical control datagram's token for a coverage
    /// window, nil for a phase window.
    init(control: NetworkSpikeNonce?, excluding ownedInterfaces: Set<String>) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        self.control = control; excluded = ownedInterfaces
        interfaces = try RootNetworkSpikeBaseline.physicalInterfaceNames(excluding: ownedInterfaces)
        do {
            for interface in interfaces.sorted() {
                let index = if_nametoindex(interface)
                guard index != 0, let pointer = zeovpn_lane_capture_open_filtered(interface, 1) else { throw RootNetworkSpikeFailure.worker }
                handles.append(Handle(name: interface, index: index, pointer: pointer))
            }
            initialDrops = try drops()
        } catch { close(); throw error }
    }
    deinit { close() }

    /// Each captured interface's index, as recorded when its handle opened.
    var interfaceIndices: Set<UInt32> { Set(handles.map(\.index)) }

    /// Reads at most `drainLimit` frames per handle. True only when every
    /// handle reached an empty read.
    @discardableResult
    func sample() throws -> Bool {
        var buffer = [UInt8](repeating: 0, count: 1024)
        var drained = true
        for handle in handles {
            var empty = false
            for _ in 0..<Self.drainLimit {
                var count = 0, original = 0
                var link: Int32 = 0
                var stamp: Int64 = 0
                let result = zeovpn_lane_capture_next_original(handle.pointer, &buffer, buffer.count, &count, &original, &link, &stamp)
                if result == 0 { empty = true; break }
                guard result == 1, count >= 0, count <= buffer.count, let link = NetworkSpikeCaptureLink(rawValue: link) else {
                    throw RootNetworkSpikeFailure.worker
                }
                switch NetworkSpikeEcho.classifyFrame(Array(buffer.prefix(count)), link: link, originalLength: original, control: control) {
                case .control:
                    let current = controls[handle.index] ?? 0
                    guard current < NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
                    controls[handle.index] = current + 1
                case .exposure: try increment(&exposures)
                case .uninspectable: try increment(&uninspectable)
                case .unrelated: break
                }
            }
            if !empty { drained = false }
        }
        return drained
    }

    /// Terminal: one more bounded drain, then the report.
    func counts() throws -> Counts {
        guard !finished else { throw RootNetworkSpikeFailure.worker }
        finished = true
        defer { close() }
        let drained = try sample()
        let dropped = try drops()
        guard dropped >= initialDrops, dropped - initialDrops <= NetworkSpikeCaptureCounts.maximumCount else {
            throw RootNetworkSpikeFailure.worker
        }
        let current = try RootNetworkSpikeBaseline.physicalInterfaceNames(excluding: excluded)
        let indexChanged = handles.contains { if_nametoindex($0.name) != $0.index }
        return Counts(controlsByIndex: controls, exposures: exposures, uninspectable: uninspectable,
                      dropped: UInt32(dropped - initialDrops), interfaceSetChanged: current != interfaces,
                      indexChanged: indexChanged, drained: drained)
    }

    func close() {
        for handle in handles { zeovpn_lane_capture_close(handle.pointer) }
        handles.removeAll()
    }
    private func drops() throws -> UInt64 {
        var total: UInt64 = 0
        for handle in handles {
            var count: UInt64 = 0
            guard zeovpn_lane_capture_drops(handle.pointer, &count) == 0 else { throw RootNetworkSpikeFailure.worker }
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
