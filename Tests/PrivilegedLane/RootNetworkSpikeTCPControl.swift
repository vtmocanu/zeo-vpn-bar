#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// Measurement 12d's TCP physical control. The unscoped route lookup for
/// the documentation control address must select a captured interface.
/// Then a non-blocking connection to its port 53 is opened, and the
/// capture on that interface must show its opening SYN and at least one
/// separated retry with the same sequence, from packets alone. The lane's
/// own PCB, when the build-gated reader works, only corroborates the
/// sequence. Nothing answers there. The PCB lookups right after connect and
/// after the final drain, the final `SO_ERROR` and the window's generic
/// capture counts are descriptive diagnostics.
func networkSpikeTCPPhysicalControl(nonce: NetworkSpikeNonce, excluding owned: Set<String>) throws -> NetworkSpikeTCPControl {
    let capture = try RootNetworkSpikeCapture(nonce: nonce, matchDomains: [], excluding: owned)
    defer { capture.close() }
    var index: UInt32 = 0
    let lookup = zeovpn_lane_echo_control_route_get(&index) == 0 ? nil : errno
    let matched = lookup == nil && capture.interfaceIndices.contains(index)
    var pcbISS: UInt32?
    var earlyPCB = NetworkSpikeTCPControlPCBLookup.notAttempted
    var finalPCB = NetworkSpikeTCPControlPCBLookup.notAttempted
    var socketError = NetworkSpikeTCPControlSocketError.notAttempted
    /// `after` runs once the capture is sealed, so final diagnostics stay
    /// outside the graded window.
    func result(after: () -> Void = {}) throws -> NetworkSpikeTCPControl {
        // `counts` drains the capture first, so the matcher and drain state are read after it.
        let counts = try capture.counts()
        after()
        let control = capture.tcpControl
        let intact = counts.droppedPackets == 0 && counts.uninspectablePackets == 0 && !counts.interfaceSetChanged
            && !capture.indexChanged && capture.finalDrained
        // Agreement needs both sequences; a missing epoch already fails validity.
        let agrees: Bool? = switch (pcbISS, control?.epochISN) {
            case (.some(let p), .some(let e)): p == e
            default: nil
        }
        return .init(routeLookupErrno: lookup, routeMatchedCapture: matched, counts: control?.counts ?? .init(), pcbAgrees: agrees,
                     intact: intact, earlyPCB: earlyPCB, finalPCB: finalPCB, socketError: socketError, capture: counts)
    }
    guard matched else { return try result() }
    let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
    guard fd >= 0 else { return try result() }
    defer { Darwin.close(fd) }
    guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return try result() }
    // Bind first so the local tuple is known before the SYN leaves.
    var local = sockaddr_in()
    local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    local.sin_family = sa_family_t(AF_INET)
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let bound = withUnsafeMutablePointer(to: &local) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0 }
    }
    guard bound else { return try result() }
    let localPort = UInt16(bigEndian: local.sin_port)
    let target = NetworkSpikeEcho.Target.physicalControl.address
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = UInt16(53).bigEndian
    address.sin_addr.s_addr = (UInt32(target[0]) << 24 | UInt32(target[1]) << 16 | UInt32(target[2]) << 8 | UInt32(target[3])).bigEndian
    let connected = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard connected == 0 || errno == EINPROGRESS else { return try result() }
    // The source address is chosen at connect; read it before the first sample.
    var named = sockaddr_in()
    var namedLength = socklen_t(MemoryLayout<sockaddr_in>.size)
    let ok = withUnsafeMutablePointer(to: &named) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &namedLength) } }
    guard ok == 0, UInt16(bigEndian: named.sin_port) == localPort else { return try result() }
    let localAddress = withUnsafeBytes(of: named.sin_addr.s_addr) { Array($0) }
    // BPF buffered the opening SYN; the matcher reads it on the first sample.
    capture.tcpControl = NetworkSpikeTCPControlMatcher(source: localAddress, sourcePort: localPort, destination: target, selectedIndex: index)
    // Optional corroboration from the lane's own PCB (exactly one, owned by the lane).
    func pcb() -> (lookup: NetworkSpikeTCPControlPCBLookup, iss: UInt32?) {
        NetworkSpikeTCPControlPCBLookup.classify(NetworkSpikePCBSnapshot.read(), local: localAddress, localPort: localPort,
                                                 foreign: target, foreignPort: 53, uid: geteuid())
    }
    (earlyPCB, pcbISS) = pcb()
    // The first retry follows after about one second; sample for three.
    for _ in 0..<30 { Thread.sleep(forTimeInterval: 0.1); try capture.sample() }
    // After the final drain, while the socket is still open.
    return try result {
        var pending: Int32 = 0
        var pendingLength = socklen_t(MemoryLayout<Int32>.size)
        socketError = getsockopt(fd, SOL_SOCKET, SO_ERROR, &pending, &pendingLength) == 0 ? .value(pending) : .readFailed(errno: errno)
        finalPCB = pcb().lookup
    }
}
#endif
