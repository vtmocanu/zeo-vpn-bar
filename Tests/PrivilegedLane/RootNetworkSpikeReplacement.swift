#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// Measurement 14 direct readiness of the new server. The unscoped route to
/// 203.0.113.53 must select the owned tunnel before any socket is opened;
/// otherwise the outcome is `routeRefused` and nothing is sent. Then one UDP
/// question for a readiness nonce goes to it from the lane, with a two-second
/// reply deadline. The fixture's readiness receipt, not this reply, is the
/// evidence; a reply only shows the exchange completed.
enum RootNetworkSpikeReplacementReadiness: Equatable {
    /// A usable lookup selected another interface, or the kernel reported no
    /// route: the expected refusal once the new server's /32 is withdrawn. No
    /// socket was opened.
    case routeRefused
    /// Harness failures, never the expected refusal.
    case invalidSetup, routeLookupFailed(Int32)
    case setupFailed(Int32), sendFailed(Int32), receiveFailed(Int32)
    case timedOut
    /// A datagram arrived that does not answer the question from the server.
    case mismatched
    case replied
}

func networkSpikeReplacementReadiness(nonce: NetworkSpikeNonce, owner: NetworkSpikeNonce,
                                      tunnelIndex: UInt32) -> RootNetworkSpikeReplacementReadiness {
    var index: UInt32 = 0
    let status = zeovpn_lane_spike_server_route_get(1, 0, &index)
    switch NetworkSpikeReadinessRoute.classify(status: status, error: status == 0 ? 0 : errno, index: index, tunnelIndex: tunnelIndex) {
    case .selectsTunnel: break
    case .refused: return .routeRefused
    case .lookupFailed(let error): return .routeLookupFailed(error)
    case .invalidSetup: return .invalidSetup
    }
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard fd >= 0 else { return .setupFailed(errno) }
    defer { Darwin.close(fd) }
    guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return .setupFailed(errno) }
    let server = NetworkSpikeDNSServer.second.ipv4
    let serverAddress = (UInt32(server[0]) << 24 | UInt32(server[1]) << 16 | UInt32(server[2]) << 8 | UInt32(server[3])).bigEndian
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = UInt16(53).bigEndian
    address.sin_addr.s_addr = serverAddress
    let question = NetworkSpikeReplacementResponder.question(nonce, owner: owner, id: UInt16.random(in: 1...UInt16.max))
    let payload = Array(question)
    let sent = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard sent == payload.count else { return .sendFailed(sent < 0 ? errno : EIO) }
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    var buffer = [UInt8](repeating: 0, count: 512)
    while ContinuousClock.now < deadline {
        var ready = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let result = poll(&ready, 1, 100)
        if result < 0 && errno == EINTR { continue }
        if result < 0 { return .receiveFailed(errno) }
        if result == 0 { continue }
        var from = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let count = withUnsafeMutablePointer(to: &from) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &length) }
        }
        if count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
        if count < 0 { return .receiveFailed(errno) }
        let fromServer = from.sin_family == sa_family_t(AF_INET) && from.sin_addr.s_addr == serverAddress
            && UInt16(bigEndian: from.sin_port) == 53
        return fromServer && NetworkSpikeReplacementResponder.replyMatches(Data(buffer.prefix(count)), question: question)
            ? .replied : .mismatched
    }
    return .timedOut
}
#endif
