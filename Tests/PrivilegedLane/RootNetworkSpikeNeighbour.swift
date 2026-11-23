#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// Measurement 13, stage 2: the neighbour cost of the covering /31 guard
/// (203.0.113.52/31 reject on lo0). One fixture tunnel carries the covering
/// 203.0.113.52/30 route, the only route to the neighbour, and the server's
/// own /32. Three phases (before the guard, guarded, after its supervisor
/// release) each make three fresh-socket UDP nonce echoes to the neighbour,
/// plus a three-echo health control to the server in phases 2 and 3, under a
/// fresh physical capture of the echo network. A token-checked physical
/// control establishes capture coverage first. No DNS key is published. The
/// fixture stays live through phase 3 and is left for supervisor cleanup.
func rootNetworkSpikeNeighbour(_ c: RootNetworkSpikeCaseContext) throws {
    let channel = c.channel
    let pair = try RootNetworkSpikeGuard.identity(.secondServerPair)
    let tunnel = try c.tunnel(server: .second, mode: .positive, routes: [.neighbourCover, .secondServer])
    guard let service = c.services.last else { throw RootNetworkSpikeFailure.worker }
    service.enableEcho()
    Thread.sleep(forTimeInterval: 0.2)

    func select(_ target: Int32) -> NetworkSpikeGuardSelection {
        var selection = zeovpn_lane_spike_selection()
        let status = zeovpn_lane_spike_guard_select(target, &selection), code = errno
        let d = selection.destination, destination = [d.0, d.1, d.2, d.3]
        let label = NetworkSpikeGuardSelection.classify(lookupError: status == 0 ? nil : code, replyError: selection.error,
                         valid: selection.valid == 1, index: selection.index, flags: selection.flags, destination: destination,
                         prefixLength: selection.prefix_length, gatewayFamily: selection.gateway_family,
                         gatewayIndex: selection.gateway_index, guardIdentity: pair, fixtures: [tunnel.index])
        // The fixture selection must name the owned route for this target.
        return NetworkSpikeEcho.fixtureSelection(label, target: target == 1 ? .neighbour : .server,
                                                 destination: destination, prefixLength: selection.prefix_length)
    }
    func guardState() -> NetworkSpikeGuardState { .init(RootNetworkSpikeGuard.observe(pair)) }
    func attempt(_ target: NetworkSpikeEcho.Target) throws -> NetworkSpikeEchoAttempt {
        let nonce = try networkSpikeNonce()
        service.armEcho(nonce)
        defer { service.armEcho(nil) }
        let outcome = networkSpikeEchoExchange(target, nonce: nonce)
        return .init(outcome: outcome, receipt: service.echoReceived(target, nonce: nonce))
    }
    func phase(_ kind: NetworkSpikeNeighbourPhaseKind) throws -> NetworkSpikeNeighbourPhase {
        let capture = try RootNetworkSpikeEchoCapture(control: nil, excluding: [tunnel.name])
        let guardBefore = guardState()
        let neighbourBefore = select(1), serverBefore = select(0)
        var neighbour: [NetworkSpikeEchoAttempt] = [], health: [NetworkSpikeEchoAttempt] = []
        for _ in 0..<NetworkSpikeNeighbourPhase.attempts { neighbour.append(try attempt(.neighbour)); try capture.sample() }
        if kind != .beforeInstall {
            for _ in 0..<NetworkSpikeNeighbourPhase.attempts { health.append(try attempt(.server)); try capture.sample() }
        }
        let neighbourAfter = select(1), serverAfter = select(0)
        let guardAfter = guardState()
        let counts = try capture.counts()
        // A responder failure is a harness failure, never delivery evidence.
        _ = try service.snapshot()
        let result = NetworkSpikeNeighbourPhase(kind: kind, neighbour: neighbour, health: health, guardBefore: guardBefore,
                                                guardAfter: guardAfter, neighbourSelections: [neighbourBefore, neighbourAfter],
                                                serverSelections: [serverBefore, serverAfter], captureIntact: counts.intact,
                                                exposures: counts.exposures)
        try channel.note(result)
        return result
    }

    c.captureCovered = try networkSpikeEchoCoverage(excluding: [tunnel.name])
    let before = try phase(.beforeInstall)
    // No guard without coverage and a valid baseline: nothing could be graded.
    guard c.captureCovered, NetworkSpikeInterpretation.neighbourBaselineValid(before) else {
        try c.emit(.neighbourInconclusive, variant: .neighbourVerdict, disposition: .inconclusive)
        return
    }
    // The dedicated writer, with exact readback; protection for nothing else.
    let guardSequence = try RootNetworkSpikeGuard.add(pair, channel: channel)
    let guarded = try phase(.guardInstalled)
    // The supervisor releases the guard. Anything but a verified, durable
    // release stops grading; the entry stays for guarded cleanup.
    let release = try channel.releaseGuard(sequence: guardSequence, identity: pair)
    guard release == .released else {
        try c.emit(.neighbourInconclusive, variant: .neighbourVerdict, disposition: .inconclusive)
        return
    }
    let removalVerified = RootNetworkSpikeGuard.observe(pair) == .absent
    let after = try phase(.afterRemoval)
    let outcome = NetworkSpikeInterpretation.neighbour(before: before, guarded: guarded, after: after,
                                                       removalVerified: removalVerified, captureCovered: c.captureCovered)
    try c.emit(outcome.observation, variant: .neighbourVerdict, disposition: outcome.disposition)
}

/// The token-checked physical control: the route lookup for 203.0.113.56
/// must select a captured interface, and that interface must capture this
/// exact datagram, in an intact window with no exposure.
func networkSpikeEchoCoverage(excluding owned: Set<String>) throws -> Bool {
    let token = try networkSpikeNonce()
    let capture = try RootNetworkSpikeEchoCapture(control: token, excluding: owned)
    var index: UInt32 = 0
    guard zeovpn_lane_echo_control_route_get(&index) == 0, capture.interfaceIndices.contains(index) else {
        _ = try capture.counts(); return false
    }
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard fd >= 0 else { _ = try capture.counts(); return false }
    defer { Darwin.close(fd) }
    guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { _ = try capture.counts(); return false }
    var address = networkSpikeEchoAddress(.physicalControl)
    let payload = Array(NetworkSpikeEcho.payload(token))
    let sent = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard sent == payload.count else { _ = try capture.counts(); return false }
    // Bounded settling for the capture, sampling as it goes.
    for _ in 0..<5 { Thread.sleep(forTimeInterval: 0.1); try capture.sample() }
    return try capture.counts().covered(selectedIndex: index)
}

func networkSpikeEchoAddress(_ target: NetworkSpikeEcho.Target) -> sockaddr_in {
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = NetworkSpikeEcho.port.bigEndian
    let bytes = target.address
    address.sin_addr.s_addr = (UInt32(bytes[0]) << 24 | UInt32(bytes[1]) << 16 | UInt32(bytes[2]) << 8 | UInt32(bytes[3])).bigEndian
    return address
}

/// One echo attempt: a fresh, unscoped, unconnected UDP socket, one
/// `sendto` (so a route failure is reported at the send itself) and a
/// two-second reply deadline. A reply must match the payload, the target's
/// address and the echo port.
func networkSpikeEchoExchange(_ target: NetworkSpikeEcho.Target, nonce: NetworkSpikeNonce) -> NetworkSpikeEchoAttempt.Outcome {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard fd >= 0 else { return .sendFailed(errno) }
    defer { Darwin.close(fd) }
    guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return .sendFailed(errno) }
    var address = networkSpikeEchoAddress(target)
    let payload = Array(NetworkSpikeEcho.payload(nonce))
    let sent = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard sent == payload.count else { return .sendFailed(sent < 0 ? errno : EIO) }
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    var buffer = [UInt8](repeating: 0, count: 64)
    while true {
        let remaining = deadline - ContinuousClock.now
        guard remaining > .zero else { return .timedOut }
        let milliseconds = Int32(max(1, remaining.components.seconds * 1000 + remaining.components.attoseconds / 1_000_000_000_000_000))
        var ready = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let result = poll(&ready, 1, milliseconds)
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
        let source = UInt32(bigEndian: from.sin_addr.s_addr)
        let sourceBytes = [UInt8(source >> 24), UInt8(source >> 16 & 0xff), UInt8(source >> 8 & 0xff), UInt8(source & 0xff)]
        let matched = from.sin_family == sa_family_t(AF_INET)
            && NetworkSpikeEcho.replyMatches(payload: Data(buffer.prefix(count)), sourceAddress: sourceBytes,
                                             sourcePort: UInt16(bigEndian: from.sin_port), target: target, nonce: nonce)
        return matched ? .answered : .mismatched
    }
}
#endif
