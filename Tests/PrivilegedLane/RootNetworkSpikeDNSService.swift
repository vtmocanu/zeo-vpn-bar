#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol

/// Dedicated raw utun responder thread. The worker owns its descriptor; this
/// duplicate is closed and the thread joined before interface detach tests.
/// DNS and packet parsing are pure, and all counters include rejected input.
/// With a TCP engine, TCP for the first fixture's server goes to the engine,
/// whose replies are computed under the lock and written by this thread only,
/// in order; its timers run on every poll interval.
final class RootNetworkSpikeDNSService: @unchecked Sendable {
    private let descriptor: Int32
    private let lock = NSLock()
    private let completed = DispatchSemaphore(value: 0)
    private var stopping = false
    private var stopped = false
    private var fixtures: [NetworkSpikeTunnelDNS]
    private var counts = NetworkSpikeFixtureCounts()
    private var failed = false
    private var tcp: NetworkSpikeTunnelTCP?
    private let started = ContinuousClock.now

    init(descriptor ownedDescriptor: Int32, fixture: NetworkSpikeTunnelDNS, additionalFixtures: [NetworkSpikeTunnelDNS] = [],
         tcp: NetworkSpikeTunnelTCP? = nil) throws {
        if let tcp {
            guard tcp.server == fixture.server, tcp.nonce == fixture.nonce, tcp.zone == fixture.zone else { throw RootNetworkSpikeFailure.worker }
            self.tcp = tcp
            counts.setTCP(tcp.counts)
        }
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        let copy = fcntl(ownedDescriptor, F_DUPFD_CLOEXEC, 6)
        guard copy >= 0 else { throw RootNetworkSpikeFailure.worker }
        let flags = fcntl(copy, F_GETFL)
        guard flags >= 0, fcntl(copy, F_SETFL, flags | O_NONBLOCK) == 0 else {
            Darwin.close(copy); throw RootNetworkSpikeFailure.worker
        }
        descriptor = copy; self.fixtures = [fixture] + additionalFixtures
        let thread = Thread { [self] in serve() }
        thread.start()
    }

    func setMode(_ mode: NetworkSpikeDNSMode) {
        lock.withLock {
            let first = fixtures[0]
            fixtures[0] = NetworkSpikeTunnelDNS(nonce: first.nonce, zone: first.zone, server: first.server, mode: mode)
        }
    }
    func setQuery(_ nonce: NetworkSpikeNonce) {
        lock.withLock {
            fixtures = fixtures.map { NetworkSpikeTunnelDNS(nonce: nonce, zone: $0.zone, server: $0.server, mode: $0.mode) }
            tcp?.setQuery(nonce)
        }
    }
    /// One-shot TCP fault trigger; the engine never emits the held reply.
    func arm(_ hold: NetworkSpikeTCPHold) throws {
        try lock.withLock { guard tcp != nil else { throw RootNetworkSpikeFailure.worker }; tcp?.arm(hold) }
    }
    func releaseHolds() { lock.withLock { tcp?.release() } }
    func snapshot() throws -> NetworkSpikeFixtureCounts {
        try lock.withLock {
            guard !failed else { throw RootNetworkSpikeFailure.worker }; return counts
        }
    }
    func stop() throws {
        if lock.withLock({ stopped }) { return }
        lock.withLock { stopping = true }
        guard completed.wait(timeout: .now() + 2) == .success else { throw RootNetworkSpikeFailure.worker }
        Darwin.close(descriptor)
        lock.withLock { stopped = true }
    }

    private func serve() {
        defer { completed.signal() }
        var buffer = [UInt8](repeating: 0, count: NetworkSpikeTunnelDNS.maximumPacketBytes)
        while !lock.withLock({ stopping }) {
            let due = lock.withLock { () -> [Data] in
                guard let step = tcp?.tick(now: milliseconds()), let engine = tcp else { return [] }
                counts.setTCP(engine.counts)
                return step.packets
            }
            guard writeAll(due) else { lock.withLock { failed = true }; return }
            var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            let readyCount = poll(&ready, 1, 100)
            if readyCount < 0 && errno == EINTR { continue }
            if readyCount == 0 { continue }
            guard readyCount > 0, ready.revents & Int16(POLLIN) != 0 else { lock.withLock { failed = true }; return }
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            if count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
            guard count > 0 else { lock.withLock { failed = true }; return }
            let packet = Data(buffer.prefix(count))
            let replies: [Data]
            do {
                replies = try lock.withLock {
                    if let step = tcp?.receive(packet, now: milliseconds()) ?? nil, let engine = tcp {
                        counts.setTCP(engine.counts)
                        return step.packets
                    }
                    let observation = NetworkSpikeTunnelDNS.observe(packet, fixtures: fixtures)
                    try counts.account(observation)
                    if case .udpQuery(_, let response?) = observation.result { return [response] }
                    return []
                }
            } catch { lock.withLock { failed = true }; return }
            guard writeAll(replies) else { lock.withLock { failed = true }; return }
        }
    }

    private func milliseconds() -> UInt64 {
        let elapsed = ContinuousClock.now - started
        return UInt64(elapsed.components.seconds) * 1_000 + UInt64(elapsed.components.attoseconds / 1_000_000_000_000_000)
    }

    private func writeAll(_ packets: [Data]) -> Bool {
        for packet in packets {
            let written = packet.withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress, $0.count) }
            guard written == packet.count else { return false }
        }
        return true
    }
}
#endif
