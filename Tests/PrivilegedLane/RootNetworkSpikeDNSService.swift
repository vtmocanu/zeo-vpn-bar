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
    private var arming = NetworkSpikeFaultArming()
    /// Measurement 13 stage 2: a fixed-port nonce echo for the neighbour and
    /// the server, answered only for the armed nonce. Off for every other case.
    private var echoEnabled = false
    private var echoArmed: NetworkSpikeNonce?
    private var echoReceipts: [(NetworkSpikeEcho.Target, NetworkSpikeNonce)] = []
    private var echoStale: UInt32 = 0
    /// Measurement 7c: receive-only probe receipts for the fresh probe
    /// addresses, by address and nonce; never answered. Off for every other case.
    private var lanProbeEnabled = false
    private var lanProbeReceipts: [(NetworkSpikeLANProbe.Target, NetworkSpikeNonce)] = []
    /// Measurement 14: when set, answers armed nonces on both servers with
    /// per-nonce, per-server receipts. Off for every other case.
    private var replacement: NetworkSpikeReplacementResponder?
    /// Released held replies, written by the responder thread in order.
    private var outbox: [Data] = []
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

    func enableEcho() { lock.withLock { echoEnabled = true } }
    func enableLANProbe() { lock.withLock { lanProbeEnabled = true } }
    /// The probe receipts recorded from position `start` on, in arrival order.
    func lanProbeReceipts(from start: Int) -> [(NetworkSpikeLANProbe.Target, NetworkSpikeNonce)] {
        lock.withLock { start < lanProbeReceipts.count ? Array(lanProbeReceipts[max(0, start)...]) : [] }
    }
    func enableReplacement(armedLimit: Int = NetworkSpikeReplacementResponder.maximumArmed) {
        lock.withLock { replacement = NetworkSpikeReplacementResponder(armedLimit: armedLimit) }
    }
    func armReplacement(_ nonce: NetworkSpikeNonce, kind: NetworkSpikeReplacementResponder.Kind) {
        lock.withLock { replacement?.arm(nonce, kind: kind) }
    }
    /// Releases a held nonce's queued reply; the responder thread writes it.
    /// True only when a reply was queued and released before the hold limit,
    /// decided under the lock at the release time itself.
    func releaseReplacement(_ nonce: NetworkSpikeNonce) -> Bool {
        lock.withLock {
            guard let result = replacement?.release(nonce, at: rootNetworkSpikeClock().monotonic) else { return false }
            if let reply = result.reply { outbox.append(reply) }
            return result.onTime
        }
    }
    /// A copy of the responder's receipts and bounds; nil when not enabled.
    func replacementState() -> NetworkSpikeReplacementResponder? { lock.withLock { replacement } }
    /// One attempt's nonce; nil disarms. Receipts are kept per nonce.
    func armEcho(_ nonce: NetworkSpikeNonce?) { lock.withLock { echoArmed = nonce } }
    func echoReceived(_ target: NetworkSpikeEcho.Target, nonce: NetworkSpikeNonce) -> Bool {
        lock.withLock { echoReceipts.contains { $0.0 == target && $0.1 == nonce } }
    }
    /// Echo datagrams that did not carry the armed nonce.
    var staleEchoes: UInt32 { lock.withLock { echoStale } }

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
    /// One fault lookup, in one locked step: the nonce, a cleared latch and a
    /// pending one-shot hold that arms only after this nonce's truncated UDP
    /// answer has been written. The engine never emits the held reply.
    func beginFaultLookup(nonce: NetworkSpikeNonce, hold: NetworkSpikeTCPHold, generation: UInt64) throws {
        try lock.withLock {
            guard let engine = tcp, fixtures[0].mode == .truncated, !failed, !stopping else { throw RootNetworkSpikeFailure.worker }
            try arming.begin(nonce: nonce, hold: hold, generation: generation, engine: engine.tag)
            tcp?.disarm()
            fixtures = fixtures.map { NetworkSpikeTunnelDNS(nonce: nonce, zone: $0.zone, server: $0.server, mode: $0.mode) }
            tcp?.setQuery(nonce)
        }
    }
    /// Ends the generation: no trigger can be taken afterwards; held flows stay held.
    func endFaultLookup() { lock.withLock { arming.end(); tcp?.disarm() } }
    /// The current generation's trigger, at most once, and never from a
    /// failed or stopping responder.
    func takeTrigger(generation: UInt64) -> NetworkSpikeTCPAnchor? {
        lock.withLock { failed || stopping ? nil : arming.take(generation: generation) }
    }
    /// Ends held-flow collection at the window boundary, under the lock, so
    /// nothing the client sends while it is being stopped enters it.
    func finishObservation() { lock.withLock { tcp?.completeObservation() } }
    /// The engine's held-flow observation, if a hold has fired.
    func heldObservation() -> NetworkSpikeHeldFlowObservation? { lock.withLock { tcp?.heldObservation } }
    /// Earlier engines' anchors, registered before this engine is armed.
    func registerPriorAnchors(_ anchors: [NetworkSpikeTCPAnchor]) throws {
        try lock.withLock { guard tcp != nil else { throw RootNetworkSpikeFailure.worker }; try tcp?.registerPrior(anchors) }
    }
    func snapshot() throws -> NetworkSpikeFixtureCounts {
        try lock.withLock {
            guard !failed else { throw RootNetworkSpikeFailure.worker }; return counts
        }
    }
    /// Waits for the responder thread until a two-second monotonic deadline,
    /// in slices of at most 100 ms with `tick` called between them outside
    /// the lock. A throwing `tick` leaves the service stoppable: nothing is
    /// consumed or closed.
    func stop(tick: () throws -> Void = {}) throws {
        if lock.withLock({ stopped }) { return }
        lock.withLock { stopping = true }
        let deadline = rootNetworkSpikeClock().monotonic + 2_000_000
        let done = try networkSpikeAwaitCompletion(until: deadline, now: { rootNetworkSpikeClock().monotonic },
            wait: { completed.wait(timeout: .now() + .microseconds(Int($0))) == .success }, tick: tick)
        guard done else { throw RootNetworkSpikeFailure.worker }
        Darwin.close(descriptor)
        lock.withLock { stopped = true }
    }

    private func serve() {
        defer { completed.signal() }
        var buffer = [UInt8](repeating: 0, count: NetworkSpikeTunnelDNS.maximumPacketBytes)
        while !lock.withLock({ stopping }) {
            let due = lock.withLock { () -> [Data] in
                let released = outbox + (replacement?.expireHolds(now: rootNetworkSpikeClock().monotonic) ?? []); outbox.removeAll()
                guard let step = tcp?.tick(now: milliseconds()), let engine = tcp else { return released }
                counts.setTCP(engine.counts)
                return released + step.packets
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
            let tag: NetworkSpikeFaultArming.ReplyTag?
            do {
                (replies, tag) = try lock.withLock {
                    if lanProbeEnabled, let (target, nonce) = NetworkSpikeLANProbe.tunnelReceipt(packet) {
                        guard lanProbeReceipts.count < 256 else { throw RootNetworkSpikeFailure.worker }
                        lanProbeReceipts.append((target, nonce))
                        return ([], nil)
                    }
                    if echoEnabled {
                        switch NetworkSpikeEcho.respond(packet, armed: echoArmed) {
                        case .echoed(let target, let reply):
                            guard let armed = echoArmed, echoReceipts.count < 64 else { throw RootNetworkSpikeFailure.worker }
                            echoReceipts.append((target, armed))
                            return ([reply], nil)
                        case .stale:
                            if echoStale < UInt32.max { echoStale += 1 }
                            return ([], nil)
                        case .notEcho: break
                        }
                    }
                    // Replacement mode is exclusive: its result stands even when empty.
                    if replacement != nil {
                        return (replacement?.respond(packet, at: rootNetworkSpikeClock().monotonic).map { [$0] } ?? [], nil)
                    }
                    if let step = tcp?.receive(packet, now: milliseconds()) ?? nil, let engine = tcp {
                        counts.setTCP(engine.counts)
                        if let trigger = step.trigger { arming.offer(trigger) }
                        return (step.packets, nil)
                    }
                    let observation = NetworkSpikeTunnelDNS.observe(packet, fixtures: fixtures)
                    try counts.account(observation)
                    // A nonce question over UDP after a hold is part of the held-flow observation.
                    if case .udpQuery = observation.result, observation.targetsFixture { tcp?.noteNonceUDP(now: milliseconds()) }
                    let tag = arming.isPending ? arming.tag(for: fixtures[0].observe(packet).result, fixture: fixtures[0]) : nil
                    if case .udpQuery(_, let response?) = observation.result { return ([response], tag) }
                    return ([], nil)
                }
            } catch { lock.withLock { failed = true }; return }
            guard writeAll(replies) else { lock.withLock { failed = true }; return }
            // Arms only after the tagged reply is written, and before this thread reads again.
            if let tag {
                lock.withLock {
                    if let armed = arming.written(tag, currentNonce: fixtures[0].nonce) { tcp?.arm(armed.hold, generation: armed.generation) }
                }
            }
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
