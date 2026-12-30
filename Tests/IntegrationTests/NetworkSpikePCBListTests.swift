import Darwin
import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// The live tests need a checked build and a host whose export fits
/// `maximumBytes` with room to spare. The kernel sizes its estimate from its own PCB count, which
/// can stay far above the sockets in use after a long uptime; the reader then
/// refuses (`oversize`), as it must, and there is nothing to check live. The
/// parser and the bound are covered by the synthetic buffers below.
private let liveExportReadable: Bool = {
    guard let build = NetworkSpikePCBSnapshot.runningBuild(), NetworkSpikePCBSnapshot.verifiedBuilds.contains(build) else {
        return false
    }
    // Only a successful probe above three quarters of the bound skips: the
    // estimate moves with the kernel's PCB count while the tests run (a few
    // percent under the gate's load), so a host just under the bound at this
    // probe can be over it at the read. A failed probe runs the tests, which
    // then fail on the read.
    var size = 0
    let oversize = sysctlbyname("net.inet.tcp.pcblist_n", nil, &size, nil, 0) == 0
        && size > NetworkSpikePCBSnapshot.maximumBytes / 4 * 3
    return !oversize
}()

/// The PCB export parser over synthetic buffers in the published layout,
/// one live unprivileged read of the test's own loopback connection, and
/// the two-step gate.
struct NetworkSpikePCBListTests {
    private let client: [UInt8] = [192, 0, 2, 10]
    private let server = NetworkSpikeDNSServer.second.ipv4

    private struct Spec {
        var local: [UInt8] = [192, 0, 2, 10]
        var localPort: UInt16 = 50_000
        var foreign: [UInt8] = NetworkSpikeDNSServer.second.ipv4
        var foreignPort: UInt16 = 53
        var generation: UInt64 = 77
        var uid: UInt32 = 65
        var state: Int32 = 4
        var iss: UInt32 = 1_000
        var una: UInt32 = 1_001
        var max: UInt32 = 1_050
        var next: UInt32 = 1_001
        var shift: Int32 = 2
        var flags: UInt32 = 0
        var ipv4 = true
    }

    private func put32(_ b: inout [UInt8], _ at: Int, _ v: UInt32) { for i in 0..<4 { b[at + i] = UInt8(v >> (8 * i) & 0xff) } }
    private func put64(_ b: inout [UInt8], _ at: Int, _ v: UInt64) { put32(&b, at, UInt32(v & 0xffff_ffff)); put32(&b, at + 4, UInt32(v >> 32)) }
    private func item(_ kind: UInt32, _ length: Int) -> [UInt8] {
        var b = [UInt8](repeating: 0, count: (length + 7) & ~7)
        put32(&b, 0, UInt32(length)); put32(&b, 4, kind); return b
    }
    private func pcb(_ s: Spec) -> [UInt8] {
        var inp = item(0x10, 104)
        inp[16] = UInt8(s.foreignPort >> 8); inp[17] = UInt8(s.foreignPort & 0xff)
        inp[18] = UInt8(s.localPort >> 8); inp[19] = UInt8(s.localPort & 0xff)
        put64(&inp, 28, s.generation); put32(&inp, 36, s.flags)
        inp[44] = s.ipv4 ? 1 : 2
        inp.replaceSubrange(60..<64, with: s.foreign); inp.replaceSubrange(76..<80, with: s.local)
        var so = item(0x1, 104); put32(&so, 64, s.uid)
        var t = item(0x20, 204)
        put32(&t, 36, UInt32(bitPattern: s.state)); put32(&t, 48, s.una); put32(&t, 52, s.max); put32(&t, 56, s.next)
        put32(&t, 72, s.iss); put32(&t, 144, UInt32(bitPattern: s.shift))
        return inp + so + item(0x2, 32) + item(0x4, 32) + item(0x8, 136) + t
    }
    private func gen(_ g: UInt64) -> [UInt8] { var b = [UInt8](repeating: 0, count: 24); put32(&b, 0, 24); put64(&b, 8, g); return b }
    private func buffer(_ specs: [Spec], header: UInt64 = 5, trailer: UInt64 = 5) -> [UInt8] {
        gen(header) + specs.flatMap(pcb) + gen(trailer)
    }
    private var flow: NetworkSpikePCBFlow { .init(client: client, clientPort: 50_000, server: server, serverPort: 53, iss: 1_000) }

    @Test("A buffer in the published layout parses tuple, owner, generation, state and sequence fields")
    func parses() throws {
        let s = try NetworkSpikePCBSnapshot(parsing: buffer([Spec()]))
        let p = try #require(s.pcbs.first)
        #expect(s.pcbs.count == 1 && p.localAddress == client && p.localPort == 50_000 && p.foreignAddress == server)
        #expect(p.foreignPort == 53 && p.generation == 77 && p.uid == 65 && p.state == 4 && p.iss == 1_000)
        #expect(p.sendUnacknowledged == 1_001 && p.sendMaximum == 1_050 && p.retransmitShift == 2)
        #expect(s.crossesUID(own: 0) && !s.crossesUID(own: 65))
    }

    @Test("inp_flags parses at its published offset; only INP_BOUND_IF sets the bound-interface fact, and a matched sample carries it")
    func boundInterfaceFlag() throws {
        let s = try NetworkSpikePCBSnapshot(parsing: buffer([Spec(flags: 0x4000 | 0x800), Spec(localPort: 50_001, flags: 0x800)]))
        #expect(s.pcbs.count == 2 && s.pcbs[0].flags == 0x4800 && s.pcbs[0].boundInterface && !s.pcbs[1].boundInterface)
        var tracker = NetworkSpikePCBTracker(flow: flow, ownUID: 0)
        guard case .matched(let state) = tracker.pin(.success(s)) else { Issue.record("not pinned"); return }
        #expect(state.boundInterface)
    }

    @Test("Live decoder check on a checked build: a loopback socket bound with IP_BOUND_IF reads bound, an unbound one reads clear",
          .enabled(if: liveExportReadable, "a checked build whose export fits the read bound"))
    func liveBindingDecoder() {
        #expect(NetworkSpikePCBSnapshot.bindingDecoderCheck() == true)
    }

    @Test("Unknown lengths, kinds, order, short buffers and trailing bytes fail framing; a generation change is inconsistent")
    func failsClosed() {
        var badKind = buffer([Spec()]); badKind[24 + 4] = 0x40
        var badLength = buffer([Spec()]); badLength[24] = 100
        let trailing = buffer([Spec()]) + [0, 0, 0, 0, 0, 0, 0, 0]
        let short = Array(buffer([Spec()]).dropLast(30))
        for b in [badKind, badLength, trailing, short, [UInt8](repeating: 0, count: 10)] {
            #expect(throws: NetworkSpikePCBSnapshot.Failure.framing) { try NetworkSpikePCBSnapshot(parsing: b) }
        }
        #expect(throws: NetworkSpikePCBSnapshot.Failure.inconsistent) {
            try NetworkSpikePCBSnapshot(parsing: buffer([Spec()], header: 5, trailer: 6))
        }
    }

    @Test("IPv6 PCBs are skipped, never matched")
    func skipsIPv6() throws {
        var v6 = Spec(); v6.ipv4 = false
        #expect(try NetworkSpikePCBSnapshot(parsing: buffer([v6])).pcbs.isEmpty)
    }

    @Test("Unprivileged live read on a checked build: the test's own loopback connection appears with its tuple, owner and established state",
          .enabled(if: liveExportReadable, "a checked build whose export fits the read bound"))
    func liveOwnSocket() throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0), connector = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(listener); close(connector) }
        var address = sockaddr_in(); address.sin_family = sa_family_t(AF_INET); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        try withUnsafeMutablePointer(to: &address) { p in
            try p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                #expect(bind(listener, sa, length) == 0 && listen(listener, 1) == 0 && getsockname(listener, sa, &length) == 0)
                guard connect(connector, sa, length) == 0 else { throw NetworkSpikeValidationError.schema }
            }
        }
        let accepted = accept(listener, nil, nil); defer { close(accepted) }
        var mine = sockaddr_in(); var mineLength = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &mine) { p in p.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = getsockname(connector, $0, &mineLength) } }
        let snapshot = try NetworkSpikePCBSnapshot.read().get()
        let own = snapshot.pcbs.filter { $0.localPort == UInt16(bigEndian: mine.sin_port) && $0.foreignPort == UInt16(bigEndian: address.sin_port) }
        let p = try #require(own.first)
        #expect(own.count == 1 && p.localAddress == [127, 0, 0, 1] && p.uid == getuid() && p.state == 4)
        #expect(p.sendUnacknowledged == p.iss &+ 1)
    }

    @Test("An unchecked build reads as unverified layout, never parsed")
    func unverifiedBuild() {
        let checked = NetworkSpikePCBSnapshot.runningBuild().map(NetworkSpikePCBSnapshot.verifiedBuilds.contains) ?? false
        let read = NetworkSpikePCBSnapshot.read()
        if checked {
            if case .failure(let f) = read { #expect(f != .unverifiedLayout) }
        } else {
            #expect(read == .failure(.unverifiedLayout))
        }
        #expect(NetworkSpikePCBSnapshot.runningBuild()?.isEmpty == false)
    }

    @Test("Gate: no cross-UID snapshot leaves samples skipped; crossing alone does not pin; the exact flow pins")
    func gate() throws {
        var t = NetworkSpikePCBTracker(flow: flow, ownUID: 0)
        var mine = Spec(); mine.uid = 0
        #expect(t.pin(.success(try .init(parsing: buffer([mine])))) == .skipped && t.gate == .noCrossUID)
        var other = Spec(); other.localPort = 40_000
        #expect(t.pin(.success(try .init(parsing: buffer([other])))) == .skipped && t.gate == .flowNotFound)
        var wrongISN = Spec(); wrongISN.iss = 2_000
        #expect(t.pin(.success(try .init(parsing: buffer([wrongISN])))) == .skipped && t.gate == .flowNotFound)
        guard case .matched(let state) = t.pin(.success(try .init(parsing: buffer([Spec()])))) else { Issue.record("not pinned"); return }
        #expect(t.gate == .pinned && t.pinnedGeneration == 77 && state.inFlight == 49 && state.nextBehindMaximum == 49)
    }

    @Test("After pinning: a same-tuple PCB of another generation is replaced, an empty tuple is absent, a failed read is failed")
    func afterPin() throws {
        var t = NetworkSpikePCBTracker(flow: flow, ownUID: 0)
        _ = t.pin(.success(try .init(parsing: buffer([Spec()]))))
        var reborn = Spec(); reborn.generation = 78
        #expect(t.sample(.success(try .init(parsing: buffer([reborn])))) == .replaced)
        var other = Spec(); other.localPort = 40_000
        #expect(t.sample(.success(try .init(parsing: buffer([other])))) == .absent)
        #expect(t.sample(.failure(.framing)) == .failed(.framing) && !NetworkSpikePCBSample.failed(.framing).valid)
        #expect(NetworkSpikePCBSample.absent.valid && !NetworkSpikePCBSample.skipped.valid)
    }

    @Test("After the fault-request boundary no initial match is accepted; an earlier pin keeps sampling")
    func pinningBoundary() throws {
        var late = NetworkSpikePCBTracker(flow: flow, ownUID: 0)
        late.closePinning()
        #expect(late.pin(.success(try .init(parsing: buffer([Spec()])))) == .skipped && late.gate == .flowNotFound)
        var early = NetworkSpikePCBTracker(flow: flow, ownUID: 0)
        _ = early.pin(.success(try .init(parsing: buffer([Spec()]))))
        early.closePinning()
        guard case .matched = early.pin(.success(try .init(parsing: buffer([Spec()])))) else { Issue.record("lost pin"); return }
        #expect(early.gate == .pinned)
    }

    private final class Clock: @unchecked Sendable {
        private let lock = NSLock(); private var value: Int64 = 0
        func now() -> Int64 { lock.withLock { value } }
        func advance(_ by: Int64) { lock.withLock { value += by } }
    }
    /// A reader that can be held inside a read until released.
    private final class GatedReader: @unchecked Sendable {
        let entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
        private let lock = NSLock(); private var blocking: Bool
        let result: Result<NetworkSpikePCBSnapshot, NetworkSpikePCBSnapshot.Failure>
        init(_ result: Result<NetworkSpikePCBSnapshot, NetworkSpikePCBSnapshot.Failure>, blocking: Bool) {
            self.result = result; self.blocking = blocking
        }
        func read() -> Result<NetworkSpikePCBSnapshot, NetworkSpikePCBSnapshot.Failure> {
            let block = lock.withLock { blocking }
            entered.signal()
            if block { release.wait(); lock.withLock { blocking = false } }
            return result
        }
    }
    private func anchor() -> NetworkSpikeTCPAnchor {
        .init(client: client, clientPort: 50_000, server: server, serverPort: 53, clientISN: 1_000, engine: 7, generation: 1,
              hold: .completeQuestion, frame: nil)
    }

    @Test("Sampler: a read in flight across the fault request never pins and is transition evidence")
    func samplerInFlightRead() throws {
        let clock = Clock()
        let reader = GatedReader(.success(try .init(parsing: buffer([Spec()]))), blocking: true)
        let sampler = NetworkSpikePCBSampler(anchor: anchor(), ownUID: 0, origin: 0, now: { clock.now() }, reader: { reader.read() },
                                             cadence: 0.01)
        sampler.start()
        #expect(reader.entered.wait(timeout: .now() + 20) == .success)
        clock.advance(100_000); sampler.mark(.faultRequest)
        clock.advance(100_000); sampler.mark(.faultComplete)
        clock.advance(100_000); reader.release.signal()
        // Let the in-flight read land, then a few unblocked reads after completion.
        for _ in 0..<3 { #expect(reader.entered.wait(timeout: .now() + 20) == .success) }
        clock.advance(100_000)
        let summary = try #require(sampler.finish())
        #expect(!summary.pinnedBeforeFault && summary.gate == .flowNotFound && summary.unavailable)
        #expect(summary.entries.first?.outcome == .skipped && summary.phases.first == .transition)
        #expect(summary.entries.first?.startMilliseconds == 0 && summary.entries.first?.endMilliseconds == 300)
        #expect(summary.faultRequestMilliseconds == 100 && summary.faultCompleteMilliseconds == 200)
    }

    @Test("Sampler: a timed-out finish fixes a nil result; a later call never returns a completed timeline")
    func samplerTimeout() throws {
        let reader = GatedReader(.success(try .init(parsing: buffer([Spec()]))), blocking: true)
        let sampler = NetworkSpikePCBSampler(anchor: anchor(), ownUID: 0, origin: 0, now: { 0 }, reader: { reader.read() }, cadence: 0.01)
        sampler.start()
        #expect(reader.entered.wait(timeout: .now() + 20) == .success)
        #expect(sampler.finish(timeout: 0.05) == nil)
        reader.release.signal()
        Thread.sleep(forTimeInterval: 0.1)
        #expect(sampler.finish() == nil)
    }

    @Test("Sampler: overlapping finishes share one terminal result, and a mark after shutdown is ignored")
    func samplerOverlappingFinish() throws {
        let clock = Clock()
        let reader = GatedReader(.success(try .init(parsing: buffer([Spec()]))), blocking: false)
        let sampler = NetworkSpikePCBSampler(anchor: anchor(), ownUID: 0, origin: 0, now: { clock.now() }, reader: { reader.read() },
                                             cadence: 0.01)
        sampler.start()
        #expect(reader.entered.wait(timeout: .now() + 20) == .success)
        final class Box: @unchecked Sendable { let lock = NSLock(); var results: [NetworkSpikePCBSummary?] = [] }
        // Dedicated threads, so a saturated dispatch pool cannot delay the callers.
        let box = Box(), done = DispatchSemaphore(value: 0)
        for _ in 0..<4 {
            Thread {
                let r = sampler.finish(timeout: 1)
                box.lock.withLock { box.results.append(r) }
                done.signal()
            }.start()
        }
        for _ in 0..<4 { #expect(done.wait(timeout: .now() + 20) == .success) }
        let results = box.lock.withLock { box.results }
        try #require(results.count == 4)
        #expect(results.allSatisfy { $0 != nil && $0 == results[0] })
        sampler.mark(.faultRequest)
        let after = try #require(sampler.finish())
        #expect(after == results[0] && after.faultRequestMilliseconds == nil)
    }

    @Test("Sampler: a flow pinned before the fault request is pre-fault evidence and keeps sampling; finish is idempotent")
    func samplerPinned() throws {
        let clock = Clock()
        let reader = GatedReader(.success(try .init(parsing: buffer([Spec()]))), blocking: false)
        let sampler = NetworkSpikePCBSampler(anchor: anchor(), ownUID: 0, origin: 0, now: { clock.now() }, reader: { reader.read() },
                                             cadence: 0.01)
        sampler.start()
        #expect(reader.entered.wait(timeout: .now() + 20) == .success)
        clock.advance(100_000); sampler.mark(.checkpoint)
        for _ in 0..<2 { #expect(reader.entered.wait(timeout: .now() + 20) == .success) }
        clock.advance(100_000); sampler.mark(.faultRequest)
        clock.advance(100_000); sampler.mark(.faultComplete)
        clock.advance(100_000)
        for _ in 0..<3 { #expect(reader.entered.wait(timeout: .now() + 20) == .success) }
        let summary = try #require(sampler.finish())
        #expect(summary.pinnedBeforeFault && summary.gate == .pinned && !summary.unavailable)
        #expect(summary.phases.first == .preFault && summary.entries.first?.outcome == .matched)
        #expect(summary.entries.contains { $0.point == .checkpoint })
        #expect(sampler.finish() == summary)
    }

    @Test("Two PCBs carrying the held identity do not pin")
    func ambiguous() throws {
        var t = NetworkSpikePCBTracker(flow: flow, ownUID: 0)
        var twin = Spec(); twin.generation = 78
        #expect(t.pin(.success(try .init(parsing: buffer([Spec(), twin])))) == .skipped && t.gate == .flowNotFound)
    }

    @Test("The TCP control's PCB lookup finds exactly one lane-owned PCB on the tuple, else reports absent, ambiguous or a failed read")
    func controlLookup() throws {
        func classify(_ specs: [Spec]) throws -> (lookup: NetworkSpikeTCPControlPCBLookup, iss: UInt32?) {
            NetworkSpikeTCPControlPCBLookup.classify(.success(try NetworkSpikePCBSnapshot(parsing: buffer(specs))), local: client,
                                                     localPort: 50_000, foreign: server, foreignPort: 53, uid: 65)
        }
        let found = try classify([Spec(state: 2, iss: 9), Spec(uid: 66), Spec(localPort: 50_001)])
        #expect(found.lookup == .found(state: 2) && found.iss == 9)
        #expect(try classify([Spec(uid: 66), Spec(foreignPort: 443)]) == (.absent, nil))
        #expect(try classify([Spec(), Spec(generation: 78)]) == (.ambiguous, nil))
        let failed = NetworkSpikeTCPControlPCBLookup.classify(.failure(.read(EPERM)), local: client, localPort: 50_000, foreign: server,
                                                              foreignPort: 53, uid: 65)
        #expect(failed == (.readFailed, nil))
    }
}
