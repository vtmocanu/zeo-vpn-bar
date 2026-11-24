import Darwin
import Foundation
@testable import PrivilegedLaneProtocol
import Testing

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
        put64(&inp, 28, s.generation)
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
          .enabled(if: NetworkSpikePCBSnapshot.runningBuild().map(NetworkSpikePCBSnapshot.verifiedBuilds.contains) ?? false))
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

    @Test("Two PCBs carrying the held identity do not pin")
    func ambiguous() throws {
        var t = NetworkSpikePCBTracker(flow: flow, ownUID: 0)
        var twin = Spec(); twin.generation = 78
        #expect(t.pin(.success(try .init(parsing: buffer([Spec(), twin])))) == .skipped && t.gate == .flowNotFound)
    }
}
