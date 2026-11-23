import Darwin
import Foundation
@testable import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import Testing

/// Measurement 13 stage 1 outcome rules. Nothing here needs root.
struct NetworkSpikeCoexistenceTests {
    private func phase(_ kind: NetworkSpikeCoexistencePhaseKind = .scopedWithGuard, preflight: Bool? = true,
                       writes: [NetworkSpikeCoexistenceWrite]? = nil, coexistence: Bool? = nil, noCoexistenceRead: Bool = false,
                       udp: NetworkSpikeCoexistenceEvidence = .passed, tcp: NetworkSpikeCoexistenceEvidence = .passed,
                       path: NetworkSpikeCoexistenceEvidence = .passed, covered: Bool = true) -> NetworkSpikeCoexistencePhase {
        let n = NetworkSpikeCoexistencePhase.expectedWrites(kind)
        return .init(kind: kind, preflightClear: preflight, writes: writes ?? Array(repeating: .accepted, count: n),
                     coexistenceVerified: noCoexistenceRead ? nil : coexistence ?? (kind == .scopedWithGuard ? true : nil),
                     udpSeed: udp, tcpSeed: tcp, tunnelPath: path, captureCovered: covered)
    }

    @Test("A phase is admitted only with clear preflight, every expected write exact, coexistence, both seeds and a tunnel path")
    func admitted() {
        for kind in NetworkSpikeCoexistencePhaseKind.allCases { #expect(phase(kind).outcome == .admitted) }
        #expect(NetworkSpikeCoexistencePhase.expectedWrites(.unscopedBaseline) == 1 && NetworkSpikeCoexistencePhase.expectedWrites(.scopedWithGuard) == 2)
    }

    @Test("A foreign row is blocked, never a shape result")
    func blocked() {
        #expect(phase(preflight: false).outcome == .blocked)
        #expect(phase(writes: [.accepted, .foreign]).outcome == .blocked)
        #expect(phase(.scopedOnly, writes: [.foreign]).outcome == .blocked)
    }

    @Test("Harness failures, unavailable evidence and unexpected readback are inconclusive, not evidence against the shape")
    func inconclusive() {
        #expect(phase(preflight: nil).outcome == .inconclusive)
        #expect(phase(covered: false).outcome == .inconclusive)
        #expect(phase(writes: [.accepted, .failed]).outcome == .inconclusive)
        #expect(phase(writes: [.unexpectedReadback, .accepted]).outcome == .inconclusive)
        #expect(phase(writes: [.accepted]).outcome == .inconclusive)
        #expect(phase(writes: [.accepted, .accepted, .accepted]).outcome == .inconclusive)
        #expect(phase(noCoexistenceRead: true).outcome == .inconclusive)
        // A harness failure outranks a seed result.
        #expect(phase(writes: [.accepted, .failed], udp: .failed).outcome == .inconclusive)
    }

    @Test("An actual refusal, missing coexistence, or a failed seed or path is not admitted under the tested conditions")
    func notAdmitted() {
        #expect(phase(writes: [.accepted, .refused(17)]).outcome == .notAdmitted)
        #expect(phase(.scopedOnly, writes: [.refused(22)]).outcome == .notAdmitted)
        #expect(phase(coexistence: false).outcome == .notAdmitted)
        #expect(phase(udp: .failed).outcome == .notAdmitted)
        #expect(phase(tcp: .failed).outcome == .notAdmitted)
        #expect(phase(path: .failed).outcome == .notAdmitted)
    }

    @Test("Missing seed or path evidence is inconclusive, distinct from a completed negative result")
    func missingEvidence() {
        #expect(phase(udp: .unavailable).outcome == .inconclusive && phase(udp: .failed).outcome == .notAdmitted)
        #expect(phase(tcp: .unavailable).outcome == .inconclusive && phase(tcp: .failed).outcome == .notAdmitted)
        #expect(phase(path: .unavailable).outcome == .inconclusive && phase(path: .failed).outcome == .notAdmitted)
        // Unavailable outranks a measured failure elsewhere in the phase.
        #expect(phase(udp: .failed, path: .unavailable).outcome == .inconclusive)
        #expect(NetworkSpikeInterpretation.coexistence(baseline: phase(.unscopedBaseline), candidate: phase(tcp: .unavailable)) == .inconclusive)
    }

    @Test("The candidate counts only beside an admitted baseline; blocked and inconclusive candidates stay as they are")
    func candidate() {
        let baseline = phase(.unscopedBaseline)
        #expect(NetworkSpikeInterpretation.coexistence(baseline: baseline, candidate: phase()) == .admitted)
        #expect(NetworkSpikeInterpretation.coexistence(baseline: baseline, candidate: phase(udp: .failed)) == .notAdmitted)
        for failed in [phase(.unscopedBaseline, udp: .failed), phase(.unscopedBaseline, preflight: nil), phase(.unscopedBaseline, preflight: false)] {
            #expect(NetworkSpikeInterpretation.coexistence(baseline: failed, candidate: phase()) == .fixtureFailure)
            #expect(NetworkSpikeInterpretation.coexistence(baseline: failed, candidate: phase(udp: .failed)) == .fixtureFailure)
            #expect(NetworkSpikeInterpretation.coexistence(baseline: failed, candidate: phase(preflight: false)) == .blocked)
            #expect(NetworkSpikeInterpretation.coexistence(baseline: failed, candidate: phase(covered: false)) == .inconclusive)
        }
    }

    // MARK: Typed write evidence

    @Test("Write evidence: only a kernel refusal with the key read back absent is a refusal; a lost acknowledgement is uncertain")
    func classify() {
        typealias W = NetworkSpikeCoexistenceWrite
        #expect(W.classify(stage: .done, errno: 0, readback: .matches) == .accepted)
        #expect(W.classify(stage: .done, errno: 0, readback: .changed) == .unexpectedReadback)
        #expect(W.classify(stage: .done, errno: 0, readback: .absent) == .uncertain)
        #expect(W.classify(stage: .done, errno: 0, readback: .unavailable) == .uncertain)
        #expect(W.classify(stage: .kernel, errno: EINVAL, readback: .absent) == .refused(EINVAL))
        #expect(W.classify(stage: .kernel, errno: ENETUNREACH, readback: .absent) == .refused(ENETUNREACH))
        for readback in [NetworkSpikeResourceState.matches, .changed, .unavailable] {
            #expect(W.classify(stage: .kernel, errno: EINVAL, readback: readback) == .uncertain)
        }
        #expect(W.classify(stage: .kernel, errno: EEXIST, readback: .absent) == .foreign)
        #expect(W.classify(stage: .precheck, errno: EEXIST, readback: .changed) == .foreign)
        #expect(W.classify(stage: .precheck, errno: EPERM, readback: .absent) == .failed)
        // Sent without a matching reply: the mutation's fate is unknown whatever the readback.
        for readback in [NetworkSpikeResourceState.absent, .matches, .changed, .unavailable] {
            #expect(W.classify(stage: .reply, errno: ETIMEDOUT, readback: readback) == .uncertain)
            #expect(W.classify(stage: .send, errno: EIO, readback: readback) == .uncertain)
        }
        // An uncertain write makes the phase inconclusive, never not admitted.
        #expect(phase(writes: [.accepted, .uncertain]).outcome == .inconclusive)
    }

    @Test("A write that did not end accepted becomes a failure with its phase and stage, and round trips; older failures still decode")
    func failureRecord() throws {
        typealias F = NetworkSpikeWorkerFailure
        #expect(F.coexistence(phase: .scopedWithGuard, guardWrite: false, write: .accepted, stage: .done, errnoCode: 0, readback: .matches) == nil)
        let refused = try #require(F.coexistence(phase: .scopedWithGuard, guardWrite: false, write: .refused(EINVAL), stage: .kernel,
                                                 errnoCode: EINVAL, readback: .absent))
        #expect(refused.stage == .coexistenceRouteWrite && refused.errorID == .kernelRefused && refused.errnoCode == EINVAL)
        #expect(refused.coexistencePhase == .scopedWithGuard && refused.writeStage == .kernel && refused.readback == .absent)
        let lost = try #require(F.coexistence(phase: .scopedOnly, guardWrite: false, write: .uncertain, stage: .reply, errnoCode: ETIMEDOUT,
                                              readback: .unavailable))
        #expect(lost.errorID == .mutationUncertain && lost.writeStage == .reply && lost.readback == .unavailable)
        let occupied = try #require(F.coexistence(phase: .scopedWithGuard, guardWrite: true, write: .foreign, stage: .precheck, errnoCode: EEXIST,
                                                  readback: .changed))
        #expect(occupied.stage == .coexistenceGuardWrite && occupied.errorID == .keyOccupied)
        let readback = try #require(F.coexistence(phase: .scopedWithGuard, guardWrite: true, write: .unexpectedReadback, stage: .done, errnoCode: 0,
                                                  readback: .changed))
        #expect(readback.errorID == .unexpectedReadback && readback.errnoCode == nil)
        // An acknowledged write read back absent and one read back unavailable stay distinguishable.
        let ackAbsent = try #require(F.coexistence(phase: .scopedOnly, guardWrite: false, write: .uncertain, stage: .done, errnoCode: 0, readback: .absent))
        let ackUnread = try #require(F.coexistence(phase: .scopedOnly, guardWrite: false, write: .uncertain, stage: .done, errnoCode: 0, readback: .unavailable))
        #expect(ackAbsent != ackUnread && ackAbsent.readback == .absent && ackUnread.readback == .unavailable)
        for failure in [refused, lost, occupied, readback, ackAbsent, ackUnread] {
            #expect(try JSONDecoder().decode(F.self, from: JSONEncoder().encode(failure)) == failure)
        }
        let older = try JSONDecoder().decode(F.self, from: Data(#"{"stage":"routeAdd","errorID":"posix","errnoCode":17}"#.utf8))
        #expect(older.coexistencePhase == nil && older.writeStage == nil && older.readback == nil && older.errnoCode == 17)
        #expect(throws: (any Error).self) {
            try JSONDecoder().decode(F.self, from: Data(#"{"stage":"routeAdd","errorID":"posix","readback":"gone"}"#.utf8))
        }
        #expect(throws: (any Error).self) {
            try JSONDecoder().decode(F.self, from: Data(#"{"stage":"routeAdd","errorID":"posix","writeStage":9}"#.utf8))
        }
    }

    @Test("A refusal after the grant leaves the intent outstanding for guarded cleanup, which decides only by observation")
    func refusalAfterGrant() throws {
        let digest = { (c: Character) in try NetworkSpikeDigest(String(repeating: String(c), count: 64)) }
        let nonce = try NetworkSpikeNonce(hex: "0123456789abcdef")
        let manifest = try NetworkSpikeManifest(nonce: nonce,
            baseline: .init(markedRoutes: digest("a"), defaultRoutes: digest("b"), primaryIdentity: digest("c"),
                            physicalInterfaces: digest("d"), ownedStoreKeyCount: 0))
        let route = NetworkSpikeResource.route(try .init(prefix: .secondServer, interface: try .init(kind: .tunnel, unit: 256, index: 7),
                                                         scope: .interfaceScoped))
        var state = NetworkSpikeSupervisorProtocol(manifest: manifest)
        _ = try state.receive(.hello(nonce), save: { _ in })
        #expect(try state.receive(.willMutate(sequence: 1, resource: route), save: { _ in }) == .grant(sequence: 1))
        for write: NetworkSpikeCoexistenceWrite in [.refused(EINVAL), .uncertain] {
            var copy = state
            let failure = try #require(NetworkSpikeWorkerFailure.coexistence(phase: .scopedOnly, guardWrite: false, write: write,
                                                                             stage: write == .uncertain ? .reply : .kernel, errnoCode: EINVAL,
                                                                             readback: .absent))
            #expect(try copy.receive(.failed(failure), save: { _ in Issue.record("no save") }) == nil)
            #expect(copy.phase == .awaitingApplied(1) && copy.ledger.manifest.entries[0].phase == .intent)
            // Guarded cleanup: an absent key settles the intent, a present one is preserved, never deleted.
            var absent = copy.ledger
            #expect(absent.cleanup(observe: { _ in .absent }, remove: { _ in Issue.record("no delete"); return false }, save: { _ in })
                .map(\.outcome) == [.alreadyAbsent])
            var present = copy.ledger
            #expect(present.cleanup(observe: { _ in .matches }, remove: { _ in Issue.record("no delete"); return false }, save: { _ in })
                .map(\.outcome) == [.preservedIntent])
        }
    }

    @Test("The staged native writers refuse a desktop caller at precheck, before anything is sent")
    func stagedWritersPrecheck() {
        guard getuid() != 0 else { return }
        var stage: Int32 = 0
        #expect(zeovpn_lane_spike_scoped_route_write_detailed("utun256", 7, 1, 1, &stage) == -1 && errno == EPERM)
        #expect(stage == Int32(ZEOVPN_LANE_WRITE_STAGE_PRECHECK))
        stage = 0
        #expect(zeovpn_lane_spike_guard_write_detailed(1, 9, 1, &stage) == -1 && errno == EPERM)
        #expect(stage == Int32(ZEOVPN_LANE_WRITE_STAGE_PRECHECK))
    }

    // MARK: Staged send on a socket pair (no routing socket, no root)

    /// One routing request header as the writers build it: this process, sequence 1.
    private func request(type: Int32 = RTM_ADD) -> [UInt8] {
        var h = rt_msghdr()
        h.rtm_version = UInt8(RTM_VERSION); h.rtm_type = UInt8(type); h.rtm_pid = getpid(); h.rtm_seq = 1
        h.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size)
        return withUnsafeBytes(of: h) { Array($0) }
    }
    private func reply(errno code: Int32, seq: Int32 = 1) -> [UInt8] {
        var h = rt_msghdr()
        h.rtm_version = UInt8(RTM_VERSION); h.rtm_type = UInt8(RTM_ADD); h.rtm_pid = getpid(); h.rtm_seq = seq
        h.rtm_errno = code; h.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size)
        return withUnsafeBytes(of: h) { Array($0) }
    }
    /// A datagram pair; `tinySend` makes the request write fail with EMSGSIZE.
    private func pair(tinySend: Bool) throws -> (Int32, Int32) {
        var fds: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0)
        if tinySend {
            var size: Int32 = 16
            try #require(setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size)) == 0)
        }
        return (fds[0], fds[1])
    }
    private func send(_ fd: Int32, _ bytes: [UInt8]) { _ = bytes.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) } }
    private func staged(_ fd: Int32, _ packet: [UInt8]) -> (Int32, Int32) {
        var stage: Int32 = 0
        let code = packet.withUnsafeBytes { zeovpn_lane_spike_route_send_staged(fd, $0.bindMemory(to: UInt8.self).baseAddress, packet.count, &stage) }
        return (code, stage)
    }

    @Test("A failed write still takes a matching kernel reply; without one it keeps the syscall errno at the send stage")
    func failedWriteReply() throws {
        let packet = request() + Array(repeating: 0, count: 128)
        // XNU can queue the kernel's reply and fail the sending write: the reply decides.
        var (fd, peer) = try pair(tinySend: true)
        send(peer, reply(errno: EEXIST))
        var (code, stage) = staged(fd, packet)
        #expect(code == EEXIST && stage == Int32(ZEOVPN_LANE_WRITE_STAGE_KERNEL))
        close(fd); close(peer)
        // A non-matching reply is not evidence: the syscall errno stands, fate unknown.
        (fd, peer) = try pair(tinySend: true)
        send(peer, reply(errno: EEXIST, seq: 2))
        (code, stage) = staged(fd, packet)
        #expect(code == EMSGSIZE && stage == Int32(ZEOVPN_LANE_WRITE_STAGE_SEND))
        close(fd); close(peer)
        // No reply at all, after the bounded wait.
        (fd, peer) = try pair(tinySend: true)
        (code, stage) = staged(fd, packet)
        #expect(code == EMSGSIZE && stage == Int32(ZEOVPN_LANE_WRITE_STAGE_SEND))
        close(fd); close(peer)
        // Classification of each: a refusal needs the kernel stage; the send stage is uncertain.
        #expect(NetworkSpikeCoexistenceWrite.classify(stage: .kernel, errno: EEXIST, readback: .changed) == .foreign)
        #expect(NetworkSpikeCoexistenceWrite.classify(stage: .send, errno: EMSGSIZE, readback: .absent) == .uncertain)
    }

    @Test("A sent request ends done, kernel-refused or reply-lost by its matching reply")
    func sentWriteReply() throws {
        let packet = request()
        var (fd, peer) = try pair(tinySend: false)
        send(peer, reply(errno: 0))
        var (code, stage) = staged(fd, packet)
        #expect(code == 0 && stage == Int32(ZEOVPN_LANE_WRITE_STAGE_DONE))
        close(fd); close(peer)
        (fd, peer) = try pair(tinySend: false)
        send(peer, reply(errno: ENETUNREACH))
        (code, stage) = staged(fd, packet)
        #expect(code == ENETUNREACH && stage == Int32(ZEOVPN_LANE_WRITE_STAGE_KERNEL))
        close(fd); close(peer)
        (fd, peer) = try pair(tinySend: false)
        (code, stage) = staged(fd, packet)
        #expect(code == ETIMEDOUT && stage == Int32(ZEOVPN_LANE_WRITE_STAGE_REPLY))
        close(fd); close(peer)
        // Bounds: no packet, or one shorter than its header, is refused before sending.
        var empty: Int32 = 0
        #expect(zeovpn_lane_spike_route_send_staged(-1, nil, 0, &empty) == EINVAL && empty == Int32(ZEOVPN_LANE_WRITE_STAGE_SEND))
    }
}
