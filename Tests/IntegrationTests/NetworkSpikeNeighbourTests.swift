import Darwin
import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 13 stage 2: echo codec and the two-step grading. Nothing here needs root.
struct NetworkSpikeNeighbourTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    private let other = try! NetworkSpikeNonce(hex: "fedcba9876543210")

    private static let delivered = NetworkSpikeEchoAttempt(outcome: .answered, receipt: true)
    private static let lost = NetworkSpikeEchoAttempt(outcome: .timedOut, receipt: false)
    private static let rejected = NetworkSpikeEchoAttempt(outcome: .sendFailed(EHOSTUNREACH), receipt: false)

    private func phase(_ kind: NetworkSpikeNeighbourPhaseKind, neighbour: [NetworkSpikeEchoAttempt]? = nil,
                       health: [NetworkSpikeEchoAttempt]? = nil, guardState: NetworkSpikeGuardState? = nil,
                       guardAfter: NetworkSpikeGuardState? = nil,
                       neighbourSelection: NetworkSpikeGuardSelection? = nil, neighbourAfter: NetworkSpikeGuardSelection? = nil,
                       serverSelection: NetworkSpikeGuardSelection = .fixtureTunnel, beforeGuard: NetworkSpikeGuardSelection? = nil,
                       intact: Bool = true, exposures: UInt32 = 0) -> NetworkSpikeNeighbourPhase {
        let guarded = kind == .guardInstalled
        let state = guardState ?? (guarded ? .intact : .absent)
        let selection = neighbourSelection ?? (guarded ? .guardRoute : .fixtureTunnel)
        return .init(kind: kind, neighbour: neighbour ?? Array(repeating: guarded ? Self.rejected : Self.delivered, count: 3),
                     health: health ?? (kind == .beforeInstall ? [] : Array(repeating: Self.delivered, count: 3)),
                     guardBefore: state, guardAfter: guardAfter ?? state,
                     neighbourSelections: [Self.route(selection), Self.route(neighbourAfter ?? selection)],
                     serverSelections: [Self.route(serverSelection), Self.route(serverSelection)],
                     neighbourBeforeGuard: beforeGuard.map(Self.route), captureIntact: intact, exposures: exposures)
    }
    private static func route(_ label: NetworkSpikeGuardSelection) -> NetworkSpikeSelectedRoute {
        .init(label: label, prefixLength: 32, host: true, cloned: label == .fixtureClone, scoped: false,
              fixtureInterface: label == .fixtureTunnel || label == .fixtureClone, fixtureGateway: true, lookupErrno: nil, replyErrno: nil)
    }
    private func grade(before: NetworkSpikeNeighbourPhase? = nil, guarded: NetworkSpikeNeighbourPhase? = nil,
                       after: NetworkSpikeNeighbourPhase? = nil, removed: Bool = true, covered: Bool = true) -> NetworkSpikeNeighbourOutcome {
        NetworkSpikeInterpretation.neighbour(before: before ?? phase(.beforeInstall), guarded: guarded ?? phase(.guardInstalled),
                                             after: after ?? phase(.afterRemoval), removalVerified: removed, captureCovered: covered)
    }

    @Test("Blocked while guarded and restored after removal is disruption")
    func disrupted() {
        #expect(grade() == .disrupted)
        #expect(grade(guarded: phase(.guardInstalled, neighbour: Array(repeating: Self.lost, count: 3))) == .disrupted)
        #expect(NetworkSpikeNeighbourOutcome.disrupted.observation == .neighbourDisrupted
                && NetworkSpikeNeighbourOutcome.disrupted.disposition == .observed)
    }

    @Test("Delivery while guarded counts only through a clone seen before installation and at both guarded reads")
    func cloneSurvived() {
        let all = Array(repeating: Self.delivered, count: 3)
        let survived = phase(.guardInstalled, neighbour: all, neighbourSelection: .fixtureClone, beforeGuard: .fixtureClone)
        #expect(NetworkSpikeInterpretation.neighbourGuardedClass(survived) == .guardedCloneSurvived)
        #expect(grade(guarded: survived) == .cloneSurvived)
        #expect(NetworkSpikeNeighbourOutcome.cloneSurvived.observation == .neighbourCloneSurvived
                && NetworkSpikeNeighbourOutcome.cloneSurvived.disposition == .observed)
        // The /30 itself selected while delivered under an intact guard, a clone
        // first seen after guarded sends, or a clone that disappears, is ineligible.
        for p in [phase(.guardInstalled, neighbour: all, neighbourSelection: .fixtureTunnel, beforeGuard: .fixtureTunnel),
                  phase(.guardInstalled, neighbour: all, neighbourSelection: .fixtureTunnel, beforeGuard: .fixtureClone),
                  phase(.guardInstalled, neighbour: all, neighbourSelection: .fixtureClone, beforeGuard: .fixtureTunnel),
                  phase(.guardInstalled, neighbour: all, neighbourSelection: .fixtureClone),
                  phase(.guardInstalled, neighbour: all, neighbourSelection: .fixtureTunnel, neighbourAfter: .fixtureClone, beforeGuard: .fixtureClone),
                  phase(.guardInstalled, neighbour: all, neighbourSelection: .fixtureClone, neighbourAfter: .guardRoute, beforeGuard: .fixtureClone),
                  phase(.guardInstalled, neighbour: [Self.delivered, Self.delivered, Self.lost], neighbourSelection: .fixtureClone, beforeGuard: .fixtureClone)] {
            #expect(NetworkSpikeInterpretation.neighbourGuardedClass(p) == nil)
            #expect(grade(guarded: p) == .inconclusive)
        }
        // Blocked does not depend on the pre-install selection.
        #expect(grade(guarded: phase(.guardInstalled, beforeGuard: .fixtureClone)) == .disrupted)
    }

    @Test("Phases 1 and 3 accept the owned /30 or its clone at every read")
    func clonePath() {
        #expect(grade(before: phase(.beforeInstall, neighbourAfter: .fixtureClone)) == .disrupted)
        #expect(grade(before: phase(.beforeInstall, neighbourSelection: .fixtureClone)) == .disrupted)
        #expect(grade(after: phase(.afterRemoval, neighbourSelection: .fixtureClone)) == .disrupted)
        #expect(grade(before: phase(.beforeInstall, neighbourAfter: .otherRoute)) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, neighbourAfter: .guardRoute)) == .inconclusive)
    }

    @Test("A gradeable guarded phase with a valid but incomplete restoration is not restored, for either class")
    func notRestored() {
        let partial = phase(.afterRemoval, neighbour: [Self.delivered, Self.lost, Self.delivered])
        #expect(grade(after: partial) == .notRestored)
        #expect(grade(after: phase(.afterRemoval, neighbour: Array(repeating: Self.lost, count: 3))) == .notRestored)
        let survived = phase(.guardInstalled, neighbour: Array(repeating: Self.delivered, count: 3), neighbourSelection: .fixtureClone,
                             beforeGuard: .fixtureClone)
        #expect(grade(guarded: survived, after: partial) == .notRestored)
        #expect(NetworkSpikeNeighbourOutcome.notRestored.disposition == .observed)
    }

    @Test("Restoration is invalid without a verified removal, an absent guard, the fixture selection or a healthy responder")
    func restorationInvalid() {
        let partial = [Self.delivered, Self.lost, Self.lost]
        #expect(grade(removed: false) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, neighbour: partial), removed: false) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, guardState: .intact)) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, guardState: .absent, guardAfter: .unavailable)) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, neighbour: partial, neighbourSelection: .guardRoute)) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, neighbour: partial, health: [Self.delivered, Self.lost, Self.delivered])) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, health: [])) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, intact: false)) == .inconclusive)
        #expect(grade(after: phase(.afterRemoval, exposures: 1)) == .inconclusive)
    }

    @Test("Every outcome needs a valid baseline and capture coverage")
    func baseline() {
        #expect(grade(covered: false) == .inconclusive)
        #expect(grade(before: phase(.beforeInstall, neighbour: [Self.delivered, Self.delivered, Self.lost])) == .inconclusive)
        #expect(grade(before: phase(.beforeInstall, guardState: .intact)) == .inconclusive)
        #expect(grade(before: phase(.beforeInstall, neighbourSelection: .otherRoute)) == .inconclusive)
        #expect(grade(before: phase(.beforeInstall, exposures: 2)) == .inconclusive)
        #expect(grade(before: phase(.beforeInstall, neighbour: [Self.delivered, Self.delivered])) == .inconclusive)
        #expect(NetworkSpikeInterpretation.neighbour(before: nil, guarded: phase(.guardInstalled), after: phase(.afterRemoval),
                                                     removalVerified: true, captureCovered: true) == .inconclusive)
        // A phase of the wrong kind never stands in for another.
        #expect(grade(before: phase(.afterRemoval)) == .inconclusive)
    }

    @Test("A guarded phase is eligible only with the guard intact, the server through the fixture and a healthy responder")
    func eligibility() {
        #expect(NetworkSpikeInterpretation.neighbourGuardedClass(phase(.guardInstalled)) == .guardedBlocked)
        for p in [phase(.guardInstalled, guardState: .intact, guardAfter: .changed),
                  phase(.guardInstalled, guardState: .unavailable),
                  phase(.guardInstalled, serverSelection: .guardRoute),
                  phase(.guardInstalled, health: [Self.delivered, Self.delivered, Self.lost]),
                  phase(.guardInstalled, intact: false), phase(.guardInstalled, exposures: 1)] {
            #expect(NetworkSpikeInterpretation.neighbourGuardedClass(p) == nil)
            #expect(grade(guarded: p) == .inconclusive)
        }
    }

    @Test("Mixed or contradictory guarded evidence is ineligible")
    func contradictory() {
        let mixed = phase(.guardInstalled, neighbour: [Self.delivered, Self.rejected, Self.rejected])
        let rejectDelivered = phase(.guardInstalled, neighbour: Array(repeating: Self.delivered, count: 3), neighbourSelection: .guardRoute)
        let blockedSelectedTunnel = phase(.guardInstalled, neighbourSelection: .fixtureTunnel)
        let receiptOnly = phase(.guardInstalled, neighbour: [.init(outcome: .timedOut, receipt: true), Self.lost, Self.lost])
        let replyNoReceipt = phase(.guardInstalled, neighbour: [.init(outcome: .answered, receipt: false), Self.lost, Self.lost])
        let mismatched = phase(.guardInstalled, neighbour: [.init(outcome: .mismatched, receipt: false), Self.lost, Self.lost])
        for p in [mixed, rejectDelivered, blockedSelectedTunnel, receiptOnly, replyNoReceipt, mismatched] {
            #expect(NetworkSpikeInterpretation.neighbourGuardedClass(p) == nil)
            #expect(grade(guarded: p) == .inconclusive)
        }
        // A receipt alongside a failed send is a contradiction in any phase.
        #expect(grade(after: phase(.afterRemoval, neighbour: [.init(outcome: .sendFailed(ENETUNREACH), receipt: true),
                                                              Self.delivered, Self.delivered])) == .inconclusive)
    }

    @Test("A receipt with a client timeout is a valid incomplete round trip, never a delivery")
    func receiptOnlyTimeout() {
        let receiptOnly = NetworkSpikeEchoAttempt(outcome: .timedOut, receipt: true)
        // Phase 1 fails its 3/3 requirement.
        #expect(!NetworkSpikeInterpretation.neighbourBaselineValid(phase(.beforeInstall, neighbour: [receiptOnly, Self.delivered, Self.delivered])))
        #expect(grade(before: phase(.beforeInstall, neighbour: [receiptOnly, Self.delivered, Self.delivered])) == .inconclusive)
        // An otherwise valid phase 3 reports that the neighbour was not restored.
        let after = phase(.afterRemoval, neighbour: [receiptOnly, Self.delivered, Self.delivered])
        #expect(NetworkSpikeInterpretation.neighbourRestorationValid(after, removalVerified: true))
        #expect(grade(after: after) == .notRestored)
        // Phase 2 cannot classify as blocked with a receipt.
        #expect(NetworkSpikeInterpretation.neighbourGuardedClass(phase(.guardInstalled, neighbour: [receiptOnly, Self.lost, Self.lost])) == nil)
    }

    @Test("Network errnos are evidence; local socket or harness errnos make any phase ungradeable")
    func errnoClasses() {
        for code in [EHOSTUNREACH, ENETUNREACH, EHOSTDOWN, ENETDOWN] {
            #expect(NetworkSpikeInterpretation.neighbourGuardedClass(phase(.guardInstalled, neighbour: Array(repeating: .init(outcome: .sendFailed(code), receipt: false), count: 3))) == .guardedBlocked)
        }
        let refused = NetworkSpikeEchoAttempt(outcome: .receiveFailed(ECONNREFUSED), receipt: false)
        #expect(grade(after: phase(.afterRemoval, neighbour: [refused, Self.delivered, Self.delivered])) == .notRestored)
        for local in [EBADF, ENOBUFS, EINVAL, EMSGSIZE, EACCES, EPERM, EAGAIN, EINTR] {
            let send = NetworkSpikeEchoAttempt(outcome: .sendFailed(local), receipt: false)
            let receive = NetworkSpikeEchoAttempt(outcome: .receiveFailed(local), receipt: false)
            #expect(NetworkSpikeInterpretation.neighbourGuardedClass(phase(.guardInstalled, neighbour: [send, send, send])) == nil)
            #expect(grade(guarded: phase(.guardInstalled, neighbour: [receive, Self.lost, Self.lost])) == .inconclusive)
            #expect(grade(after: phase(.afterRemoval, neighbour: [send, Self.delivered, Self.delivered])) == .inconclusive)
            #expect(grade(before: phase(.beforeInstall, neighbour: [Self.delivered, Self.delivered, receive])) == .inconclusive)
            // A local failure in the health control is unhealthy, never delivered.
            #expect(grade(guarded: phase(.guardInstalled, health: [send, Self.delivered, Self.delivered])) == .inconclusive)
        }
    }

    // MARK: - Echo codec

    private func request(to target: NetworkSpikeEcho.Target, payload: Data, port: UInt16 = NetworkSpikeEcho.port) -> Data {
        NetworkSpikeEcho.datagram(payload, sourcePort: 50_000, destinationPort: port, source: [192, 0, 2, 11], destination: target.address)
    }

    @Test("The payload carries exactly the nonce and decodes back")
    func payload() {
        let bytes = NetworkSpikeEcho.payload(nonce)
        #expect(bytes.count == NetworkSpikeEcho.payloadBytes && NetworkSpikeEcho.nonce(in: bytes) == nonce)
        #expect(NetworkSpikeEcho.nonce(in: bytes.dropLast()) == nil)
        #expect(NetworkSpikeEcho.nonce(in: Data("ZVNX".utf8) + bytes.dropFirst(4)) == nil)
        #expect(NetworkSpikeEcho.nonce(in: Data("ZVNE".utf8) + Data("0123456789ABCDEF".utf8)) == nil)
    }

    @Test("The responder echoes the armed nonce for both tunnel targets with swapped endpoints")
    func echoes() throws {
        for target in NetworkSpikeEcho.Target.tunnelTargets {
            guard case .echoed(let echoed, let reply) = NetworkSpikeEcho.respond(request(to: target, payload: NetworkSpikeEcho.payload(nonce)), armed: nonce) else {
                Issue.record("not echoed"); continue
            }
            #expect(echoed == target)
            let b = Array(reply.dropFirst(4))
            #expect(Array(reply.prefix(4)) == [0, 0, 0, 2] && Array(b[12..<16]) == target.address && Array(b[16..<20]) == [192, 0, 2, 11])
            #expect(NetworkSpikeDNS.word(b, 20) == NetworkSpikeEcho.port && NetworkSpikeDNS.word(b, 22) == 50_000)
            #expect(Data(b[28...]) == NetworkSpikeEcho.payload(nonce))
            #expect(NetworkSpikeTunnelDNS.checksum(Array(b[..<20])) == 0)
            #expect(NetworkSpikeTunnelDNS.checksum(NetworkSpikeTunnelDNS.pseudoHeader(Array(b[12..<16]), Array(b[16..<20]), 17, b.count - 20, false)
                                                   + Array(b[20...])) == 0)
        }
    }

    @Test("Echo datagrams without the armed nonce, or malformed, are stale; everything else is left to the DNS fixture")
    func staleAndOther() {
        let good = request(to: .neighbour, payload: NetworkSpikeEcho.payload(nonce))
        #expect(NetworkSpikeEcho.respond(good, armed: other) == .stale(.neighbour))
        #expect(NetworkSpikeEcho.respond(good, armed: nil) == .stale(.neighbour))
        #expect(NetworkSpikeEcho.respond(request(to: .server, payload: Data("hello".utf8)), armed: nonce) == .stale(.server))
        var corrupt = Array(good); corrupt[corrupt.count - 1] ^= 1
        #expect(NetworkSpikeEcho.respond(Data(corrupt), armed: nonce) == .stale(.neighbour))
        var fragmented = Array(good); fragmented[4 + 6] |= 0x20
        #expect(NetworkSpikeEcho.respond(Data(fragmented), armed: nonce) == .stale(.neighbour))
        // Other port, other address, the physical control address and non-IPv4 are not echo traffic here.
        #expect(NetworkSpikeEcho.respond(request(to: .neighbour, payload: NetworkSpikeEcho.payload(nonce), port: 53), armed: nonce) == .notEcho)
        #expect(NetworkSpikeEcho.respond(request(to: .physicalControl, payload: NetworkSpikeEcho.payload(nonce)), armed: nonce) == .notEcho)
        #expect(NetworkSpikeEcho.respond(Data([0, 0, 0, 30]) + good.dropFirst(4), armed: nonce) == .notEcho)
        #expect(NetworkSpikeEcho.respond(Data(good.prefix(20)), armed: nonce) == .notEcho)
    }

    @Test("A client reply must match payload, address and port")
    func replyMatches() {
        let payload = NetworkSpikeEcho.payload(nonce)
        #expect(NetworkSpikeEcho.replyMatches(payload: payload, sourceAddress: [203, 0, 113, 52], sourcePort: 7, target: .neighbour, nonce: nonce))
        #expect(!NetworkSpikeEcho.replyMatches(payload: payload, sourceAddress: [203, 0, 113, 53], sourcePort: 7, target: .neighbour, nonce: nonce))
        #expect(!NetworkSpikeEcho.replyMatches(payload: payload, sourceAddress: [203, 0, 113, 52], sourcePort: 8, target: .neighbour, nonce: nonce))
        #expect(!NetworkSpikeEcho.replyMatches(payload: payload, sourceAddress: [203, 0, 113, 52], sourcePort: 7, target: .neighbour, nonce: other))
    }

    @Test("Physical packets to the neighbour or server are exposure; only the exact control is coverage; everything else is neither")
    func physical() {
        func ip(_ target: NetworkSpikeEcho.Target, _ payload: Data, port: UInt16 = 7) -> [UInt8] {
            Array(NetworkSpikeEcho.datagram(payload, sourcePort: 50_001, destinationPort: port, source: [192, 168, 1, 2], destination: target.address).dropFirst(4))
        }
        let token = NetworkSpikeEcho.payload(nonce)
        // Coverage: exactly the control datagram with its fresh token.
        #expect(NetworkSpikeEcho.classifyPhysical(ip(.physicalControl, token), control: nonce) == .control)
        // Exposure: any packet to .52 or .53, whatever its port or payload.
        #expect(NetworkSpikeEcho.classifyPhysical(ip(.neighbour, token), control: nonce) == .exposure(.neighbour))
        #expect(NetworkSpikeEcho.classifyPhysical(ip(.server, Data("x".utf8), port: 53), control: nonce) == .exposure(.server))
        #expect(NetworkSpikeEcho.classifyPhysical(ip(.neighbour, token), control: nil) == .exposure(.neighbour))
        // Neither: a wrong token, port or missing token at .56, or another /28 address.
        #expect(NetworkSpikeEcho.classifyPhysical(ip(.physicalControl, token), control: other) == .unrelated)
        #expect(NetworkSpikeEcho.classifyPhysical(ip(.physicalControl, token), control: nil) == .unrelated)
        #expect(NetworkSpikeEcho.classifyPhysical(ip(.physicalControl, token, port: 9), control: nonce) == .unrelated)
        #expect(NetworkSpikeEcho.classifyPhysical(ip(.physicalControl, token.dropLast()), control: nonce) == .unrelated)
        for last: UInt8 in [48, 54, 55, 63] {
            var inNetwork = ip(.neighbour, token); inNetwork[19] = last
            #expect(NetworkSpikeEcho.classifyPhysical(inNetwork, control: nonce) == .unrelated)
        }
        #expect(NetworkSpikeEcho.classifyPhysical(Array(repeating: 0, count: 10), control: nonce) == .unrelated)
        #expect(NetworkSpikeEcho.captureFilter == "dst net 203.0.113.48/28")
    }

    @Test("The stage shares measurement 13, runs once through its own method and batch, and reports phases as counts and states")
    func wiring() throws {
        #expect(NetworkSpikeCase.guardNeighbour.measurement == .guardCoexistence && NetworkSpikeMeasurement.guardCoexistence.rawValue == 13)
        #expect(NetworkSpikeCase.guardCoexistence.measurement == .guardCoexistence)
        #expect(NetworkSpikePlan.methods(for: .guardNeighbour) == [.udpEcho])
        #expect(NetworkSpikeBatch.guardNeighbour.rawValue == "guard-neighbour" && NetworkSpikeBatch.guardNeighbour.cases == [.guardNeighbour])
        #expect(NetworkSpikePlan.online.contains(.guardNeighbour))
        #expect(throws: (any Error).self) { try NetworkSpikeCaseRequest(caseID: .guardNeighbour, method: .getaddrinfo, uid: 501, gid: 20) }
        _ = try NetworkSpikeCaseRequest(caseID: .guardNeighbour, method: .udpEcho, uid: 501, gid: 20)
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "guard-neighbour", "--online-preflight-confirmed"])
        #expect(selection.online == [.guardNeighbour] && selection.offline.isEmpty && selection.defaults.isEmpty)
        // The phase context frame round trips and its report carries no address.
        let message = NetworkSpikeWorkerMessage.neighbourContext(phase(.guardInstalled))
        #expect(try NetworkSpikeWorkerMessage.decode(LaneMessage.decode(message.frame().encoded())) == message)
        let record = NetworkSpikeNeighbourContextRecord(caseID: .guardNeighbour, method: .udpEcho, phase: phase(.guardInstalled))
        let json = String(decoding: try JSONEncoder().encode(record), as: UTF8.self)
        #expect(json.contains("\"scope\":\"neighbourContext\"") && !json.contains("203.0.113") && !json.contains("192.0.2"))
        var state = NetworkSpikeSupervisorProtocol(manifest: try .init(nonce: nonce, baseline: .init(markedRoutes: .init(String(repeating: "a", count: 64)),
            defaultRoutes: .init(String(repeating: "b", count: 64)), primaryIdentity: .init(String(repeating: "c", count: 64)),
            physicalInterfaces: .init(String(repeating: "d", count: 64)), ownedStoreKeyCount: 0)))
        _ = try state.receive(.hello(nonce), save: { _ in })
        #expect(try state.receive(message, save: { _ in }) == nil && state.phase == .ready)
    }

    private func selected(_ target: NetworkSpikeEcho.Target, destination: [UInt8], prefix: Int32, flags: UInt32 = 0x8801,
                          index: UInt32 = 7, gatewayFamily: Int32 = AF_LINK, gatewayIndex: UInt32 = 7, coverIntact: Bool = true,
                          lookupError: Int32? = nil, replyError: Int32 = 0, valid: Bool = true) throws -> NetworkSpikeSelectedRoute {
        .classify(target: target, lookupError: lookupError, replyError: replyError, valid: valid, index: index, flags: flags,
                  destination: destination, prefixLength: prefix, gatewayFamily: gatewayFamily, gatewayIndex: gatewayIndex,
                  guardIdentity: try .init(prefix: .secondServerPair, loopbackIndex: 1), fixture: 7, coverIntact: coverIntact)
    }

    @Test("A fixture selection counts as the owned route for its target, or as the neighbour's kernel clone beside an intact /30")
    func fixtureRoute() throws {
        let clone: UInt32 = 0x8801 | 0x4 | 0x20000
        #expect(try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 30).label == .fixtureTunnel)
        #expect(try selected(.server, destination: [203, 0, 113, 53], prefix: 32, flags: 0x8805).label == .fixtureTunnel)
        let cloned = try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 32, flags: clone)
        #expect(cloned.label == .fixtureClone && cloned.host && cloned.cloned && cloned.fixtureInterface && cloned.fixtureGateway
                && cloned.prefixLength == 32 && !cloned.scoped)
        // A scoped clone keeps its scope bit in the diagnostics.
        #expect(try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 32, flags: clone | 0x1000000).scoped)
        // Not a clone: no clone bit, no host bit, another gateway, a non-link gateway, or no exact /30 readback.
        for route in [try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 32, flags: 0x8805),
                      try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 32, flags: 0x8801 | 0x20000),
                      try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 32, flags: clone, gatewayIndex: 9),
                      try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 32, flags: clone, gatewayFamily: AF_INET),
                      try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 32, flags: clone, coverIntact: false),
                      try selected(.neighbour, destination: [203, 0, 113, 0], prefix: 24),
                      try selected(.server, destination: [203, 0, 113, 53], prefix: 32, flags: clone | 0x1),
                      try selected(.server, destination: [203, 0, 113, 52], prefix: 30)] {
            #expect(route.label == .otherRoute)
        }
        #expect(try selected(.server, destination: [203, 0, 113, 53], prefix: 32, flags: clone).label == .otherRoute)
        // The direct route must be the owned unscoped row with the fixture link gateway.
        for route in [try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 30, gatewayIndex: 9),
                      try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 30, gatewayFamily: AF_INET),
                      try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 30, flags: 0x8801 | 0x1000000),
                      try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 30, flags: 0x8803),
                      try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 30, flags: 0x0801),
                      try selected(.server, destination: [203, 0, 113, 53], prefix: 32, flags: 0x8805, gatewayIndex: 9),
                      try selected(.server, destination: [203, 0, 113, 53], prefix: 32, flags: 0x8805 | 0x1000000),
                      try selected(.server, destination: [203, 0, 113, 53], prefix: 32, flags: 0x8801)] {
            #expect(route.label == .otherRoute)
        }
        // Cloning bookkeeping outside the parser's semantic mask is ignored.
        #expect(try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 30, flags: 0x18801).label == .fixtureTunnel)
        // Another interface, a failed lookup and a no-route reply keep their shared labels.
        #expect(try selected(.neighbour, destination: [203, 0, 113, 52], prefix: 30, index: 4).label == .otherRoute)
        let failed = try selected(.neighbour, destination: [0, 0, 0, 0], prefix: 0, lookupError: EBADF)
        #expect(failed.label == .unavailable && failed.lookupErrno == EBADF && failed.prefixLength == nil && !failed.fixtureInterface)
        let none = try selected(.neighbour, destination: [0, 0, 0, 0], prefix: 0, replyError: ESRCH, valid: false)
        #expect(none.label == .noRoute && none.replyErrno == ESRCH && none.lookupErrno == nil)
    }

    @Test("Coverage needs the route lookup, a captured interface, the token on it, an intact window and no exposure")
    func coverage() {
        #expect(NetworkSpikeEchoCoverage(routeLookupErrno: nil, routeMatchedCapture: true, tokenOnSelected: true, intact: true, exposures: 0).covered)
        for c in [NetworkSpikeEchoCoverage(routeLookupErrno: ESRCH, routeMatchedCapture: true, tokenOnSelected: true, intact: true, exposures: 0),
                  .init(routeLookupErrno: nil, routeMatchedCapture: false, tokenOnSelected: true, intact: true, exposures: 0),
                  .init(routeLookupErrno: nil, routeMatchedCapture: true, tokenOnSelected: false, intact: true, exposures: 0),
                  .init(routeLookupErrno: nil, routeMatchedCapture: true, tokenOnSelected: true, intact: false, exposures: 0),
                  .init(routeLookupErrno: nil, routeMatchedCapture: true, tokenOnSelected: true, intact: true, exposures: 1)] {
            #expect(!c.covered)
        }
    }

    @Test("Each phase records under its own variant")
    func variants() {
        #expect(NetworkSpikeNeighbourPhaseKind.allCases.map(\.variant) == [.neighbourBefore, .neighbourGuarded, .neighbourAfter])
        #expect(NetworkSpikeNeighbourOutcome.inconclusive.observation == .neighbourInconclusive
                && NetworkSpikeNeighbourOutcome.inconclusive.disposition == .inconclusive)
        #expect(NetworkSpikeNeighbourOutcome.notRestored.observation == .neighbourNotRestored)
    }
}
