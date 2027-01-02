import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Route slice S4a: the provisional "v2 plus route slice" protocol version,
// engine mode capture, slice admission across both modes (M2: slice
// engines beside each other, never beside another kind), and
// cross-session status. Doubles only.

private let requestIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private func raw(_ operation: String, _ payload: String, version: UInt16) -> Data {
    Data("{\"operation\":\"\(operation)\",\"payload\":\(payload),\"protocolVersion\":\(version),\"requestID\":\"\(requestIDString)\",\"wireEnvelopeVersion\":1}".utf8)
}
private let profileC = ProfileID(rawValue: "cccccccc-0000-4000-8000-00000000000c")!
private func profile(_ n: Int) -> ProfileID { ProfileID(rawValue: String(format: "dddddddd-0000-4000-8000-%012d", n))! }
private func negotiate(_ router: HelperRequestRouter, _ versions: [UInt16]) throws -> UInt16? {
    let list = versions.map(String.init).joined(separator: ",")
    let pair = router.handle(raw("negotiate", "{\"supportedProtocolVersions\":[\(list)]}", version: 0))
    let frame = try WireEnvelopeCodec.decodeResponseFrame(try #require(pair.0))
    guard case .success(let value) = frame.body else { return nil }
    return try ResultPayloadDecoders.decodeNegotiate(value).selectedProtocolVersion
}

/// A helper of a build that offers `versions`, whatever this build offers.
private func router(_ versions: [UInt16]) -> HelperRequestRouter {
    HelperRequestRouter(healthProvider: FoundationHealthProvider(), coordinator: nil, engineSupervisor: nil, protocolVersions: versions)
}

/// A slice engine's state, read on a route-slice session.
private func sliceState(_ fixture: EngineFixture, _ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) -> EngineState? {
    let answer = lease.capabilityBytes.withUnsafeBytes {
        fixture.supervisor.status(profileID: profile, leaseID: lease.leaseID, attemptID: attemptID, capability: $0, routeSliceSession: true)
    }
    guard case .success(let status) = answer else { return nil }
    return status.engineState
}

@Suite("Route slice: provisional protocol version and admission")
struct RouteSliceSessionTests {
    @Test("the route-slice version speaks exactly the v2 operation profile")
    func operationProfile() {
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
        #expect(PrivilegedIPCWireContract.operationProfile(of: slice) == 2)
        #expect(PrivilegedIPCWireContract.operationProfile(of: 2) == 2 && PrivilegedIPCWireContract.operationProfile(of: 1) == 1)
        #expect(PrivilegedIPCWireContract.isRouteSlice(slice) && !PrivilegedIPCWireContract.isRouteSlice(2))
        for operation in PrivilegedIPCOperation.allCases where operation.isRequestOperation {
            #expect(operation.introducedInProtocolVersion <= 2)
        }
        let openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
        #expect(PrivilegedIPCWireContract.operationProfile(of: openVPN) == 2 && PrivilegedIPCWireContract.isRouteSlice(openVPN))
        #expect(PrivilegedIPCWireContract.hasOpenVPN(openVPN))
        #expect(![0, 1, 2, slice, openVPN + 1].contains(where: PrivilegedIPCWireContract.hasOpenVPN))
        #expect(!PrivilegedIPCWireContract.isRouteSlice(openVPN + 1))
    }

    @Test("OpenVPN is spoken only when both builds have it; beside one without it the plain route-slice version holds, and another base falls to v2")
    func openVPNNegotiation() throws {
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion, openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
        func negotiated(helper: [UInt16], app: [UInt16]) throws -> UInt16? { try negotiate(router(helper), app) }
        #expect(try negotiated(helper: [1, 2, slice, openVPN], app: [1, 2, slice, openVPN]) == openVPN)
        #expect(try negotiated(helper: [1, 2, slice], app: [1, 2, slice, openVPN]) == slice)
        #expect(try negotiated(helper: [1, 2, slice, openVPN], app: [1, 2, slice]) == slice)
        #expect(try negotiated(helper: [1, 2, slice, openVPN], app: [1, 2, slice - 1, openVPN - 1]) == 2)
        #expect(try negotiated(helper: [1, 2, slice, openVPN], app: [1, 2, slice + 1, openVPN + 1]) == 2)
        #expect(try negotiated(helper: [1, 2], app: [1, 2, slice, openVPN]) == 2)
    }

    @Test("internet through one VPN is not offered: a well-formed request is refused with that word, and any other as everywhere")
    func internetIsNotOffered() throws {
        let tuple = #""attemptID":"\#(requestIDString)","capability":"\#(String(repeating: "A", count: 43))","leaseID":"\#(requestIDString)","profileID":"\#(requestIDString)""#
        for version in [PrivilegedIPCWireContract.routeSliceProtocolVersion, PrivilegedIPCWireContract.openVPNProtocolVersion] {
            let helper = router([1, 2, version])
            #expect(try negotiate(helper, [version]) == version)
            func answer(_ members: String) throws -> ResponseBody {
                let reply = helper.handle(raw("engine.internet", "{\(tuple),\(members)}", version: version))
                let frame = try WireEnvelopeCodec.decodeResponseFrame(#require(reply.0))
                #expect(frame.operation == .engineInternet && frame.protocolVersion == version)
                return frame.body
            }
            let rest = #""preparation":0,"testAddress":null"#
            for members in [#""action":"on","number":1,"# + rest, #""action":"off","number":1,"# + rest,
                            #""action":"prepare","number":1,"preparation":0,"testAddress":"192.0.2.7""#] {
                guard case .success(let value) = try answer(members) else { Issue.record("no answer"); return }
                #expect(try ResultPayloadDecoders.decodeEngineInternet(value) == .refused(.notOffered))
            }
            for (members, code) in [(#""action":"on","# + rest, PrivilegedIPCErrorCode.invalidRequest),
                                    (#""action":"on","number":0,"# + rest, .invalidArgument)] {
                guard case .failure(let error) = try answer(members) else { Issue.record("a bad request was answered"); return }
                #expect(error.code == code)
            }
        }
    }

    @Test("engine.startOpenVPN is unknown without OpenVPN, and refused by the method that carries no descriptor")
    func openVPNStartWithoutADescriptor() throws {
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion, openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
        let answers: [(version: UInt16, code: PrivilegedIPCErrorCode, operation: PrivilegedIPCOperation)] = [
            (2, .unknownOperation, .error), (slice, .unknownOperation, .error), (openVPN, .invalidRequest, .engineStartOpenVPN),
        ]
        for (version, code, operation) in answers {
            let helper = router([1, version])
            #expect(try negotiate(helper, [version]) == version)
            let reply = helper.handle(raw("engine.startOpenVPN", "{}", version: version))
            let frame = try WireEnvelopeCodec.decodeResponseFrame(#require(reply.0))
            guard case .failure(let error) = frame.body else { Issue.record("a start without a descriptor was answered"); return }
            #expect(error.code == code && frame.operation == operation)
        }
    }

    @Test("the helper negotiates the version with routes only with a client that offers it")
    func negotiation() throws {
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
        #expect(PrivilegedIPCWireContract.supportedProtocolVersions.starts(with: [1, 2, slice]))
        #expect(try negotiate(HelperRequestRouter(), [1, 2, slice]) == slice)
        // An older app without routes offers only v1 and v2.
        #expect(try negotiate(HelperRequestRouter(), [1, 2]) == 2)
        // An app with an earlier version (0x7F11, before the traffic could be tested first; 0x7F10, before internet through one VPN; 0x7F0F, before the offers of all traffic; 0x7F0E, before the kinds and the unused search names of the metadata; 0x7F0C, before the switches for what the gateway reports; 0x7F0B, before the approval in the app; 0x7F0A, before the names the user adds; 0x7F09, M5 without engine.reconnect; 0x7F08, before both; 0x7F07, before left-out routes; 0x7F06, before the lost-route failures; 0x7F05, before the DNS hold reasons; 0x7F04, before the DNS diagnosis;
        // 0x7F03, before the DNS plan and skips; 0x7F02, before network.dns)
        // falls to v2, as does one from a later build.
        #expect(slice == 0x7F12)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F02]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F03]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F04]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F05]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F06]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F07]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F08]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F09]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F0A]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F0B]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F0C]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F0D]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F0E]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F0F]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F10]) == 2)
        #expect(try negotiate(HelperRequestRouter(), [1, 2, 0x7F11]) == 2)
    }

    @Test("a route-slice start refuses beside a live engine of the other kind; slice engines start beside each other, nothing else beside them")
    func admission() async throws {
        let fixture = try EngineFixture()
        let ordinary = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(ordinary, profileA, attempt(1))
        let slice = try fixture.lease(profileB, 2)
        #expect(failureCode(fixture.supervisor.start(try startRequest(slice, profile: profileB, attempt: attempt(2)),
                                                     connection: fixture.connection, routeSlice: true)) == .routeSliceBusy)
        _ = fixture.stop(ordinary, profileA, attempt(1))
        #expect(await eventually { fixture.state(ordinary, profileA, attempt(1)) == .exited })
        // The ordinary engine is gone: the slice engine starts.
        guard case .success = fixture.supervisor.start(try startRequest(slice, profile: profileB, attempt: attempt(2)),
                                                       connection: fixture.connection, routeSlice: true) else {
            Issue.record("slice start refused"); return
        }
        // An ordinary engine is refused beside it; another slice engine starts.
        let third = try fixture.lease(profileC, 3)
        #expect(failureCode(try fixture.start(third, profileC, attempt(3))) == .conflict)
        guard case .success = fixture.supervisor.start(try startRequest(third, profile: profileC, attempt: attempt(3)),
                                                       connection: fixture.connection, routeSlice: true) else {
            Issue.record("second slice start refused"); return
        }
        // Still one engine per profile and per lease.
        #expect(failureCode(fixture.supervisor.start(try startRequest(third, profile: profileC, attempt: attempt(4)),
                                                     connection: fixture.connection, routeSlice: true)) == .conflict)
    }

    @Test("a slice engine keeps other engines out until its record is cleared, and lets them in then")
    func slotLifetime() async throws {
        let fixture = try EngineFixture()
        let slice = try fixture.lease(profileA, 1)
        guard case .success = fixture.supervisor.start(try startRequest(slice, profile: profileA, attempt: attempt(1)),
                                                       connection: fixture.connection, routeSlice: true) else {
            Issue.record("slice start refused"); return
        }
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { sliceState(fixture, slice, profileA, attempt(1)) == .up })
        // A failed final clear keeps the record and so the refusal.
        fixture.sandbox.fileSystem.inject(.rename, times: 1)
        _ = fixture.stop(slice, profileA, attempt(1))
        #expect(await eventually { sliceState(fixture, slice, profileA, attempt(1)) == .exited })
        let other = try fixture.lease(profileB, 2)
        #expect(failureCode(try fixture.start(other, profileB, attempt(2))) != nil)
        // Clearing the record (the lease removal retry) releases it.
        _ = fixture.supervisor.stopForLeaseRemoval(slice.leaseID, journaled: try fixture.journalEngine(slice))
        #expect(await eventually { (try? fixture.journalEngine(slice)) == nil })
        #expect(await eventually { if case .success = (try? fixture.start(other, profileB, attempt(2))) { true } else { false } })
    }

    @Test("simultaneous slice starts are all admitted")
    func simultaneousStarts() throws {
        let fixture = try EngineFixture()
        let leases = try (1...6).map { (n: $0, lease: try fixture.lease(profile($0), $0)) }
        let supervisor = fixture.supervisor, connection = fixture.connection
        let admitted = NSLock()
        nonisolated(unsafe) var results: [Bool] = []
        DispatchQueue.concurrentPerform(iterations: leases.count) { index in
            let entry = leases[index]
            var ok = false
            if let request = try? startRequest(entry.lease, profile: profile(entry.n), attempt: attempt(entry.n)),
               case .success = supervisor.start(request, connection: connection, routeSlice: true) { ok = true }
            admitted.withLock { results.append(ok) }
        }
        #expect(results.count == leases.count && results.allSatisfy { $0 })
    }

    @Test("a slice engine's status is refused on a v2 session, and a slice-only exit reason never reaches one")
    func crossSessionStatus() async throws {
        let fixture = try EngineFixture()
        let slice = try fixture.lease(profileA, 1)
        guard case .success = fixture.supervisor.start(try startRequest(slice, profile: profileA, attempt: attempt(1)),
                                                       connection: fixture.connection, routeSlice: true) else {
            Issue.record("slice start refused"); return
        }
        let status = { (sliceSession: Bool) in
            slice.capabilityBytes.withUnsafeBytes {
                fixture.supervisor.status(profileID: profileA, leaseID: slice.leaseID, attemptID: attempt(1), capability: $0,
                                          routeSliceSession: sliceSession)
            }
        }
        #expect(failureCode(status(false)) == .conflict)
        guard case .success = status(true) else { Issue.record("slice status refused"); return }
        // Stop stays available for cleanup on any session.
        guard case .success = fixture.stop(slice, profileA, attempt(1)) else { Issue.record("stop refused"); return }
    }

    @Test("through two negotiated routers: v2 status of a slice engine is a normal conflict, slice status succeeds, v2 stop works")
    func twoRouters() async throws {
        let fixture = try EngineFixture()
        let slice = HelperRequestRouter(healthProvider: FoundationHealthProvider(), coordinator: fixture.coordinator, engineSupervisor: fixture.supervisor)
        let legacy = HelperRequestRouter(healthProvider: FoundationHealthProvider(), coordinator: fixture.coordinator, engineSupervisor: fixture.supervisor)
        let sliceVersion = PrivilegedIPCWireContract.routeSliceProtocolVersion
        #expect(try negotiate(slice, [1, 2, sliceVersion]) == sliceVersion)
        #expect(try negotiate(legacy, [1, 2]) == 2)
        let lease = try fixture.lease(profileA, 1)
        let started = try WireEnvelopeCodec.decodeResponseFrame(slice.startEngine(
            try startRequest(lease, profile: profileA, attempt: attempt(1)), requestID: RequestID(), protocolVersion: sliceVersion))
        guard case .success = started.body else { Issue.record("slice start refused"); return }
        let capability = Data(lease.capabilityBytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let tuple = "{\"attemptID\":\"\(attempt(1).rawValue)\",\"capability\":\"\(capability)\",\"leaseID\":\"\(lease.leaseID.rawValue)\",\"profileID\":\"\(profileA.rawValue)\"}"
        func reply(_ router: HelperRequestRouter, _ operation: String, _ version: UInt16) throws -> DecodedResponseFrame {
            try WireEnvelopeCodec.decodeResponseFrame(try #require(router.handle(raw(operation, tuple, version: version)).0))
        }
        let legacyStatus = try reply(legacy, "engine.status", 2)
        guard case .failure(let refusal) = legacyStatus.body else { Issue.record("v2 status answered"); return }
        #expect(refusal.code == .conflict && legacyStatus.protocolVersion == 2)
        guard case .success = try reply(slice, "engine.status", sliceVersion).body else { Issue.record("slice status refused"); return }
        guard case .success = try reply(legacy, "engine.stop", 2).body else { Issue.record("v2 stop refused"); return }
        #expect(await eventually { sliceState(fixture, lease, profileA, attempt(1)) == .exited })
    }

    @Test("simultaneous mixed v2 and slice starts never admit a slice engine beside an engine of the other kind")
    func mixedSimultaneousStarts() throws {
        let fixture = try EngineFixture()
        let leases = try (1...8).map { (n: $0, lease: try fixture.lease(profile($0), $0)) }
        let supervisor = fixture.supervisor, connection = fixture.connection
        let lock = NSLock()
        nonisolated(unsafe) var admitted: [Bool] = []  // routeSlice flag of each admitted start
        DispatchQueue.concurrentPerform(iterations: leases.count) { index in
            let entry = leases[index], routeSlice = index % 2 == 0
            if let request = try? startRequest(entry.lease, profile: profile(entry.n), attempt: attempt(entry.n)),
               case .success = supervisor.start(request, connection: connection, routeSlice: routeSlice) {
                lock.withLock { admitted.append(routeSlice) }
            }
        }
        #expect(!admitted.isEmpty)
        // Either only slice engines, or only ordinary engines.
        #expect(admitted.allSatisfy { $0 } || !admitted.contains(true))
    }
}
