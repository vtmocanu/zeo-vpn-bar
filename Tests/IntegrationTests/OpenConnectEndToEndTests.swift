import Foundation
import PrivilegedIPC
import Testing
import VPNCore
import VPNRuntime
import Darwin
import os
@testable import ProfileStore
@testable import ZeoVPNHelperCore

@Suite("Integration: real OpenConnect app-to-helper engine", .serialized,
       .timeLimit(.minutes(EngineJourneyBudget.testMinutes)))
struct OpenConnectEndToEndTests {
    static func connected(_ world: OpenConnectRuntimeStack, id: ProfileID? = nil) async throws -> AttemptID {
        let id = id ?? world.profileID
        let attempt = try await world.coordinator.connect(profileID: id)
        let reached = await eventually { await world.coordinator.state(of: id) == .connected(attempt) }
        let state = await world.coordinator.state(of: id)
        try #require(reached, "Observed runtime state: \(state)")
        return attempt
    }

    static func clean(_ world: OpenConnectRuntimeStack, id: ProfileID? = nil) async throws {
        await world.coordinator.disconnect(profileID: id ?? world.profileID)
        try #require(await eventually { world.processes.activeCount == 0 })
        #expect(world.processes.unknownPIDPolls.isEmpty)
    }
    @Test("password auth and real tunnel cross the client, codec, router and supervisor")
    func passwordJourney() async throws {
        let gateway = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        let logs = try await LaneConsoleCapture.begin(absent: [Data(EngineGateway.password.utf8), Data(EngineGateway.cookie.utf8)], name: .password)
        logs.writeAnchor()
        defer {
            world.processes.cleanUp()
            world.interfaces.opened.forEach { $0.close() }
        }
        gateway.start()
        do {
            let attempt = try await world.coordinator.connect(profileID: world.profileID)
            let connected = await eventually {
                await world.coordinator.state(of: world.profileID) == .connected(attempt)
            }
            let observedState = await world.coordinator.state(of: world.profileID)
            let observedDetails = await world.coordinator.connectionDetails(profileID: world.profileID)
            try #require(connected,
                "Runtime state: \(observedState); details: \(observedDetails); password: \(gateway.sawPassword); cookie: \(gateway.sawCookie)")
            let details = await world.coordinator.connectionDetails(profileID: world.profileID)
            #expect(details.interfaceName?.rawValue == "utun256")
            #expect(details.metadata?.ipv4?.address.rawValue == "192.0.2.10")
            #expect(details.metadata?.dnsServers.map(\.rawValue) == ["192.0.2.53"])
            #expect(details.metadata?.defaultDomain?.rawValue == "example.com")
            let interface = try #require(world.interfaces.opened.first)
            #expect(interface.applied?.0?.rawValue == "192.0.2.10")
            #expect(interface.applied?.2 == 1_400)
            #expect(world.processes.launchedPIDs.count == 1)
            #expect(world.processes.activeCount == 1)
            try await world.auditConnectedState()
            #expect(gateway.sawPassword)
            #expect(gateway.sawCookie)
            #expect(world.sandbox.wire.exchanges.contains { $0.operation == .engineStart })
            #expect(world.sandbox.wire.exchanges.contains { $0.operation == .engineStatus })
            #if ZEOVPN_ROUTE_SLICE
            // The pushed include is applied on the tunnel's own interface.
            let routes = try #require(world.routes)
            let tunnelIndex = try #require(IntegrationInterfacePresence.index(of: interface.name.rawValue))
            #expect(routes.rows.contains { $0.prefix.rawValue == EngineGateway.routeSliceInclude
                && $0.interfaceIndex == tunnelIndex })
            #endif
            await world.coordinator.disconnect(profileID: world.profileID)
            try #require(await eventually {
                await world.coordinator.state(of: world.profileID) == .disconnected
                    && world.processes.activeCount == 0 && interface.isClosed
            }, "Disconnect did not complete the runner/interface teardown")
            #expect(interface.addressesRemoved)
            #expect(world.processes.unknownPIDPolls.isEmpty)
            #expect(!world.sandbox.coordinator.isQuarantined(34_000))
            #expect(world.sandbox.health.activeLeaseCount == 0)
            #if ZEOVPN_ROUTE_SLICE
            // Tunnel routes go with their interface (NetworkOwnership); the
            // release proved the interface absent before reporting done.
            #expect(routes.rows.isEmpty, "Routes left after teardown: \(routes.rows)")
            #endif
            // After the disconnect, so that what it recorded is searched too.
            try await world.auditSentinels()
            try gateway.finish()
            try SentinelScanner.check(try await logs.finish(), absent: [
                Data(EngineGateway.password.utf8), Data(EngineGateway.cookie.utf8),
            ], name: "app/helper stdout and stderr")
        } catch {
            await world.coordinator.disconnect(profileID: world.profileID)
            world.sandbox.router.connectionInvalidated()
            try gateway.finish()
            throw error
        }
    }

    @Test("a real GlobalProtect _challenge response reaches a real helper tunnel")
    func globalProtectChallenge() async throws {
        let gateway = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        let logs = try await LaneConsoleCapture.begin(absent: [Data(EngineGateway.password.utf8), Data(EngineGateway.answer.utf8), Data(EngineGateway.cookie.utf8)], name: .challenge)
        logs.writeAnchor()
        defer { world.processes.cleanUp() }
        try await world.addProfile(gateway: gateway, id: world.profileID, engineProtocol: .globalProtect)
        gateway.start(.globalProtectChallenge)
        let start = Task { try await world.coordinator.connect(profileID: world.profileID) }
        try #require(await eventually {
            if case .waitingForAuthentication(_, .engineChallenge) = await world.coordinator.state(of: world.profileID) { return true }
            return false
        })
        guard case .waitingForAuthentication(let attempt, .engineChallenge(let form)) = await world.coordinator.state(of: world.profileID) else {
            Issue.record("The observed challenge ended before it was answered"); return
        }
        #expect(form.formID.rawValue == "_challenge")
        #expect(form.message?.contains("Second factor") == true)
        #expect(form.message?.contains(EngineGateway.password) == false)
        var response = ChallengeResponse(promptID: form.promptID)
        try response.setText(SecretBytes(copying: Array(EngineGateway.answer.utf8)), for: form.fields[0].name)
        try await world.coordinator.submitChallengeResponse(profileID: world.profileID,
            attemptID: attempt, promptID: form.promptID, response: response)
        #expect(try await start.value == attempt)
        try #require(await eventually { await world.coordinator.state(of: world.profileID) == .connected(attempt) })
        #expect(gateway.sawPassword && gateway.sawAnswer && gateway.sawCookie)
        try await world.auditConnectedState()
        try await Self.clean(world)
        try await world.auditSentinels()
        try gateway.finish()
        try SentinelScanner.check(try await logs.finish(), absent: [Data(EngineGateway.password.utf8),
            Data(EngineGateway.answer.utf8), Data(EngineGateway.cookie.utf8)], name: "challenge app/helper logs")
    }

    @Test("a legacy encrypted identity imports and authenticates both real runner modes")
    func clientCertificate() async throws {
        let gateway = try EngineGateway(rsa: true)
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        let logs = try await LaneConsoleCapture.begin(absent: [Data(EngineGateway.password.utf8), Data(EngineGateway.passphrase.utf8), Data(EngineGateway.cookie.utf8)], name: .certificate)
        logs.writeAnchor()
        defer { world.processes.cleanUp() }
        let source = URL(fileURLWithPath: world.sandbox.base).appendingPathComponent("source.p12")
        try gateway.identity(at: source)
        let identity = try await world.profileStore.importClientIdentity(from: source,
            passphrase: SecretBytes(copying: Array(EngineGateway.passphrase.utf8))).id
        let encrypted = try Data(contentsOf: source)
        logs.addMarker(encrypted)
        try await world.addProfile(gateway: gateway, id: world.profileID, identity: identity)
        gateway.start()
        _ = try await Self.connected(world)
        // Each successful read requires TLS client verification in C when the
        // fixture requires identity: initial auth, password submit, tunnel.
        #expect(gateway.clientCertificateRequests == 3)
        #expect(world.identityFiles.ownerRequests == [.init(uid: 34_000, gid: 34_000, accepted: true)])
        let file = try #require(world.identityFiles.identityFiles.first)
        #expect(file.actualOwner == getuid())
        #expect(file.mode == 0o400)
        #expect(file.bytes == encrypted)
        try await world.auditConnectedState(encryptedCopies: [source: encrypted, world.paths.identityFile(identity): encrypted])
        try await Self.clean(world)
        #expect(world.interfaces.opened.allSatisfy { $0.isClosed && $0.addressesRemoved })
        let leaseFiles = try FileManager.default.contentsOfDirectory(atPath: world.sandbox.root + "/leases")
        #expect(leaseFiles.isEmpty)
        try await world.auditSentinels(encryptedCopies: [source: encrypted, world.paths.identityFile(identity): encrypted])
        try gateway.finish()
        try SentinelScanner.check(try await logs.finish(), absent: [Data(EngineGateway.password.utf8),
            Data(EngineGateway.passphrase.utf8), Data(EngineGateway.cookie.utf8),
            Data(EngineGateway.answer.utf8), encrypted], name: "certificate app/helper logs")
    }

    @Test("the generated PBES2 identity retains the measured macOS import refusal")
    func pbES2ImportResidual() async throws {
        let gateway = try EngineGateway(rsa: true)
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        let source = URL(fileURLWithPath: world.sandbox.base).appendingPathComponent("pbes2.p12")
        try gateway.identity(at: source, legacy: false)
        do {
            _ = try await world.profileStore.importClientIdentity(from: source,
                passphrase: SecretBytes(copying: Array(EngineGateway.passphrase.utf8)))
            Issue.record("PBES2 import succeeded; reassess the recorded platform residual")
        } catch let error as ClientIdentityError {
            #expect(error == .notPKCS12)
        }
    }

    @Test("two profiles share one helper and stop without affecting each other")
    func concurrentProfiles() async throws {
        let timingStart = ContinuousClock.now
        func timing(_ phase: String) {
            if ProcessInfo.processInfo.environment["ZEOVPN_AUDIT_TIMING"] == "1" {
                print("concurrent journey \(phase): \(timingStart.duration(to: .now))")
            }
        }
        let first = try EngineGateway()
        let second = try EngineGateway(profile: .b)
        let world = try await OpenConnectRuntimeStack.make(gateway: first)
        defer { world.processes.cleanUp() }
        try await world.addProfile(gateway: second, id: IntegrationFixtures.idB)
        first.start(address: "192.0.2.10")
        second.start(address: "192.0.2.11")
        async let a = Self.connected(world)
        async let b = Self.connected(world, id: IntegrationFixtures.idB)
        let (attemptA, attemptB) = try await (a, b)
        timing("both-connected")
        #expect(attemptA != attemptB)
        let detailsA = await world.coordinator.connectionDetails(profileID: world.profileID)
        let detailsB = await world.coordinator.connectionDetails(profileID: IntegrationFixtures.idB)
        #expect(detailsA.interfaceName != detailsB.interfaceName)
        #expect(detailsA.metadata?.ipv4?.address.rawValue == "192.0.2.10")
        #expect(detailsB.metadata?.ipv4?.address.rawValue == "192.0.2.11")
        #expect(world.processes.activeCount == 2)
        try await world.auditSentinels()
        timing("first-audit-complete")
        await world.coordinator.disconnect(profileID: world.profileID)
        timing("first-disconnect-complete")
        #expect(await world.coordinator.state(of: IntegrationFixtures.idB) == .connected(attemptB))
        #expect(world.processes.activeCount == 1)
        try first.finish()
        try await Self.clean(world, id: IntegrationFixtures.idB)
        timing("second-disconnect-complete")
        #expect(world.sandbox.health.activeLeaseCount == 0)
        try await world.auditSentinels()
        timing("second-audit-complete")
        try second.finish()
    }

    @Test("cancel while real auth waits reaps its child without starting a helper engine")
    func stopDuringAuthentication() async throws {
        let gateway = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        defer { world.processes.cleanUp() }
        gateway.start(.holdPassword)
        let start = Task { try await world.coordinator.connect(profileID: world.profileID) }
        try #require(await eventually { gateway.sawPassword })
        await world.coordinator.disconnect(profileID: world.profileID)
        _ = try await start.value
        #expect(await world.coordinator.state(of: world.profileID) == .failed(.userCancelled))
        #expect(world.processes.launchedPIDs.isEmpty)
        #expect(!world.sandbox.wire.exchanges.contains { $0.operation == .engineStart })
        #expect(world.sandbox.health.activeLeaseCount == 0)
        try await world.auditSentinels()
        // The audit's own control: with a planted secret it must fail this
        // test, before the test ends and for no other reason.
        try Data(EngineGateway.password.utf8).write(to: URL(fileURLWithPath: world.sandbox.base).appendingPathComponent("planted"))
        try await withKnownIssue("a planted secret is found") {
            try await world.auditSentinels()
        } matching: { issue in
            issue.comments.contains { $0.rawValue == "Secret in persistent file" }
        }
        try gateway.finish()
    }

    @Test("invalidating the real app connection stops the helper's real tunnel child")
    func connectionInvalidation() async throws {
        let gateway = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        defer { world.processes.cleanUp() }
        gateway.start()
        _ = try await Self.connected(world)
        world.sandbox.reconnect()
        try #require(await eventually {
            world.processes.activeCount == 0 && world.interfaces.opened.allSatisfy(\.isClosed)
        })
        #expect(world.processes.unknownPIDPolls.isEmpty)
        try await Self.finishInvalidatedConnection(world, gateway: gateway)
    }

    private static func finishInvalidatedConnection(
        _ world: OpenConnectRuntimeStack, gateway: EngineGateway,
        beforeDisconnect: @Sendable () -> Void = {}, beforeAudit: @Sendable () -> Void = {}
    ) async throws {
        func disconnect() async {
            beforeDisconnect()
            await world.coordinator.disconnect(profileID: world.profileID)
        }
        await disconnect()
        beforeAudit()
        try await world.auditSentinels()
        try gateway.finish()
    }

    @Test("connection invalidation audits only after cleanup persistence finishes")
    func connectionInvalidationAuditWaitsForPersistence() async throws {
        let gate = CleanupAuditWriteGate()
        let gateway = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway, makeProfileStore: { paths in
            ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: gate.observe))
        })
        defer { gate.open(); world.processes.cleanUp() }
        gateway.start()
        _ = try await Self.connected(world)
        gate.arm()
        world.sandbox.reconnect()
        try #require(await eventually {
            world.processes.activeCount == 0 && world.interfaces.opened.allSatisfy(\.isClosed)
        })
        try #require(await eventually { gate.arrived })
        #expect(!gate.renamed)

        try await Self.finishInvalidatedConnection(world, gateway: gateway, beforeDisconnect: {
            #expect(!gate.auditStarted, "Stopped helper resources do not imply quiescent persistence")
            #expect(!gate.renamed)
            gate.recordFinalizationStart()
            gate.open()
        }, beforeAudit: {
            gate.recordAuditStart()
            #expect(gate.finalizationStarted, "The disconnect barrier must precede the full audit")
            #expect(gate.renamed, "Persistence must finish before the full audit starts")
        })
        #expect(gate.auditStarted && gate.renamed)
        #expect(world.processes.unknownPIDPolls.isEmpty)
    }

    @Test("a transport refusal tries the next endpoint and reaches a real helper tunnel")
    func endpointFailover() async throws {
        let refused = try EngineGateway(refusalLease: true)
        try refused.refuseConnections()
        let gateway = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        defer { world.processes.cleanUp() }
        try await world.addProfile(gateway: gateway, id: world.profileID, endpoints: [refused.endpoint, gateway.endpoint])
        gateway.start()
        _ = try await Self.connected(world)
        #expect(gateway.sawPassword && gateway.sawCookie)
        try await world.auditConnectedState()
        // The control for a search after the disconnect: a secret recorded while
        // it stops the engine is found, once by each of the two checks of such a
        // request. Any other finding still fails this test.
        world.sandbox.wire.plant(Data(EngineGateway.answer.utf8), after: .engineStop)
        try await Self.clean(world)
        #expect(!world.sandbox.wire.isPlantOwed)
        let found = OSAllocatedUnfairLock(initialState: [String]())
        try await withKnownIssue("a secret recorded during the disconnect is found") {
            try await world.auditSentinels()
        } matching: { issue in
            guard let comment = issue.comments.first?.rawValue,
                  ["Secret in helper request", "Secret in non-start helper request"].contains(comment) else { return false }
            found.withLock { $0.append(comment) }
            return true
        }
        #expect(found.withLock { $0.sorted() } == ["Secret in helper request", "Secret in non-start helper request"])
        try gateway.finish()
    }

    @Test("a wrong full pin rejects the CA-verified fixture before HTTP and never visits standby")
    func wrongPinIsTerminal() async throws {
        let gateway = try EngineGateway()
        let standby = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        try #require(pin != gateway.pin)
        try await world.addProfile(gateway: gateway, id: world.profileID,
            endpoints: [gateway.endpoint, standby.endpoint], pins: [pin])
        try standby.monitor()
        gateway.start(.wrongPin)
        _ = try await world.coordinator.connect(profileID: world.profileID)
        try #require(await eventually { await world.coordinator.state(of: world.profileID) == .failed(.pinMismatch) })
        #expect(try standby.finishMonitor() == 0)
        #expect(!gateway.sawPassword && !gateway.sawCookie)
        #expect(world.processes.launchedPIDs.isEmpty)
        #expect(!world.sandbox.wire.exchanges.contains { $0.operation == .engineStart })
        try await world.auditSentinels()
        try gateway.finish()
        await world.coordinator.disconnect(profileID: world.profileID)
    }

    @Test("real tunnel cookie rejection reaches runtime sessionRejected and cleans the helper engine")
    func rejectedTunnelCookie() async throws {
        let gateway = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
        defer { world.processes.cleanUp() }
        gateway.start(tunnelStatus: 401)
        _ = try await world.coordinator.connect(profileID: world.profileID)
        try #require(await eventually { await world.coordinator.state(of: world.profileID) == .failed(.sessionRejected) })
        #expect(gateway.sawPassword && gateway.sawCookie)
        try await world.auditSentinels()
        try await Self.clean(world)
        #expect(world.interfaces.opened.allSatisfy { $0.isClosed })
        try gateway.finish()
    }
}

/// Pauses only the armed cleanup write; every wait remains bounded and teardown
/// releases it even when a readiness assertion fails.
private final class CleanupAuditWriteGate: @unchecked Sendable {
    private enum Failure: Error { case timedOut }
    private let condition = NSCondition()
    private var armed = false
    private var arrivedValue = false
    private var released = false
    private var renamedValue = false
    private var finalizationStartedValue = false
    private var auditStartedValue = false

    var arrived: Bool { condition.withLock { arrivedValue } }
    var renamed: Bool { condition.withLock { renamedValue } }
    var finalizationStarted: Bool { condition.withLock { finalizationStartedValue } }
    var auditStarted: Bool { condition.withLock { auditStartedValue } }

    func arm() { condition.withLock { armed = true } }
    func recordFinalizationStart() { condition.withLock { finalizationStartedValue = true } }
    func recordAuditStart() { condition.withLock { auditStartedValue = true } }
    func open() {
        condition.withLock {
            released = true
            condition.broadcast()
        }
    }

    func observe(_ phase: AtomicFileWriter.Phase) throws {
        condition.lock()
        defer { condition.unlock() }
        guard armed else { return }
        switch phase {
        case .afterTempWrite:
            arrivedValue = true
            let deadline = Date().addingTimeInterval(30)
            while !released {
                guard condition.wait(until: deadline) else { throw Failure.timedOut }
            }
        case .afterRename:
            renamedValue = true
            armed = false
        case .beforeRename, .directorySync:
            break
        }
    }
}
