import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

/// Accepts connections on an in-process anonymous listener exactly as the
/// live listener does, and keeps each connection's router.
private final class BindingListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    let listener = NSXPCListener.anonymous()
    private let makeRouter: () -> HelperRequestRouter
    private let gate: OpenRequestGate?
    private let lock = NSLock()
    private var accepted: [HelperRequestRouter] = []

    convenience init(coordinator: LeaseCoordinator, gate: OpenRequestGate? = nil) {
        self.init(gate: gate) { HelperServiceFactory.makeRouter(sharing: coordinator) }
    }

    init(gate: OpenRequestGate?, makeRouter: @escaping () -> HelperRequestRouter) {
        self.gate = gate
        self.makeRouter = makeRouter
        super.init()
        listener.delegate = self
        listener.resume()
    }

    var routers: [HelperRequestRouter] { lock.withLock { accepted } }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        let router = makeRouter()
        lock.withLock { accepted.append(router) }
        HelperConnectionBinding.bind(connection, router: router, gate: gate)
        return true
    }
}

private func negotiateFrame() -> Data {
    Data("{\"operation\":\"negotiate\",\"payload\":{\"supportedProtocolVersions\":[1,2]},\"protocolVersion\":0,\"requestID\":\"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\",\"wireEnvelopeVersion\":1}".utf8)
}

/// Sends one frame and suspends until XPC calls exactly one of the reply
/// or the error handler.
private func perform(_ connection: NSXPCConnection, _ frame: Data) async -> Data? {
    await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
        let once = ResumeOnce(continuation)
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in once.resume(nil) } as? PrivilegedIPCService
        guard let proxy else {
            once.resume(nil)
            return
        }
        proxy.perform(frame) { data, _ in once.resume(data) }
    }
}

private final class ResumeOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data?, Never>?

    init(_ continuation: CheckedContinuation<Data?, Never>) {
        self.continuation = continuation
    }

    func resume(_ value: Data?) {
        let pending = lock.withLock {
            defer { continuation = nil }
            return continuation
        }
        pending?.resume(returning: value)
    }
}

@Suite("Helper: connection-bound engine teardown")
struct ConnectionBindingTests {
    /// Over a real XPC connection: the bound router answers, and when the
    /// client goes away the engines that connection's router started are
    /// stopped with `helperStopped`, while another connection's engine runs
    /// on.
    ///
    /// Every wait is an event or a suspending poll with a generous bound,
    /// never a short race: the reply resumes a continuation, and the test's
    /// overall bound is the time limit.
    @Test(.timeLimit(.minutes(1)))
    func invalidatingAConnectionStopsItsEngines() async throws {
        let sandbox = try LeaseStoreSandbox()
        let harness = EngineHarness()
        let coordinator = LeaseCoordinator(
            root: sandbox.root,
            expectedOwnerUID: getuid(),
            random: sandbox.random,
            fileSystem: sandbox.fileSystem,
            engineEnvironment: harness.environment()
        )
        let server = BindingListener(coordinator: coordinator)
        let client = NSXPCConnection(listenerEndpoint: server.listener.endpoint)
        client.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCService.self)
        client.resume()

        let reply = try #require(await perform(client, negotiateFrame()))
        guard case .success = try WireEnvelopeCodec.decodeResponseFrame(reply).body else {
            Issue.record("negotiation over the bound connection failed")
            return
        }
        let router = try #require(server.routers.first)

        let leaseA = try createLease(coordinator, profileA, operationID(1))
        let leaseB = try createLease(coordinator, profileB, operationID(2))
        let supervisor = coordinator.engineSupervisor
        guard case .success = supervisor.start(try startRequest(leaseA, profile: profileA, attempt: attempt(1)), connection: router.connection),
              case .success = supervisor.start(try startRequest(leaseB, profile: profileB, attempt: attempt(2)), connection: EngineConnectionToken())
        else {
            Issue.record("start refused")
            return
        }
        _ = await eventually(timeout: .seconds(50)) { harness.processes.launches.count == 2 }

        client.invalidate()
        #expect(await eventually(timeout: .seconds(50)) {
            engineStatus(supervisor, leaseA, profileA, attempt(1))?.engineState == .exited
        })
        #expect(engineStatus(supervisor, leaseA, profileA, attempt(1))?.exitReason == .helperStopped)
        #expect(engineStatus(supervisor, leaseB, profileB, attempt(2))?.engineState != .exited)
        router.connectionInvalidated()
        server.listener.invalidate()
    }

    /// Two real XPC connections: the second cannot recover the first one's
    /// lease or begin an unregister, until the first one goes away.
    @Test(.timeLimit(.minutes(1)))
    func aSecondConnectionCannotCleanUpTheFirstOnesLease() async throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        let server = BindingListener(coordinator: coordinator)
        defer { server.listener.invalidate() }
        func open() async throws -> NSXPCConnection {
            let client = NSXPCConnection(listenerEndpoint: server.listener.endpoint)
            client.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCService.self)
            client.resume()
            _ = try #require(await perform(client, negotiateFrame()))
            return client
        }
        func ask(_ client: NSXPCConnection, _ operation: PrivilegedIPCOperation, _ payload: JSONValue) async throws -> ResponseBody {
            let frame = WireEnvelopeCodec.encodeRequestFrame(
                requestID: RequestID(), protocolVersion: 2, operation: operation, payload: payload
            )
            return try WireEnvelopeCodec.decodeResponseFrame(try #require(await perform(client, frame))).body
        }
        let owner = try await open()
        let other = try await open()
        defer { other.invalidate() }
        _ = try successResult(try await ask(owner, .leaseCreate, createPayload(profileA, operationID(1))))

        #expect(errorCode(try await ask(other, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .internalFailure)
        #expect(errorCode(try await ask(other, .lifecycleBeginUnregister, beginPayload())) == .conflict)
        #expect(sandbox.leaseDirectoryNames().count == 1)
        #expect(coordinator.currentHealth().mode == .active)

        owner.invalidate()
        // The end arrives on its own; the same request then succeeds.
        #expect(await eventually(timeout: .seconds(50)) {
            errorCode(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == nil
        })
        #expect(sandbox.leaseDirectoryNames().isEmpty)
    }
}

private func engineStatus(_ supervisor: EngineSupervisor, _ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) -> EngineStatusResult? {
    lease.capabilityBytes.withUnsafeBytes {
        if case .success(let status) = supervisor.status(profileID: profile, leaseID: lease.leaseID, attemptID: attemptID, capability: $0) {
            return status
        }
        return nil
    }
}

@Suite("Helper: a start after the connection is invalidated")
struct InvalidatedConnectionStartTests {
    private func negotiatedRouter(_ coordinator: LeaseCoordinator) throws -> HelperRequestRouter {
        let router = HelperServiceFactory.makeRouter(sharing: coordinator)
        let (reply, error) = router.handle(negotiateFrame())
        #expect(error == nil)
        guard case .success = try WireEnvelopeCodec.decodeResponseFrame(try #require(reply)).body else {
            Issue.record("negotiation failed")
            throw LeaseTestError.unexpectedBody
        }
        return router
    }

    private func requestID() -> RequestID {
        RequestID(rawValue: "cccccccc-cccc-4ccc-8ccc-cccccccccccc")!
    }

    /// A12 item 9: once the connection is invalidated, a start that arrives
    /// afterwards is refused and no engine is left running. The control
    /// shows the same start succeeds on a live connection.
    @Test
    func aStartAfterInvalidationLeavesNoEngine() async throws {
        let sandbox = try LeaseStoreSandbox()
        let harness = EngineHarness()
        let coordinator = LeaseCoordinator(
            root: sandbox.root,
            expectedOwnerUID: getuid(),
            random: sandbox.random,
            fileSystem: sandbox.fileSystem,
            engineEnvironment: harness.environment()
        )
        let live = try negotiatedRouter(coordinator)
        let leaseA = try createLease(coordinator, profileA, operationID(1))
        _ = live.startEngine(try startRequest(leaseA, profile: profileA, attempt: attempt(1)), requestID: requestID(), protocolVersion: 2)
        #expect(await eventually { harness.processes.launches.count == 1 }, "control: a live connection starts")

        let closed = try negotiatedRouter(coordinator)
        closed.connectionInvalidated()
        let leaseB = try createLease(coordinator, profileB, operationID(2))
        let reply = closed.startEngine(try startRequest(leaseB, profile: profileB, attempt: attempt(2)), requestID: requestID(), protocolVersion: 2)
        // The engine checks are asserted before the reply is decoded, so
        // they hold whatever the reply says.
        let status = leaseB.capabilityBytes.withUnsafeBytes {
            coordinator.engineSupervisor.status(profileID: profileB, leaseID: leaseB.leaseID, attemptID: attempt(2), capability: $0)
        }
        guard case .failure(.notFound) = status else {
            Issue.record("an engine was registered")
            return
        }
        try await Task.sleep(for: .milliseconds(200))
        #expect(harness.processes.launches.count == 1)
        guard case .failure(let payload) = try WireEnvelopeCodec.decodeResponseFrame(reply).body else {
            Issue.record("expected a refusal")
            return
        }
        #expect(payload.code == .internalFailure)

        // The live connection's engine was registered to that connection:
        // invalidating it stops the engine.
        live.connectionInvalidated()
        #expect(await eventually {
            engineStatus(coordinator.engineSupervisor, leaseA, profileA, attempt(1))?.engineState == .exited
        })
        #expect(engineStatus(coordinator.engineSupervisor, leaseA, profileA, attempt(1))?.exitReason == .helperStopped)
    }
}

// MARK: Engine operations through the router, with the real codec

private let engineRequestID = RequestID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!

private func frame(_ secret: consuming SecretBytes) -> Data {
    secret.withUnsafeBytes { Data($0) }
}

private func startFrame(_ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) throws -> Data {
    let request = try startRequest(lease, profile: profile, attempt: attemptID)
    return frame(try WireEnvelopeCodec.encodeEngineStartRequest(requestID: engineRequestID, protocolVersion: 2, request: request))
}

private func statusFrame(_ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) throws -> Data {
    let request = EngineStatusRequest(
        profileID: profile,
        leaseID: lease.leaseID,
        capability: try LeaseCapability(copying: lease.capabilityBytes),
        attemptID: attemptID
    )
    return frame(try WireEnvelopeCodec.encodeEngineStatusRequest(requestID: engineRequestID, protocolVersion: 2, request: request))
}

private func stopFrame(_ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) throws -> Data {
    let request = EngineStopRequest(
        profileID: profile,
        leaseID: lease.leaseID,
        capability: try LeaseCapability(copying: lease.capabilityBytes),
        attemptID: attemptID
    )
    return frame(try WireEnvelopeCodec.encodeEngineStopRequest(requestID: engineRequestID, protocolVersion: 2, request: request))
}

private func successResult(_ reply: Data?, _ operation: PrivilegedIPCOperation) throws -> JSONValue {
    let decoded = try WireEnvelopeCodec.decodeResponseFrame(try #require(reply))
    #expect(decoded.operation == operation)
    #expect(decoded.protocolVersion == (operation == .negotiate ? 0 : 2))
    guard case .success(let result) = decoded.body else {
        Issue.record("expected success for \(operation.rawValue)")
        throw LeaseTestError.unexpectedBody
    }
    return result
}

@Suite("Helper: engine operations through the bound connection")
struct EngineRoutingOverConnectionTests {
    /// A18 item 19: engine.start and engine.status sent as real frames over
    /// a real XPC connection reach the supervisor through the bound router;
    /// the engine is registered to that connection, so invalidating it
    /// stops the engine. The results decode with the real result decoders.
    @Test(.timeLimit(.minutes(1)))
    func startAndStatusOverTheConnectionAndStopOnInvalidation() async throws {
        let sandbox = try LeaseStoreSandbox()
        let harness = EngineHarness()
        let coordinator = LeaseCoordinator(
            root: sandbox.root,
            expectedOwnerUID: getuid(),
            random: sandbox.random,
            fileSystem: sandbox.fileSystem,
            engineEnvironment: harness.environment()
        )
        let server = BindingListener(coordinator: coordinator)
        let client = NSXPCConnection(listenerEndpoint: server.listener.endpoint)
        client.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCService.self)
        client.resume()
        _ = try successResult(await perform(client, negotiateFrame()), .negotiate)
        let lease = try createLease(coordinator, profileA, operationID(1))

        let started = try ResultPayloadDecoders.decodeEngineStart(
            try successResult(await perform(client, try startFrame(lease, profileA, attempt(1))), .engineStart)
        )
        #expect(started.engineState == .starting)
        #expect(await eventually(timeout: .seconds(50)) { harness.processes.launches.count == 1 })
        let runner = try #require(harness.channels.runners.first)
        _ = await eventually(timeout: .seconds(50)) { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))

        var status = try ResultPayloadDecoders.decodeEngineStatus(
            try successResult(await perform(client, try statusFrame(lease, profileA, attempt(1))), .engineStatus)
        )
        for _ in 0..<500 where status.engineState != .up {
            try await Task.sleep(for: .milliseconds(10))
            status = try ResultPayloadDecoders.decodeEngineStatus(
                try successResult(await perform(client, try statusFrame(lease, profileA, attempt(1))), .engineStatus)
            )
        }
        #expect(status.engineState == .up)
        #expect(status.interfaceName?.rawValue == "utun256")
        #expect(status.metadata == (try metadata()))
        #expect(status.exitReason == nil)

        client.invalidate()
        #expect(await eventually(timeout: .seconds(50)) {
            engineStatus(coordinator.engineSupervisor, lease, profileA, attempt(1))?.engineState == .exited
        })
        #expect(engineStatus(coordinator.engineSupervisor, lease, profileA, attempt(1))?.exitReason == .helperStopped)
        server.listener.invalidate()
    }

    /// engine.stop through the router answers with the real result encoder,
    /// and a stop of an exited engine answers exited. An unknown attempt is
    /// notFound through the codec too.
    @Test(.timeLimit(.minutes(1)))
    func stopThroughTheRouter() async throws {
        let sandbox = try LeaseStoreSandbox()
        let harness = EngineHarness()
        let coordinator = LeaseCoordinator(
            root: sandbox.root,
            expectedOwnerUID: getuid(),
            random: sandbox.random,
            fileSystem: sandbox.fileSystem,
            engineEnvironment: harness.environment()
        )
        let router = HelperServiceFactory.makeRouter(sharing: coordinator)
        _ = try successResult(router.handle(negotiateFrame()).0, .negotiate)
        let lease = try createLease(coordinator, profileA, operationID(1))
        _ = try successResult(router.handle(try startFrame(lease, profileA, attempt(1))).0, .engineStart)
        #expect(await eventually(timeout: .seconds(50)) { harness.processes.launches.count == 1 })

        let stopped = try ResultPayloadDecoders.decodeEngineStop(
            try successResult(router.handle(try stopFrame(lease, profileA, attempt(1))).0, .engineStop)
        )
        #expect(stopped.engineState == .stopping || stopped.engineState == .exited)
        #expect(await eventually(timeout: .seconds(50)) {
            engineStatus(coordinator.engineSupervisor, lease, profileA, attempt(1))?.engineState == .exited
        })
        let again = try ResultPayloadDecoders.decodeEngineStop(
            try successResult(router.handle(try stopFrame(lease, profileA, attempt(1))).0, .engineStop)
        )
        #expect(again.engineState == .exited)

        let unknown = try WireEnvelopeCodec.decodeResponseFrame(try #require(router.handle(try statusFrame(lease, profileA, attempt(9))).0))
        guard case .failure(let payload) = unknown.body else {
            Issue.record("expected notFound")
            return
        }
        #expect(payload.code == .notFound)
    }
}

// MARK: Ending after an update

/// Whether the gate counts a request now. Asking ends nothing.
private func hasOpenRequest(_ gate: OpenRequestGate) -> Bool {
    var wasAsked = false
    gate.endIfIdle(mayEnd: { wasAsked = true; return false }, end: {})
    return !wasAsked
}

/// Answers only once the test lets it.
private struct WaitingHealth: HelperHealthProviding {
    let inside = Locked(0)
    let release = DispatchSemaphore(value: 0)

    func currentHealth() -> HealthResult {
        inside.update { $0 += 1 }
        release.wait()
        return FoundationHealthProvider().currentHealth()
    }
}

private func connect(to server: BindingListener) async throws -> NSXPCConnection {
    let client = NSXPCConnection(listenerEndpoint: server.listener.endpoint)
    client.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCService.self)
    client.resume()
    _ = try successResult(await perform(client, negotiateFrame()), .negotiate)
    return client
}

@Suite("Helper: which requests keep it from ending")
struct CountedRequestTests {
    private static func healthFrame() -> Data {
        WireEnvelopeCodec.encodeRequestFrame(
            requestID: engineRequestID, protocolVersion: 2, operation: .health, payload: PayloadEncoders.healthRequestPayload())
    }

    @Test("a request over a real connection counts until it is answered", .timeLimit(.minutes(1)))
    func untilAnswered() async throws {
        let gate = OpenRequestGate(), health = WaitingHealth()
        let server = BindingListener(gate: gate) { HelperRequestRouter(healthProvider: health) }
        defer { server.listener.invalidate() }
        let client = try await connect(to: server)
        defer { client.invalidate() }
        #expect(await eventually(timeout: .seconds(50)) { !hasOpenRequest(gate) })

        async let reply = perform(client, Self.healthFrame())
        let isInside = await eventually(timeout: .seconds(50)) { health.inside.value == 1 }
        let counts = hasOpenRequest(gate)
        health.release.signal()
        #expect(isInside && counts)
        _ = try successResult(await reply, .health)
        #expect(await eventually(timeout: .seconds(50)) { !hasOpenRequest(gate) })
    }

    @Test("a request counts until its reply has left, not only until it was given")
    func untilSent() {
        let gate = OpenRequestGate(), answers = Locked(0), sent = Locked<(@Sendable () -> Void)?>(nil)
        let export = HelperConnectionExport(router: HelperRequestRouter(), requests: ConnectionRequests(gate: gate)) { sent.set($0) }
        export.perform(negotiateFrame()) { _, _ in answers.update { $0 += 1 } }
        #expect(answers.value == 1 && hasOpenRequest(gate))
        sent.value?()
        #expect(!hasOpenRequest(gate))
    }

    /// The handler holds the router's lock, which the end of the connection
    /// waits for. So here the end always comes second; the other order is in
    /// `endedWhileHandled`.
    @Test("a request whose app goes away while it is handled is counted down in the end", .timeLimit(.minutes(1)))
    func appGone() async throws {
        let gate = OpenRequestGate(), health = WaitingHealth()
        let server = BindingListener(gate: gate) { HelperRequestRouter(healthProvider: health) }
        defer { server.listener.invalidate() }
        // The connection may be used from any thread; its type does not say so.
        nonisolated(unsafe) let client = try await connect(to: server)

        async let reply = perform(client, Self.healthFrame())
        let isInside = await eventually(timeout: .seconds(50)) { health.inside.value == 1 }
        client.invalidate()
        let counts = hasOpenRequest(gate)
        health.release.signal()
        #expect(isInside && counts)
        #expect(await reply == nil)
        #expect(await eventually(timeout: .seconds(50)) { !hasOpenRequest(gate) })
    }

    @Test("a reply that never leaves stops counting when the connection ends, and only once")
    func replyNeverLeft() throws {
        let gate = OpenRequestGate(), requests = ConnectionRequests(gate: gate)
        let entry = try #require(requests.begin())
        requests.answered(entry)
        #expect(hasOpenRequest(gate))
        requests.connectionEnded()
        #expect(!hasOpenRequest(gate))
        // It leaves after all, while another connection's request is open.
        let other = try #require(gate.enter())
        requests.sent(entry)
        requests.connectionEnded()
        #expect(hasOpenRequest(gate))
        other.leave()
        #expect(!hasOpenRequest(gate))
    }

    @Test("what the end of a connection asks of the helper counts until it is done, and is not begun once the helper is ending")
    func endCounts() {
        let gate = OpenRequestGate(), requests = ConnectionRequests(gate: gate)
        var counted: [Bool] = []
        requests.connectionEnded { counted.append(hasOpenRequest(gate)) }
        #expect(counted == [true] && !hasOpenRequest(gate))
        #expect(gate.endIfIdle(mayEnd: { true }, end: {}))
        requests.connectionEnded { counted.append(false) }
        #expect(counted == [true])
    }

    @Test("the end of the connection does not count down a request that is being handled")
    func endedWhileHandled() throws {
        let gate = OpenRequestGate(), requests = ConnectionRequests(gate: gate)
        let entry = try #require(requests.begin())
        requests.connectionEnded()
        #expect(hasOpenRequest(gate))
        requests.answered(entry)
        #expect(!hasOpenRequest(gate))
    }

    @Test("once the helper is ending, a request is neither handled nor answered")
    func afterTheEnd() {
        let gate = OpenRequestGate(), health = WaitingHealth(), answers = Locked(0)
        let export = HelperConnectionExport(router: HelperRequestRouter(healthProvider: health), requests: ConnectionRequests(gate: gate))
        export.perform(negotiateFrame()) { _, _ in answers.update { $0 += 1 } }
        #expect(answers.value == 1)
        #expect(gate.endIfIdle(mayEnd: { true }, end: {}), "a call outside a connection has nothing to wait for")
        health.release.signal()
        export.perform(Self.healthFrame()) { _, _ in answers.update { $0 += 1 } }
        #expect(answers.value == 1 && health.inside.value == 0)
    }
}

@Suite("Helper: it ends after an update, put together as the daemon does it")
struct HelperUpdateWatchTests {
    @Test("a new app in place of the old one ends it, but only once its app is gone and the new one is complete", .timeLimit(.minutes(1)))
    func endToEnd() async throws {
        let app = try ReplacementBundleCheckTests.App()
        defer { withExtendedLifetime(app) {} }
        // Keeps the old file's inode in use, as the running program does.
        let running = try FileHandle(forReadingFrom: app.helper)
        defer { try? running.close() }
        let watch = try #require(HelperUpdateWatch(path: app.helper.path))
        let check = try #require(ReplacementBundleCheck(
            helperPath: watch.path, appRequirement: "identifier \"com.example.zeo-test\"",
            helperRequirement: "identifier \"\(PeerCodeSigningRequirements.helperIdentifier)\""))
        let sandbox = try LeaseStoreSandbox(), coordinator = sandbox.coordinator()
        let clock = Locked(ContinuousClock.now), ends = Locked(0)
        let exit = watch.makeExit(check: check, coordinator: coordinator, now: { clock.value }, end: { ends.update { $0 += 1 } })
        let server = BindingListener(coordinator: coordinator, gate: watch.gate)
        defer { server.listener.invalidate() }
        let client = try await connect(to: server)
        let create = WireEnvelopeCodec.encodeRequestFrame(
            requestID: engineRequestID, protocolVersion: 2, operation: .leaseCreate, payload: createPayload(profileA, operationID(1)))
        _ = try successResult(await perform(client, create), .leaseCreate)
        clock.update { $0 = $0.advanced(by: .seconds(60)) }
        #expect(await onOwnThread { exit.step() } == .original)

        // The new helper's file comes first, the rest of the app later.
        let next = app.folder.appendingPathComponent("next")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/false"), to: next)
        try app.sign(next, PeerCodeSigningRequirements.helperIdentifier)
        try #require(rename(next.path, app.helper.path) == 0)
        #expect(await onOwnThread { exit.step() } == .waitingForApp)
        clock.update { $0 = $0.advanced(by: HelperUpdateWatch.settleTime) }
        #expect(await onOwnThread { exit.step() } == .waitingForWork, "its app still has a lease")
        _ = try successResult(await perform(client, negotiateFrame()), .negotiate)

        client.invalidate()
        #expect(await eventually(timeout: .seconds(50)) { coordinator.hasNothingToLose() })
        #expect(await onOwnThread { exit.step() } == .waitingForApp, "the app is not complete")
        #expect(ends.value == 0)
        try app.sign(app.bundle, "com.example.zeo-test")
        clock.update { $0 = $0.advanced(by: ReplacedHelperExit.firstRecheck) }
        let hasEnded = await onOwnThread {
            let deadline = ContinuousClock.now.advanced(by: .seconds(50))
            while exit.step() != .ended {
                guard ContinuousClock.now < deadline else { return false }
                Thread.sleep(forTimeInterval: 0.005)
            }
            return true
        }
        #expect(hasEnded)
        #expect(ends.value == 1)
        #expect(watch.gate.enter() == nil)
    }

    @Test("without a known file of its own it never ends itself")
    func unknownFile() {
        #expect(HelperUpdateWatch(path: nil) == nil)
        #expect(HelperUpdateWatch(path: "/nonexistent/helper") == nil)
    }
}
