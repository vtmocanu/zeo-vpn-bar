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
    private let coordinator: LeaseCoordinator
    private let lock = NSLock()
    private var accepted: [HelperRequestRouter] = []

    init(coordinator: LeaseCoordinator) {
        self.coordinator = coordinator
        super.init()
        listener.delegate = self
        listener.resume()
    }

    var routers: [HelperRequestRouter] { lock.withLock { accepted } }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        let router = HelperServiceFactory.makeRouter(sharing: coordinator)
        lock.withLock { accepted.append(router) }
        HelperConnectionBinding.bind(connection, router: router)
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
        // The engine checks come first and do not depend on the reply's
        // encoding, which the codec seam may still stub.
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
