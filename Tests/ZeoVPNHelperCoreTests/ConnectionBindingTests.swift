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

/// Sends one frame and waits for the reply.
private func perform(_ connection: NSXPCConnection, _ frame: Data) -> Data? {
    let done = DispatchSemaphore(value: 0)
    let box = ReplyBox()
    let proxy = connection.remoteObjectProxyWithErrorHandler { _ in done.signal() } as? PrivilegedIPCService
    proxy?.perform(frame) { data, _ in
        box.set(data)
        done.signal()
    }
    _ = done.wait(timeout: .now() + 5)
    return box.value
}

private final class ReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?
    func set(_ value: Data?) { lock.withLock { data = value } }
    var value: Data? { lock.withLock { data } }
}

@Suite("Helper: connection-bound engine teardown")
struct ConnectionBindingTests {
    /// Over a real XPC connection: the bound router answers, and when the
    /// client goes away the engines that connection's router started are
    /// stopped with `helperStopped`, while another connection's engine runs
    /// on.
    @Test
    func invalidatingAConnectionStopsItsEngines() throws {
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

        let reply = try #require(perform(client, negotiateFrame()))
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
        _ = eventually { harness.processes.launches.count == 2 }

        client.invalidate()
        #expect(eventually {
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
