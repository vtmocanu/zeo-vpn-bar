import Foundation
import PrivilegedIPC
import Testing
import VPNCore
import VPNRuntime

private final class DetailsLog: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [RuntimeConnectionDetails] = []
    func record(_ value: RuntimeConnectionDetails) { lock.withLock { values.append(value) } }
    var snapshots: [RuntimeConnectionDetails] { lock.withLock { values } }
}

@Suite("Runtime: current connection details", .timeLimit(.minutes(1)))
struct ConnectionDetailsTests {
    private func metadata() throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "192.0.2.2")!, netmask: IPAddressLiteral(rawValue: "255.255.255.255")!),
            ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
            ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!, overflow: [])
    }

    @Test func detailsAreUpdatedBoundedAndClearedWithoutNewLifecycleStates() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let log = DetailsLog()
        let coordinator = RuntimeCoordinator(profileStore: h.profileStore, credentialStore: h.credentialStore,
            helper: h.helper, adapters: EngineAdapterRegistry(adapters: [h.adapter]), clock: h.clock,
            detailsObserver: { _, details in log.record(details) })
        #expect(await coordinator.connectionDetails(profileID: profile.id) == .empty)
        let attempt = try await coordinator.connect(profileID: profile.id)
        let session = try #require(h.adapter.session(for: attempt))
        let metadata = try metadata()
        let interface = TunnelInterfaceName(rawValue: "utun256")!
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: interface))
        session.emit(.metadataReceived(metadata))
        #expect(await eventually { await coordinator.connectionDetails(profileID: profile.id).metadata == metadata })
        #expect(await coordinator.state(of: profile.id) == .connected(attempt))
        #expect(await coordinator.connectionDetails(profileID: profile.id).interfaceName == interface)
        session.emit(.reconnecting)
        #expect(await eventually { await coordinator.connectionDetails(profileID: profile.id).isReconnecting })
        #expect(await coordinator.state(of: profile.id) == .connected(attempt))
        session.emit(.metadataReceived(metadata))
        #expect(await eventually { !(await coordinator.connectionDetails(profileID: profile.id).isReconnecting) })
        let lines = (1...20).map { EngineDiagnosticLine(rawValue: "diagnostic \($0)")! }
        session.emit(.diagnosticsUpdated(EngineDiagnostics(lines)))
        #expect(await eventually { await coordinator.connectionDetails(profileID: profile.id).diagnostics == Array(lines.suffix(16)) })
        await coordinator.disconnect(profileID: profile.id)
        #expect(await coordinator.connectionDetails(profileID: profile.id) == .empty)
        #expect(log.snapshots.first?.attemptID == attempt)
        #expect(log.snapshots.last == .empty)
        #expect(log.snapshots.allSatisfy { $0.diagnostics.count <= 16 })
    }

    /// Only the connection that is meant, only while it is up and not already
    /// reconnecting; its end is a lost connection, not a sign-in that failed.
    @Test func aFrozenConnectionIsReconnectedOrEndedOnlyWhileItIsTheCurrentOne() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let coordinator = RuntimeCoordinator(profileStore: h.profileStore, credentialStore: h.credentialStore,
            helper: h.helper, adapters: EngineAdapterRegistry(adapters: [h.adapter]), clock: h.clock)
        let attempt = try await coordinator.connect(profileID: profile.id)
        let session = try #require(h.adapter.session(for: attempt))
        #expect(await !coordinator.reconnectFrozen(profileID: profile.id, attemptID: attempt))
        let metadata = try metadata()
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        session.emit(.metadataReceived(metadata))
        #expect(await eventually { await coordinator.connectionDetails(profileID: profile.id).metadata == metadata })
        #expect(await !coordinator.reconnectFrozen(profileID: profile.id, attemptID: AttemptID()))
        await coordinator.endFrozen(profileID: profile.id, attemptID: AttemptID())
        #expect(session.reconnectCount == 0 && session.stopCount == 0)
        #expect(await coordinator.reconnectFrozen(profileID: profile.id, attemptID: attempt))
        #expect(session.reconnectCount == 1)
        session.emit(.reconnecting)
        #expect(await eventually { await coordinator.connectionDetails(profileID: profile.id).isReconnecting })
        #expect(await !coordinator.reconnectFrozen(profileID: profile.id, attemptID: attempt))
        await coordinator.endFrozen(profileID: profile.id, attemptID: attempt)
        #expect(session.reconnectCount == 1)
        #expect(await coordinator.state(of: profile.id) == .connected(attempt))
        session.emit(.metadataReceived(metadata))
        #expect(await eventually { !(await coordinator.connectionDetails(profileID: profile.id).isReconnecting) })
        await coordinator.endFrozen(profileID: profile.id, attemptID: attempt)
        #expect(session.stopCount == 1)
        guard case .failed(let cause) = await coordinator.state(of: profile.id) else { Issue.record("expected failed"); return }
        #expect(cause == RuntimeFailureCause(.gatewayUnreachable))
    }

    /// The engine's order at the first up: a connected state never shows
    /// without the settings it came with.
    @Test func settingsThatArriveBeforeTheTunnelIsUpAreKeptForTheSameAttempt() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let log = DetailsLog()
        let coordinator = RuntimeCoordinator(profileStore: h.profileStore, credentialStore: h.credentialStore,
            helper: h.helper, adapters: EngineAdapterRegistry(adapters: [h.adapter]), clock: h.clock,
            detailsObserver: { _, details in log.record(details) })
        let attempt = try await coordinator.connect(profileID: profile.id)
        let session = try #require(h.adapter.session(for: attempt))
        let metadata = try metadata()
        let interface = TunnelInterfaceName(rawValue: "utun256")!
        session.emit(.authenticated)
        session.emit(.metadataReceived(metadata))
        session.emit(.tunnelUp(interfaceName: interface))
        #expect(await eventually { await coordinator.state(of: profile.id) == .connected(attempt) })
        let details = await coordinator.connectionDetails(profileID: profile.id)
        #expect(details.attemptID == attempt && details.metadata == metadata && details.interfaceName == interface)
        // Never the interface without the settings.
        #expect(log.snapshots.allSatisfy { $0.interfaceName == nil || $0.metadata == metadata })
        await coordinator.disconnect(profileID: profile.id)
    }

    @Test func aStaleAttemptCannotOverwriteTheNewAttemptsDetails() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let first = try await h.coordinator.connect(profileID: profile.id)
        let old = try #require(h.adapter.session(for: first))
        await h.coordinator.disconnect(profileID: profile.id)
        let second = try await h.coordinator.connect(profileID: profile.id)
        old.emitRaw(EngineEvent(attemptID: second, kind: .metadataReceived(try metadata())))
        #expect(await h.coordinator.connectionDetails(profileID: profile.id).attemptID == second)
        #expect(await h.coordinator.connectionDetails(profileID: profile.id).metadata == nil)
        await h.coordinator.disconnect(profileID: profile.id)
    }
}
