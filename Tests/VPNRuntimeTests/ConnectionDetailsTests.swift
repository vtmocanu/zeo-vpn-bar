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
            gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!, overflow: false)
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
