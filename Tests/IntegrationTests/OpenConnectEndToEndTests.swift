import Foundation
import PrivilegedIPC
import Testing
import VPNCore
import VPNRuntime

@Suite("Integration: real OpenConnect app-to-helper engine", .serialized, .timeLimit(.minutes(1)))
struct OpenConnectEndToEndTests {
    @Test("password auth and real tunnel cross the client, codec, router and supervisor")
    func passwordJourney() async throws {
        let gateway = try EngineGateway()
        let world = try await OpenConnectRuntimeStack.make(gateway: gateway)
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
            #expect(gateway.sawPassword)
            #expect(gateway.sawCookie)
            #expect(world.sandbox.wire.exchanges.contains { $0.operation == .engineStart })
            #expect(world.sandbox.wire.exchanges.contains { $0.operation == .engineStatus })
            await world.coordinator.disconnect(profileID: world.profileID)
            try #require(await eventually {
                await world.coordinator.state(of: world.profileID) == .disconnected
                    && world.processes.activeCount == 0 && interface.isClosed
            }, "Disconnect did not complete the runner/interface teardown")
            #expect(interface.addressesRemoved)
            #expect(world.sandbox.health.activeLeaseCount == 0)
            try gateway.finish()
        } catch {
            await world.coordinator.disconnect(profileID: world.profileID)
            world.sandbox.router.connectionInvalidated()
            try gateway.finish()
            throw error
        }
    }
}
