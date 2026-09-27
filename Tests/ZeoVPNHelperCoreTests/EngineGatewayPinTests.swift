import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The gateway `engine.start` pinned is the one the helper checks runner
// metadata against. Doubles only.

private let otherGateway = IPAddressLiteral(rawValue: "203.0.113.2")!

@Suite("Helper: the pinned gateway")
struct EngineGatewayPinTests {
    /// The integrated audit's demonstration: B's runner reports a gateway
    /// other than the pinned one, with the pinned gateway (also A's) as its
    /// interface address. B ends as a protocol violation and nothing is
    /// applied on its interface; A stays up.
    @Test
    func aRunnerReportingAnotherGatewayIsAProtocolViolationAndNothingIsApplied() async throws {
        let fixture = try EngineFixture()
        let leaseA = try fixture.lease(profileA, 1)
        let leaseB = try fixture.lease(profileB, 2)
        _ = try await fixture.startUp(leaseA, profileA, attempt(1))
        _ = try fixture.start(leaseB, profileB, attempt(2))
        let runner = try #require(await fixture.launchedRunner(1))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: fixtureGateway.rawValue, gateway: IPAddressLiteral(rawValue: "198.51.100.99")!)))

        #expect(await eventually { fixture.state(leaseB, profileB, attempt(2)) == .exited })
        #expect(fixture.exitReason(leaseB, profileB, attempt(2)) == .some(.engineCrashed))
        #expect(runner.exit == .signaled(SIGKILL))
        let interfaceB = try #require(fixture.harness.interfaces.openedInterfaces.last)
        #expect(interfaceB.applied == nil)
        #expect(fixture.state(leaseA, profileA, attempt(1)) == .up)
    }

    /// A mismatched gateway alone, with a harmless address, is the same
    /// violation.
    @Test
    func aMismatchedGatewayWithAHarmlessAddressIsStillAViolation() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(gateway: otherGateway)))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.engineCrashed))
        #expect(fixture.harness.interfaces.openedInterfaces.first?.applied == nil)
    }

    /// After a reconnect, metadata naming another gateway is a violation
    /// too, even with the applied address unchanged.
    @Test
    func aReconnectReportingAnotherGatewayIsAProtocolViolation() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.push(.reconnecting)
        runner.push(.metadata(try metadata(gateway: otherGateway)))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.engineCrashed))
    }

    /// B is pinned to its own gateway and reports it honestly, but asks for
    /// A's pinned gateway as its interface address: the cross-engine check
    /// refuses it, whether or not A is up yet.
    @Test(arguments: [true, false])
    func anotherLiveEnginesPinnedGatewayIsNeverApplied(firstIsUp: Bool) async throws {
        let fixture = try EngineFixture()
        let leaseA = try fixture.lease(profileA, 1)
        let leaseB = try fixture.lease(profileB, 2)
        if firstIsUp {
            _ = try await fixture.startUp(leaseA, profileA, attempt(1))
        } else {
            _ = try fixture.start(leaseA, profileA, attempt(1))
            _ = await fixture.launchedRunner(0)
        }
        _ = try fixture.start(leaseB, profileB, attempt(2), gateway: otherGateway)
        let runner = try #require(await fixture.launchedRunner(1))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: fixtureGateway.rawValue, gateway: otherGateway)))

        #expect(await eventually { fixture.state(leaseB, profileB, attempt(2)) == .exited })
        #expect(fixture.exitReason(leaseB, profileB, attempt(2)) == .some(.invalidMetadata))
        let interfaceB = try #require(fixture.harness.interfaces.openedInterfaces.last)
        #expect(interfaceB.applied == nil)
        #expect(fixture.state(leaseA, profileA, attempt(1)) == (firstIsUp ? .up : .starting))
    }

    /// The same address is accepted once A has exited: only live engines'
    /// gateways are excluded.
    @Test
    func anExitedEnginesGatewayIsNoLongerExcluded() async throws {
        let fixture = try EngineFixture()
        let leaseA = try fixture.lease(profileA, 1)
        let leaseB = try fixture.lease(profileB, 2)
        _ = try await fixture.startUp(leaseA, profileA, attempt(1))
        _ = fixture.stop(leaseA, profileA, attempt(1))
        #expect(await eventually { fixture.state(leaseA, profileA, attempt(1)) == .exited })
        _ = try fixture.start(leaseB, profileB, attempt(2), gateway: otherGateway)
        let runner = try #require(await fixture.launchedRunner(1))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: fixtureGateway.rawValue, gateway: otherGateway)))
        #expect(await eventually { fixture.state(leaseB, profileB, attempt(2)) == .up })
    }
}
