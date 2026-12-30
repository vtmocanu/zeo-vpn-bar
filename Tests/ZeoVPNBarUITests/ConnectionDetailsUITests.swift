import AppKit
import Foundation
import PrivilegedIPC
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("Connection details UI", .timeLimit(.minutes(1)))
@MainActor
struct ConnectionDetailsUITests {
    static func metadata(address: String = "192.0.2.20") throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: address)!, netmask: IPAddressLiteral(rawValue: "255.255.255.0")!),
            ipv6: IPv6Assignment(address: IPAddressLiteral(rawValue: "2001:db8::20")!, prefixLength: 64), mtu: 1_400,
            dnsServers: [IPAddressLiteral(rawValue: "192.0.2.53")!, IPAddressLiteral(rawValue: "2001:db8::53")!],
            defaultDomain: DNSDomain(rawValue: "default.example.com"),
            splitDNSDomains: [DNSDomain(rawValue: "first.example.com")!, DNSDomain(rawValue: "second.example.com")!],
            ipv4SplitInclude: [IPPrefix(rawValue: "198.51.100.0/24")!],
            ipv4SplitExclude: [IPPrefix(rawValue: "203.0.113.0/24")!],
            ipv6SplitInclude: [IPPrefix(rawValue: "2001:db8:1::/64")!],
            ipv6SplitExclude: [IPPrefix(rawValue: "2001:db8:2::/64")!],
            gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.10")!, overflow: .searchDomains
        )
    }

    @Test("two profiles mirror the latest details in runtime order and clear interface, metadata and diagnostics on attempt end")
    func observerOrderAndClear() async throws {
        let profiles = try [UIFixtures.profile("Profile A"), UIFixtures.profile("Profile B")]
        let h = try await M8UIHarness.make(profiles: profiles)
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        #expect(h.model.connectionDetails.values.allSatisfy { $0 == .empty })
        for profile in profiles { await h.model.connect(profile.id) }
        let aID = try #require(await h.model.coordinator.state(of: profiles[0].id).attemptID)
        let bID = try #require(await h.model.coordinator.state(of: profiles[1].id).attemptID)
        #expect(await eventually { h.engine.session(aID) != nil && h.engine.session(bID) != nil })
        let a = try #require(h.engine.session(aID))
        let b = try #require(h.engine.session(bID))
        a.emit(.authenticated)
        b.emit(.authenticated)
        a.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        b.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun257")!))
        a.emit(.metadataReceived(try Self.metadata()))
        b.emit(.metadataReceived(try Self.metadata(address: "192.0.2.21")))
        a.emit(.diagnosticsUpdated(EngineDiagnostics((1...20).map { EngineDiagnosticLine(rawValue: "diagnostic-\($0) **literal**")! })))
        a.emit(.reconnecting)
        #expect(await eventually { h.model.connectionDetails[profiles[0].id]?.isReconnecting == true })
        #expect(await h.wait(profiles[0].id, for: .connected(aID)))
        #expect(await h.wait(profiles[1].id, for: .connected(bID)))
        let details = try #require(h.model.connectionDetails[profiles[0].id])
        #expect(details.attemptID == aID)
        #expect(details.interfaceName?.rawValue == "utun256")
        let expectedMetadata = try Self.metadata()
        #expect(details.metadata == expectedMetadata)
        #expect(details.diagnostics.count == 16)
        #expect(details.diagnostics.first?.rawValue == "diagnostic-5 **literal**")
        #expect(h.model.connectionDetails[profiles[1].id]?.interfaceName?.rawValue == "utun257")
        #expect(h.model.connectionDetails[profiles[1].id]?.diagnostics.isEmpty == true)
        a.emit(.metadataReceived(try Self.metadata(address: "192.0.2.22")))
        #expect(await eventually { h.model.connectionDetails[profiles[0].id]?.metadata?.ipv4?.address.rawValue == "192.0.2.22" })
        #expect(h.model.connectionDetails[profiles[0].id]?.isReconnecting == false)
        let direct = await h.model.coordinator.connectionDetails(profileID: profiles[0].id)
        #expect(h.model.connectionDetails[profiles[0].id] == direct)
        await h.model.disconnect(profiles[0].id)
        #expect(await h.wait(profiles[0].id, for: .disconnected))
        #expect(h.model.connectionDetails[profiles[0].id] == .empty)
        #expect(h.model.connectionDetails[profiles[1].id]?.attemptID == bID)
        await h.model.disconnect(profiles[1].id)
        #expect(await h.wait(profiles[1].id, for: .disconnected))
        #expect(h.model.connectionDetails[profiles[1].id] == .empty)
    }

    @Test("a list reload seeds missing details without overwriting observer-delivered details")
    func detailsSeed() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        await h.model.connect(profile.id)
        let id = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(id) != nil })
        let session = try #require(h.engine.session(id))
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        session.emit(.metadataReceived(try Self.metadata()))
        #expect(await eventually { h.model.connectionDetails[profile.id]?.metadata != nil })
        let expected = await h.model.coordinator.connectionDetails(profileID: profile.id)
        h.model.connectionDetails[profile.id] = nil
        await h.model.seedConnectionDetails()
        #expect(h.model.connectionDetails[profile.id] == expected)
        await h.model.reloadLists()
        #expect(h.model.connectionDetails[profile.id] == expected)
        await h.model.disconnect(profile.id)
    }

    @Test("a suspended seed query cannot overwrite a newer observer event")
    func suspendedSeed() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        await h.model.connect(profile.id)
        let id = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(id) != nil })
        let session = try #require(h.engine.session(id))
        let old = await h.model.coordinator.connectionDetails(profileID: profile.id)
        let gate = M8DetailsQueryGate()
        h.model.connectionDetails[profile.id] = nil
        let seeding = Task { await h.model.seedConnectionDetails(query: { _ in
            await gate.wait()
            return old
        }) }
        #expect(await eventually { gate.arrived })
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        session.emit(.metadataReceived(try Self.metadata()))
        #expect(await eventually { h.model.connectionDetails[profile.id]?.metadata != nil })
        let newer = h.model.connectionDetails[profile.id]
        gate.open()
        await seeding.value
        #expect(h.model.connectionDetails[profile.id] == newer)
        #expect(h.model.connectionDetails[profile.id]?.interfaceName?.rawValue == "utun256")
        await h.model.disconnect(profile.id)
    }

    @Test("display covers every metadata channel with applied host prefixes and received masks, routes and DNS")
    func metadataDisplay() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        await h.model.connect(profile.id)
        let id = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(id) != nil })
        let session = try #require(h.engine.session(id))
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        session.emit(.metadataReceived(try Self.metadata()))
        session.emit(.diagnosticsUpdated(EngineDiagnostics([EngineDiagnosticLine(rawValue: "**literal-diagnostic**")!])))
        #expect(await eventually { h.model.connectionDetails[profile.id]?.diagnostics.count == 1 })
        let details = try #require(h.model.connectionDetails[profile.id])
        let display = ConnectionDetailsDisplay(details)
        #expect(display.interface?.value == "utun256")
        #expect(display.hostsApplied)
        #expect(display.hostRows.map(\.id) == ["ipv4", "ipv6", "mtu"])
        #expect(display.hostRows.map { $0.values.map(\.value) } == [["192.0.2.20/32"], ["2001:db8::20/128"], ["1400"]])
        let received = Dictionary(uniqueKeysWithValues: display.receivedRows.map { ($0.id, $0.values.map(\.value)) })
        #expect(received["ipv4-mask"] == ["255.255.255.0"])
        #expect(received["ipv6-prefix"] == ["64"])
        #expect(received["gateway"] == ["203.0.113.10"])
        #expect(received["dns"] == ["192.0.2.53", "2001:db8::53"])
        #expect(received["default-domain"] == ["default.example.com"])
        #expect(received["split-domains"] == ["first.example.com", "second.example.com"])
        #expect(received["ipv4-include"] == ["198.51.100.0/24"])
        #expect(received["ipv4-exclude"] == ["203.0.113.0/24"])
        #expect(received["ipv6-include"] == ["2001:db8:1::/64"])
        #expect(received["ipv6-exclude"] == ["2001:db8:2::/64"])
        #expect(display.overflow)
        #expect(display.diagnostics.map(\.value) == ["**literal-diagnostic**"])
        let host = NSHostingView(rootView: VStack {
            ConnectionDetailsView(details: display)
            DiagnosticsView(lines: display.diagnostics)
        })
        host.frame = NSRect(x: 0, y: 0, width: 800, height: 600)
        host.layoutSubtreeIfNeeded()
        // Construction/layout is a smoke check, not an accessibility claim.
        await h.model.disconnect(profile.id)
    }
}

@MainActor
private final class M8DetailsQueryGate {
    private var continuation: CheckedContinuation<Void, Never>?
    var arrived: Bool { continuation != nil }
    func wait() async { await withCheckedContinuation { continuation = $0 } }
    func open() { continuation?.resume(); continuation = nil }
}
