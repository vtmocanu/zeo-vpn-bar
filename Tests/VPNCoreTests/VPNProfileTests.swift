import Foundation
import Testing
@testable import VPNCore

@Test
func profileRoundTripsThroughJSON() throws {
    let profile = VPNProfile(
        name: "Example",
        host: "vpn.example.com",
        port: 443,
        backend: .openConnect(.globalProtect),
        routes: ["10.20.0.0/16"],
        splitDNS: [
            SplitDNSRule(
                domains: ["internal.example.com"],
                nameServers: ["10.20.0.53"]
            ),
        ]
    )

    let encoded = try JSONEncoder().encode(profile)
    let decoded = try JSONDecoder().decode(VPNProfile.self, from: encoded)

    #expect(decoded == profile)
}

@Test
func openVPNIsASeparateBackend() {
    let profile = VPNProfile(
        name: "OpenVPN Example",
        host: "openvpn.example.com",
        port: 1194,
        backend: .openVPN
    )

    #expect(profile.backend == .openVPN)
}

@Test
func initialVersionIsZeroZeroOne() {
    #expect(AppVersion.current == "0.0.1")
}
