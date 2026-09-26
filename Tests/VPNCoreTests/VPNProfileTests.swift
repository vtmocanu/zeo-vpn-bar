import Foundation
import Testing
@testable import VPNCore

private let profileUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

@Test
func stableProfileContainsOnlyFoundationFields() throws {
    let endpoint = try VPNEndpoint(host: "VPN.Example.COM.", port: 443)
    let profile = try VPNProfile(
        id: try #require(ProfileID(rawValue: profileUUID)),
        displayName: "  Cafe\u{301}  ",
        backend: .openConnect,
        endpoints: [endpoint]
    )

    #expect(profile.displayName == "Café")
    #expect(profile.backend == .openConnect)
    #expect(profile.endpoints == [endpoint])
    #expect(profile.backendExtension == nil)
    #expect(profile.networkPolicyExtension == nil)
    #expect(Mirror(reflecting: profile).children.compactMap(\.label) == [
        "id",
        "displayName",
        "backend",
        "endpoints",
        "backendExtension",
        "networkPolicyExtension",
    ])
    #expect(VPNProfileContract.schemaVersion == 1)
    #expect(VPNProfileContract.maximumProfiles == 128)
    #expect(VPNProfileContract.rootKeys == ["profiles", "schemaVersion"])
    #expect(VPNProfileContract.profileKeys == [
        "backend",
        "backendExtension",
        "displayName",
        "endpoints",
        "id",
        "networkPolicyExtension",
    ])
    #expect(VPNProfileContract.endpointKeys == ["host", "port"])
    #expect(VPNProfileContract.extensionKeys == ["payload", "schemaVersion"])
    #expect(VPNBackend.allCases.map(\.rawValue) == ["openConnect", "openVPN"])
}

@Test
func backendExtensionAcceptsOnlyOpenConnectSettings() throws {
    let payload = Data([1])
    #expect(throws: VPNProfileValidationError.unsupportedExtension) {
        try ProfileExtensionEnvelope(schemaVersion: 1, payload: payload)
    }
    #expect(throws: VPNProfileValidationError.unsupportedExtension) {
        try ProfileExtensionEnvelope(
            schemaVersion: 1,
            payload: Data(repeating: 0, count: 65_537)
        )
    }

    let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443)
    let settings = try OpenConnectSettings(
        engineProtocol: .anyConnect,
        gpEntry: nil,
        authGroup: nil,
        username: nil,
        serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!],
        clientIdentityID: nil
    )
    #expect(throws: VPNProfileValidationError.unsupportedExtension) {
        try VPNProfile(
            displayName: "Example",
            backend: .openVPN,
            endpoints: [endpoint],
            backendExtension: .openConnect(settings)
        )
    }
    let configured = try VPNProfile(
        displayName: "Example",
        backend: .openConnect,
        endpoints: [endpoint],
        backendExtension: .openConnect(settings)
    )
    #expect(configured.backendExtension == .openConnect(settings))
    #expect(configured.backendExtension?.schemaVersion == 1)
    #expect(try configured.renamed(to: "Renamed").backendExtension == .openConnect(settings))
    let incomplete = try VPNProfile(displayName: "Example", backend: .openConnect, endpoints: [endpoint])
    #expect(incomplete.backendExtension == nil)
    #expect(throws: VPNProfileValidationError.unsupportedExtension) {
        try VPNProfile(
            displayName: "Example",
            backend: .openConnect,
            endpoints: [endpoint],
            networkPolicyExtension: ProfileExtensionEnvelope()
        )
    }
}

@Test
func endpointNormalizesDNSAndIPAddresses() throws {
    #expect(try VPNEndpoint(host: "VPN.Example.COM.", port: 443).host == "vpn.example.com")
    #expect(try VPNEndpoint(host: "xn--opaque.example", port: 443).host == "xn--opaque.example")
    #expect(try VPNEndpoint(host: "192.0.2.10", port: 443).host == "192.0.2.10")
    #expect(try VPNEndpoint(host: "2001:0db8:0:0:0:0:0:1", port: 443).host == "2001:db8::1")
}

@Test
func endpointEnforcesExactLengthAndPortBoundaries() throws {
    let maximumHost = [
        String(repeating: "a", count: 63),
        String(repeating: "b", count: 63),
        String(repeating: "c", count: 63),
        String(repeating: "d", count: 61),
    ].joined(separator: ".")
    #expect(maximumHost.utf8.count == 253)
    #expect(try VPNEndpoint(host: maximumHost, port: 1).port == 1)
    #expect(try VPNEndpoint(host: "vpn.example.com", port: 65_535).port == 65_535)

    let oversizedHost = maximumHost + "e"
    #expect(throws: VPNEndpointValidationError.invalidHost) {
        try VPNEndpoint(host: oversizedHost, port: 443)
    }
    #expect(throws: VPNEndpointValidationError.invalidHost) {
        try VPNEndpoint(host: "\(String(repeating: "a", count: 64)).example", port: 443)
    }
}

@Test(arguments: [
    "",
    "vpn.example.com..",
    "vpn..example.com",
    "-vpn.example.com",
    "vpn-.example.com",
    "vpn_example.com",
    "vpn example.com",
    "vpn.example.com\u{0}suffix",
    "https://vpn.example.com",
    "vpn.example.com/path",
    "user@vpn.example.com",
    "vpn%2eexample.com",
    "[2001:db8::1]",
    "2001:db8::1%en0",
    "éxample.com",
])
func endpointRejectsNonContractHosts(host: String) {
    #expect(throws: VPNEndpointValidationError.invalidHost) {
        try VPNEndpoint(host: host, port: 443)
    }
}

@Test(arguments: [0, -1, 65_536])
func endpointRejectsInvalidPorts(port: Int) {
    #expect(throws: VPNEndpointValidationError.invalidPort) {
        try VPNEndpoint(host: "vpn.example.com", port: port)
    }
}

@Test
func profilePreservesEndpointOrderAndRejectsNormalizedDuplicates() throws {
    let first = try VPNEndpoint(host: "one.example.com", port: 443)
    let second = try VPNEndpoint(host: "two.example.com", port: 8443)
    let profile = try VPNProfile(
        displayName: "Example",
        backend: .openVPN,
        endpoints: [first, second]
    )

    #expect(profile.endpoints == [first, second])
    let normalizedDuplicate = try VPNEndpoint(host: "ONE.EXAMPLE.COM.", port: 443)
    #expect(normalizedDuplicate == first)
    #expect(throws: VPNProfileValidationError.duplicateEndpoint) {
        try VPNProfile(
            displayName: "Example",
            backend: .openVPN,
            endpoints: [first, normalizedDuplicate]
        )
    }
}

@Test
func profileEnforcesDisplayNameAndEndpointCountBoundaries() throws {
    let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443)
    let endpoints = try (1...16).map {
        try VPNEndpoint(host: "vpn\($0).example.com", port: 443)
    }
    let profile = try VPNProfile(
        displayName: String(repeating: "a", count: 80),
        backend: .openConnect,
        endpoints: endpoints
    )
    #expect(profile.endpoints.count == 16)

    #expect(throws: VPNProfileValidationError.invalidEndpointCount) {
        try VPNProfile(
            displayName: "Example",
            backend: .openConnect,
            endpoints: endpoints + [endpoint]
        )
    }
    #expect(throws: VPNProfileValidationError.invalidDisplayName) {
        try VPNProfile(
            displayName: String(repeating: "a", count: 81),
            backend: .openConnect,
            endpoints: [endpoint]
        )
    }
    #expect(throws: VPNProfileValidationError.invalidDisplayName) {
        try VPNProfile(
            displayName: String(repeating: "🔒", count: 65),
            backend: .openConnect,
            endpoints: [endpoint]
        )
    }
}

@Test
func profileIdentitySurvivesRename() throws {
    let profile = try VPNProfile(
        id: try #require(ProfileID(rawValue: profileUUID)),
        displayName: "Original",
        backend: .openConnect,
        endpoints: [try VPNEndpoint(host: "vpn.example.com", port: 443)]
    )
    let renamed = try profile.renamed(to: "Renamed")

    #expect(renamed.id == profile.id)
    #expect(renamed.displayName == "Renamed")
}

@Test
func nominalIDsRequireCanonicalNonNilUUIDs() {
    #expect(ProfileID(rawValue: profileUUID) != nil)
    #expect(ProfileID(rawValue: profileUUID.uppercased()) == nil)
    #expect(ProfileID(rawValue: "00000000-0000-0000-0000-000000000000") == nil)
    #expect(AttemptID(rawValue: profileUUID) != nil)
}

@Test
func credentialSlotsEnforceStableGrammar() throws {
    let id = try #require(CredentialSlotID(rawValue: "login-password"))
    let descriptor = try CredentialSlotDescriptor(
        id: id,
        kind: .password,
        persistencePolicy: .allowed,
        label: "Password"
    )

    #expect(CredentialContract.keychainService == "io.github.vtmocanu.zeo-vpn-bar.credentials")
    #expect(descriptor.id == id)
    #expect(descriptor.kind == .password)
    #expect(CredentialSlotKind.allCases.map(\.rawValue) == ["password", "passphrase"])
    #expect(CredentialPersistencePolicy.allCases.map(\.rawValue) == ["allowed", "forbidden"])
    #expect(descriptor.persistencePolicy.rawValue == "allowed")
    #expect(CredentialSlotID(rawValue: "certificate-passphrase") != nil)
    #expect(CredentialSlotID(rawValue: "private-key-passphrase") != nil)
    #expect(CredentialSlotID(rawValue: String(repeating: "a", count: 64)) != nil)
    #expect(CredentialSlotID(rawValue: String(repeating: "a", count: 65)) == nil)
    #expect(CredentialSlotID(rawValue: "Login") == nil)
    #expect(CredentialSlotID(rawValue: "9slot") == nil)
    #expect(CredentialSlotID(rawValue: "slot/name") == nil)

    _ = try CredentialSlotDescriptor(
        id: id,
        kind: .passphrase,
        persistencePolicy: .forbidden,
        label: String(repeating: "a", count: 80)
    )
    #expect(throws: CredentialContractError.invalidLabel) {
        try CredentialSlotDescriptor(
            id: id,
            kind: .passphrase,
            persistencePolicy: .forbidden,
            label: String(repeating: "a", count: 81)
        )
    }
}

@Test
func secretBytesExposeOnlyScopedBytesAndConstantRedaction() {
    let input: [UInt8] = [1, 2, 3, 4]
    let secret = SecretBytes(copying: input)

    #expect(secret.redactedSummary == "<redacted>")
    let count = secret.withUnsafeBytes { $0.count }
    #expect(count == input.count)
}

@Test
func initialVersionIsZeroZeroOne() {
    #expect(AppVersion.current == "0.0.1")
}

@Test(arguments: ["\u{2028}", "\u{2029}"])
func displayNamesAndSlotLabelsRejectLineAndParagraphSeparators(separator: String) throws {
    let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443)
    #expect(throws: VPNProfileValidationError.invalidDisplayName) {
        try VPNProfile(displayName: "Profile A\(separator)Profile B", backend: .openConnect, endpoints: [endpoint])
    }
    let slot = try #require(CredentialSlotID(rawValue: "login-password"))
    #expect(throws: CredentialContractError.invalidLabel) {
        try CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: "Login\(separator)password")
    }
    // Controls: the same shapes with a plain space are accepted.
    _ = try VPNProfile(displayName: "Profile A Profile B", backend: .openConnect, endpoints: [endpoint])
    _ = try CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: "Login password")
}
