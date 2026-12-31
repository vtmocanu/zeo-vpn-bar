import Foundation
import Testing
import StrictJSON
import VPNCore
@testable import ProfileStore

/// Neutral pins: 32 zero bytes and 32 bytes of 0x04, as canonical encodings.
private let pinA = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let pinB = "pin-sha256:" + String(repeating: "B", count: 42) + "A="
private let identityA = "5555aaaa-5555-4555-8555-55555555bbbb"

private func anyConnectSettings(identity: String? = identityA) throws -> OpenConnectSettings {
    let authGroup = try #require(OpenConnectAuthGroup(rawValue: "Employees"))
    let username = try #require(VPNUsername(rawValue: "user.a"))
    return try OpenConnectSettings(
        engineProtocol: .anyConnect,
        gpEntry: nil,
        authGroup: authGroup,
        username: username,
        serverPins: [#require(ServerPin(rawValue: pinA)), #require(ServerPin(rawValue: pinB))],
        clientIdentityID: identity.map { try #require(ClientIdentityID(rawValue: $0)) }
    )
}

private func globalProtectSettings() throws -> OpenConnectSettings {
    try OpenConnectSettings(
        engineProtocol: .globalProtect,
        gpEntry: .gateway,
        authGroup: nil,
        username: nil,
        serverPins: [#require(ServerPin(rawValue: pinA))],
        clientIdentityID: nil
    )
}

private func configuredProfile(
    id: String = Fixtures.idA,
    name: String = "Work VPN",
    settings: OpenConnectSettings
) throws -> VPNProfile {
    try VPNProfile(
        id: #require(ProfileID(rawValue: id)),
        displayName: name,
        backend: .openConnect,
        endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
        backendExtension: .openConnect(settings)
    )
}

/// A payload with every key, each overridable as raw JSON.
private func payloadJSON(
    authGroup: String = "null",
    clientIdentityID: String = "null",
    gpEntry: String = "null",
    engineProtocol: String = #""anyConnect""#,
    serverPins: String = "[\"\(pinA)\"]",
    username: String = "null"
) -> String {
    """
    {"authGroup":\(authGroup),"clientIdentityID":\(clientIdentityID),"gpEntry":\(gpEntry),\
    "protocol":\(engineProtocol),"serverPins":\(serverPins),"username":\(username)}
    """
}

private func extensionJSON(payload: String = payloadJSON(), schemaVersion: String = "1") -> String {
    "{\"payload\":\(payload),\"schemaVersion\":\(schemaVersion)}"
}

private func decodeReason(backend: String = "openConnect", backendExtension: String) -> RecoveryReport.Reason? {
    let json = rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA, backend: backend, backendExtension: backendExtension)])
    return ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason
}

@Suite("ProfileStore: the OpenConnect profile extension")
struct OpenConnectExtensionTests {
    // MARK: Encoding and round trip

    @Test
    func anAnyConnectExtensionEncodesToGoldenBytes() throws {
        let data = try ProfilesCodec.encode(Fixtures.catalog(configuredProfile(settings: anyConnectSettings())))
        let expected = """
        {"profiles":[{"backend":"openConnect","backendExtension":{"payload":{"authGroup":"Employees",\
        "clientIdentityID":"\(identityA)","gpEntry":null,"protocol":"anyConnect",\
        "serverPins":["\(pinA)","\(pinB)"],"username":"user.a"},"schemaVersion":1},\
        "displayName":"Work VPN","endpoints":[{"host":"vpn.example.com","port":443}],\
        "id":"\(Fixtures.idA)","networkPolicyExtension":null}],"schemaVersion":1}
        """
        #expect(String(decoding: data, as: UTF8.self) == expected)
    }

    @Test
    func aGlobalProtectExtensionWritesEveryPayloadKeyWithNulls() throws {
        let data = try ProfilesCodec.encode(Fixtures.catalog(configuredProfile(settings: globalProtectSettings())))
        let tree = try JSONScanner.parse(data, maxDepth: ProfileStoreLimits.maximumNestingDepth)
        guard case .object(let root) = tree,
              case .array(let profiles)? = root["profiles"],
              case .object(let profile)? = profiles.first,
              case .object(let envelope)? = profile["backendExtension"],
              case .object(let payload)? = envelope["payload"]
        else {
            Issue.record("unexpected tree shape")
            return
        }
        #expect(Set(envelope.keys) == Set(VPNProfileContract.extensionKeys))
        #expect(Set(payload.keys) == Set(OpenConnectSettings.payloadKeys))
        #expect(payload["gpEntry"] == .string("gateway"))
        #expect(payload["authGroup"] == .null)
        #expect(payload["username"] == .null)
        #expect(payload["clientIdentityID"] == .null)
    }

    @Test
    func configuredAndIncompleteProfilesRoundTrip() throws {
        let catalog = try Fixtures.catalog(
            configuredProfile(id: Fixtures.idA, name: "Profile A", settings: anyConnectSettings()),
            configuredProfile(id: Fixtures.idB, name: "Profile B", settings: globalProtectSettings()),
            Fixtures.profile(id: Fixtures.idC, name: "Incomplete")
        )
        let decoded = try ProfilesCodec.decodeStrict(ProfilesCodec.encode(catalog)).get()
        #expect(decoded == catalog)
        #expect(decoded.profiles.last?.backendExtension == nil)
    }

    /// M1 left the codec writing a null extension, so the write-verification
    /// re-decode of a configured profile differed and upsert failed.
    @Test
    func upsertOfAConfiguredProfilePersistsAndReloads() async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        let profile = try configuredProfile(settings: anyConnectSettings())
        try await store.upsert(profile)

        let reloaded = ProfileStore(paths: files.paths)
        try await reloaded.load()
        #expect(try await reloaded.profiles() == [profile])
    }

    // MARK: Decode rejections

    @Test
    func anExtensionWithoutARealVersionOnAnOpenVPNProfileIsUnsupported() {
        #expect(decodeReason(backend: "openVPN", backendExtension: extensionJSON(schemaVersion: "0")) == .validationFailed(.unsupportedExtension))
    }

    @Test
    func anExtensionSchemaVersionThatNeverExistedIsUnsupported() {
        #expect(decodeReason(backendExtension: extensionJSON(schemaVersion: "0")) == .validationFailed(.unsupportedExtension))
        #expect(decodeReason(backendExtension: extensionJSON(schemaVersion: "1.0")) == .validationFailed(.unsupportedExtension))
    }

    @Test
    func envelopeAndPayloadKeysAreExact() {
        let extraEnvelopeKey = #"{"extra":1,"payload":\#(payloadJSON()),"schemaVersion":1}"#
        #expect(decodeReason(backendExtension: extraEnvelopeKey) == .unknownKeys)
        let missingPayloadKey = #"{"payload":{"protocol":"anyConnect","serverPins":["\#(pinA)"]},"schemaVersion":1}"#
        #expect(decodeReason(backendExtension: missingPayloadKey) == .unknownKeys)
        let extraPayloadKey = extensionJSON(payload: String(payloadJSON().dropLast()) + #","extra":null}"#)
        #expect(decodeReason(backendExtension: extraPayloadKey) == .unknownKeys)
    }

    @Test(arguments: [
        // Wrong JSON types.
        #""extension""#,
        extensionJSON(payload: "[]"),
        extensionJSON(payload: payloadJSON(engineProtocol: "1")),
        extensionJSON(payload: payloadJSON(serverPins: "\"\(pinA)\"")),
        extensionJSON(payload: payloadJSON(username: "7")),
        // Tokens outside the grammar.
        extensionJSON(payload: payloadJSON(engineProtocol: #""pulse""#)),
        extensionJSON(payload: payloadJSON(gpEntry: #""lobby""#, engineProtocol: #""globalProtect""#)),
        extensionJSON(payload: payloadJSON(authGroup: #"" leading""#)),
        extensionJSON(payload: payloadJSON(username: #""line break""#)),
        // A pin OpenConnect would accept by prefix, and an uncanonical one.
        extensionJSON(payload: payloadJSON(serverPins: #"["pin-sha256:AAAA"]"#)),
        extensionJSON(payload: payloadJSON(serverPins: "[\"pin-sha256:" + String(repeating: "A", count: 42) + "B=\"]")),
        // Identity references that are not canonical UUIDs.
        extensionJSON(payload: payloadJSON(clientIdentityID: #""../x""#)),
        extensionJSON(payload: payloadJSON(clientIdentityID: "\"\(identityA.uppercased())\"")),
        extensionJSON(payload: payloadJSON(clientIdentityID: #""00000000-0000-0000-0000-000000000000""#)),
        // Settings rules.
        extensionJSON(payload: payloadJSON(serverPins: "[]")),
        extensionJSON(payload: payloadJSON(serverPins: "[" + Array(repeating: "\"\(pinA)\"", count: 2).joined(separator: ",") + "]")),
        extensionJSON(payload: payloadJSON(gpEntry: #""gateway""#)),
        extensionJSON(payload: payloadJSON(engineProtocol: #""globalProtect""#)),
        extensionJSON(payload: payloadJSON(authGroup: #""Employees""#, gpEntry: #""portal""#, engineProtocol: #""globalProtect""#)),
        extensionJSON(payload: payloadJSON(clientIdentityID: "\"\(identityA)\"", engineProtocol: #""globalProtect""#)),
    ])
    func aPayloadVPNCoreRejectsIsAnInvalidExtension(backendExtension: String) {
        #expect(decodeReason(backendExtension: backendExtension) == .validationFailed(.invalidExtension))
    }

    @Test
    func fivePinsAreRejected() {
        let pins = (0..<5).map { index in
            "\"pin-sha256:" + String(repeating: "A", count: 42) + ["A", "E", "I", "M", "Q"][index] + "=\""
        }
        let payload = payloadJSON(serverPins: "[" + pins.joined(separator: ",") + "]")
        #expect(decodeReason(backendExtension: extensionJSON(payload: payload)) == .validationFailed(.invalidExtension))
    }

    // MARK: Identity uniqueness across the catalog

    @Test
    func twoProfilesReferencingOneIdentityDoNotDecode() {
        let payload = payloadJSON(clientIdentityID: "\"\(identityA)\"")
        let json = rootJSON(profiles: [
            profileObjectJSON(id: Fixtures.idA, displayName: "Profile A", backendExtension: extensionJSON(payload: payload)),
            profileObjectJSON(id: Fixtures.idB, displayName: "Profile B", backendExtension: extensionJSON(payload: payload)),
        ])
        #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.duplicateClientIdentity))
    }

    @Test
    func upsertRefusesASecondProfileReferencingTheSameIdentity() async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        let first = try configuredProfile(id: Fixtures.idA, name: "Profile A", settings: anyConnectSettings())
        try await store.upsert(first)
        let before = try files.readProfiles()

        let second = try configuredProfile(id: Fixtures.idB, name: "Profile B", settings: anyConnectSettings())
        await #expect(throws: ClientIdentityError.identityInUse) { try await store.upsert(second) }
        #expect(try await store.profiles() == [first])
        #expect(try files.readProfiles() == before)

        // The holder itself may be saved again, and may let the identity go.
        let renamed = try first.renamed(to: "Profile A2")
        try await store.upsert(renamed)
        let released = try configuredProfile(id: Fixtures.idA, name: "Profile A2", settings: anyConnectSettings(identity: nil))
        try await store.upsert(released)
        try await store.upsert(second)
        #expect(try await store.profiles() == [released, second])
    }
}
