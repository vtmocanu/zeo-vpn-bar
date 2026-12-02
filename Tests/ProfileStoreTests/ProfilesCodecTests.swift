import Foundation
import Testing
import StrictJSON
import VPNCore
@testable import ProfileStore

@Test
func encodesEmptyCatalogToGoldenBytes() throws {
    let data = try ProfilesCodec.encode(Fixtures.catalog())
    #expect(String(decoding: data, as: UTF8.self) == #"{"profiles":[],"schemaVersion":1}"#)
}

@Test
func encodesOpenConnectProfileToGoldenBytes() throws {
    let catalog = try Fixtures.catalog(Fixtures.profile())
    let data = try ProfilesCodec.encode(catalog)
    let expected = #"{"profiles":[{"backend":"openConnect","backendExtension":null,"displayName":"Work VPN","endpoints":[{"host":"vpn.example.com","port":443}],"id":"11111111-1111-4111-8111-111111111111","networkPolicyExtension":null}],"schemaVersion":1}"#
    #expect(String(decoding: data, as: UTF8.self) == expected)
}

@Test
func encodesOpenVPNProfileToGoldenBytes() throws {
    let profile = try Fixtures.profile(
        id: Fixtures.idB,
        name: "Profile A",
        backend: .openVPN,
        endpoints: [("vpn.example.net", 1194)]
    )
    let data = try ProfilesCodec.encode(try Fixtures.catalog(profile))
    let expected = #"{"profiles":[{"backend":"openVPN","backendExtension":null,"displayName":"Profile A","endpoints":[{"host":"vpn.example.net","port":1194}],"id":"22222222-2222-4222-8222-222222222222","networkPolicyExtension":null}],"schemaVersion":1}"#
    #expect(String(decoding: data, as: UTF8.self) == expected)
}

@Test
func roundTripsMaxEndpointsProfile() throws {
    let endpoints = (1...16).map { ("vpn\($0).example.com", 443) }
    let profile = try Fixtures.profile(name: "Max", endpoints: endpoints)
    let catalog = try Fixtures.catalog(profile)

    let data = try ProfilesCodec.encode(catalog)
    guard case .success(let decoded) = ProfilesCodec.decodeStrict(data) else {
        Issue.record("expected successful decode")
        return
    }
    #expect(decoded == catalog)
    #expect(decoded.profiles.first?.endpoints.count == 16)
}

@Test
func roundTripPreservesIdentityAndOrder() throws {
    let a = try Fixtures.profile(id: Fixtures.idA, name: "First")
    let b = try Fixtures.profile(id: Fixtures.idB, name: "Second", backend: .openVPN)
    let catalog = try Fixtures.catalog(a, b)

    let data = try ProfilesCodec.encode(catalog)
    guard case .success(let decoded) = ProfilesCodec.decodeStrict(data) else {
        Issue.record("expected successful decode")
        return
    }
    #expect(decoded.profiles.map(\.id) == [a.id, b.id])
    #expect(decoded == catalog)
}

@Test
func emittedKeySetMatchesFrozenContract() throws {
    let catalog = try Fixtures.catalog(Fixtures.profile())
    let data = try ProfilesCodec.encode(catalog)
    let tree = try JSONScanner.parse(data, maxDepth: 16)

    guard case .object(let root) = tree,
          case .array(let profiles)? = root["profiles"],
          case .object(let profile)? = profiles.first,
          case .array(let endpoints)? = profile["endpoints"],
          case .object(let endpoint)? = endpoints.first
    else {
        Issue.record("unexpected tree shape")
        return
    }

    #expect(Set(root.keys) == Set(VPNProfileContract.rootKeys))
    #expect(Set(profile.keys) == Set(VPNProfileContract.profileKeys))
    #expect(Set(endpoint.keys) == Set(VPNProfileContract.endpointKeys))
    #expect(profile["backendExtension"] == .null)
    #expect(profile["networkPolicyExtension"] == .null)
}

// MARK: Differential matrix — every rejection must come from VPNCore, surfaced
// as the corresponding validation kind.

@Test
func rejectsInvalidHostGrammarFromVPNCore() {
    let json = rootJSON(profiles: [profileObjectJSON(
        id: Fixtures.idA,
        endpoints: #"[{"host":"vpn_example.com","port":443}]"#
    )])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.invalidHost))
}

@Test
func rejectsOversizedHostFromVPNCore() {
    let host = String(repeating: "a", count: 64) + ".example"
    let json = rootJSON(profiles: [profileObjectJSON(
        id: Fixtures.idA,
        endpoints: "[{\"host\":\"\(host)\",\"port\":443}]"
    )])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.invalidHost))
}

@Test
func rejectsBadPortRangeFromVPNCore() {
    let json = rootJSON(profiles: [profileObjectJSON(
        id: Fixtures.idA,
        endpoints: #"[{"host":"vpn.example.com","port":70000}]"#
    )])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.invalidPort))
}

@Test
func rejectsDuplicateEndpointsFromVPNCore() {
    let json = rootJSON(profiles: [profileObjectJSON(
        id: Fixtures.idA,
        endpoints: #"[{"host":"vpn.example.com","port":443},{"host":"vpn.example.com","port":443}]"#
    )])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.duplicateEndpoint))
}

@Test
func rejectsDisplayNameOutOfBoundsFromVPNCore() {
    let json = rootJSON(profiles: [profileObjectJSON(
        id: Fixtures.idA,
        displayName: String(repeating: "a", count: 81)
    )])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.invalidDisplayName))
}

@Test
func rejectsEmptyEndpointsFromVPNCore() {
    let json = rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA, endpoints: "[]")])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.invalidEndpointCount))
}

@Test
func rejectsAnExtensionWhosePayloadIsNotAnObject() {
    let json = rootJSON(profiles: [profileObjectJSON(
        id: Fixtures.idA,
        backendExtension: #"{"payload":"AA","schemaVersion":1}"#
    )])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.invalidExtension))
}

@Test
func rejectsUnknownBackendRawValue() {
    let json = rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA, backend: "wireGuard")])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.invalidBackend))
}

@Test
func rejectsMoreThanMaximumProfiles() {
    let profiles = (1...129).map { i in
        profileObjectJSON(id: String(format: "%08x-0000-4000-8000-000000000000", i), displayName: "Profile \(i)")
    }
    let json = rootJSON(profiles: profiles)
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .tooManyProfiles)
}

@Test
func rejectsDuplicateProfileID() {
    let profile = profileObjectJSON(id: Fixtures.idA)
    let json = rootJSON(profiles: [profile, profile])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .duplicateID)
}

@Test
func rejectsUnknownRootKey() {
    let json = #"{"extra":1,"profiles":[],"schemaVersion":1}"#
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .unknownKeys)
}

@Test
func rejectsUnknownProfileKey() {
    let profile = #"{"backend":"openConnect","backendExtension":null,"displayName":"Work VPN","endpoints":[{"host":"vpn.example.com","port":443}],"extra":1,"id":"11111111-1111-4111-8111-111111111111","networkPolicyExtension":null}"#
    let json = rootJSON(profiles: [profile])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .unknownKeys)
}

@Test
func rejectsDuplicateJSONKey() {
    let json = #"{"profiles":[],"schemaVersion":1,"schemaVersion":1}"#
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .malformedJSON)
}

@Test
func rejectsNonIntegerSchemaVersion() {
    let json = rootJSON(schemaVersion: "1.0", profiles: [])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .malformedJSON)
}

@Test
func rejectsNonNullNetworkPolicyExtensionInV1() {
    let json = rootJSON(profiles: [profileObjectJSON(
        id: Fixtures.idA,
        networkPolicyExtension: #"{"payload":"AA","schemaVersion":1}"#
    )])
    #expect(ProfilesCodec.decodeStrict(Data(json.utf8)).failureReason == .validationFailed(.unsupportedExtension))
}

@Test
func scannerRejectsNestingBeyondDepthCap() {
    let depth = ProfileStoreLimits.maximumNestingDepth + 1
    let json = String(repeating: "[", count: depth) + String(repeating: "]", count: depth)
    #expect(throws: JSONScanner.Failure.depthExceeded) {
        try JSONScanner.parse(Data(json.utf8), maxDepth: ProfileStoreLimits.maximumNestingDepth)
    }
}

extension Result where Success == ProfileCatalog, Failure == RecoveryReport.Reason {
    var failureReason: RecoveryReport.Reason? {
        if case .failure(let reason) = self { return reason }
        return nil
    }
}
