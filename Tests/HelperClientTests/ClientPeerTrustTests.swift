import Foundation
import PrivilegedIPC
import Testing
@testable import HelperClient

private func fixtureBundle(info: [String: Any]) throws -> Bundle {
    let bundleURL = FileManager.default.temporaryDirectory
        .appendingPathComponent(UUID().uuidString)
        .appendingPathExtension("bundle")
    let contentsURL = bundleURL.appendingPathComponent("Contents")
    try FileManager.default.createDirectory(at: contentsURL, withIntermediateDirectories: true)
    var plist = info
    plist["CFBundleIdentifier"] = "com.example.client-trust-fixture"
    plist["CFBundlePackageType"] = "BNDL"
    plist["CFBundleVersion"] = "1"
    let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    try data.write(to: contentsURL.appendingPathComponent("Info.plist"))
    return try #require(Bundle(url: bundleURL))
}

@Test
func clientResolvesValidatedHelperRequirement() throws {
    let helperRequirement = PeerCodeSigningRequirements.authorizedHelperTemplate
        .replacingOccurrences(
            of: PeerCodeSigningRequirements.developmentTeamBuildSetting,
            with: "ABCDE12345"
        )
    let bundle = try fixtureBundle(info: [
        PeerCodeSigningRequirements.authorizedHelperInfoKey: helperRequirement,
    ])
    let resolved = try ClientPeerTrust.authorizedHelperRequirement(in: bundle)
    #expect(resolved.value == helperRequirement)
    // The helper requirement pins the helper identifier, not the app's.
    #expect(resolved.value.contains(PeerCodeSigningRequirements.helperIdentifier))
}

@Test
func clientTrustFailsWhenRequirementMissing() throws {
    let bundle = try fixtureBundle(info: [:])
    #expect(throws: PeerCodeSigningRequirementError.missingInfoValue) {
        _ = try ClientPeerTrust.authorizedHelperRequirement(in: bundle)
    }
}
