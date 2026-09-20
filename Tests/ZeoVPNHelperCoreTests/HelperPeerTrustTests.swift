import Foundation
import PrivilegedIPC
import Testing
@testable import ZeoVPNHelperCore

private func fixtureBundle(info: [String: Any]) throws -> Bundle {
    let bundleURL = FileManager.default.temporaryDirectory
        .appendingPathComponent(UUID().uuidString)
        .appendingPathExtension("bundle")
    let contentsURL = bundleURL.appendingPathComponent("Contents")
    try FileManager.default.createDirectory(at: contentsURL, withIntermediateDirectories: true)
    var plist = info
    plist["CFBundleIdentifier"] = "com.example.helper-trust-fixture"
    plist["CFBundlePackageType"] = "BNDL"
    plist["CFBundleVersion"] = "1"
    let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    try data.write(to: contentsURL.appendingPathComponent("Info.plist"))
    return try #require(Bundle(url: bundleURL))
}

@Test
func helperResolvesValidatedClientRequirement() throws {
    let clientRequirement = PeerCodeSigningRequirements.authorizedClientTemplate
        .replacingOccurrences(
            of: PeerCodeSigningRequirements.developmentTeamBuildSetting,
            with: "ABCDE12345"
        )
    let bundle = try fixtureBundle(info: [
        PeerCodeSigningRequirements.authorizedClientInfoKey: clientRequirement,
    ])
    let resolved = try HelperPeerTrust.authorizedClientRequirement(in: bundle)
    #expect(resolved.value == clientRequirement)
}

@Test
func helperTrustFailsWhenRequirementMissing() throws {
    let bundle = try fixtureBundle(info: [:])
    #expect(throws: PeerCodeSigningRequirementError.missingInfoValue) {
        _ = try HelperPeerTrust.authorizedClientRequirement(in: bundle)
    }
}

@Test
func helperTrustRejectsMalformedTeamID() throws {
    let weakRequirement = PeerCodeSigningRequirements.authorizedClientTemplate
        .replacingOccurrences(
            of: PeerCodeSigningRequirements.developmentTeamBuildSetting,
            with: "lowercase12"
        )
    let bundle = try fixtureBundle(info: [
        PeerCodeSigningRequirements.authorizedClientInfoKey: weakRequirement,
    ])
    #expect(throws: PeerCodeSigningRequirementError.self) {
        _ = try HelperPeerTrust.authorizedClientRequirement(in: bundle)
    }
}
