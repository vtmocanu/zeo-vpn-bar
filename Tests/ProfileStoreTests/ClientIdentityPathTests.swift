import Foundation
import ProfileStore
import TestFolders
import Testing
import VPNCore

@Test func publicIdentityPathUsesTheStoreOwnedDirectory() {
    let base = TestFolders.run.appendingPathComponent("identity-path-test")
    let paths = ProfileStorePaths(baseDirectory: base)
    let identity = ClientIdentityID()
    #expect(paths.identityFile(identity).lastPathComponent == identity.rawValue)
    #expect(paths.identityFile(identity).deletingLastPathComponent().lastPathComponent == "identities")
    #expect(paths.identityFile(identity).path.hasPrefix(base.path + "/"))
}
