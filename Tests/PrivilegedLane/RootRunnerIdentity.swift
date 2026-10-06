#if DEBUG
import Darwin
import Foundation
import RunnerTrust
import Security

/// Read both Development runner slices, then use the same installed identity
/// and verifier as the helper. This supplies pins, never an alternate verifier.
func installDevelopmentRunnerIdentity(at runner: URL) throws -> RunnerCodeIdentity {
    var hashes: [RunnerArchitecture: RunnerCodeDirectoryHash] = [:]
    for architecture in RunnerArchitecture.allCases {
        var code: SecStaticCode?
        let attributes = [kSecCodeAttributeArchitecture as String: architecture.rawValue] as CFDictionary
        guard SecStaticCodeCreateWithPathAndAttributes(runner as CFURL, [], attributes, &code) == errSecSuccess,
              let code else { throw GuardFailure.executableUnsafe }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let fields = information as? [String: Any],
              fields[kSecCodeInfoIdentifier as String] as? String == RunnerCodeIdentity.runnerIdentifier,
              fields[kSecCodeInfoTeamIdentifier as String] == nil,
              let digest = fields[kSecCodeInfoUnique as String] as? Data,
              let hash = RunnerCodeDirectoryHash(hex: digest.map { String(format: "%02x", $0) }.joined()) else {
            throw GuardFailure.executableUnsafe
        }
        hashes[architecture] = hash
    }
    let identity = try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: hashes)
    RunnerIdentityRegistry.install(identity)
    try RunnerVerifier.installed().verifyStagedExecutable(at: runner)
    report("runner-identity", "explained", geteuid() == 0
        ? "pins-from-root-staged-development-build" : "pins-from-development-bundle-at-start")
    return identity
}
#endif
