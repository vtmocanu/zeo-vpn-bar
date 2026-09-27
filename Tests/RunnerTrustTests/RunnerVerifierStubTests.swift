import Foundation
import RunnerTrust
import Testing

private let hashA = RunnerCodeDirectoryHash(hex: String(repeating: "a", count: 40))!
private let hashB = RunnerCodeDirectoryHash(hex: String(repeating: "b", count: 40))!

@Suite("RunnerTrust: identity grammar and fail-closed stubs")
struct RunnerVerifierStubTests {
    @Test
    func identityGrammar() throws {
        #expect(RunnerCodeDirectoryHash(hex: String(repeating: "A", count: 40)) == nil)
        #expect(RunnerCodeDirectoryHash(hex: String(repeating: "a", count: 39)) == nil)
        #expect(RunnerCodeDirectoryHash(hex: String(repeating: "g", count: 40)) == nil)
        #expect(throws: RunnerCodeIdentityError.missingArchitecture) {
            try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: [.arm64: hashA])
        }
        #expect(throws: RunnerCodeIdentityError.invalidTeamID) {
            try RunnerCodeIdentity(teamID: "short", codeDirectoryHashes: [.arm64: hashA, .x86_64: hashB])
        }
        #expect(throws: RunnerCodeIdentityError.invalidTeamID) {
            try RunnerCodeIdentity(teamID: "abcdefghij", codeDirectoryHashes: [.arm64: hashA, .x86_64: hashB])
        }
        #expect(try RunnerCodeIdentity(teamID: "ABCDE12345", codeDirectoryHashes: [.arm64: hashA, .x86_64: hashB]).teamID == "ABCDE12345")
    }

    @Test
    func everyVerificationFailsClosed() throws {
        #expect(RunnerVerifier.path == .adHoc, "a debug test build compiles the ad hoc path")
        let unsigned = RunnerVerifier(identity: try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: [.arm64: hashA, .x86_64: hashB]))
        #expect(throws: RunnerVerificationFailure.requirementInvalid) { try unsigned.verifyRunningProcess(getpid()) }
        #expect(throws: RunnerVerificationFailure.requirementInvalid) {
            try unsigned.verifyStagedExecutable(at: URL(fileURLWithPath: "/usr/bin/true"))
        }
        let signed = RunnerVerifier(identity: try RunnerCodeIdentity(teamID: "ABCDE12345", codeDirectoryHashes: [.arm64: hashA, .x86_64: hashB]))
        #expect(throws: RunnerVerificationFailure.requirementInvalid) { try signed.verifyRunningProcess(getpid()) }
    }

    /// Installing a different identity after the first is a programming
    /// error and traps; run in a child process.
    @Test
    func aSecondDifferentInstallTraps() async {
        await #expect(processExitsWith: .failure) {
            let hashes = [
                RunnerArchitecture.arm64: RunnerCodeDirectoryHash(hex: String(repeating: "a", count: 40))!,
                .x86_64: RunnerCodeDirectoryHash(hex: String(repeating: "b", count: 40))!,
            ]
            RunnerIdentityRegistry.install(try! RunnerCodeIdentity(teamID: "ABCDE12345", codeDirectoryHashes: hashes))
            RunnerIdentityRegistry.install(try! RunnerCodeIdentity(teamID: "ZZZZZ12345", codeDirectoryHashes: hashes))
        }
    }

    @Test
    func theRegistryIsWriteOnce() throws {
        // This test target never installs another identity, so the first
        // install here wins and a repeat of the same value is a no-op.
        if RunnerIdentityRegistry.installed == nil {
            #expect(throws: RunnerVerificationFailure.identityNotInstalled) { _ = try RunnerVerifier.installed() }
        }
        let identity = try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: [.arm64: hashA, .x86_64: hashB])
        RunnerIdentityRegistry.install(identity)
        RunnerIdentityRegistry.install(identity)
        #expect(RunnerIdentityRegistry.installed == identity)
        #expect(throws: RunnerVerificationFailure.requirementInvalid) { try RunnerVerifier.installed().verifyRunningProcess(getpid()) }
    }
}
