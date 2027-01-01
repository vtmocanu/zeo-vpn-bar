import Darwin
import Foundation
@testable import RunnerTrust
import Testing

private let hashA = RunnerCodeDirectoryHash(hex: String(repeating: "a", count: 40))!
private let hashB = RunnerCodeDirectoryHash(hex: String(repeating: "b", count: 40))!

/// Measured statuses (CSCommon.h): the code does not satisfy the requirement,
/// and the code on disk no longer matches what is running.
private let requirementFailed: Int32 = -67050
private let codeChangedOnDisk: Int32 = -67034

private func fixture() throws -> RunnerChildFixture {
    try RunnerChildFixture.shared.get()
}

@Suite("RunnerTrust: identity grammar and requirement")
struct RunnerIdentityAndRequirementTests {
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
    func aDebugBuildSelectsTheAdHocPath() {
        #expect(RunnerVerifier.path == .adHoc)
    }

    @Test
    func requirementTextPerPath() throws {
        let signed = try RunnerCodeIdentity(teamID: "ABCDE12345", codeDirectoryHashes: [.x86_64: hashB, .arm64: hashA])
        let hashes = "cdhash H\"\(hashA.hex)\" or cdhash H\"\(hashB.hex)\""
        #expect(try RunnerVerifier.requirementText(for: signed, path: .adHoc) == hashes)
        #expect(try RunnerVerifier.requirementText(for: signed, path: .signed)
            == "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\""
            + " and identifier \"io.github.vtmocanu.zeo-vpn-bar.openconnect-runner\" and (\(hashes))")
        // A runner of one kind never passes for the other.
        let other = try RunnerCodeIdentity(kind: .openVPN, teamID: "ABCDE12345", codeDirectoryHashes: [.x86_64: hashB, .arm64: hashA])
        #expect(try RunnerVerifier.requirementText(for: other, path: .signed)
            .contains(" and identifier \"io.github.vtmocanu.zeo-vpn-bar.openvpn-runner\" and "))
        // Both texts compile as code requirements.
        for path in [RunnerVerificationPath.adHoc, .signed] {
            var requirement: SecRequirement?
            let text = try RunnerVerifier.requirementText(for: signed, path: path)
            #expect(SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess)
        }
    }

    @Test
    func theSignedPathNeverBuildsARequirementWithoutATeamID() throws {
        let unsigned = try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: [.arm64: hashA, .x86_64: hashB])
        #expect(throws: RunnerVerificationFailure.teamIDMissing) {
            try RunnerVerifier.requirementText(for: unsigned, path: .signed)
        }
        let verifier = RunnerVerifier(identity: unsigned, path: .signed)
        #expect(throws: RunnerVerificationFailure.teamIDMissing) { try verifier.verifyRunningProcess(getpid()) }
        #expect(throws: RunnerVerificationFailure.teamIDMissing) {
            try verifier.verifyStagedExecutable(at: URL(fileURLWithPath: "/usr/bin/true"))
        }
    }

    @Test
    func signingInformationNeedsTheRuntimeFlagAndNoEntitlements() throws {
        let flags = kSecCodeInfoFlags as String
        let dictionaryKey = kSecCodeInfoEntitlementsDict as String
        let blobKey = kSecCodeInfoEntitlements as String
        let runtime = NSNumber(value: SecCodeSignatureFlags.runtime.rawValue | SecCodeSignatureFlags.adhoc.rawValue)
        try RunnerVerifier.checkSigningInformation([flags: runtime])
        try RunnerVerifier.checkSigningInformation([flags: runtime, dictionaryKey: NSDictionary()])
        #expect(throws: RunnerVerificationFailure.hardenedRuntimeMissing) {
            try RunnerVerifier.checkSigningInformation([flags: NSNumber(value: SecCodeSignatureFlags.adhoc.rawValue)])
        }
        #expect(throws: RunnerVerificationFailure.hardenedRuntimeMissing) {
            try RunnerVerifier.checkSigningInformation([:])
        }
        #expect(throws: RunnerVerificationFailure.entitlementsPresent) {
            try RunnerVerifier.checkSigningInformation([flags: runtime, dictionaryKey: ["k": true] as NSDictionary])
        }
        // Entitlements in a form other than a dictionary still count.
        #expect(throws: RunnerVerificationFailure.entitlementsPresent) {
            try RunnerVerifier.checkSigningInformation([flags: runtime, blobKey: Data([1, 2, 3])])
        }
    }
}

@Suite("RunnerTrust: a running child verified by its kernel-recorded identity")
struct RunningProcessVerificationTests {
    @Test
    func theGenuineChildPasses() throws {
        let fixture = try fixture()
        let child = try RunningChild(try fixture.copy(fixture.genuine))
        defer { child.finish() }
        try RunnerVerifier(identity: fixture.genuineIdentity).verifyRunningProcess(child.processID)
    }

    @Test
    func anImpostorFailsTheRequirement() throws {
        let fixture = try fixture()
        let child = try RunningChild(try fixture.copy(fixture.impostor))
        defer { child.finish() }
        #expect(throws: RunnerVerificationFailure.codeInvalid(status: requirementFailed)) {
            try RunnerVerifier(identity: fixture.genuineIdentity).verifyRunningProcess(child.processID)
        }
    }

    /// The impostor runs, then the genuine file is renamed over its path. A
    /// check of the file alone would pass; the running code does not match it.
    @Test
    func aFileSwappedBackAfterLaunchFails() throws {
        let fixture = try fixture()
        let path = try fixture.copy(fixture.impostor)
        let child = try RunningChild(path)
        defer { child.finish() }
        let genuine = try fixture.copy(fixture.genuine)
        #expect(rename(genuine.path, path.path) == 0)
        let verifier = RunnerVerifier(identity: fixture.genuineIdentity)
        // Control: the file now at the child's path is the genuine runner.
        try verifier.verifyStagedExecutable(at: path)
        #expect(throws: RunnerVerificationFailure.codeInvalid(status: codeChangedOnDisk)) {
            try verifier.verifyRunningProcess(child.processID)
        }
        #expect(child.isRunning)
    }

    @Test
    func aChildWhoseExecutableWasDeletedIsUnavailable() throws {
        let fixture = try fixture()
        let path = try fixture.copy(fixture.genuine)
        let child = try RunningChild(path)
        defer { child.finish() }
        #expect(unlink(path.path) == 0)
        #expect(throws: RunnerVerificationFailure.processUnavailable) {
            try RunnerVerifier(identity: fixture.genuineIdentity).verifyRunningProcess(child.processID)
        }
    }

    @Test
    func aReapedChildIsUnavailable() throws {
        let fixture = try fixture()
        let child = try RunningChild(try fixture.copy(fixture.genuine))
        let processID = child.processID
        child.finish()
        #expect(throws: RunnerVerificationFailure.processUnavailable) {
            try RunnerVerifier(identity: fixture.genuineIdentity).verifyRunningProcess(processID)
        }
    }

    @Test
    func aChildWithoutTheHardenedRuntimeFails() throws {
        let fixture = try fixture()
        let child = try RunningChild(try fixture.copy(fixture.withoutRuntime))
        defer { child.finish() }
        #expect(throws: RunnerVerificationFailure.hardenedRuntimeMissing) {
            try RunnerVerifier(identity: fixture.withoutRuntimeIdentity).verifyRunningProcess(child.processID)
        }
    }

    /// An ad hoc signed child never satisfies the signed path's requirement,
    /// even with its own hashes pinned.
    @Test
    func anAdHocChildFailsTheSignedPath() throws {
        let fixture = try fixture()
        let child = try RunningChild(try fixture.copy(fixture.genuine))
        defer { child.finish() }
        let identity = try RunnerCodeIdentity(teamID: "ABCDE12345", codeDirectoryHashes: fixture.genuineIdentity.codeDirectoryHashes)
        #expect(throws: RunnerVerificationFailure.codeInvalid(status: requirementFailed)) {
            try RunnerVerifier(identity: identity, path: .signed).verifyRunningProcess(child.processID)
        }
    }
}

@Suite("RunnerTrust: a staged executable verified on disk")
struct StagedExecutableVerificationTests {
    @Test
    func theGenuineFilePasses() throws {
        let fixture = try fixture()
        try RunnerVerifier(identity: fixture.genuineIdentity).verifyStagedExecutable(at: fixture.genuine)
    }

    @Test
    func anImpostorFailsTheRequirement() throws {
        let fixture = try fixture()
        #expect(throws: RunnerVerificationFailure.codeInvalid(status: requirementFailed)) {
            try RunnerVerifier(identity: fixture.genuineIdentity).verifyStagedExecutable(at: fixture.impostor)
        }
    }

    /// The native slice is genuine and the other is not: every architecture
    /// is checked, not only the one this host would run.
    @Test
    func everyArchitectureSliceIsChecked() throws {
        let fixture = try fixture()
        #expect(throws: RunnerVerificationFailure.codeInvalid(status: requirementFailed)) {
            try RunnerVerifier(identity: fixture.genuineIdentity).verifyStagedExecutable(at: fixture.mixed)
        }
    }

    @Test
    func theHardenedRuntimeAndNoEntitlementsAreRequired() throws {
        let fixture = try fixture()
        #expect(throws: RunnerVerificationFailure.hardenedRuntimeMissing) {
            try RunnerVerifier(identity: fixture.withoutRuntimeIdentity).verifyStagedExecutable(at: fixture.withoutRuntime)
        }
        #expect(throws: RunnerVerificationFailure.entitlementsPresent) {
            try RunnerVerifier(identity: fixture.entitledIdentity).verifyStagedExecutable(at: fixture.entitled)
        }
    }

    @Test
    func anAdHocFileFailsTheSignedPath() throws {
        let fixture = try fixture()
        let identity = try RunnerCodeIdentity(teamID: "ABCDE12345", codeDirectoryHashes: fixture.genuineIdentity.codeDirectoryHashes)
        #expect(throws: RunnerVerificationFailure.codeInvalid(status: requirementFailed)) {
            try RunnerVerifier(identity: identity, path: .signed).verifyStagedExecutable(at: fixture.genuine)
        }
    }

    @Test
    func aMissingFileFails() throws {
        let fixture = try fixture()
        let missing = fixture.directory.appendingPathComponent("missing-\(UUID().uuidString)")
        #expect {
            try RunnerVerifier(identity: fixture.genuineIdentity).verifyStagedExecutable(at: missing)
        } throws: { error in
            guard case .codeInvalid(let status) = error as? RunnerVerificationFailure else { return false }
            return status != errSecSuccess
        }
    }
}

/// Whether this test process runs under ThreadSanitizer. Measured: there,
/// every exit-test child ends with SIGABRT before its body runs, so an exit
/// test would pass or fail whatever the code does.
private let threadSanitizerIsActive = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "__tsan_init") != nil

/// The registry is process-wide and write-once, and every test target links
/// into one process, so tests install an identity only inside exit tests.
@Suite("RunnerTrust: the identity registry")
struct RunnerIdentityRegistryTests {
    @Test
    func nothingIsInstalledInTheTestProcess() {
        #expect(RunnerIdentityRegistry.installed == nil)
        #expect(throws: RunnerVerificationFailure.identityNotInstalled) { _ = try RunnerVerifier.installed() }
    }

    @Test(.disabled(if: threadSanitizerIsActive, "exit-test children abort under ThreadSanitizer"))
    func theRegistryIsWriteOnce() async {
        await #expect(processExitsWith: .success) {
            let hashes = [
                RunnerArchitecture.arm64: RunnerCodeDirectoryHash(hex: String(repeating: "a", count: 40))!,
                .x86_64: RunnerCodeDirectoryHash(hex: String(repeating: "b", count: 40))!,
            ]
            let identity = try! RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: hashes)
            RunnerIdentityRegistry.install(identity)
            RunnerIdentityRegistry.install(identity)
            guard RunnerIdentityRegistry.installed == identity, (try? RunnerVerifier.installed()) != nil else {
                exit(1)
            }
            // The other kind has a place of its own.
            guard RunnerIdentityRegistry.identity(of: .openVPN) == nil, (try? RunnerVerifier.installed(.openVPN)) == nil else { exit(2) }
            let other = try! RunnerCodeIdentity(kind: .openVPN, teamID: nil, codeDirectoryHashes: hashes)
            RunnerIdentityRegistry.install(other)
            guard RunnerIdentityRegistry.identity(of: .openVPN) == other, RunnerIdentityRegistry.installed == identity else { exit(3) }
        }
    }

    /// Installing a different identity after the first is a programming
    /// error and traps.
    @Test(.disabled(if: threadSanitizerIsActive, "exit-test children abort under ThreadSanitizer"))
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
}

/// Status of a main executable that fails only strict validation (CSCommon.h).
private let badMainExecutable: Int32 = -67010

@Suite("RunnerTrust: tester additions")
struct TesterAdditionTests {
    /// Bytes after the last slice leave every slice's hashes intact, so only
    /// strict validation refuses the staged file.
    @Test
    func trailingBytesFailStrictValidationOfTheStagedFile() throws {
        let fixture = try fixture()
        let path = try fixture.copy(fixture.genuine)
        let handle = try FileHandle(forWritingTo: path)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("trailing".utf8))
        try handle.close()
        #expect(throws: RunnerVerificationFailure.codeInvalid(status: badMainExecutable)) {
            try RunnerVerifier(identity: fixture.genuineIdentity).verifyStagedExecutable(at: path)
        }
    }

    /// An added slice is checked too: the file stays refused even though its
    /// arm64 and x86_64 slices are genuine.
    @Test
    func anAddedArchitectureSliceIsChecked() throws {
        let fixture = try fixture()
        #expect(throws: RunnerVerificationFailure.codeInvalid(status: requirementFailed)) {
            try RunnerVerifier(identity: fixture.genuineIdentity).verifyStagedExecutable(at: fixture.extraSlice)
        }
    }

    @Test
    func aRunningChildWithEntitlementsFails() throws {
        let fixture = try fixture()
        let child = try RunningChild(try fixture.copy(fixture.entitled))
        defer { child.finish() }
        try #require(child.isRunning)
        #expect(throws: RunnerVerificationFailure.entitlementsPresent) {
            try RunnerVerifier(identity: fixture.entitledIdentity).verifyRunningProcess(child.processID)
        }
    }
}
