import Darwin
import EngineRunnerProtocol
import Foundation
import RunnerTrust
import TestFolders
import Testing
@testable import ZeoVPNHelperCore

// Staged runner generations against real code signatures: two universal
// executables built with clang and signed ad hoc, checked by the real
// verifier. Nothing is executed; the staged bytes and a fresh verification
// show what an exec of the path would load.

/// Two ad hoc signed universal executables with different code, and the
/// identity that pins the first.
private final class SignedRunners: Sendable {
    static let shared: Result<SignedRunners, any Error> = Result { try SignedRunners() }

    let directory: String
    let genuine: String
    let impostor: String
    let identity: RunnerCodeIdentity

    private init() throws {
        let temporary = TestFolders.run.appendingPathComponent("zeo-generations-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false)
        guard let resolved = realpath(temporary.path, nil) else { throw LeaseFileSystemError(code: errno) }
        directory = String(cString: resolved)
        free(resolved)
        genuine = directory + "/genuine"
        impostor = directory + "/impostor"
        for (tag, output) in [("genuine", genuine), ("impostor", impostor)] {
            let source = directory + "/\(tag).c"
            try Data("static const char tag[] = \"\(tag)\";\nint main(void) { return (int)sizeof(tag); }\n".utf8)
                .write(to: URL(fileURLWithPath: source))
            try Self.run("/usr/bin/xcrun", ["clang", "-arch", "arm64", "-arch", "x86_64", "-mmacosx-version-min=14.0", "-o", output, source])
            try Self.run("/usr/bin/codesign", ["-f", "-s", "-", "-i", RunnerCodeIdentity.runnerIdentifier, "-o", "runtime", output])
        }
        var hashes: [RunnerArchitecture: RunnerCodeDirectoryHash] = [:]
        for architecture in RunnerArchitecture.allCases {
            // codesign prints the display on its standard error.
            let display = try Self.run("/usr/bin/codesign", ["-dvvv", "--arch", architecture.rawValue, genuine])
            let line = display.split(separator: "\n").first { $0.hasPrefix("CDHash=") }
            guard let line, let hash = RunnerCodeDirectoryHash(hex: String(line.dropFirst("CDHash=".count))) else {
                throw LeaseFileSystemError(code: EIO)
            }
            hashes[architecture] = hash
        }
        identity = try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: hashes)
    }

    /// Runs a tool and returns its combined output; a nonzero exit throws.
    @discardableResult
    private static func run(_ tool: String, _ arguments: [String]) throws -> String {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: tool)
        task.arguments = arguments
        // clang leaves an empty folder there for each build for two architectures.
        task.environment = ProcessInfo.processInfo.environment.merging(["TMPDIR": TestFolders.run.path]) { $1 }
        let output = Pipe()
        task.standardOutput = output
        task.standardError = output
        try task.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        guard task.terminationStatus == 0 else { throw LeaseFileSystemError(code: EIO) }
        return String(decoding: data, as: UTF8.self)
    }
}

private final class ModeBox: @unchecked Sendable {
    var value: mode_t?
}

/// A staging sandbox whose bundle copy the test swaps by rename, and whose
/// verifier can be made to block on a gate and then refuse, standing for a
/// verification that opened one copy and finishes after a later staging.
private final class GenerationSandbox: @unchecked Sendable {
    let base: String
    let source: String
    let directory: String
    let runners: SignedRunners
    private let lock = NSLock()
    private var stalledRefusal: Gate?
    private var beforeVerification: (@Sendable () -> Void)?

    init() throws {
        runners = try SignedRunners.shared.get()
        let temporary = TestFolders.run.appendingPathComponent("zeo-stage-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false)
        guard let resolved = realpath(temporary.path, nil) else { throw LeaseFileSystemError(code: errno) }
        base = String(cString: resolved)
        free(resolved)
        #expect(chmod(base, 0o755) == 0)
        source = base + "/bundle-runner"
        directory = base + "/runner"
    }

    deinit {
        try? FileManager.default.removeItem(atPath: base)
    }

    /// Puts a copy of `file` at the source path by rename(2).
    func setSource(_ file: String) throws {
        let incoming = base + "/incoming"
        try FileManager.default.copyItem(atPath: file, toPath: incoming)
        guard rename(incoming, source) == 0 else { throw LeaseFileSystemError(code: errno) }
    }

    /// The next verification blocks on the returned gate, then refuses.
    func stallNextVerification() -> Gate {
        let gate = Gate()
        lock.withLock { stalledRefusal = gate }
        return gate
    }

    /// Runs `body` inside the next verification, just before the real check.
    func beforeNextVerification(_ body: @escaping @Sendable () -> Void) {
        lock.withLock { beforeVerification = body }
    }

    func mode(_ path: String) -> mode_t? {
        var info = stat()
        guard lstat(path, &info) == 0 else { return nil }
        return info.st_mode & 0o7777
    }

    func stager() -> RunnerStager {
        let identity = runners.identity
        return RunnerStager(source: source, directory: directory, owner: getuid(), group: getgid(), anchor: base) { [self] in
            let stalled: Gate? = lock.withLock {
                defer { stalledRefusal = nil }
                return stalledRefusal
            }
            if let stalled {
                stalled.wait()
                throw RunnerVerificationFailure.identityNotInstalled
            }
            let body = lock.withLock {
                defer { beforeVerification = nil }
                return beforeVerification
            }
            body?()
            return RunnerVerifier(identity: identity)
        }
    }

    func bytes(_ path: String) -> Data? {
        FileManager.default.contents(atPath: path)
    }

    var entries: [String] { ((try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []).sorted() }
}

@Suite("Helper: staged runner generations")
struct RunnerGenerationTests {
    /// The integrated audit's interleaving. E1 and E2 are handed the
    /// generation staged from an impostor; E2's verification stalls, E1's is
    /// refused. With the genuine runner back in the bundle, E3 is handed a
    /// new generation and verifies it. E2's refusal then lands, the bundle
    /// holds the impostor again, and E4 asks for a runner. The path E3
    /// verified still holds exactly the genuine runner and still verifies.
    @Test(.timeLimit(.minutes(1)))
    func aLateRefusalAndALaterStagingNeverReplaceAVerifiedGeneration() throws {
        let sandbox = try GenerationSandbox()
        let stager = sandbox.stager()
        let genuine = try #require(sandbox.bytes(sandbox.runners.genuine))

        try sandbox.setSource(sandbox.runners.impostor)
        let e1 = try stager.stagedRunnerPath()
        let e2 = try stager.stagedRunnerPath()
        #expect(e1 == e2)
        let gate = sandbox.stallNextVerification()
        let e2Verification = Thread { _ = try? stager.verifyStagedRunner(at: e2) }
        e2Verification.start()
        while !gate.hasWaiter { usleep(1_000) }
        #expect(throws: (any Error).self) { try stager.verifyStagedRunner(at: e1) }

        try sandbox.setSource(sandbox.runners.genuine)
        let e3 = try stager.stagedRunnerPath()
        #expect(e3 != e1)
        try stager.verifyStagedRunner(at: e3)

        gate.release()
        while !e2Verification.isFinished { usleep(1_000) }
        try sandbox.setSource(sandbox.runners.impostor)
        let e4 = try stager.stagedRunnerPath()

        #expect(sandbox.bytes(e3) == genuine)
        try stager.verifyStagedRunner(at: e3)
        // E2's refusal was of E1's generation, not E3's, so E4 shares E3's.
        #expect(e4 == e3)
    }

    /// Even once the verified generation is retired and a new one is staged
    /// from an impostor, the retired name is not written again: its holder
    /// still finds the genuine runner there.
    @Test
    func aNewGenerationNeverRenamesOverAHeldOne() throws {
        let sandbox = try GenerationSandbox()
        let stager = sandbox.stager()
        let genuine = try #require(sandbox.bytes(sandbox.runners.genuine))

        try sandbox.setSource(sandbox.runners.genuine)
        let held = try stager.stagedRunnerPath()
        try stager.verifyStagedRunner(at: held)

        // A second holder's verification of the same generation is refused
        // (stalled, then refused), which retires it.
        let other = try stager.stagedRunnerPath()
        let gate = sandbox.stallNextVerification()
        gate.release()
        #expect(throws: (any Error).self) { try stager.verifyStagedRunner(at: other) }

        try sandbox.setSource(sandbox.runners.impostor)
        let next = try stager.stagedRunnerPath()
        #expect(next != held)
        #expect(throws: (any Error).self) { try stager.verifyStagedRunner(at: next) }
        #expect(sandbox.bytes(held) == genuine)
        try stager.verifyStagedRunner(at: held)
    }

    /// The copy is readable for its owner only until the real check has
    /// passed on it, and a refused copy stays that way.
    @Test
    func theCopyIsOpenedUpOnlyByAPassedVerification() throws {
        let sandbox = try GenerationSandbox()
        let stager = sandbox.stager()
        try sandbox.setSource(sandbox.runners.genuine)
        let genuine = try stager.stagedRunnerPath()
        #expect(sandbox.mode(genuine) == 0o400)
        let during = ModeBox()
        sandbox.beforeNextVerification { during.value = sandbox.mode(genuine) }
        try stager.verifyStagedRunner(at: genuine)
        #expect(during.value == 0o400)
        #expect(sandbox.mode(genuine) == 0o555)
        // The next launch shares it and verifies it again.
        #expect(try stager.stagedRunnerPath() == genuine)
        try stager.verifyStagedRunner(at: genuine)
        #expect(sandbox.mode(genuine) == 0o555)

        try sandbox.setSource(sandbox.runners.impostor)
        let other = sandbox.stager()
        let refused = try other.stagedRunnerPath()
        #expect(throws: (any Error).self) { try other.verifyStagedRunner(at: refused) }
        #expect(sandbox.mode(refused) == 0o400)
        other.releaseStagedRunner(at: refused)
        #expect(sandbox.mode(refused) == nil)
    }

    /// Two holders of one copy. A refusal that lands first keeps the copy
    /// closed for good; one that lands after the copy was opened up takes
    /// nothing from the holder that verified it.
    @Test(.timeLimit(.minutes(1)), arguments: [true, false])
    func aRefusalNeverOpensNorClosesACopyForAnotherHolder(refusalFirst: Bool) throws {
        let sandbox = try GenerationSandbox()
        let stager = sandbox.stager()
        try sandbox.setSource(sandbox.runners.genuine)
        let path = try stager.stagedRunnerPath()
        #expect(try stager.stagedRunnerPath() == path)

        if refusalFirst {
            // The refusal lands while the other holder's check is running.
            sandbox.beforeNextVerification {
                sandbox.stallNextVerification().release()
                #expect(throws: (any Error).self) { try stager.verifyStagedRunner(at: path) }
            }
            #expect(throws: RunnerStagingError.stagedFileUnsafe) { try stager.verifyStagedRunner(at: path) }
            #expect(sandbox.mode(path) == 0o400)
        } else {
            let gate = sandbox.stallNextVerification()
            let refusal = Thread { _ = try? stager.verifyStagedRunner(at: path) }
            refusal.start()
            while !gate.hasWaiter { usleep(1_000) }
            try stager.verifyStagedRunner(at: path)
            gate.release()
            while !refusal.isFinished { usleep(1_000) }
            #expect(sandbox.mode(path) == 0o555)
            try stager.verifyStagedRunner(at: path)
        }
        #expect(try stager.stagedRunnerPath() != path)
        // One holder leaves; the other still has the file.
        stager.releaseStagedRunner(at: path)
        #expect(sandbox.mode(path) != nil)
        stager.releaseStagedRunner(at: path)
        #expect(sandbox.mode(path) == nil)
    }

    /// Two holders whose checks overlap and both pass.
    @Test
    func overlappingPassedVerificationsBothSucceed() throws {
        let sandbox = try GenerationSandbox()
        let stager = sandbox.stager()
        try sandbox.setSource(sandbox.runners.genuine)
        let path = try stager.stagedRunnerPath()
        _ = try stager.stagedRunnerPath()
        sandbox.beforeNextVerification {
            #expect(throws: Never.self) { try stager.verifyStagedRunner(at: path) }
        }
        try stager.verifyStagedRunner(at: path)
        #expect(sandbox.mode(path) == 0o555)
    }

    /// An opened up copy is accepted only as this stager left it. Somebody
    /// else's change is refused even if the mode and the bytes are the same.
    @Test(arguments: [true, false])
    func anOpenedUpCopyThatSomebodyTouchedIsRefused(during: Bool) throws {
        let sandbox = try GenerationSandbox()
        let stager = sandbox.stager()
        try sandbox.setSource(sandbox.runners.genuine)
        let path = try stager.stagedRunnerPath()
        try stager.verifyStagedRunner(at: path)
        #expect(try stager.stagedRunnerPath() == path)
        // Only the change time moves.
        if during {
            sandbox.beforeNextVerification { #expect(chmod(path, 0o555) == 0) }
        } else {
            #expect(chmod(path, 0o555) == 0)
        }
        #expect(throws: RunnerStagingError.stagedFileUnsafe) { try stager.verifyStagedRunner(at: path) }
        #expect(sandbox.mode(path) == 0o555, "the first holder keeps its file")
        #expect(try stager.stagedRunnerPath() != path)
    }

    /// The bytes that are opened up are the bytes that were checked: a
    /// replaced file, or one whose mode somebody else changed, is refused
    /// even though the check passes on what it finds.
    @Test(arguments: [true, false])
    func aFileThatMovesDuringItsVerificationIsNotOpenedUp(replaced: Bool) throws {
        let sandbox = try GenerationSandbox()
        let stager = sandbox.stager()
        try sandbox.setSource(sandbox.runners.genuine)
        let path = try stager.stagedRunnerPath()
        let genuine = sandbox.runners.genuine
        sandbox.beforeNextVerification {
            if replaced {
                let copy = sandbox.base + "/replacement"
                #expect(throws: Never.self) { try FileManager.default.copyItem(atPath: genuine, toPath: copy) }
                #expect(chmod(copy, 0o400) == 0)
                #expect(rename(copy, path) == 0)
            } else {
                #expect(chmod(path, 0o555) == 0)
            }
        }
        #expect(throws: RunnerStagingError.stagedFileUnsafe) { try stager.verifyStagedRunner(at: path) }
        #expect(sandbox.mode(path) == (replaced ? 0o400 : 0o555))
        #expect(try stager.stagedRunnerPath() != path)
    }

    /// At helper start every generation without a holder goes, with
    /// leftover temporary files and the fixed name an earlier build staged;
    /// a held generation and unrelated entries stay.
    @Test
    func unheldGenerationsAndLeftoversAreRemovedAndHeldOnesStay() throws {
        let sandbox = try GenerationSandbox()
        try sandbox.setSource(sandbox.runners.genuine)
        let previous = sandbox.stager()
        let old = try previous.stagedRunnerPath()
        let name = EngineRunnerProtocolContract.executableName
        for leftover in [name, name + ".00000000000000ff.staging", "unrelated"] {
            try Data([1]).write(to: URL(fileURLWithPath: sandbox.directory + "/" + leftover))
        }

        let stager = sandbox.stager()
        let held = try stager.stagedRunnerPath()
        #expect(held != old)
        stager.removeUnreferencedGenerations()
        #expect(sandbox.entries == [String(held.dropFirst(sandbox.directory.count + 1)), "unrelated"].sorted())

        // Released and pruned, the current generation goes too, and the next
        // hand-out stages a new one.
        stager.releaseStagedRunner(at: held)
        stager.removeUnreferencedGenerations()
        #expect(sandbox.entries == ["unrelated"])
        let fresh = try stager.stagedRunnerPath()
        #expect(fresh != held)
        try stager.verifyStagedRunner(at: fresh)
    }
}
