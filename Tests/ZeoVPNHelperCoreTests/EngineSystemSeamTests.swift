import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import RunnerTrust
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The production seams, run as the desktop user. Each test states what it
// can observe without root; the root-only halves (the utun connect, address
// changes, ownership by root, signals to other users) are the privileged
// lane's.

/// A private directory whose own mode lets others search it, so the staging
/// walk can be anchored there.
private final class StagingSandbox {
    let base: String
    let source: String
    let directory: String

    init() throws {
        let temporary = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-stage-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false)
        guard let resolved = realpath(temporary.path, nil) else { throw LeaseFileSystemError(code: errno) }
        base = String(cString: resolved)
        free(resolved)
        #expect(chmod(base, 0o755) == 0)
        source = base + "/source-runner"
        directory = base + "/runner"
    }

    deinit {
        _ = chmod(directory, 0o755)
        try? FileManager.default.removeItem(atPath: base)
    }

    func writeSource(_ bytes: [UInt8]) throws {
        try Data(bytes).write(to: URL(fileURLWithPath: source))
    }

    func stager(verifier: @escaping @Sendable () throws -> RunnerVerifier = { throw RunnerVerificationFailure.identityNotInstalled })
        -> RunnerStager
    {
        RunnerStager(source: source, directory: directory, owner: getuid(), group: getgid(), anchor: base, verifier: verifier)
    }

    /// The directory's entries, sorted.
    var entries: [String] { ((try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []).sorted() }
}

private func mode(_ path: String) -> mode_t? {
    var info = stat()
    guard lstat(path, &info) == 0 else { return nil }
    return info.st_mode & 0o7777
}

@Suite("Helper: runner staging")
struct RunnerStagingTests {
    @Test
    func stagingCopiesTheRunnerIntoATraversableDirectory() throws {
        let sandbox = try StagingSandbox()
        let bytes = (0..<100_000).map { UInt8(truncatingIfNeeded: $0 &* 31) }
        try sandbox.writeSource(bytes)
        let stager = sandbox.stager()
        let staged = try stager.stagedRunnerPath()
        let name = String(staged.dropFirst(sandbox.directory.count + 1))
        #expect(staged == sandbox.directory + "/" + name)
        #expect(RunnerStager.isGenerationName(name))
        #expect(stager.isStagedRunnerPath(staged))
        #expect(FileManager.default.contents(atPath: staged) == Data(bytes))
        #expect(mode(staged) == 0o555)
        #expect(mode(sandbox.directory) == 0o755)
        #expect(sandbox.entries == [name])
        // Every component from the anchor down, and the file, passes the walk.
        try stager.checkComponents(of: staged, leafIsFile: true)
    }

    @Test
    func aGenerationIsHandedOutUntilItsVerificationFailsThenANewNameIsStaged() throws {
        let sandbox = try StagingSandbox()
        try sandbox.writeSource([1, 2, 3])
        let stager = sandbox.stager()
        let first = try stager.stagedRunnerPath()
        try sandbox.writeSource([4, 5, 6])
        #expect(try stager.stagedRunnerPath() == first)
        #expect(FileManager.default.contents(atPath: first) == Data([1, 2, 3]))
        // The verifier refuses (nothing installed), so the next launch stages
        // a new generation under a new name; the refused one stays for its
        // two holders.
        #expect(throws: RunnerVerificationFailure.identityNotInstalled) { try stager.verifyStagedRunner(at: first) }
        let second = try stager.stagedRunnerPath()
        #expect(second != first)
        #expect(FileManager.default.contents(atPath: second) == Data([4, 5, 6]))
        #expect(FileManager.default.contents(atPath: first) == Data([1, 2, 3]))

        // The retired generation goes with its last holder; the current one
        // stays for the next launch.
        stager.releaseStagedRunner(at: first)
        #expect(FileManager.default.fileExists(atPath: first))
        stager.releaseStagedRunner(at: first)
        #expect(!FileManager.default.fileExists(atPath: first))
        stager.releaseStagedRunner(at: second)
        #expect(sandbox.entries == [String(second.dropFirst(sandbox.directory.count + 1))])
        #expect(try stager.stagedRunnerPath() == second)
    }

    @Test
    func aSymlinkedSourceIsRefused() throws {
        let sandbox = try StagingSandbox()
        let target = sandbox.base + "/real"
        try Data([1]).write(to: URL(fileURLWithPath: target))
        #expect(symlink(target, sandbox.source) == 0)
        #expect(throws: RunnerStagingError.sourceUnavailable) { try sandbox.stager().stagedRunnerPath() }
    }

    @Test
    func aFIFOSourceIsRefusedWithoutBlocking() throws {
        let sandbox = try StagingSandbox()
        #expect(mkfifo(sandbox.source, 0o600) == 0)
        #expect(throws: RunnerStagingError.sourceNotRegularFile) { try sandbox.stager().stagedRunnerPath() }
    }

    @Test
    func aSourceOverTheCapIsRefusedAndNothingIsStaged() throws {
        let sandbox = try StagingSandbox()
        let descriptor = open(sandbox.source, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        try #require(descriptor >= 0)
        #expect(ftruncate(descriptor, off_t(RunnerStager.maximumBytes + 1)) == 0)
        close(descriptor)
        #expect(throws: RunnerStagingError.sourceTooLarge) { try sandbox.stager().stagedRunnerPath() }
        #expect((try? FileManager.default.contentsOfDirectory(atPath: sandbox.directory)) == [])
    }

    @Test
    func theWalkRefusesWritableOrUnsearchableComponentsAndAWrongFileMode() throws {
        let sandbox = try StagingSandbox()
        try sandbox.writeSource([1])
        let stager = sandbox.stager()
        let staged = try stager.stagedRunnerPath()

        #expect(chmod(staged, 0o755) == 0)
        #expect(throws: RunnerStagingError.stagedFileUnsafe) { try stager.checkComponents(of: staged, leafIsFile: true) }
        #expect(chmod(staged, 0o555) == 0)

        #expect(chmod(sandbox.directory, 0o775) == 0)
        #expect(throws: RunnerStagingError.unsafeDirectory) { try stager.checkComponents(of: staged, leafIsFile: true) }
        #expect(chmod(sandbox.directory, 0o750) == 0)
        #expect(throws: RunnerStagingError.unsafeDirectory) { try stager.checkComponents(of: staged, leafIsFile: true) }
        #expect(chmod(sandbox.directory, 0o755) == 0)

        #expect(chmod(sandbox.base, 0o757) == 0)
        #expect(throws: RunnerStagingError.unsafeDirectory) { try stager.checkComponents(of: staged, leafIsFile: true) }
        #expect(chmod(sandbox.base, 0o755) == 0)

        // A symlinked directory component is refused, even to a good target.
        let link = sandbox.base + "/linked"
        #expect(symlink(sandbox.directory, link) == 0)
        #expect(throws: RunnerStagingError.unsafeDirectory) {
            try stager.checkComponents(of: link + "/" + String(staged.dropFirst(sandbox.directory.count + 1)), leafIsFile: true)
        }
        // A verification also walks the path first, before the verifier.
        #expect(chmod(staged, 0o777) == 0)
        #expect(throws: RunnerStagingError.stagedFileUnsafe) { try stager.verifyStagedRunner(at: staged) }
    }

    /// Each rule on its own: an ancestor writable by its group or not
    /// searchable by others, a staging directory with any mode but 0755,
    /// and a staged file in another group are each refused.
    @Test
    func theWalkRefusesEachRuleOnItsOwn() throws {
        let sandbox = try StagingSandbox()
        try sandbox.writeSource([1])
        let stager = sandbox.stager()
        let staged = try stager.stagedRunnerPath()
        try stager.checkComponents(of: staged, leafIsFile: true)

        for (path, bad) in [(sandbox.base, mode_t(0o775)), (sandbox.base, 0o750), (sandbox.directory, 0o711)] {
            let good = try #require(mode(path))
            #expect(chmod(path, bad) == 0)
            #expect(throws: RunnerStagingError.unsafeDirectory, "\(path) at \(String(bad, radix: 8))") {
                try stager.checkComponents(of: staged, leafIsFile: true)
            }
            #expect(chmod(path, good) == 0)
        }

        var groups = [gid_t](repeating: 0, count: 64)
        let count = Int(getgroups(Int32(groups.count), &groups))
        let other = groups.prefix(max(count, 0)).first { $0 != getgid() }
        try #require(other != nil, "the desktop user belongs to a second group")
        #expect(chown(staged, getuid(), other!) == 0)
        #expect(throws: RunnerStagingError.stagedFileUnsafe) { try stager.checkComponents(of: staged, leafIsFile: true) }
    }

    /// The production staging directory sits outside the helper's private
    /// store root, and on this host every existing ancestor is root-owned,
    /// not group- or other-writable, and searchable by others, which the
    /// dropped engine UID needs to load the copy.
    @Test
    func theProductionLocationIsTraversableAndOutsideTheStore() throws {
        let directory = RunnerStager.productionDirectory
        #expect(!directory.hasPrefix(LeaseCoordinator.productionRoot + "/"))
        #expect(directory != LeaseCoordinator.productionRoot)
        var current = ""
        var walked: [String] = ["/"]
        for part in directory.split(separator: "/").dropLast() {
            current += "/" + part
            walked.append(current)
        }
        #expect(walked == ["/", "/Library", "/Library/Application Support"])
        for component in walked {
            var info = stat()
            #expect(lstat(component, &info) == 0)
            #expect(info.st_mode & S_IFMT == S_IFDIR, "\(component) is a real directory")
            #expect(info.st_uid == 0, "\(component) is root-owned")
            #expect(info.st_mode & 0o022 == 0, "\(component) is not group- or other-writable")
            #expect(info.st_mode & 0o001 != 0, "\(component) is searchable by others")
        }
    }

    @Test
    func theBundledRunnerIsFoundBesideTheHelper() {
        let name = EngineRunnerProtocolContract.executableName
        #expect(BundledRunnerLocation.runner(forHelperAt: "/Applications/Zeo.app/Contents/Resources/helper")
            == "/Applications/Zeo.app/Contents/Helpers/\(name)")
        #expect(BundledRunnerLocation.runner(forHelperAt: "/Applications/Zeo.app/Contents/MacOS/helper") == nil)
        #expect(BundledRunnerLocation.runner(forHelperAt: "/usr/local/bin/helper") == nil)
        #expect(BundledRunnerLocation.runner(forHelperAt: "relative/Contents/Resources/helper") == nil)
        #expect(BundledRunnerLocation.runner(forHelperAt: "/a/../Contents/Resources/helper") == nil)
    }
}

@Suite("Helper: engine identity directory and process table")
struct EngineIdentityAndProcessSeamTests {
    @Test
    func lookupsSeparateNoRecordFromARecordAndFromAnError() {
        let directory = POSIXEngineIdentityDirectory()
        // Measured on the gate hosts: the reserved range has no records.
        #expect(directory.lookup(UInt32(EngineIdentityRange.first)) == .noRecord)
        #expect(directory.lookup(getuid()) == .recordExists)
        let failing = POSIXEngineIdentityDirectory(userLookup: { _, _, _ in (EIO, false) })
        #expect(failing.lookup(34_000) == .lookupFailed)
        let groupFound = POSIXEngineIdentityDirectory(
            userLookup: { _, _, _ in (0, false) },
            groupLookup: { _, _, _ in (0, true) }
        )
        #expect(groupFound.lookup(34_000) == .recordExists)
    }

    @Test
    func aSmallBufferIsGrownRatherThanReadAsAnError() {
        let directory = POSIXEngineIdentityDirectory(
            userLookup: { _, _, capacity in capacity < 65_536 ? (ERANGE, false) : (0, true) },
            groupLookup: { _, _, _ in (0, false) }
        )
        #expect(directory.lookup(34_000) == .recordExists)
        let endless = POSIXEngineIdentityDirectory(userLookup: { _, _, _ in (ERANGE, false) })
        #expect(endless.lookup(34_000) == .lookupFailed)
    }

    @Test
    func theProcessTableListsAndInspectsByUID() throws {
        let processes = POSIXEngineProcesses()
        #expect(try processes.processes(ownedBy: getuid()).contains(getpid()))
        #expect(try processes.processes(ownedBy: UInt32(EngineIdentityRange.last)).isEmpty)
        let inspected = try #require(processes.inspect(getpid()))
        #expect(inspected.effectiveUID == getuid())
        #expect(inspected.realUID == getuid())
        #expect(inspected.executablePath?.hasPrefix("/") == true)
        #expect(processes.inspect(getpid())?.identity == inspected.identity, "the start time is stable")
    }

    @Test
    func exitStatusesDecode() {
        #expect(POSIXEngineProcesses.decode(206 << 8) == .exited(206))
        #expect(POSIXEngineProcesses.decode(SIGKILL) == .signaled(SIGKILL))
        #expect(EngineSupervisor.isShimFailure(.exited(200)))
        #expect(EngineSupervisor.isShimFailure(.exited(211)))
        #expect(!EngineSupervisor.isShimFailure(.exited(0)))
        #expect(!EngineSupervisor.isShimFailure(.exited(64)))
        #expect(!EngineSupervisor.isShimFailure(.signaled(SIGKILL)))
    }
}

@Suite("Helper: interface seams, unprivileged")
struct InterfaceSeamTests {
    /// The kernel checks for root when the control socket connects, so as
    /// the desktop user the connect fails, and never as a busy unit.
    @Test
    func anUnprivilegedInterfaceOpenFailsWithoutCreatingAnything() {
        #expect {
            try POSIXTunnelInterfaces().openInterface(unit: 1_000)
        } throws: { error in
            guard let error = error as? TunnelInterfaceError else { return false }
            return error != .unitBusy
        }
    }

    @Test
    func theAddressTableSeesLoopback() {
        let table = POSIXInterfaceAddressTable()
        #expect(table.assignedAddresses(excluding: nil)?.contains(IPAddressLiteral(rawValue: "::1")!) == true)
    }

    /// A24 item 22: a descriptor that cannot be configured throws instead
    /// of being used half-configured; the supervisor then ends the engine
    /// with `launchFailed`.
    @Test
    func aChannelEndThatCannotBeConfiguredThrows() throws {
        var pair: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        close(pair[0])
        close(pair[1])
        #expect(throws: RunnerProtocolError.ioFailure(errno: EBADF)) { try SocketTunnelChannels.configure(pair[0]) }
        // A file is not a socket: the no-SIGPIPE option is refused.
        let file = open("/dev/null", O_RDONLY)
        try #require(file >= 0)
        defer { close(file) }
        #expect(throws: RunnerProtocolError.ioFailure(errno: ENOTSOCK)) { try SocketTunnelChannels.configure(file) }
    }

    @Test
    func aChannelPairKeepsBothEndsCloseOnExec() throws {
        let (channel, runner) = try SocketTunnelChannels().makeChannel()
        defer {
            channel.close()
            close(runner)
        }
        #expect(fcntl(runner, F_GETFD) & FD_CLOEXEC != 0)
    }
}
