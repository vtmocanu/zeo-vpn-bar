import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import RunnerTrust
import TestFolders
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
        let temporary = TestFolders.run.appendingPathComponent("zeo-stage-\(UUID().uuidString.lowercased())")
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
        // Nobody has verified it yet, so only its owner can read it.
        #expect(mode(staged) == 0o400)
        #expect(mode(sandbox.directory) == 0o755)
        #expect(sandbox.entries == [name])
        // Every component from the anchor down, and the file, passes the walk
        // once the file is allowed to be unverified, and only then.
        try stager.checkComponents(of: staged, leafIsFile: true, fileModes: [RunnerStager.unverifiedMode])
        #expect(throws: RunnerStagingError.stagedFileUnsafe) { try stager.checkComponents(of: staged, leafIsFile: true) }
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

    /// A second link means that the source may be a file from elsewhere,
    /// which the helper could read and the user could not.
    @Test
    func aSourceWithASecondLinkIsRefusedAndNothingIsStaged() throws {
        let sandbox = try StagingSandbox()
        let elsewhere = sandbox.base + "/elsewhere"
        try Data([1, 2, 3]).write(to: URL(fileURLWithPath: elsewhere))
        #expect(link(elsewhere, sandbox.source) == 0)
        #expect(throws: RunnerStagingError.sourceHasOtherLinks) { try sandbox.stager().stagedRunnerPath() }
        #expect(sandbox.entries == [])

        // The same file with its single link is staged.
        #expect(unlink(elsewhere) == 0)
        _ = try sandbox.stager().stagedRunnerPath()
        #expect(sandbox.entries.count == 1)
    }

    /// The mode bits say 0755 and 0400, and a list still lets others in.
    @Test
    func anAccessControlListThatWidensTheModeIsRefused() throws {
        let sandbox = try StagingSandbox()
        try sandbox.writeSource([1])
        let stager = sandbox.stager()
        let staged = try stager.stagedRunnerPath()
        let modes: Set<mode_t> = [RunnerStager.unverifiedMode]
        func check() throws { try stager.checkComponents(of: staged, leafIsFile: true, fileModes: modes) }

        try editList("+a", "everyone allow read", staged)
        #expect(throws: RunnerStagingError.stagedFileUnsafe) { try check() }
        try editList("-N", nil, staged)
        try check()

        try editList("+a", "everyone allow read,file_inherit", sandbox.directory)
        #expect(throws: RunnerStagingError.unsafeDirectory) { try check() }
        // A new generation is not even written into such a directory.
        #expect(throws: RunnerStagingError.unsafeDirectory) { try sandbox.stager().stagedRunnerPath() }
        #expect(sandbox.entries.count == 1)
        try editList("-N", nil, sandbox.directory)
        try check()

        // Above the staging directory a list may exist, as macOS puts one on
        // some folders, but it must not allow a change.
        try editList("+a", "everyone deny delete", sandbox.base)
        try editList("+a", "everyone allow list,search", sandbox.base)
        try check()
        try editList("+a", "everyone allow delete_child", sandbox.base)
        #expect(throws: RunnerStagingError.unsafeDirectory) { try check() }
        try editList("-N", nil, sandbox.base)
        try check()
    }

    private func editList(_ option: String, _ entry: String?, _ path: String) throws {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/chmod")
        task.arguments = [option] + [entry].compactMap { $0 } + [path]
        try task.run()
        task.waitUntilExit()
        try #require(task.terminationStatus == 0)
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

        // The walk alone: a verified copy has this mode.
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
        #expect(chmod(staged, RunnerStager.fileMode) == 0)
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
    @Test(arguments: RunnerKind.allCases)
    func theProductionLocationIsTraversableAndOutsideTheStore(kind: RunnerKind) throws {
        let directory = RunnerStager.productionDirectory(for: kind)
        #expect(RunnerKind.allCases.filter { RunnerStager.productionDirectory(for: $0) == directory } == [kind])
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

    /// In a build without OpenVPN, too: the recovery at the start still ends
    /// what a build that had it left. Nothing is staged or removed here.
    @Test(arguments: RunnerKind.allCases)
    func everyBuildRecognisesTheStagedRunnersOfBothKinds(kind: RunnerKind) throws {
        let environment = EngineEnvironment.production()
        let path = RunnerStager.productionDirectory(for: kind) + "/" + kind.identifier + ".00000000000000a1"
        #expect(environment.isStagedRunnerPath(path))
        #expect(!environment.isStagedRunnerPath(path + "/other") && !environment.isStagedRunnerPath("/tmp/" + kind.identifier + ".00000000000000a1"))
    }

    /// Each stager names, recognizes and removes only the files of its own
    /// kind, even in one folder.
    @Test
    func theTwoKindsNeverTouchEachOthersFiles() throws {
        let sandbox = try StagingSandbox()
        try sandbox.writeSource([1, 2, 3])
        let stagers = RunnerKind.allCases.map {
            RunnerStager(kind: $0, source: sandbox.source, directory: sandbox.directory, owner: getuid(), group: getgid(), anchor: sandbox.base)
        }
        let paths = try stagers.map { try $0.stagedRunnerPath() }
        for (index, stager) in stagers.enumerated() {
            #expect(paths[index].hasPrefix(sandbox.directory + "/" + RunnerKind.allCases[index].identifier + "."))
            #expect(paths.map(stager.isStagedRunnerPath) == [index == 0, index == 1])
            stager.releaseStagedRunner(at: paths[1 - index])
        }
        #expect(sandbox.entries.count == 2)
        stagers[1].releaseStagedRunner(at: paths[1])
        stagers[1].removeUnreferencedGenerations()
        #expect(sandbox.entries == [String(paths[0].dropFirst(sandbox.directory.count + 1))])
    }

    @Test
    func theBundledRunnerIsFoundBesideTheHelper() {
        let name = EngineRunnerProtocolContract.executableName
        #expect(BundledRunnerLocation.runner(forHelperAt: "/Applications/Zeo.app/Contents/Resources/helper")
            == "/Applications/Zeo.app/Contents/Helpers/\(name)")
        #expect(BundledRunnerLocation.runner(.openVPN, forHelperAt: "/Applications/Zeo.app/Contents/Resources/helper")
            == "/Applications/Zeo.app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner")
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

    /// The descriptors are real and the user is one that the launch shim takes,
    /// so without the check a child would start, and its number would come back.
    @Test
    func aRunnerGetsOnlyTheDescriptorsOfItsKind() throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        defer { ends.forEach { close($0) } }
        func launch(_ kind: RunnerKind, identity: Int32?, channel: Int32?) -> TunnelLaunch {
            TunnelLaunch(kind: kind, executablePath: "/nonexistent/runner", uid: 34_000, gid: 34_000,
                         socketDescriptor: ends[0], tunnelDescriptor: ends[1], identityDescriptor: identity, channelDescriptor: channel)
        }
        #expect(launch(.openConnect, identity: nil, channel: nil).hasDescriptorsOfItsKind)
        #expect(launch(.openConnect, identity: ends[0], channel: nil).hasDescriptorsOfItsKind)
        #expect(launch(.openVPN, identity: nil, channel: ends[0]).hasDescriptorsOfItsKind)
        for wrong in [
            launch(.openConnect, identity: nil, channel: ends[0]), launch(.openConnect, identity: ends[0], channel: ends[0]),
            launch(.openVPN, identity: ends[0], channel: ends[0]), launch(.openVPN, identity: ends[0], channel: nil),
            launch(.openVPN, identity: nil, channel: nil), launch(.openVPN, identity: nil, channel: -1),
            launch(.openConnect, identity: -1, channel: nil),
        ] {
            #expect(!wrong.hasDescriptorsOfItsKind)
            #expect(throws: TunnelInterfaceError.failed(errno: EINVAL)) {
                let child = try POSIXEngineProcesses().launchTunnel(wrong)
                var status: Int32 = 0
                waitpid(child, &status, 0)
            }
        }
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
        // A closed descriptor number can be reused by a concurrent test.
        // Negative descriptors are never allocated by the kernel.
        #expect(throws: RunnerProtocolError.ioFailure(errno: EBADF)) { try SocketTunnelChannels.configure(-1) }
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
