import Darwin
@testable import EngineRunnerProtocol
import Foundation
import OpenVPNChannel
import os
import PrivilegedIPC
import Testing
import VPNCore

/// The built program in a process of its own, with the test as the helper and
/// the app. It signs in with marker values, and the test looks for them
/// wherever another program or a person could read them.
@Suite("Where the runner's secrets do not go", .serialized,
       .enabled(if: TestServer.program != nil, "needs TestServer/build.sh"), .timeLimit(.minutes(2)))
struct SecretPlacesTests {
    private static let password = "MARKER-password-51c7", code = "MARKER-code-90e2"

    /// Each marker as it is and in base64, which is how a code goes out.
    private static func found(_ markers: [String], in data: Data) -> [String] {
        markers.filter { marker in
            [Data(marker.utf8), Data(marker.utf8).base64EncodedData()].contains { data.range(of: $0) != nil }
        }
    }

    /// The files are those that are there at the end: one that was written and
    /// removed again meanwhile would not be seen.
    @Test func noMarkerIsInArgumentsEnvironmentFilesOutputLogOrTheHelpersStream() throws {
        let keys = try TestKeys()
        defer { keys.remove() }
        let server = try TestServer(keys, signIn: { _ in .accept })
        defer { server.stop() }
        let key = try keys.bytes("locked-client.key")
        let keyLine = try #require(String(decoding: key, as: UTF8.self).split(separator: "\n").dropFirst().first.map(String.init))
        let openKeyLine = try #require(keys.text("client.key").split(separator: "\n").dropFirst(2).first.map(String.init))
        let markers = [Self.password, Self.code, TestKeys.passphrase, keyLine, openKeyLine]
        // The search itself works.
        #expect(Self.found(markers, in: Data("a\(Self.password)b".utf8)) == [Self.password])
        #expect(Self.found(markers, in: Data(Self.code.utf8).base64EncodedData()) == [Self.code])

        var settings = OpenVPNSettings(
            servers: [.init(endpoint: try VPNEndpoint(host: "vpn.example.com", port: Int(server.port)), transport: .udp)],
            trust: .authority(try keys.text("ca.crt"), mark: .extendedKeyUsage, name: nil))
        settings.clientCertificate = try keys.text("client.crt")
        settings.asksForPassword = true
        settings.username = VPNUsername(rawValue: "user.a")
        settings.challenge = .init(question: "Code", showsAnswer: true)
        let record = OpenVPNRecord(importID: OpenVPNImportID(), settings: settings, clientKeyNeedsPassphrase: true)
        let lease = LeaseID(), attempt = AttemptID(), number = [UInt8](repeating: 7, count: 32)

        let begin = Date()
        let runner = try Runner(home: keys.folder.appending(path: "home"))
        defer { runner.end() }
        try runner.tell(.openVPNStart(OpenVPNStartCommand(
            server: settings.servers[0].endpoint, transport: .udp, gatewayAddress: #require(IPAddressLiteral(rawValue: TestServer.address)),
            leaseID: lease, attemptID: attempt, number: number, trustDigest: #require(OpenVPNTrustDigest(settings.trust)))))
        func secret(_ text: String) -> SecretBytes { SecretBytes(copying: Array(text.utf8)) }
        let message = try OpenVPNStartMessage(
            record, server: settings.servers[0], clientKey: SecretBytes(copying: key), controlKey: nil,
            password: secret(Self.password), code: secret(Self.code), keyPassphrase: secret(TestKeys.passphrase))
        try OpenVPNChannel.start(
            message, on: runner.app, expecting: #require(OpenVPNGreeting(lease: lease, attempt: attempt, number: number)),
            until: .now + .seconds(20), isCurrent: { true })

        // The address that the server gave is in the runner's report.
        #expect(runner.hears("198.51.100."))
        let sent = "SCRV1:" + [Self.password, Self.code].map { Data($0.utf8).base64EncodedString() }.joined(separator: ":")
        #expect(server.desk?.requests == [.init(username: "user.a", password: sent)])
        let arguments = try runner.argumentsAndEnvironment()
        #expect(arguments.range(of: Data(EngineRunnerProtocolContract.tunnelModeArgument.utf8)) != nil)
        #expect(Self.found(markers, in: arguments) == [])

        shutdown(runner.app, SHUT_WR)
        #expect(runner.waitForEnd() == 0)
        #expect(runner.hasSaidEverything())
        #expect(Self.found(markers, in: runner.heard) == [])
        let files = try runner.files()
        #expect(files.map(\.lastPathComponent) == [Runner.output])
        for file in files { #expect(Self.found(markers, in: try Data(contentsOf: file)) == []) }
        // A line of this process is found by the same search, so the search
        // works. That does not prove that every line of the program was there
        // to be read: what follows looks through those that the system returns.
        let control = "control-\(UUID().uuidString)"
        Logger(subsystem: "openvpn-runner-tests", category: "control").notice("\(control, privacy: .public)")
        var isFound = false
        let deadline = ContinuousClock.now + .seconds(20)
        repeat {
            isFound = try Runner.systemLog(of: getpid(), since: begin).range(of: Data(control.utf8)) != nil
        } while !isFound && .now < deadline
        #expect(isFound, "the search does not find a line that is in the system's log")
        #expect(Self.found(markers, in: try runner.systemLog(since: begin)) == [])
    }
}

/// The program as the helper starts it: three sockets, and nothing else of ours.
private final class Runner: @unchecked Sendable {
    static let output = "output"

    let app: Int32
    private let helper: Int32
    private let tunnel: Int32
    private let home: URL
    private var process: pid_t = 0
    private var exitCode: Int32?
    private let lock = NSLock()
    private var stream = Data()
    private let isOver = DispatchSemaphore(value: 0)

    init(home: URL) throws {
        self.home = home
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        let program = Bundle(for: Runner.self).bundleURL.deletingLastPathComponent().appending(path: "OpenVPNRunner")
        try #require(FileManager.default.isExecutableFile(atPath: program.path), "the program is not built beside its tests")
        // Ours stay open when all went well; the program's never do. The last
        // step that can fail is the start of the program.
        var ours: [Int32] = [], theirs: [Int32] = [], isRunning = false
        defer { for end in isRunning ? theirs : ours + theirs { close(end) } }
        func pair(_ type: Int32) throws -> [Int32] {
            var ends: [Int32] = [-1, -1]
            try #require(socketpair(AF_UNIX, type, 0, &ends) == 0)
            ours.append(ends[0])
            theirs.append(ends[1])
            return ends
        }
        let control = try pair(SOCK_STREAM), packets = try pair(SOCK_DGRAM), channel = try pair(SOCK_STREAM)
        (helper, tunnel, app) = (control[0], packets[0], channel[0])
        let source = fcntl(helper, F_DUPFD_CLOEXEC, 0)
        try #require(source >= 0)
        ours.append(source)
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawnattr_init(&attributes)
        defer {
            posix_spawn_file_actions_destroy(&actions)
            posix_spawnattr_destroy(&attributes)
        }
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
        posix_spawn_file_actions_addchdir_np(&actions, home.path)
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&actions, 1, home.appending(path: Self.output).path, O_WRONLY | O_CREAT | O_APPEND, 0o600)
        posix_spawn_file_actions_adddup2(&actions, 1, 2)
        // First to numbers that none of the three targets can be.
        let targets = [
            EngineRunnerProtocolContract.socketDescriptor, EngineRunnerProtocolContract.tunnelDescriptor,
            EngineRunnerProtocolContract.channelDescriptor,
        ]
        let copies = theirs.map { fcntl($0, F_DUPFD, 100) }
        theirs += copies.filter { $0 >= 0 }
        try #require(copies.allSatisfy { $0 >= 0 })
        for (copy, target) in zip(copies, targets) { posix_spawn_file_actions_adddup2(&actions, copy, target) }
        let texts = [program.path, EngineRunnerProtocolContract.tunnelModeArgument, "HOME=\(home.path)", "TMPDIR=\(home.path)"]
        let pointers = texts.map { strdup($0) }
        defer { for pointer in pointers { free(pointer) } }
        try #require(posix_spawn(
            &process, program.path, &actions, &attributes, [pointers[0], pointers[1], nil], [pointers[2], pointers[3], nil]) == 0)
        isRunning = true
        Thread.detachNewThread { [self] in listen(to: source) }
    }

    func tell(_ command: consuming TunnelRunnerCommand) throws {
        try RunnerFrameIO.writeFrame(RunnerFrameCodec.encode(command), to: helper, stream: .helperToTunnel)
    }

    /// Everything that the helper would have received so far.
    var heard: Data { lock.withLock { stream } }

    /// The runner's stream has been read to its end.
    func hasSaidEverything() -> Bool { isOver.wait(timeout: .now() + 20) == .success }

    /// `source` is this thread's own.
    private func listen(to source: Int32) {
        defer { close(source) }
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while true {
            let count = read(source, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            if count == 0 { isOver.signal() }
            guard count > 0 else { return }
            lock.withLock { stream.append(contentsOf: buffer.prefix(count)) }
        }
    }

    func hears(_ text: String) -> Bool { wait(40) { heard.range(of: Data(text.utf8)) != nil } }

    /// Its exit code. Nil when it still runs, or was ended by a signal.
    func waitForEnd() -> Int32? {
        var status: Int32 = 0
        guard exitCode == nil, wait(40, { waitpid(process, &status, WNOHANG) == process }) else { return exitCode }
        exitCode = status & 0x7F == 0 ? (status >> 8) & 0xFF : -1
        return exitCode
    }

    func end() {
        if exitCode == nil {
            kill(process, SIGKILL)
            _ = waitForEnd()
        }
        for end in [helper, tunnel, app] { shutdown(end, SHUT_RDWR) }
        for end in [helper, tunnel, app] { close(end) }
    }

    private func wait(_ seconds: Int, _ condition: () -> Bool) -> Bool {
        let deadline = ContinuousClock.now + .seconds(seconds)
        while !condition() {
            guard ContinuousClock.now < deadline else { return false }
            usleep(20_000)
        }
        return true
    }

    /// What `ps` can show of it.
    func argumentsAndEnvironment() throws -> Data {
        var name = [CTL_KERN, KERN_PROCARGS2, process], size = 0
        try #require(sysctl(&name, 3, nil, &size, nil, 0) == 0)
        var bytes = [UInt8](repeating: 0, count: size)
        try #require(sysctl(&name, 3, &bytes, &size, nil, 0) == 0)
        return Data(bytes.prefix(size))
    }

    /// All files in its home, which is its folder for temporary files as well.
    func files() throws -> [URL] {
        let found = try #require(FileManager.default.enumerator(at: home, includingPropertiesForKeys: [.isRegularFileKey]))
        return try found.compactMap { $0 as? URL }.filter { try $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true }
    }

    /// What the system's log has from it.
    func systemLog(since begin: Date) throws -> Data { try Self.systemLog(of: process, since: begin) }

    static func systemLog(of process: pid_t, since begin: Date) throws -> Data {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let tool = Process(), output = Pipe()
        tool.executableURL = URL(filePath: "/usr/bin/log")
        tool.arguments = [
            "show", "--start", format.string(from: begin), "--info", "--debug", "--predicate", "processID == \(process)",
        ]
        tool.standardOutput = output
        tool.standardError = FileHandle.nullDevice
        try tool.run()
        let data = try output.fileHandleForReading.readToEnd() ?? Data()
        tool.waitUntilExit()
        try #require(tool.terminationStatus == 0)
        return data
    }
}
