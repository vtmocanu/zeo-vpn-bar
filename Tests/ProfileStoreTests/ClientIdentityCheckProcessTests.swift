import Darwin
import Foundation
import Testing
import VPNCore
@testable import ProfileStore

// The certificate check in its own process: the real launcher with the real
// child code, and with scripts that stand in for a child that misbehaves.

/// The built stand-in for the app's executable, beside the test bundle.
private let fixtureExecutable: URL? = {
    var starts = Bundle.allBundles.map(\.bundleURL)
    starts.append(URL(fileURLWithPath: CommandLine.arguments[0]))
    if let index = CommandLine.arguments.firstIndex(of: "--test-bundle-path"), index + 1 < CommandLine.arguments.count {
        starts.append(URL(fileURLWithPath: CommandLine.arguments[index + 1]))
    }
    for start in starts where start.path.contains(".xctest") {
        var directory = start
        while directory.pathExtension != "xctest", directory.path != "/" { directory.deleteLastPathComponent() }
        let candidate = directory.deletingLastPathComponent().appendingPathComponent("certificate-check-fixture")
        if FileManager.default.isExecutableFile(atPath: candidate.path) { return candidate }
    }
    return nil
}()

private func secret(_ text: String) -> SecretBytes { SecretBytes(copying: Array(text.utf8)) }

private func check(_ launcher: ClientIdentityCheckLauncher, _ file: Data,
                   passphrase: String = ClientIdentityFixtures.fixturePassphrase) throws -> ClientIdentityDetails? {
    try launcher.validate(SecretBytes(copying: Array(file)), passphrase: secret(passphrase))
}

private final class SpawnLog: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [pid_t] = []
    var processIDs: [pid_t] { lock.withLock { values } }
    func add(_ processID: pid_t) { lock.withLock { values.append(processID) } }
}

/// Whether the process is gone and reaped: a zombie still answers signal 0.
private func isGone(_ processID: pid_t) -> Bool {
    kill(processID, 0) == -1 && errno == ESRCH
}

@Suite("ProfileStore: certificate check in its own process")
struct ClientIdentityCheckProcessTests {
    private func launcher() throws -> ClientIdentityCheckLauncher {
        ClientIdentityCheckLauncher(executable: try #require(fixtureExecutable))
    }

    @Test
    func aGoodFileGivesTheSameDetailsAsACheckInThisProcess() throws {
        for file in [ClientIdentityFixtures.withIdentity, ClientIdentityFixtures.rsaIdentity] {
            let expected = try SystemClientIdentityValidator()
                .validate(SecretBytes(copying: Array(file)), passphrase: secret(ClientIdentityFixtures.fixturePassphrase))
            #expect(expected?.name != nil, "control")
            #expect(try check(launcher(), file) == expected)
        }
    }

    /// In the test process this file would end the whole test run.
    @Test
    func aFileThatCrashesTheFrameworkOnlyFailsItsImport() async throws {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let files = StoreFiles(base: base)
        let store = ProfileStore(paths: files.paths, identityCheck: .separateProcess(executable: try #require(fixtureExecutable)))
        try await store.load()
        let bad = base.appendingPathComponent("bad.p12"), good = base.appendingPathComponent("good.p12")
        try ClientIdentityFixtures.explicitCurve.write(to: bad)
        try ClientIdentityFixtures.withIdentity.write(to: good)

        // A wrong passphrase is told apart, so the file itself is well formed.
        await #expect(throws: ClientIdentityError.wrongPassphrase) {
            _ = try await store.importClientIdentity(from: bad, passphrase: secret("not-the-pass"))
        }
        await #expect(throws: ClientIdentityError.checkDidNotFinish) {
            _ = try await store.importClientIdentity(from: bad, passphrase: secret(ClientIdentityFixtures.fixturePassphrase))
        }
        #expect((try? FileManager.default.contentsOfDirectory(atPath: files.paths.identitiesDirectory.path)) ?? [] == [])

        _ = try await store.importClientIdentity(from: good, passphrase: secret(ClientIdentityFixtures.fixturePassphrase))
        #expect(try FileManager.default.contentsOfDirectory(atPath: files.paths.identitiesDirectory.path).count == 1)
    }

    @Test
    func everyRefusalKeepsItsOwnError() throws {
        let launcher = try launcher()
        #expect(throws: ClientIdentityError.wrongPassphrase) {
            try check(launcher, ClientIdentityFixtures.withIdentity, passphrase: "not-the-pass")
        }
        #expect(throws: ClientIdentityError.noIdentity) { try check(launcher, ClientIdentityFixtures.certificateOnly) }
        #expect(throws: ClientIdentityError.notPKCS12) { try check(launcher, Data("not a certificate".utf8)) }
        #expect(throws: ClientIdentityError.passphraseNotUTF8) {
            try launcher.validate(SecretBytes(copying: Array(ClientIdentityFixtures.withIdentity)),
                                  passphrase: SecretBytes(copying: [0xFF, 0xFE]))
        }
        for error in [ClientIdentityError.iterationCountTooHigh, .unsupportedProtection, .validationFailed(status: -50)] {
            let reply = try #require(ClientIdentityCheckReply(error)?.encoded())
            #expect(throws: error) { try ClientIdentityCheckReply(decoding: reply)?.details() }
        }
    }

    /// The file's own check value covers its content, so macOS cannot tell a
    /// damaged file from a wrong passphrase, and the texts of the app name both.
    /// Changed is one byte of that value: the structure stays whole.
    @Test
    func aDamagedFileIsRefusedLikeAWrongPassphrase() throws {
        var file = ClientIdentityFixtures.withIdentity
        #expect(try check(launcher(), file)?.name != nil, "control: it opens")
        // The digest is 32 bytes, and 22 bytes of salt and count follow it.
        file[file.count - 40] ^= 0xFF
        #expect(throws: ClientIdentityError.wrongPassphrase) { try check(launcher(), file) }
    }

    /// OpenSSL reads the text, as the VPN library does later.
    @Test
    func unpackingGivesACertificateAndItsKey() throws {
        for file in [ClientIdentityFixtures.rsaIdentity, ClientIdentityFixtures.ecIdentity, ClientIdentityFixtures.chainIdentity] {
            let passphrase = secret(ClientIdentityFixtures.fixturePassphrase)
            let text = try launcher().unpack(SecretBytes(copying: Array(file)), passphrase: passphrase).withUnsafeBytes { Data($0) }
            let certificateKey = try Self.openssl(["x509", "-noout", "-pubkey"], text)
            let key = try Self.openssl(["pkey", "-pubout"], text)
            #expect(!key.isEmpty && key == certificateKey)
        }
        let chain = try launcher().unpack(SecretBytes(copying: Array(ClientIdentityFixtures.chainIdentity)),
                                          passphrase: secret(ClientIdentityFixtures.fixturePassphrase))
        let blocks = chain.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }.components(separatedBy: "BEGIN CERTIFICATE").count - 1
        #expect(blocks >= 2)
    }

    private static func openssl(_ arguments: [String], _ input: Data) throws -> Data {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/openssl")
        process.arguments = arguments
        let (source, result) = (Pipe(), Pipe())
        (process.standardInput, process.standardOutput, process.standardError) = (source, result, FileHandle.nullDevice)
        try process.run()
        // If it ended early, the write fails here and does not end the test run.
        try #require(fcntl(source.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0)
        try source.fileHandleForWriting.write(contentsOf: input)
        try source.fileHandleForWriting.close()
        let output = try result.fileHandleForReading.readToEnd() ?? Data()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0)
        return output
    }

    @Test
    func unpackingKeepsEveryRefusal() throws {
        func unpack(_ file: Data, _ passphrase: String = ClientIdentityFixtures.fixturePassphrase) throws {
            _ = try launcher().unpack(SecretBytes(copying: Array(file)), passphrase: secret(passphrase))
        }
        #expect(throws: ClientIdentityError.wrongPassphrase) { try unpack(ClientIdentityFixtures.rsaIdentity, "not-the-pass") }
        #expect(throws: ClientIdentityError.noIdentity) { try unpack(ClientIdentityFixtures.certificateOnly) }
        #expect(throws: ClientIdentityError.severalIdentities) { try unpack(ClientIdentityFixtures.twoIdentities) }
        #expect(throws: ClientIdentityError.notPKCS12) { try unpack(Data("not a certificate".utf8)) }
        // The file that crashes the framework ends the child only.
        #expect(throws: ClientIdentityError.checkDidNotFinish) { try unpack(ClientIdentityFixtures.explicitCurve) }
    }

    /// The key passes through memory that cannot be wiped, so this process
    /// never does it.
    @Test
    func unpackingNeedsTheSeparateProcess() async throws {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        let source = base.appendingPathComponent("source.p12")
        try ClientIdentityFixtures.rsaIdentity.write(to: source)
        let store = ProfileStore(paths: StoreFiles(base: base).paths)
        await #expect(throws: ClientIdentityError.checkDidNotFinish) {
            _ = try await store.unpackClientIdentity(from: source, passphrase: secret(ClientIdentityFixtures.fixturePassphrase))
        }
    }

    @Test
    func anUnpackingHeaderComesBackOrIsRefused() throws {
        for error in [ClientIdentityError.wrongPassphrase, .severalIdentities, .unsupportedProtection, .validationFailed(status: -50)] {
            #expect(UnpackedIdentityHeader.decode(try #require(UnpackedIdentityHeader.refusal(error))) == .failure(error))
        }
        #expect(UnpackedIdentityHeader.decode(UnpackedIdentityHeader.good(length: 5)) == .success(5))
        #expect(UnpackedIdentityHeader.refusal(.identityInUse) == nil)
        func word(_ value: UInt8) -> [UInt8] { [0, 0, 0, value] }
        for bytes in [
            word(0) + word(0) + word(0), word(0) + word(1) + word(5), word(0) + word(0) + [0, 0, 0x80, 1],
            word(2) + word(0) + word(1), word(2) + word(1) + word(0), word(9) + word(0) + word(0), word(0) + word(0),
        ] {
            #expect(UnpackedIdentityHeader.decode(Data(bytes)) == nil)
        }
    }

    @Test
    func withoutAnExecutableNothingIsChecked() {
        #expect(throws: ClientIdentityError.checkDidNotFinish) {
            try check(ClientIdentityCheckLauncher(executable: nil), ClientIdentityFixtures.withIdentity)
        }
        #expect(throws: ClientIdentityError.checkDidNotFinish) {
            try check(ClientIdentityCheckLauncher(executable: URL(fileURLWithPath: "/nonexistent/app")), ClientIdentityFixtures.withIdentity)
        }
    }

    /// Runs the stand-in directly, with input the launcher never sends.
    @Test("a malformed start ends with an error and no reply", arguments: [
        ([ClientIdentityCheckProcess.argument], Data(), EX_DATAERR),
        ([ClientIdentityCheckProcess.argument], Data([0, 0, 0, 0, 0, 0, 0, 0]), EX_DATAERR),
        ([ClientIdentityCheckProcess.argument], Data([0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]), EX_DATAERR),
        ([ClientIdentityCheckProcess.argument], Data([0, 0, 0, 9, 0, 0, 0, 0, 1]), EX_DATAERR),
        ([ClientIdentityCheckProcess.argument], Data([0, 0, 0, 1, 0, 0, 0, 0, 1, 2]), EX_DATAERR),
        ([ClientIdentityCheckProcess.argument, "more"], Data(), EX_USAGE),
        (["more", ClientIdentityCheckProcess.argument], Data(), EX_USAGE),
        ([ClientIdentityCheckProcess.unpackArgument], Data(), EX_DATAERR),
        ([ClientIdentityCheckProcess.argument, ClientIdentityCheckProcess.unpackArgument], Data(), EX_USAGE),
    ] as [([String], Data, Int32)])
    func aMalformedStartIsRefused(arguments: [String], input: Data, status: Int32) throws {
        let process = Process()
        process.executableURL = try #require(fixtureExecutable)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardInput = pipe
        try process.run()
        try #require(fcntl(pipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0)
        try? pipe.fileHandleForWriting.write(contentsOf: input)
        try? pipe.fileHandleForWriting.close()
        process.waitUntilExit()
        #expect(process.terminationReason == .exit)
        #expect(process.terminationStatus == status)
    }
}

@Suite("ProfileStore: a certificate check process that misbehaves")
struct ClientIdentityCheckMisbehaviourTests {
    private static let drain = "/bin/cat >/dev/null\n"

    /// Runs a shell script as the child and returns the error, if any.
    private func run(_ script: String, timeout: Duration = .seconds(30), file: Data = Data([1])) throws -> (any Error)? {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let log = SpawnLog()
        let launcher = ClientIdentityCheckLauncher(executable: try Self.write(script, in: base), timeout: timeout) { log.add($0) }
        var failure: (any Error)?
        do { _ = try check(launcher, file) } catch { failure = error }
        #expect(log.processIDs.count == 1)
        #expect(log.processIDs.allSatisfy(isGone), "the child is reaped")
        return failure
    }

    private static func write(_ script: String, in base: URL) throws -> URL {
        let url = base.appendingPathComponent("child")
        try Data("#!/bin/sh\n\(script)".utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        return url
    }

    /// The control: such a script is accepted when it answers properly.
    @Test
    func aProperAnswerIsAccepted() throws {
        #expect(try run(Self.drain + #"printf '{"outcome":"valid"}' >&3"#) == nil)
    }

    @Test("an answer is refused", arguments: [
        #"printf '{"outcome":"valid"}' >&3; exit 3"#,
        #"printf '{"outcome":"valid"}' >&3; kill -KILL $$"#,
        "exit 0",
        "printf garbage >&3",
        #"printf '{"outcome":"valid"}{"outcome":"valid"}' >&3"#,
        #"printf '{"outcome":"other"}' >&3"#,
        #"printf '{"outcome":"validationFailed"}' >&3"#,
        "/usr/bin/head -c 100000 /dev/zero >&3",
    ])
    func aBadAnswerIsRefused(answer: String) throws {
        #expect(try run(Self.drain + answer) as? ClientIdentityError == .checkDidNotFinish)
    }

    /// Runs a script as the child that unpacks: four zero bytes, four more,
    /// and then a length of `length`, followed by `rest`.
    private func unpack(length: Int, _ rest: String) throws -> Data {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let header = String(repeating: #"\000"#, count: 11) + "\\" + String(length, radix: 8)
        let script = Self.drain + "printf '\(header)' >&3\n" + rest
        let launcher = ClientIdentityCheckLauncher(executable: try Self.write(script, in: base), timeout: .seconds(30))
        return try launcher.unpack(SecretBytes(copying: [1]), passphrase: secret("example")).withUnsafeBytes { Data($0) }
    }

    @Test
    func aProperUnpackingIsAccepted() throws {
        #expect(try unpack(length: 5, "printf abcde >&3") == Data("abcde".utf8))
    }

    @Test("an unpacking is refused", arguments: [
        (5, "printf abcd >&3"), (5, "printf abcdef >&3"), (5, "exit 0"), (0, "exit 0"), (0, "printf a >&3"),
        (5, "printf abcde >&3; exit 3"), (5, "/usr/bin/head -c 100000 /dev/zero >&3"),
    ] as [(Int, String)])
    func aBadUnpackingIsRefused(length: Int, rest: String) {
        #expect(throws: ClientIdentityError.checkDidNotFinish) { try unpack(length: length, rest) }
    }

    /// The write to a gone child must not end the app with SIGPIPE.
    @Test
    func aChildThatEndsWithoutReadingIsAnError() throws {
        let file = Data(repeating: 1, count: ClientIdentityContract.maximumFileBytes)
        #expect(try run("exit 0", file: file) as? ClientIdentityError == .checkDidNotFinish)
    }

    @Test("a child that hangs is ended at the time limit", arguments: [
        "exec /bin/sleep 600",
        "exec 0<&- 3>&-; exec /bin/sleep 600",
    ])
    func aHangingChildIsEnded(script: String) throws {
        let start = ContinuousClock.now
        #expect(try run(script, timeout: .milliseconds(300)) as? ClientIdentityError == .checkDidNotFinish)
        #expect(ContinuousClock.now - start < .seconds(300))
    }

    @Test
    func cancellingEndsTheChild() async throws {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let log = SpawnLog()
        let launcher = ClientIdentityCheckLauncher(executable: try Self.write("exec /bin/sleep 600", in: base),
                                                   timeout: .seconds(300)) { log.add($0) }
        let running = offPoolTask { _ = try check(launcher, Data([1])) }
        defer { running.cancel() }
        let limit = ContinuousClock.now + .seconds(60)
        while log.processIDs.isEmpty, ContinuousClock.now < limit {
            try Task.checkCancellation()
            await pauseOffPool(milliseconds: 5)
        }
        try #require(!log.processIDs.isEmpty, "the child never started")
        running.cancel()
        await #expect(throws: CancellationError.self) { try await running.value }
        #expect(log.processIDs.allSatisfy(isGone))
    }

    /// Nothing but the fixed argument, no environment of the app, and none of
    /// its open files.
    @Test
    func theChildInheritsNothing() throws {
        let extra = fcntl(STDIN_FILENO, F_DUPFD, 200)
        try #require(extra >= 200)
        defer { close(extra) }
        #expect(getenv("PATH") != nil || getenv("HOME") != nil, "control")
        let script = """
        [ "$#" -eq 1 ] || exit 1
        [ "$1" = "\(ClientIdentityCheckProcess.argument)" ] || exit 1
        [ -z "$HOME$USER$TMPDIR" ] || exit 1
        [ ! -e /dev/fd/\(extra) ] || exit 1
        printf '{"outcome":"valid"}' >&3
        """
        #expect(try run(Self.drain + script) == nil)
    }
}

/// The app must reach the Security framework only through the child.
@Suite("ProfileStore: the app checks certificates in another process")
struct ClientIdentityCheckWiringTests {
    private static let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    private static func sources(under directory: String) throws -> [String: String] {
        let base = root.appendingPathComponent(directory)
        let walker = try #require(FileManager.default.enumerator(at: base, includingPropertiesForKeys: nil))
        var found: [String: String] = [:]
        for case let url as URL in walker where url.pathExtension == "swift" {
            found[url.lastPathComponent] = try String(contentsOf: url, encoding: .utf8)
        }
        return found
    }

    @Test
    func onlyTheChildAndTheInProcessCheckValidate() throws {
        let callers = try Self.sources(under: "Sources").filter { $0.value.contains("PKCS12Validation.validate(") }.keys
        #expect(Set(callers) == ["ClientIdentityCheckProcess.swift", "ClientIdentityStore.swift"])
    }

    @Test
    func theAppsStoreUsesItsOwnExecutable() throws {
        let makers = try Self.sources(under: "Sources").filter { $0.value.contains("ProfileStore(") && $0.key != "ProfileStore.swift" }
        #expect(Set(makers.keys) == ["AppComposition.swift", "DemoComposition.swift"])
        // The demo's stores take example certificates only, and check none.
        let demo = try #require(makers["DemoComposition.swift"])
        #expect(demo.components(separatedBy: "ProfileStore(").count == demo.components(separatedBy: "ProfileStore(paths: paths, exampleCertificate: ").count)
        let text = try #require(makers["AppComposition.swift"])
        #expect(text.components(separatedBy: "ProfileStore(\n").count == 2)
        #expect(text.contains("identityCheck: .separateProcess(executable: Bundle.main.executableURL)"))
    }

    @Test
    func theAppsFirstStatementIsTheCheck() throws {
        let text = try String(contentsOf: Self.root.appendingPathComponent("App/ZeoVPNBarApp/main.swift"), encoding: .utf8)
        let first = text.split(separator: "\n").first { !$0.hasPrefix("import ") && !$0.hasPrefix("//") }
        #expect(first == "CertificateCheckMode.runIfRequested()")
    }
}
