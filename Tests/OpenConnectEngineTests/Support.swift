import CredentialStore
import CredentialStoreTestSupport
import Darwin
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerTestSupport
import PrivilegedIPC
import ProfileStore
import RunnerTrust
import Testing
import VPNCore
@testable import OpenConnectEngine
@testable import VPNRuntime

private final class DriverBundleMarker: NSObject {}

struct DriverFixture: Sendable {
    static let shared: Result<DriverFixture, any Error> = Result { try DriverFixture() }
    let directory: URL
    let real: AuthRunnerLauncher
    let scripted: AuthRunnerLauncher
    let identity: RunnerCodeIdentity
    let scriptURL: URL

    private init() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-adapter-driver-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let testExecutable = Bundle(for: DriverBundleMarker.self).bundleURL
        // macOS SwiftPM puts the test executable inside its xctest bundle.
        var folder = testExecutable.deletingLastPathComponent()
        var source: URL?
        for _ in 0..<5 {
            let candidate = folder.appendingPathComponent("OpenConnectEngineTestDriver")
            if FileManager.default.isExecutableFile(atPath: candidate.path) { source = candidate; break }
            folder.deleteLastPathComponent()
        }
        let original = try #require(source, "SwiftPM must build the test driver dependency beside \(testExecutable.path)")
        let realURL = directory.appendingPathComponent("RealAuthRunner")
        scriptURL = directory.appendingPathComponent("ScriptedAuthRunner")
        try FileManager.default.copyItem(at: original, to: realURL)
        try FileManager.default.copyItem(at: original, to: scriptURL)
        for url in [realURL, scriptURL] {
            _ = try Self.tool("/usr/bin/codesign", ["-f", "-s", "-", "--options", "runtime", "-i", RunnerCodeIdentity.runnerIdentifier, url.path])
        }
        let output = try Self.tool("/usr/bin/codesign", ["-dvvv", scriptURL.path])
        let line = try #require(output.split(separator: "\n").first { $0.hasPrefix("CDHash=") })
        let hash = try #require(RunnerCodeDirectoryHash(hex: String(line.dropFirst(7))))
        // These are native executable tests, not universal slice evidence.
        identity = try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: [.arm64: hash, .x86_64: hash])
        real = AuthRunnerLauncher(executable: realURL, verifier: RunnerVerifier(identity: identity))
        scripted = AuthRunnerLauncher(executable: scriptURL, verifier: RunnerVerifier(identity: identity))
    }

    static func tool(_ executable: String, _ arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        try #require(process.terminationStatus == 0)
        return String(decoding: output, as: UTF8.self)
    }
}

final class EventRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var log: [EngineEventKind] = []
    var kinds: [EngineEventKind] { lock.withLock { log } }
    func record(_ event: EngineEvent) { lock.withLock { log.append(event.kind) } }
}

actor EngineRecorder: HelperEngineService {
    private(set) var starts = 0
    private(set) var stops = 0
    private(set) var cookieMatches = false
    private var stopped = false
    func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult> {
        starts += 1
        cookieMatches = request.withCookieBytes { $0.elementsEqual("fixture-cookie".utf8) }
        return .success(try! EngineStartResult(engineState: .starting))
    }
    func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult> {
        let metadata = try! EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "192.0.2.2")!, netmask: IPAddressLiteral(rawValue: "255.255.255.255")!),
            ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
            ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!, overflow: false
        )
        return .success(try! EngineStatusResult(engineState: stopped ? .exited : .up,
            interfaceName: stopped ? nil : TunnelInterfaceName(rawValue: "utun256"),
            metadata: stopped ? nil : metadata, exitReason: nil, diagnostics: []))
    }
    func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult> {
        stops += 1; stopped = true
        return .success(try! EngineStopResult(engineState: .exited))
    }
}

struct SessionWorld {
    let session: OpenConnectSession
    let service: EngineRecorder
    let secrets: AttemptSecrets
    let recorder: EventRecorder
    let consumer: Task<Void, Never>
    let directory: URL

    static func make(launcher: AuthRunnerLauncher, endpoint: VPNEndpoint = try! VPNEndpoint(host: "vpn.example.com", port: 443),
                     pin: ServerPin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
                     group: String? = nil) async throws -> SessionWorld {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-adapter-session-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let paths = ProfileStorePaths(baseDirectory: directory)
        let store = ProfileStore(paths: paths)
        try await store.load()
        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil,
            authGroup: group.flatMap(OpenConnectAuthGroup.init(rawValue:)), username: VPNUsername(rawValue: "fixture-user"),
            serverPins: [pin], clientIdentityID: nil)
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect, endpoints: [endpoint], backendExtension: .openConnect(settings))
        let service = EngineRecorder()
        let attempt = AttemptID()
        let lease = EngineLeaseHandle(profileID: profile.id, leaseID: LeaseID(), attemptID: attempt,
            capability: try LeaseCapability(copying: Array(repeating: 0x5a, count: 32)), service: service)
        let session = OpenConnectSession(profile: profile, attemptID: attempt, lease: lease,
            profileStore: store, paths: paths, launcher: launcher)
        let secrets = AttemptSecrets()
        secrets.store(SecretBytes(copying: Array("fixture-password".utf8)), for: OpenConnectAdapter.loginPassword)
        let recorder = EventRecorder()
        let consumer = Task { for await event in session.events { recorder.record(event) } }
        return SessionWorld(session: session, service: service, secrets: secrets, recorder: recorder, consumer: consumer, directory: directory)
    }

    func start() async {
        let credentials = AttemptCredentials(box: secrets)
        await session.start(credentials: credentials)
        secrets.wipe()
    }

    func close() async throws {
        await session.stop()
        await consumer.value
        secrets.wipe()
        try FileManager.default.removeItem(at: directory)
    }
}

func eventually(_ predicate: @escaping @Sendable () async -> Bool) async -> Bool {
    let end = ContinuousClock.now.advanced(by: .seconds(5))
    while ContinuousClock.now < end {
        if await predicate() { return true }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return await predicate()
}
