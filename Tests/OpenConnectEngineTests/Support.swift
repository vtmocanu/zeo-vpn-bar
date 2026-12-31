import CredentialStore
import CredentialStoreTestSupport
import Darwin
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerTestSupport
import PrivilegedIPC
import ProfileStore
import RunnerTrust
import TestFolders
import Testing
import VPNCore
@testable import OpenConnectEngine
@testable import VPNRuntime

struct DriverFixture: Sendable {
    static let shared: Result<DriverFixture, any Error> = Result { try DriverFixture() }
    let directory: URL
    let real: AuthRunnerLauncher
    let scripted: AuthRunnerLauncher
    let identity: RunnerCodeIdentity
    let scriptURL: URL

    private init() throws {
        directory = TestFolders.run.appendingPathComponent("zeo-adapter-driver-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let repository = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let original = repository.appendingPathComponent(".build/engine-test-driver/debug/OpenConnectEngineTestDriver")
        try #require(FileManager.default.isExecutableFile(atPath: original.path),
                     "Auth runner fixture missing: run task test (or task test:engine-driver before a filtered swift test)")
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
    private var stopped: Set<AttemptID> = []
    private var interfaces: [AttemptID: TunnelInterfaceName] = [:]
    private var scriptedStatus: EngineStatusResult?
    private var startFailure: HelperFailure?
    private var statusFailure: HelperFailure?
    private var stopStatusCount = 0
    private var remainingStopStatuses = 0
    private(set) var statusCalls = 0
    private(set) var identityMatches = false
    private var expectedIdentity: [UInt8]?
    private var startPaused = false
    private var startWaiter: CheckedContinuation<Void, Never>?

    func setStatus(_ status: EngineStatusResult?) { scriptedStatus = status }
    #if ZEOVPN_ROUTE_SLICE
    /// The report every status after a stop carries.
    private var stoppedNetwork: EngineNetworkReport?
    func setStoppedNetwork(_ report: EngineNetworkReport?) { stoppedNetwork = report }
    /// The next status keeps the values it was asked with until it is let go.
    private var holdsNextStatus = false
    private var heldStatus: CheckedContinuation<Void, Never>?
    var isHoldingStatus: Bool { heldStatus != nil }
    func holdNextStatus() { holdsNextStatus = true }
    func releaseStatus() { heldStatus?.resume(); heldStatus = nil }
    func dnsApprove(_ request: consuming DNSApproveRequest) async -> EngineCallOutcome<DNSApproveResult> { .success(.starting) }
    #endif
    func failStart(_ failure: HelperFailure?) { startFailure = failure }
    func failStatus(_ failure: HelperFailure?) { statusFailure = failure }
    func delayStop(statusCalls: Int) { remainingStopStatuses = statusCalls }
    func expectIdentity(_ bytes: [UInt8]) { expectedIdentity = bytes }
    func pauseStart() { startPaused = true }
    func resumeStart() { startPaused = false; startWaiter?.resume(); startWaiter = nil }
    func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult> {
        starts += 1
        if let startFailure { return .failed(startFailure) }
        interfaces[request.attemptID] = TunnelInterfaceName(rawValue: "utun\(255 + starts)")
        cookieMatches = request.withCookieBytes { $0.elementsEqual("fixture-cookie".utf8) }
        identityMatches = request.withClientIdentity { identity in
            identity.withPKCS12Bytes { bytes in expectedIdentity.map { bytes.elementsEqual($0) } ?? false }
                && identity.withPassphraseBytes { $0.elementsEqual("fixture-pass".utf8) }
        } ?? false
        if startPaused { await withCheckedContinuation { startWaiter = $0 } }
        return .success(try! EngineStartResult(engineState: .starting))
    }
    func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult> {
        statusCalls += 1
        let isStopped = stopped.contains(request.attemptID)
        if let statusFailure { return .failed(statusFailure) }
        if isStopped, remainingStopStatuses > 0 {
            remainingStopStatuses -= 1
            stopStatusCount += 1
            return .success(try! EngineStatusResult(engineState: .stopping, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: []))
        }
        #if ZEOVPN_ROUTE_SLICE
        if !isStopped, holdsNextStatus, let old = scriptedStatus {
            holdsNextStatus = false
            await withCheckedContinuation { heldStatus = $0 }
            return .success(old)
        }
        #endif
        if !isStopped, let scriptedStatus { return .success(scriptedStatus) }
        let metadata = try! EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "192.0.2.2")!, netmask: IPAddressLiteral(rawValue: "255.255.255.255")!),
            ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
            ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!, overflow: []
        )
        #if ZEOVPN_ROUTE_SLICE
        let network = isStopped ? stoppedNetwork : nil
        #else
        let network: EngineNetworkReport? = nil
        #endif
        return .success(try! EngineStatusResult(engineState: isStopped ? .exited : .up,
            interfaceName: isStopped ? nil : interfaces[request.attemptID],
            metadata: isStopped ? nil : metadata, exitReason: nil, diagnostics: [], network: network))
    }
    func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult> {
        stops += 1; stopped.insert(request.attemptID)
        return .success(try! EngineStopResult(engineState: remainingStopStatuses > 0 ? .stopping : .exited))
    }
}

struct SessionWorld {
    let session: OpenConnectSession
    let binding: CredentialBinding
    let service: EngineRecorder
    let secrets: AttemptSecrets
    let recorder: EventRecorder
    let consumer: Task<Void, Never>
    let directory: URL

    static func make(launcher: AuthRunnerLauncher, endpoint: VPNEndpoint = try! VPNEndpoint(host: "vpn.example.com", port: 443),
                     pin: ServerPin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
                     group: String? = nil, endpoints: [VPNEndpoint]? = nil,
                     engineProtocol: OpenConnectProtocol = .anyConnect, gpEntry: GlobalProtectEntry? = nil,
                     service suppliedService: EngineRecorder? = nil) async throws -> SessionWorld {
        let directory = TestFolders.run.appendingPathComponent("zeo-adapter-session-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let paths = ProfileStorePaths(baseDirectory: directory)
        let store = ProfileStore(paths: paths)
        try await store.load()
        let settings = try OpenConnectSettings(engineProtocol: engineProtocol, gpEntry: gpEntry,
            authGroup: group.flatMap(OpenConnectAuthGroup.init(rawValue:)), username: VPNUsername(rawValue: "fixture-user"),
            serverPins: [pin], clientIdentityID: nil)
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect, endpoints: endpoints ?? [endpoint], backendExtension: .openConnect(settings))
        let service = suppliedService ?? EngineRecorder()
        let attempt = AttemptID()
        let lease = EngineLeaseHandle(profileID: profile.id, leaseID: LeaseID(), attemptID: attempt,
            capability: try LeaseCapability(copying: Array(repeating: 0x5a, count: 32)), service: service)
        let session = OpenConnectSession(profile: profile, attemptID: attempt, lease: lease,
            profileStore: store, paths: paths, launcher: launcher)
        let secrets = AttemptSecrets()
        secrets.store(SecretBytes(copying: Array("fixture-password".utf8)), for: OpenConnectAdapter.loginPassword)
        let recorder = EventRecorder()
        let consumer = Task { for await event in session.events { recorder.record(event) } }
        return SessionWorld(session: session, binding: CredentialBinding(profile: profile), service: service, secrets: secrets, recorder: recorder, consumer: consumer, directory: directory)
    }

    func start() async {
        let credentials = AttemptCredentials(box: secrets, binding: binding)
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

// Sanitized child startup competes with the full suite's signed-fixture tools
// and socket owner threads. Bound readiness generously; production timers and
// cancellation grace are independently asserted and never changed by this.
func eventually(_ predicate: @escaping @Sendable () async -> Bool) async -> Bool {
    let end = ContinuousClock.now.advanced(by: .seconds(30))
    while ContinuousClock.now < end {
        if await predicate() { return true }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return await predicate()
}

/// Manual time for runtime deadlines; process kill grace remains real time.
final class EngineTestClock: Clock, @unchecked Sendable {
    struct Instant: InstantProtocol {
        let offset: Duration
        func advanced(by value: Duration) -> Instant { Instant(offset: offset + value) }
        func duration(to other: Instant) -> Duration { other.offset - offset }
        static func < (lhs: Instant, rhs: Instant) -> Bool { lhs.offset < rhs.offset }
    }
    private struct Sleep {
        let deadline: Instant
        let continuation: CheckedContinuation<Void, any Error>
    }
    private let lock = NSLock()
    private var current = Instant(offset: .zero)
    private var sleeps: [UUID: Sleep] = [:]
    private var cancelled: Set<UUID> = []
    var now: Instant { lock.withLock { current } }
    var minimumResolution: Duration { .zero }
    var pending: Int { lock.withLock { sleeps.count } }

    func sleep(until deadline: Instant, tolerance: Duration?) async throws {
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                let outcome: Result<Void, any Error>? = lock.withLock {
                    if cancelled.remove(id) != nil { return .failure(CancellationError()) }
                    if deadline <= current { return .success(()) }
                    sleeps[id] = Sleep(deadline: deadline, continuation: continuation)
                    return nil
                }
                if let outcome { continuation.resume(with: outcome) }
            }
        } onCancel: {
            let sleeper: Sleep? = self.lock.withLock {
                if let sleeper = self.sleeps.removeValue(forKey: id) { return sleeper }
                self.cancelled.insert(id)
                return nil as Sleep?
            }
            sleeper?.continuation.resume(throwing: CancellationError())
        }
    }

    func advance(_ duration: Duration) {
        let ready = lock.withLock {
            current = current.advanced(by: duration)
            let due = sleeps.filter { $0.value.deadline <= current }
            for id in due.keys { sleeps.removeValue(forKey: id) }
            return Array(due.values)
        }
        for sleeper in ready { sleeper.continuation.resume() }
    }
}
