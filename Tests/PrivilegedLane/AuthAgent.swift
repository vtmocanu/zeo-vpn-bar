#if DEBUG
import CredentialStore
import CredentialStoreTestSupport
import Darwin
import Foundation
import HelperClient
import PrivilegedLaneProtocol
import PrivilegedIPC
import ProfileStore
import RunnerTrust
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine

/// One RPC reader on a serial queue; progress and requests share a frame-level
/// writer lock. This transport never decodes or rewrites helper wire bytes.
final class LaneAgentTransport: PrivilegedIPCTransport, @unchecked Sendable {
    private let descriptor: Int32
    private let requests = DispatchQueue(label: "zeo.lane.agent.rpc")
    private let writer = NSLock()
    private var failed = false
    init(descriptor: Int32) { self.descriptor = descriptor }

    func send(_ request: Data) async throws -> Data {
        // The client may hand us Data borrowing a wipeable SecretBytes buffer.
        let snapshot = request.withUnsafeBytes { $0.isEmpty ? Data() : Data(bytes: $0.baseAddress!, count: $0.count) }
        return try await withCheckedThrowingContinuation { continuation in
            requests.async { [self] in
                do {
                    try write(LaneMessage(kind: .helperRequest, body: snapshot))
                    let reply = try LaneMessage.read(from: descriptor)
                    guard reply.kind == .helperReply else { throw LaneMessageError.unknownKind }
                    continuation.resume(returning: reply.body)
                } catch {
                    writer.withLock {
                        failed = true
                        _ = shutdown(descriptor, SHUT_RDWR)
                    }
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    func progress(_ progress: AgentProgress) throws {
        try write(LaneMessage(kind: .progress, body: Data(progress.rawValue.utf8)))
    }

    func agentFailure(_ error: any Error) throws {
        try write(LaneMessage(kind: .progress, body: LaneAgentFailure.body(error)))
    }

    func failureCause(_ cause: RuntimeFailureCause) throws {
        try write(LaneMessage(kind: .progress, body: LaneFailureCause.body(cause)))
    }

    func certificateOutcome(_ reason: EngineExitReason) throws {
        try write(LaneMessage(kind: .progress, body: LaneCertificateOutcome(reason: reason).body))
    }

    func liveReport(_ report: LiveSlotReport) throws {
        try write(LaneMessage(kind: .setup, body: JSONEncoder().encode(report)))
    }

    private func write(_ message: LaneMessage) throws {
        try writer.withLock {
            guard !failed else { throw LaneMessageError.ioFailure }
            do { try message.write(to: descriptor) }
            catch {
                failed = true
                _ = shutdown(descriptor, SHUT_RDWR)
                throw error
            }
        }
    }
}

enum AgentProgress: String {
    case ready, connected, disconnected, cancelled, failed, reconnecting, reconnected, certificateRejected
}

/// Synthetic setup only. Live credentials will use a separate interactive
/// desktop path; no real password is accepted in this configuration.
struct AuthAgentSetup: Codable {
    let directory: String
    let runner: String
    let arm64Hash: String
    let x86Hash: String
    let host: String
    let port: UInt16
    let pin: String
    let identityFile: String?
    var certificateMode: SyntheticCertificateMode? = nil
    /// Which fixed lane profile the agent connects: absent or 1 is "Profile
    /// A", 2 is "Profile B" and 3 "Profile C" (cases with several run one agent each).
    var profileSlot: Int? = nil
    /// Measurement 18's production-readiness batch only: once connected,
    /// sample `engine.status` every 10 ms through the session's lease handle.
    var statusSampling: Bool? = nil
    /// Only `true`: stay connected for up to ten minutes instead of two.
    var longHold: Bool? = nil
    /// The ranges the profile leaves out, stored as the app stores them.
    var leftOut: [String]? = nil
    /// Only `true`: on SIGUSR1, ask once for a new connection with the
    /// sign-in the session has, the way the app does for a frozen VPN.
    var reconnectOnSignal: Bool? = nil
    /// Only `true`: on SIGUSR1, approve the names that the connected VPN
    /// waits with, the way the app does after the user's yes.
    var approveOnSignal: Bool? = nil
    /// Only `true`: on SIGUSR1, take back what was approved for the profile,
    /// the way the app does.
    var takeBackOnSignal: Bool? = nil
    /// Only `true`: the profile leaves out the gateway's names and has one of
    /// its own, `ownName`.
    var ownNameOnly: Bool? = nil
    /// Only `true`: the profile leaves out the gateway's routes and has one of
    /// its own, `ownRoute`.
    var ownRouteOnly: Bool? = nil
    /// Only `true`: the profile has a DNS server of its own, `ownServer`, in
    /// place of the gateway's.
    var ownServerOnly: Bool? = nil

    static let ownName = "own.fixture.test"
    /// Inside the documentation range that slot A's gateway sends. It holds the
    /// gateway's DNS server and the neighbour that shares its guard.
    static let ownRoute = "192.0.2.48/28"
    /// That neighbour: the guard and the two host routes are then the same as
    /// with the gateway's server, and only the resolver entry tells them apart.
    static let ownServer = RootDNSFixture.partner

    /// The fixed lane profiles by slot: ID and display name.
    static let profiles: [Int: (id: ProfileID, name: String)] = [
        1: (ProfileID(rawValue: "00000000-0000-4000-8000-000000000009")!, "Profile A"),
        2: (ProfileID(rawValue: "00000000-0000-4000-8000-00000000000a")!, "Profile B"),
        3: (ProfileID(rawValue: "00000000-0000-4000-8000-00000000000b")!, "Profile C"),
    ]
    var profile: (id: ProfileID, name: String) { Self.profiles[profileSlot ?? 1]! }

    static func decode(_ bytes: Data) throws -> Self {
        guard let fields = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              Set(fields.keys).isSubset(of: ["directory", "runner", "arm64Hash", "x86Hash", "host", "port", "pin", "identityFile",
                                             "certificateMode", "profileSlot", "statusSampling", "longHold", "leftOut",
                                             "reconnectOnSignal", "approveOnSignal", "takeBackOnSignal", "ownNameOnly", "ownRouteOnly", "ownServerOnly"])
        else { throw LaneMessageError.malformedHeader }
        let setup = try JSONDecoder().decode(Self.self, from: bytes)
        var info = stat()
        guard setup.directory.hasPrefix("/"), !setup.directory.contains("\0"),
              lstat(setup.directory, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == getuid(), info.st_mode & 0o077 == 0,
              setup.runner.hasPrefix("/"), !setup.runner.contains("\0"),
              isFixtureHost(setup.host), setup.port != 0,
              RunnerCodeDirectoryHash(hex: setup.arm64Hash) != nil,
              RunnerCodeDirectoryHash(hex: setup.x86Hash) != nil,
              ServerPin(rawValue: setup.pin) != nil,
              setup.identityFile == nil || setup.identityFile == setup.directory + "/fixture.p12",
              setup.certificateMode == nil || setup.identityFile != nil,
              setup.profileSlot.map({ profiles[$0] != nil && setup.certificateMode == nil }) ?? true,
              setup.longHold != false,
              setup.reconnectOnSignal.map({ $0 && setup.longHold == true && setup.certificateMode == nil }) ?? true,
              setup.approveOnSignal.map({ $0 && setup.reconnectOnSignal == nil && setup.certificateMode == nil }) ?? true,
              setup.takeBackOnSignal.map({ $0 && setup.reconnectOnSignal == nil && setup.approveOnSignal == nil && setup.certificateMode == nil }) ?? true,
              setup.ownNameOnly.map({ $0 && setup.certificateMode == nil }) ?? true,
              setup.ownRouteOnly.map({ $0 && setup.certificateMode == nil }) ?? true,
              setup.ownServerOnly.map({ $0 && setup.certificateMode == nil }) ?? true,
              setup.leftOut.map({ isLeftOut($0) && setup.certificateMode == nil }) ?? true,
              setup.statusSampling.map({ $0 && setup.certificateMode == nil && (setup.profileSlot ?? 1) == 1 }) ?? true
        else { throw LaneMessageError.malformedHeader }
        return setup
    }

    /// A non-empty list the profile may store, of documentation ranges only.
    private static func isLeftOut(_ list: [String]) -> Bool {
        let ranges = list.compactMap(IPPrefix.init(rawValue:))
        let documentation = ["198.51.100.0/24", "203.0.113.0/24"].compactMap(IPPrefix.init(rawValue:))
        return ranges.count == list.count && (try? NetworkPolicy(excludedRoutes: ranges)) != nil
            && ranges.allSatisfy { range in documentation.contains { $0.contains(range) } }
    }

    private static func isFixtureHost(_ host: String) -> Bool {
        guard !host.contains("\0") else { return false }
        var address = in_addr()
        return host.withCString { inet_pton(AF_INET, $0, &address) } == 1
            && address.s_addr == UInt32(INADDR_LOOPBACK).bigEndian
    }

    static func selfTest() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-agent-control-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
            attributes: [.posixPermissions: NSNumber(value: 0o700)])
        defer { try? FileManager.default.removeItem(at: directory) }
        var address = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
        var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &text, socklen_t(text.count)) != nil else { throw LaneMessageError.ioFailure }
        let valid = Self(directory: directory.path, runner: "/fixture/runner",
            arm64Hash: String(repeating: "a", count: 40), x86Hash: String(repeating: "b", count: 40),
            host: String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self),
            port: 443, pin: ServerPin.prefix + Data(repeating: 0, count: 32).base64EncodedString(),
            identityFile: nil)
        let bytes = try JSONEncoder().encode(valid)
        _ = try decode(bytes)
        let fields = try JSONSerialization.jsonObject(with: bytes) as! [String: Any]
        for mode in [SyntheticCertificateMode.reconnect, .wrongPassphrase] {
            var certificate = fields
            certificate["identityFile"] = directory.path + "/fixture.p12"
            certificate["certificateMode"] = mode.rawValue
            _ = try decode(JSONSerialization.data(withJSONObject: certificate))
            certificate.removeValue(forKey: "identityFile")
            do { _ = try decode(JSONSerialization.data(withJSONObject: certificate)); throw LaneMessageError.ioFailure }
            catch LaneMessageError.malformedHeader {}
        }
        var slotted = fields
        slotted["profileSlot"] = 2
        guard try decode(JSONSerialization.data(withJSONObject: slotted)).profile.id == profiles[2]!.id,
              try decode(bytes).profile.id == profiles[1]!.id else { throw LaneMessageError.ioFailure }
        // Left-out ranges: at least one, once each, documentation only.
        for (list, isValid) in [(["198.51.100.0/24", "203.0.113.0/26"], true), ([], false), (["198.51.100.0/24", "198.51.100.0/24"], false),
                                (["192.0.2.0/24"], false), (["198.51.0.0/16"], false), (["198.51.100.1/24"], false), (["fixture"], false)] {
            var leaving = fields
            leaving["leftOut"] = list
            let decoded: Self?
            do { decoded = try decode(JSONSerialization.data(withJSONObject: leaving)) } catch LaneMessageError.malformedHeader { decoded = nil }
            guard decoded?.leftOut == (isValid ? list : nil) else { throw LaneMessageError.ioFailure }
        }
        // A reconnect on a signal: only true, only beside the long hold.
        for (extra, isValid) in [(["reconnectOnSignal": true, "longHold": true], true), (["reconnectOnSignal": true], false),
                                 (["reconnectOnSignal": false, "longHold": true], false)] {
            let decoded = try? decode(JSONSerialization.data(withJSONObject: fields.merging(extra) { $1 }))
            guard (decoded?.reconnectOnSignal == true) == isValid else { throw LaneMessageError.ioFailure }
        }
        // Status sampling: only true, only for slot A, never with a certificate mode.
        var sampled = fields
        sampled["statusSampling"] = true
        guard try decode(JSONSerialization.data(withJSONObject: sampled)).statusSampling == true,
              try decode(bytes).statusSampling == nil else { throw LaneMessageError.ioFailure }
        var sampledCertificate = sampled
        sampledCertificate["identityFile"] = directory.path + "/fixture.p12"
        sampledCertificate["certificateMode"] = SyntheticCertificateMode.reconnect.rawValue
        var sampledSlot = sampled
        sampledSlot["profileSlot"] = 2
        var sampledFalse = fields
        sampledFalse["statusSampling"] = false
        for invalid in [sampledCertificate, sampledSlot, sampledFalse] {
            do { _ = try decode(JSONSerialization.data(withJSONObject: invalid)); throw LaneMessageError.ioFailure }
            catch LaneMessageError.malformedHeader {}
        }
        for (key, value) in [("host", "vpn.example.com" as Any), ("port", 0), ("runner", "relative"),
                             ("host", valid.host + "\0vpn.example.com"), ("profileSlot", 4), ("profileSlot", 0),
                             ("arm64Hash", "invalid"), ("pin", "invalid"), ("identityFile", "/fixture/elsewhere.p12"),
                             ("unexpected", true)] {
            var invalid = fields
            invalid[key] = value
            do {
                _ = try decode(JSONSerialization.data(withJSONObject: invalid))
                throw LaneMessageError.ioFailure
            } catch LaneMessageError.malformedHeader {}
        }
        // An approval on the signal: only true, and never beside a reconnect.
        for (extra, isValid) in [(["approveOnSignal": true], true), (["approveOnSignal": false], false),
                                 (["approveOnSignal": true, "reconnectOnSignal": true, "longHold": true], false)] {
            let decoded = try? decode(JSONSerialization.data(withJSONObject: fields.merging(extra) { $1 }))
            guard (decoded?.approveOnSignal == true) == isValid else { throw LaneMessageError.ioFailure }
        }
        // The same for taking back, never beside an approval; and the own name, route and DNS server.
        for (extra, isValid) in [(["takeBackOnSignal": true], true), (["takeBackOnSignal": false], false), (["ownNameOnly": true], true),
                                 (["ownNameOnly": false], false), (["ownRouteOnly": true], true), (["ownRouteOnly": false], false),
                                 (["ownServerOnly": true], true), (["ownServerOnly": false], false),
                                 (["takeBackOnSignal": true, "approveOnSignal": true], false)] {
            guard ((try? decode(JSONSerialization.data(withJSONObject: fields.merging(extra) { $1 }))) != nil) == isValid else { throw LaneMessageError.ioFailure }
        }
        var unknown = fields
        unknown["certificateMode"] = "unknown"
        do { _ = try decode(JSONSerialization.data(withJSONObject: unknown)); throw LaneMessageError.ioFailure }
        catch is DecodingError {}
        guard chmod(directory.path, 0o755) == 0 else { throw LaneMessageError.ioFailure }
        do { _ = try decode(bytes); throw LaneMessageError.ioFailure }
        catch LaneMessageError.malformedHeader {}
    }
}

final class LaneCancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var requested = false
    var isRequested: Bool { lock.withLock { requested } }
    func request() { lock.withLock { requested = true } }
}

/// The attempt the runtime last named, for a reconnect or an approval the
/// lane asks for, and the names that attempt waits with.
private final class LaneAgentRequest: @unchecked Sendable {
    private let lock = NSLock()
    private var requested = false
    private var attempt: AttemptID?
    private var proposal: DNSProposalDigest?
    func request() { lock.withLock { requested = true } }
    func observe(_ details: RuntimeConnectionDetails) {
        lock.withLock {
            attempt = details.attemptID
            proposal = details.network?.dnsProposal
        }
    }
    /// Whether one was asked for since the last call, and for which attempt.
    func take() -> (isRequested: Bool, attempt: AttemptID?, proposal: DNSProposalDigest?) {
        lock.withLock { defer { requested = false }; return (requested, attempt, proposal) }
    }
}

func runAuthAgent() async throws {
    guard CommandLine.arguments.count == 2 else { throw LaneMessageError.malformedHeader }
    let cancellation = LaneCancellation()
    signal(SIGTERM, SIG_IGN)
    signal(SIGUSR1, SIG_IGN)
    let asked = LaneAgentRequest()
    let requestSignal = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: .global())
    requestSignal.setEventHandler { asked.request() }
    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
        requestSignal.setRegistrationHandler { continuation.resume() }
        requestSignal.resume()
    }
    defer { requestSignal.cancel() }
    let stop = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
    stop.setEventHandler { cancellation.request() }
    // Registration, rather than resume alone, proves the kernel signal source
    // is watching before ready authorizes the parent's cooperative stop.
    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
        stop.setRegistrationHandler { continuation.resume() }
        stop.resume()
    }
    defer { stop.cancel() }
    try LaneMessage.configureSocket(3, timeoutSeconds: 15)
    let transport = LaneAgentTransport(descriptor: 3)
    // Ready proves handler installation before a cooperative disconnect.
    // A freshly exec'd child otherwise still has the default disposition.
    try transport.progress(.ready)
    let message = try LaneMessage.read(from: 3)
    guard message.kind == .setup else { throw LaneMessageError.unknownKind }
    let setup = try AuthAgentSetup.decode(message.body)
    guard let arm = RunnerCodeDirectoryHash(hex: setup.arm64Hash),
          let x86 = RunnerCodeDirectoryHash(hex: setup.x86Hash) else { throw LaneMessageError.malformedHeader }
    RunnerIdentityRegistry.install(try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: [.arm64: arm, .x86_64: x86]))
    let verifier = try RunnerVerifier.installed()
    let runner = URL(fileURLWithPath: setup.runner)
    try verifier.verifyStagedExecutable(at: runner)
    let client = try PrivilegedHelperClient(transport: transport)
    try await client.negotiate()
    if setup.certificateMode == .wrongPassphrase {
        try await runWrongCertificateAgent(setup: setup, client: client, transport: transport, cancellation: cancellation)
        return
    }
    let paths = ProfileStorePaths(baseDirectory: URL(fileURLWithPath: setup.directory).appendingPathComponent("app"))
    let store = ProfileStore(paths: paths)
    try await store.load()
    var identity: ClientIdentityID?
    if let file = setup.identityFile {
        identity = try await store.importClientIdentity(from: URL(fileURLWithPath: file),
            passphrase: SecretBytes(copying: Array("fixture-passphrase".utf8))).id
    }
    let id = setup.profile.id
    let endpoint = try VPNEndpoint(host: setup.host, port: Int(setup.port))
    guard let pin = ServerPin(rawValue: setup.pin) else { throw LaneMessageError.malformedHeader }
    let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
        username: VPNUsername(rawValue: "fixture-user"), serverPins: [pin], clientIdentityID: identity)
    let profile = try VPNProfile(id: id, displayName: setup.profile.name, backend: .openConnect,
        endpoints: [endpoint], backendExtension: .openConnect(settings),
        networkPolicyExtension: NetworkPolicy.leavingOut((setup.leftOut ?? []).compactMap(IPPrefix.init(rawValue:)),
            adding: setup.ownRouteOnly == true ? [AuthAgentSetup.ownRoute].compactMap(IPPrefix.init(rawValue:)) : [],
            names: setup.ownNameOnly == true ? [AuthAgentSetup.ownName].compactMap(DNSDomain.init(rawValue:)) : [],
            servers: setup.ownServerOnly == true ? [AuthAgentSetup.ownServer].compactMap(IPAddressLiteral.init(rawValue:)) : [],
            usesGatewayRoutes: setup.ownRouteOnly != true, usesGatewayNames: setup.ownNameOnly != true))
    try await store.upsert(profile)
    let credentials = CredentialStore(backend: InMemoryCredentialBackend())
    let adapter = OpenConnectAdapter(profileStore: store, paths: paths,
        launcher: AuthRunnerLauncher(executable: runner, verifier: verifier))
    let leases = SessionLeaseRecorder()
    let sampling = setup.statusSampling == true
    let engineAdapter: any EngineAdapter = sampling ? LeaseRecordingAdapter(inner: adapter, recorder: leases) : adapter
    for slot in adapter.credentialSlots(for: profile) {
        let value = slot.id == OpenConnectAdapter.certificatePassphrase ? "fixture-passphrase" : "fixture-password"
        try await credentials.save(profileID: id, descriptor: slot, binding: CredentialBinding(profile: profile),
                                   secret: SecretBytes(copying: Array(value.utf8)))
    }
    let reconnect = AgentReconnectObservation(transport: transport)
    let runtime = RuntimeCoordinator(profileStore: store, credentialStore: credentials, helper: client,
        engineService: client, adapters: EngineAdapterRegistry(adapters: [engineAdapter]), detailsObserver: { _, details in
            if setup.certificateMode == .reconnect { reconnect.observe(details) }
            asked.observe(details)
        })
    var sampler: Task<(ending: AgentStatusSampler.Ending, sent: Int), Never>?
    /// Stops the sampler and waits for it, so no status request follows.
    func joinSampler() async {
        guard let running = sampler else { return }
        running.cancel()
        _ = await running.value
        sampler = nil
    }
    do {
        if cancellation.isRequested { try transport.progress(.cancelled); return }
        _ = try await runtime.connect(profileID: id)
        let deadline = ContinuousClock.now.advanced(by: .seconds(setup.longHold == true ? 600 : 120))
        var connected = false
        while !cancellation.isRequested && ContinuousClock.now < deadline {
            let state = await runtime.state(of: id)
            guard !reconnect.hasFailed else { throw LaneMessageError.ioFailure }
            if case .connected = state, !connected {
                connected = true
                if sampling {
                    // Exactly one session so far; a second handle is a reconnect.
                    guard let handle = leases.onlyHandle else { throw LaneMessageError.ioFailure }
                    sampler = AgentStatusSampler.start(handle, stopped: { cancellation.isRequested })
                }
                try transport.progress(.connected)
            }
            let wanted = asked.take()
            if wanted.isRequested {
                guard connected, let attempt = wanted.attempt else { throw LaneMessageError.ioFailure }
                if setup.takeBackOnSignal == true {
                    // The lane itself looks whether the names are gone.
                    guard case .success(let answer) = await client.withdrawNames(of: id), [.withdrawn, .cleaningUp].contains(answer)
                    else { throw LaneMessageError.ioFailure }
                } else if setup.approveOnSignal == true {
                    // Only the answer that the names start now will do.
                    guard let proposal = wanted.proposal,
                          case .success(.starting) = await runtime.approveNames(proposal, answer: NamesAnswerID(), profileID: id, attemptID: attempt)
                    else { throw LaneMessageError.ioFailure }
                } else {
                    guard setup.reconnectOnSignal == true,
                          await runtime.reconnectFrozen(profileID: id, attemptID: attempt) else { throw LaneMessageError.ioFailure }
                }
            }
            // No handle yet while authenticating; never more than one.
            if sampling, leases.handleCount > 1 { throw LaneMessageError.ioFailure }
            if case .failed(let cause) = state { try? transport.failureCause(cause); throw LaneMessageError.ioFailure }
            if case .cleanupPending = state { throw LaneMessageError.ioFailure }
            try await Task.sleep(for: .milliseconds(25))
        }
        guard cancellation.isRequested else { throw LaneMessageError.ioFailure }
        await joinSampler()
        await runtime.disconnect(profileID: id)
        switch await runtime.state(of: id) {
        case .disconnected: try transport.progress(.disconnected)
        case .failed(.userCancelled): try transport.progress(.cancelled)
        default: throw LaneMessageError.ioFailure
        }
    } catch {
        await joinSampler()
        await runtime.disconnect(profileID: id)
        try? transport.progress(.failed)
        throw error
    }
}
#endif
