#if DEBUG
import CredentialStore
import CredentialStoreTestSupport
import Darwin
import Foundation
import HelperClient
import PrivilegedIPC
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import ProfileStore
import RunnerTrust
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine

struct LiveAgentSetup: Codable {
    let directory: String
    let config: String
    let runner: String
    let arm64: String
    let x86: String
    let slots: String
    static func decode(_ body: Data) throws -> Self {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys) == ["directory", "config", "runner", "arm64", "x86", "slots"] else { throw LaneMessageError.malformedHeader }
        let setup = try JSONDecoder().decode(Self.self, from: body)
        var info = stat()
        guard setup.directory.hasPrefix("/"), !setup.directory.contains("\0"),
              lstat(setup.directory, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == getuid(), info.st_mode & 0o7777 == 0o700,
              setup.config.hasPrefix("/"), !setup.config.contains("\0"),
              setup.runner.hasPrefix("/"), !setup.runner.contains("\0"),
              RunnerCodeDirectoryHash(hex: setup.arm64) != nil, RunnerCodeDirectoryHash(hex: setup.x86) != nil,
              LiveSlots.parse(setup.slots) != nil else { throw LaneMessageError.malformedHeader }
        return setup
    }
}

/// Lets the entry point report a fixed failure label before the agent exits.
nonisolated(unsafe) var liveAgentTransport: LaneAgentTransport?

/// Preserve the first observed runtime cause across disconnect and reporting.
/// The label is fixed; the cause is encoded only through LaneFailureCause.
struct LiveJourneyFailure: Error, LaneReportableFailure {
    let cause: RuntimeFailureCause?
    var laneLabel: String { "LiveJourneyFailure.incomplete" }
}

/// The entry point owns the sole terminal failure marker. No lane frames follow it.
func reportLiveAgentFailure(_ error: any Error, transport: LaneAgentTransport) throws {
    if let cause = (error as? LiveJourneyFailure)?.cause { try transport.failureCause(cause) }
    try transport.agentFailure(error)
    try transport.progress(.failed)
}

/// Reports precede completion on both paths; an incomplete journey throws so
/// the entry point can report its diagnostics before the terminal marker.
func completeLiveJourney(reports: [LiveSlotReport], succeeded: Bool, cause: RuntimeFailureCause?,
                         transport: LaneAgentTransport) throws {
    for report in reports { try transport.liveReport(report) }
    guard succeeded else { throw LiveJourneyFailure(cause: cause) }
    try transport.progress(.disconnected)
}

/// A fixed label for why the live agent stopped, sent to root before exit.
enum LaneAgentFailure {
    static let prefix = "agent-failure:"
    static func body(_ error: any Error) -> Data {
        Data((prefix + laneFailureLabel(error) + (LiveTerminal.lastFailure.map { ":" + $0 } ?? "")).utf8)
    }
    /// Only letters, digits, '.', '-' and ':' within 160 bytes.
    static func decode(_ body: Data) throws -> String {
        guard body.starts(with: Data(prefix.utf8)), body.count <= prefix.utf8.count + 160 else { throw LaneMessageError.unknownKind }
        let label = body.dropFirst(prefix.utf8.count)
        guard !label.isEmpty, label.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 46 || $0 == 45 || $0 == 58 }) else {
            throw LaneMessageError.unknownKind
        }
        return String(decoding: label, as: UTF8.self)
    }
    static func selfTest() throws {
        guard try decode(body(LiveTerminalFailure.io)).hasPrefix("LiveTerminalFailure.io") else { throw LaneMessageError.unknownKind }
        for invalid in ["agent-failure:", "agent-failure:/private/path", "agent-failure:a b", "other:x"] {
            do { _ = try decode(Data(invalid.utf8)); throw LaneMessageError.ioFailure } catch LaneMessageError.unknownKind {}
        }
    }
}

func runLiveAgent() async throws {
    guard getuid() != 0, geteuid() != 0 else { throw GuardFailure.desktopRequired }
    let cancellation = LaneCancellation()
    let handled = [SIGINT, SIGTERM, SIGHUP, SIGQUIT]
    let previous = LaneSignalHandlers.install(handled)
    let sources = handled.map { number in
        let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
        source.setEventHandler { cancellation.request() }; return source
    }
    defer { sources.forEach { $0.cancel() }; LaneSignalHandlers.restore(handled, previous) }
    for source in sources {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            source.setRegistrationHandler { continuation.resume() }; source.resume()
        }
    }
    try LaneMessage.configureSocket(3, timeoutSeconds: 30)
    let transport = LaneAgentTransport(descriptor: 3)
    liveAgentTransport = transport
    try transport.progress(.ready)
    let frame = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(30)))
    guard frame.kind == .setup else { throw LaneMessageError.unknownKind }
    let setup = try LiveAgentSetup.decode(frame.body)
    let config = try LiveConfiguration.load(setup.config)
    // The config must hold exactly the slots root asked for.
    guard let slots = LiveSlots.parse(setup.slots), config.profiles.map(\.slot).sorted() == slots else {
        throw LiveConfigurationFailure.schema
    }
    let terminal = try LiveTerminal()
    guard let arm64 = RunnerCodeDirectoryHash(hex: setup.arm64), let x86 = RunnerCodeDirectoryHash(hex: setup.x86) else { throw LaneMessageError.malformedHeader }
    RunnerIdentityRegistry.install(try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: [.arm64: arm64, .x86_64: x86]))
    let runner = URL(fileURLWithPath: setup.runner)
    let verifier = try RunnerVerifier.installed()
    try verifier.verifyStagedExecutable(at: runner)
    let measurements = LiveMeasurements()
    let client = try PrivilegedHelperClient(transport: LiveMeasuredTransport(wrapped: transport, measurements: measurements))
    try await client.negotiate()
    let paths = ProfileStorePaths(baseDirectory: URL(fileURLWithPath: setup.directory).appendingPathComponent("app"))
    let store = ProfileStore(paths: paths); try await store.load()
    let credentials = CredentialStore(backend: InMemoryCredentialBackend())
    let adapter = OpenConnectAdapter(profileStore: store, paths: paths, launcher: AuthRunnerLauncher(executable: runner, verifier: verifier))
    var ids: [String: ProfileID] = [:]
    for value in config.profiles.sorted(by: { $0.slot < $1.slot }) {
        let id = ProfileID(rawValue: value.slot == "A" ? "00000000-0000-4000-8000-000000000011" : "00000000-0000-4000-8000-000000000012")!
        ids[value.slot] = id
        func profile(_ identity: ClientIdentityID?) throws -> VPNProfile {
            let settings = try OpenConnectSettings(engineProtocol: value.slot == "A" ? .globalProtect : .anyConnect,
                gpEntry: value.slot == "A" ? .gateway : nil, authGroup: nil, username: VPNUsername(rawValue: value.username),
                serverPins: value.pins.map { ServerPin(rawValue: $0)! }, clientIdentityID: identity)
            return try VPNProfile(id: id, displayName: "Profile " + value.slot, backend: .openConnect,
                endpoints: value.endpoints.map { try VPNEndpoint(host: $0.host, port: $0.port) }, backendExtension: .openConnect(settings))
        }
        // The identity is not part of the binding.
        let binding = CredentialBinding(profile: try profile(nil))
        var identity: ClientIdentityID?
        if let file = value.certificateFile {
            try LiveConfiguration.requireOutsideRepository(file)
            let passphrase = try terminal.secret(prompt: "Profile B certificate passphrase: ", maximumBytes: 1024, cancellation: cancellation)
            var passphraseBytes = passphrase.withUnsafeBytes { Array($0) }
            defer { passphraseBytes.withUnsafeMutableBytes { if let base = $0.baseAddress { _ = memset_s(base, $0.count, 0, $0.count) } } }
            let copy = SecretBytes(copying: passphraseBytes)
            identity = try await store.importClientIdentity(from: URL(fileURLWithPath: file), passphrase: copy).id
            let descriptor = try CredentialSlotDescriptor(id: OpenConnectAdapter.certificatePassphrase, kind: .passphrase, persistencePolicy: .allowed, label: "Certificate passphrase")
            try await credentials.save(profileID: id, descriptor: descriptor, binding: binding, secret: passphrase)
        }
        try await store.upsert(profile(identity))
        let login = try terminal.secret(prompt: "Profile \(value.slot) login password: ", maximumBytes: 4096, cancellation: cancellation)
        let descriptor = try CredentialSlotDescriptor(id: OpenConnectAdapter.loginPassword, kind: .password, persistencePolicy: .allowed, label: "Login password")
        try await credentials.save(profileID: id, descriptor: descriptor, binding: binding, secret: login)
    }
    let runtime = RuntimeCoordinator(profileStore: store, credentialStore: credentials, helper: client,
        engineService: client, adapters: EngineAdapterRegistry(adapters: [adapter]))
    var prompted: Set<String> = []
    var connected: Set<String> = []
    var failures: [String: String] = [:]
    var failureCause: RuntimeFailureCause?
    do {
        for slot in slots { _ = try await runtime.connect(profileID: ids[slot]!) }
        let deadline = ContinuousClock.now.advanced(by: .seconds(300))
        while !cancellation.isRequested && ContinuousClock.now < deadline {
            connected.removeAll()
            for slot in slots {
                let id = ids[slot]!
                switch await runtime.state(of: id) {
                case .connected, .connectedWithPersistenceWarning: connected.insert(slot)
                case .waitingForAuthentication(let attempt, .engineChallenge(let form)):
                    let key = slot + ":" + String(form.promptID.rawValue)
                    if prompted.insert(key).inserted {
                        measurements.observeForm(slot: slot, form: form)
                        var response = ChallengeResponse(promptID: form.promptID)
                        for (index, field) in form.fields.enumerated() {
                            if case .select(let options) = field.kind { try terminal.options(options) }
                            let secret = try terminal.secret(prompt: "Profile \(slot) \(form.isSecondFactor ? "second factor" : "gateway form") field \(index + 1): ", maximumBytes: 1024, cancellation: cancellation)
                            switch field.kind {
                            case .text, .password: try response.setText(secret, for: field.name)
                            case .select(let options):
                                let number = secret.withUnsafeBytes { bytes -> UInt8? in
                                    guard (1...2).contains(bytes.count), bytes.allSatisfy({ (48...57).contains($0) }) else { return nil }
                                    return bytes.reduce(UInt8(0)) { $0 * 10 + ($1 - 48) }
                                }
                                guard let number, options.contains(where: { $0.index == number }) else { throw LiveTerminalFailure.io }
                                try response.setSelection(number, for: field.name)
                            }
                        }
                        try await runtime.submitChallengeResponse(profileID: id, attemptID: attempt, promptID: form.promptID, response: response)
                    }
                case .failed(let cause):
                    failures[slot] = "runtime-failed"
                    if failureCause == nil { failureCause = cause }
                case .cleanupPending: failures[slot] = "cleanup-pending"
                default: break
                }
            }
            if !failures.isEmpty { break }
            if connected.count == slots.count { try transport.progress(.connected); break }
            try await Task.sleep(for: .milliseconds(25))
        }
        if connected.count != slots.count && failures.isEmpty {
            for slot in slots where !connected.contains(slot) { failures[slot] = "connect-timeout" }
        }
        if connected.count == slots.count && failures.isEmpty {
            let hold = ContinuousClock.now.advanced(by: .seconds(120))
            while !cancellation.isRequested && ContinuousClock.now < hold { try await Task.sleep(for: .milliseconds(25)) }
        }
        for slot in slots { await runtime.disconnect(profileID: ids[slot]!) }
        let reports = slots.map { slot in
            measurements.report(slot: slot, id: ids[slot]!, connected: connected.contains(slot), failure: failures[slot])
        }
        try completeLiveJourney(reports: reports, succeeded: connected.count == slots.count && failures.isEmpty,
            cause: failureCause, transport: transport)
    } catch {
        for id in ids.values { await runtime.disconnect(profileID: id) }
        throw error
    }
}
#endif
