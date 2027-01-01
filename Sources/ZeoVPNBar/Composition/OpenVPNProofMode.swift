#if ZEOVPN_OPENVPN_PROOF
import CredentialStore
import Darwin
import Foundation
import HelperClient
import OpenVPNImport
import PrivilegedIPC
import ProfileStore
import VPNCore
import VPNRuntime

/// Only in a build for the root proof of the OpenVPN engine (PRD #125): the
/// app's executable, started to answer questions over standard input, one JSON
/// line each way, instead of showing the app. It uses the app's own runtime,
/// adapters and helper connection, with an empty profile store in the folder
/// it is given and no Keychain. It connects only to this Mac itself.
public enum OpenVPNProofMode {
    /// Scripts/verify-app-bundle.sh looks for this text, and refuses it in
    /// every other build.
    private static let marker = "ZEOVPN-OPENVPN-PROOF-BUILD-v1"

    /// Returns at once in a normal start. The identities of the runners must be
    /// installed by then.
    public static func runIfRequested(arguments: [String] = CommandLine.arguments) {
        guard arguments.dropFirst().first == "--openvpn-proof" else { return }
        guard arguments.count == 3, arguments[2].hasPrefix("/"), geteuid() != 0 else { exit(EX_USAGE) }
        FileHandle.standardError.write(Data((marker + "\n").utf8))
        // The other side may be gone before an answer is written.
        signal(SIGPIPE, SIG_IGN)
        let folder = URL(filePath: arguments[2], directoryHint: .isDirectory)
        let (lines, input) = AsyncStream.makeStream(of: String.self)
        Thread.detachNewThread {
            while let line = readLine() { input.yield(line) }
            input.finish()
        }
        Task.detached {
            let proof: OpenVPNProof
            do { proof = try await OpenVPNProof(folder: folder) } catch {
                for await _ in lines { say(.blocked("the test profiles cannot be made: \(error)")) }
                exit(EX_CONFIG)
            }
            for await line in lines { say(await proof.answer(line)) }
            await proof.end()
            exit(EX_OK)
        }
        dispatchMain()
    }

    private static func say(_ answer: OpenVPNProof.Answer) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let line = try? encoder.encode(answer) else { exit(EX_SOFTWARE) }
        do { try FileHandle.standardOutput.write(contentsOf: line + [0x0A]) } catch { exit(EX_IOERR) }
    }
}

actor OpenVPNProof {
    struct Question: Decodable {
        let `do`: String
        let server: String?
        let descriptor: String?
    }

    struct Answer: Encodable {
        let result: String
        var by: String?
        var reason: String?
        var version: String?
        var sameConnection: Bool?
        /// Which connection of this profile it is, counted from 1.
        var since: Int?

        static func blocked(_ reason: String) -> Answer { Answer(result: "blocked", reason: reason) }
    }

    /// What the test servers' program writes to the folder.
    private struct Servers: Decodable {
        struct Other: Decodable { let port: Int, pin: String, username: String, password: String }
        let other: Other
    }

    private enum Refusal: Error { case otherServer, other(String) }

    /// Below the 90 seconds that an answer may take.
    private static let limit = Duration.seconds(75)
    private static let thisMac = String(cString: inet_ntoa(in_addr(s_addr: INADDR_LOOPBACK.bigEndian)))

    private let client: PrivilegedHelperClient
    private let service: ProofEngineService
    private let coordinator: RuntimeCoordinator
    private let watch = ProofWatch()
    private let other: ProfileID, openVPN: ProfileID, silent: ProfileID
    /// The OpenVPN profile that was asked for last.
    private var latest: ProfileID
    /// The helper connection that the other VPN came up on.
    private var connectionOfOther: HelperConnectionNumber?
    /// The helper connection on which the start with a socket has worked. One
    /// with a pipe on the same connection differs only in the descriptor.
    private var connectionOfSocket: HelperConnectionNumber?

    init(folder: URL) async throws {
        let base = folder.appending(path: "store-\(UUID().uuidString)", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(
            at: base, withIntermediateDirectories: false, attributes: [.posixPermissions: NSNumber(value: 0o700)])
        let credentials = CredentialStore(backend: ProofCredentials())
        let app = AppComposition.make(
            profileStorePaths: ProfileStorePaths(baseDirectory: base), credentials: credentials)
        guard let client = app.engineService as? PrivilegedHelperClient else { throw Refusal.other("no helper client") }
        self.client = client
        service = ProofEngineService(client)
        let store = app.profileStore
        coordinator = RuntimeCoordinator(
            profileStore: store, credentialStore: credentials, helper: app.helperLeaseService, engineService: service,
            adapters: app.adapters, clock: app.clock, timeouts: app.timeouts,
            observer: { [watch] in watch.state($0, $1) }, detailsObserver: { [watch] in watch.details($0, $1) })
        try await store.load()

        let servers = try JSONDecoder().decode(Servers.self, from: Data(contentsOf: folder.appending(path: "servers.json")))
        // The store's own, so that both use the same locks.
        guard let presence = store.presence else { throw Refusal.other("this build has no OpenVPN profiles") }
        let profiles = OpenVPNProfiles(profiles: store, credentials: credentials, presence: presence)
        openVPN = try await Self.add("client.ovpn", in: folder, to: profiles)
        silent = try await Self.add("silent.ovpn", in: folder, to: profiles)
        latest = openVPN
        guard let pin = ServerPin(rawValue: servers.other.pin), let username = VPNUsername(rawValue: servers.other.username) else {
            throw Refusal.other("the other test server is not described right")
        }
        let profile = try VPNProfile(
            displayName: "Other test VPN", backend: .openConnect,
            endpoints: [VPNEndpoint(host: Self.thisMac, port: servers.other.port)],
            backendExtension: .openConnect(OpenConnectSettings(
                engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: username, serverPins: [pin], clientIdentityID: nil)))
        try await store.upsert(profile)
        other = profile.id
        guard let signIn = try await coordinator.signIn(profileID: other), let slot = signIn.slots.first, signIn.slots.count == 1 else {
            throw Refusal.other("the other test VPN does not ask for exactly a password")
        }
        try await credentials.save(
            profileID: other, descriptor: slot, binding: signIn.binding, secret: SecretBytes(copying: Array(servers.other.password.utf8)))
    }

    /// Refused before anything is saved when the file names another server.
    private static func add(_ name: String, in folder: URL, to profiles: OpenVPNProfiles) async throws -> ProfileID {
        let contents = SecretBytes(copying: Array(try Data(contentsOf: folder.appending(path: name))))
        let imported = try OpenVPNFile(contents).finish()
        guard imported.settings.endpoints.allSatisfy({ $0.host == thisMac }), imported.settings.dnsServers.isEmpty else {
            throw Refusal.otherServer
        }
        return try await profiles.add(imported, name: "OpenVPN test (\(name))").id
    }

    func answer(_ line: String) async -> Answer {
        guard let question = try? JSONDecoder().decode(Question.self, from: Data(line.utf8)) else { return .blocked("not a question") }
        switch (question.do, question.server, question.descriptor) {
        case ("health", nil, nil): return await health()
        case ("connect-other", nil, nil):
            let answer = await connect(other)
            connectionOfOther = answer.result == "connected" ? client.helperConnection : nil
            return answer
        case ("state-other", nil, nil): return await state(other)
        case ("disconnect-other", nil, nil): return await disconnect([other])
        case ("connect-openvpn", nil, nil): return await connectOpenVPN()
        case ("connect-openvpn", nil, "pipe"?): return await connectWithPipe()
        case ("start-openvpn", "silent"?, nil): return await startSilent()
        case ("state-openvpn", nil, nil): return await state(latest)
        case ("disconnect-openvpn", nil, nil): return await disconnect([openVPN, silent])
        default: return .blocked("an unknown question")
        }
    }

    func end() async { _ = await disconnect([openVPN, silent, other]) }

    /// The first request after the helper ended fails, because it goes over the
    /// connection that died with it.
    private func health() async -> Answer {
        var reason = ""
        for _ in 0..<10 {
            do {
                try await client.negotiate()
                _ = try await client.health()
                return Answer(result: "ready")
            } catch { reason = "\(error)" }
            try? await Task.sleep(for: .seconds(1))
        }
        return Answer(result: "failed", reason: reason)
    }

    // MARK: Connections

    private func connect(_ id: ProfileID) async -> Answer {
        do { try await coordinator.connect(profileID: id) } catch { return .blocked("\(error)") }
        await wait { state in
            switch state {
            case .connecting, .finalizingCredentials, .disconnecting: false
            default: true
            }
        } of: { await self.coordinator.state(of: id) }
        return await state(id)
    }

    private func connectOpenVPN() async -> Answer {
        latest = openVPN
        service.reset()
        let connection = client.helperConnection
        let answer = await connect(openVPN)
        connectionOfSocket = answer.result == "connected" && client.helperConnection == connection ? connection : nil
        guard case .failed(.helperTooOld) = await coordinator.state(of: openVPN) else { return answer }
        let version = await client.selectedProtocolVersion
        return Answer(
            result: "helper-cannot", by: PrivilegedIPCWireContract.hasOpenVPN(version) ? "answer" : "version",
            version: "0x" + String(version, radix: 16), sameConnection: client.helperConnection == connectionOfOther)
    }

    /// The same start, with a pipe where the helper wants a socket. The helper
    /// gives no reason of its own for a wrong descriptor, so the start that
    /// worked before is what shows it.
    private func connectWithPipe() async -> Answer {
        guard let connectionOfSocket, client.helperConnection == connectionOfSocket else {
            return .blocked("no start with a socket has worked on this connection")
        }
        latest = openVPN
        service.reset(sendingPipe: true)
        let answer = await connect(openVPN)
        guard case .failed = await coordinator.state(of: openVPN), case .refused(let failure) = service.lastStart else { return answer }
        guard client.helperConnection == connectionOfSocket else { return .blocked("the helper connection changed meanwhile") }
        return Answer(result: "refused", by: failure == .protocolError(.invalidArgument) ? "descriptor" : "\(failure)")
    }

    /// Answers when the helper has taken the start, which then waits for a
    /// server that never says anything.
    private func startSilent() async -> Answer {
        latest = silent
        service.reset()
        do { try await coordinator.connect(profileID: silent) } catch { return .blocked("\(error)") }
        await wait { $0 != .none } of: { self.service.lastStart }
        let answer = await state(silent)
        return service.lastStart == .taken && answer.result == "connecting" ? Answer(result: "starting") : answer
    }

    private func disconnect(_ ids: [ProfileID]) async -> Answer {
        for id in ids { await coordinator.disconnect(profileID: id) }
        for id in ids {
            switch await coordinator.state(of: id) {
            case .disconnected, .failed(.userCancelled): break
            case let state: return Answer(result: "failed", reason: "\(state)")
            }
        }
        return Answer(result: "disconnected")
    }

    private func state(_ id: ProfileID) async -> Answer {
        switch await coordinator.state(of: id) {
        case .connected: Answer(result: "connected", since: watch.count(id))
        case .disconnected: Answer(result: "disconnected")
        case .connecting, .finalizingCredentials: Answer(result: "connecting")
        case let state: Answer(result: "failed", reason: "\(state)")
        }
    }

    /// Until `isDone`, or the limit is over.
    private func wait<Value: Sendable>(until isDone: (Value) -> Bool, of value: () async -> Value) async {
        let end = ContinuousClock.now + Self.limit
        while !isDone(await value()), ContinuousClock.now < end { try? await Task.sleep(for: .milliseconds(100)) }
    }
}

/// Counts what shows that a connection is still the same one.
private final class ProofWatch: @unchecked Sendable {
    private let lock = NSLock()
    private var up: Set<ProfileID> = [], reconnecting: Set<ProfileID> = []
    private var counts: [ProfileID: Int] = [:]

    func count(_ id: ProfileID) -> Int { lock.withLock { counts[id, default: 0] } }

    func state(_ id: ProfileID, _ state: ProfileRuntimeState) {
        lock.withLock {
            guard case .connected = state else { return _ = up.remove(id) }
            if up.insert(id).inserted { counts[id, default: 0] += 1 }
        }
    }

    /// A connection that was made anew in place counts as another one.
    func details(_ id: ProfileID, _ details: RuntimeConnectionDetails) {
        lock.withLock {
            guard details.isReconnecting else { return _ = reconnecting.remove(id) }
            if reconnecting.insert(id).inserted { counts[id, default: 0] += 1 }
        }
    }
}

/// The helper client, which also says what became of the latest OpenVPN start,
/// and can send a wrong descriptor with one.
private final class ProofEngineService: HelperEngineService, @unchecked Sendable {
    enum Start: Equatable { case none, taken, refused(HelperFailure) }

    private let client: PrivilegedHelperClient
    private let lock = NSLock()
    private var latest = Start.none
    private var sendsPipe = false

    init(_ client: PrivilegedHelperClient) { self.client = client }

    var lastStart: Start { lock.withLock { latest } }
    func reset(sendingPipe: Bool = false) { lock.withLock { (latest, sendsPipe) = (.none, sendingPipe) } }

    func engineStartOpenVPN(
        _ request: consuming EngineStartOpenVPNRequest, channel: FileHandle
    ) async -> EngineCallOutcome<EngineStartOpenVPNResult> {
        let pipe = lock.withLock { sendsPipe } ? Pipe() : nil
        let outcome = await client.engineStartOpenVPN(request, channel: pipe?.fileHandleForReading ?? channel)
        try? pipe?.fileHandleForReading.close()
        try? pipe?.fileHandleForWriting.close()
        lock.withLock {
            switch outcome {
            case .success: latest = .taken
            case .failed(let failure): latest = .refused(failure)
            case .leaseReleased: latest = .refused(.unavailable)
            }
        }
        return outcome
    }

    func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult> {
        await client.engineStart(request)
    }

    func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult> {
        await client.engineStatus(request)
    }

    func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult> {
        await client.engineStop(request)
    }

    func engineReconnect(_ request: consuming EngineReconnectRequest) async -> EngineCallOutcome<EngineReconnectResult> {
        await client.engineReconnect(request)
    }
}

/// Holds the test servers' keys and password in memory, in place of the
/// Keychain. They are made for one run and worth nothing afterwards.
private final class ProofCredentials: CredentialBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [CredentialItemKey: (secret: [UInt8], binding: CredentialBinding)] = [:]

    func exists(_ key: CredentialItemKey) -> Bool { lock.withLock { items[key] != nil } }

    func match(_ key: CredentialItemKey, _ binding: CredentialBinding) -> CredentialBindingMatch? {
        lock.withLock { items[key]?.binding }.map { CredentialBindingMatch(stored: $0.fingerprint, wanted: binding) }
    }

    func copy(_ key: CredentialItemKey, for binding: CredentialBinding) -> CredentialReadOutcome {
        guard let item = lock.withLock({ items[key] }) else { return .absent }
        guard item.binding == binding else { return .savedForOtherServer }
        return .found(SecretBytes(copying: item.secret))
    }

    func add(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        let bytes = secret.withUnsafeBytes { Array($0) }
        try lock.withLock {
            guard items[key] == nil else { throw CredentialStoreError.duplicateItem }
            items[key] = (bytes, binding)
        }
    }

    func update(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        let bytes = secret.withUnsafeBytes { Array($0) }
        try lock.withLock {
            guard items[key] != nil else { throw CredentialStoreError.itemNotFound }
            items[key] = (bytes, binding)
        }
    }

    func delete(_ key: CredentialItemKey) -> Bool { lock.withLock { items.removeValue(forKey: key) != nil } }

    func deleteAll(forProfile profileID: ProfileID) -> Int {
        lock.withLock {
            let before = items.count
            items = items.filter { $0.key.profileID != profileID }
            return before - items.count
        }
    }

    func slots(forProfile profileID: ProfileID) -> [CredentialSlotID] {
        lock.withLock { items.keys.filter { $0.profileID == profileID }.map(\.slotID) }
    }
}
#endif
