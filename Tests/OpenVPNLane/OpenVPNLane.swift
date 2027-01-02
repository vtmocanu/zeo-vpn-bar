#if DEBUG || ZEOVPN_OPENVPN_LANE
import CredentialStore
import CredentialStoreTestSupport
import Darwin
import Foundation
import HelperClient
import LocalAuthentication
import OpenVPNImport
import PrivilegedIPC
import ProfileStore
import RunnerTrust
import Security
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// The app's side of the OpenVPN root case (PRD #125): it answers questions over
/// standard input, one JSON line each way. It uses the app's own runtime,
/// adapters and transport to the helper, with an empty profile store in the
/// private folder it is given and credentials in memory only.
///
/// It is never in a product. Scripts/build-openvpn-lane.sh puts it into a copy
/// of a signed app, without any entitlement, for one root case on this Mac.
/// It proves the modules, not how the installed app puts them together.
enum OpenVPNLane {
    /// Scripts/verify-app-bundle.sh refuses this text in every app.
    private static let marker = "ZEOVPN-OPENVPN-PROOF-BUILD-v1"

    static func run(_ arguments: [String]) -> Never {
        if arguments.count == 3, arguments[1] == "--check-runners", geteuid() != 0 { checkRunners(in: arguments[2]) }
        guard arguments.count == 3, arguments[1] == "--openvpn-proof", geteuid() != 0, let folder = privateFolder(arguments[2]) else { exit(EX_USAGE) }
        // It must check a runner as the installed app does, not by hash alone.
        guard RunnerVerifier.path == .signed else { exit(EX_CONFIG) }
        FileHandle.standardError.write(Data((marker + "\n").utf8))
        // The other side may be gone before an answer is written.
        signal(SIGPIPE, SIG_IGN)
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
            exit(await proof.end() ? EX_OK : EX_SOFTWARE)
        }
        dispatchMain()
    }

    /// Each signed program is taken for what it is and refused as the other one,
    /// by the check and the identities that the app and the helper use. It only
    /// reads: nothing is started and no helper is asked. Ends with 0 only if all
    /// four answers are right.
    private static func checkRunners(in folder: String) -> Never {
        guard folder.hasPrefix("/"), RunnerVerifier.path == .signed else { exit(EX_CONFIG) }
        var isRight = true
        for kind in RunnerKind.allCases {
            for offered in RunnerKind.allCases {
                let file = URL(filePath: folder, directoryHint: .isDirectory).appending(path: offered.identifier)
                var refusal: RunnerVerificationFailure?
                do { try RunnerVerifier.installed(kind).verifyStagedExecutable(at: file) } catch {
                    refusal = error as? RunnerVerificationFailure ?? .requirementInvalid
                }
                // Any other refusal, such as a file that is not there, proves nothing.
                let isExpected = kind == offered ? refusal == nil : refusal == .codeInvalid(status: errSecCSReqFailed)
                isRight = isRight && isExpected
                print("\(isExpected ? "PASS" : "FAIL"): \(offered) offered as \(kind): \(refusal.map { "\($0)" } ?? "accepted")")
            }
        }
        exit(isRight ? EX_OK : EX_SOFTWARE)
    }

    /// Nil unless it is a folder of this user that nobody else can open, and
    /// this program lies in it: a copy left elsewhere does nothing.
    private static func privateFolder(_ path: String) -> URL? {
        var found = stat()
        guard path.hasPrefix("/"), lstat(path, &found) == 0, found.st_mode & S_IFMT == S_IFDIR, found.st_mode & 0o7777 == 0o700,
              found.st_uid == getuid(), let folder = realPath(path),
              realPath(Bundle.main.bundleURL.path) == folder + "/lane.noindex/ZeoVPNBar.app" else { return nil }
        return URL(filePath: folder, directoryHint: .isDirectory)
    }

    private static func realPath(_ path: String) -> String? {
        guard let real = realpath(path, nil) else { return nil }
        defer { free(real) }
        return String(cString: real)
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
        /// Whether the version agreed on with the helper has OpenVPN.
        var openVPN: Bool?
        /// How many approvals of names the helper keeps for the profile.
        var approvals: Int?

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

    private let folder: URL
    private let transport: any PrivilegedIPCTransport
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
        let credentials = CredentialStore(backend: InMemoryCredentialBackend())
        // The app's own stores and adapters. Its helper client is not used:
        // this one's transport is kept here, to see which connection it is on.
        let app = AppComposition.make(
            profileStorePaths: ProfileStorePaths(baseDirectory: base), credentials: credentials)
        self.folder = folder
        transport = try Self.makeTransport()
        client = try PrivilegedHelperClient(transport: transport)
        service = ProofEngineService(client)
        let store = app.profileStore
        coordinator = RuntimeCoordinator(
            profileStore: store, credentialStore: credentials, helper: client, engineService: service,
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

    /// As `AppComposition` opens it.
    private static func makeTransport() throws -> any PrivilegedIPCTransport {
        #if ZEOVPN_LIVE_XPC
        let requirement = try ClientPeerTrust.authorizedHelperRequirement()
        return ReopeningTransport { LiveXPCTransport(helperRequirement: requirement, invalidated: $0) }
        #else
        throw Refusal.other("this build cannot reach a helper")
        #endif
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
            connectionOfOther = answer.result == "connected" ? transport.helperConnection : nil
            return answer
        case ("state-other", nil, nil): return await state(other)
        case ("approval-other", nil, nil): return await approvalOfOther()
        case ("keychain", nil, nil): return keychain()
        case ("disconnect-other", nil, nil): return await disconnect([other])
        case ("connect-openvpn", nil, nil): return await connectOpenVPN()
        case ("connect-openvpn", nil, "pipe"?): return await connectWithPipe()
        case ("start-openvpn", "silent"?, nil): return await startSilent()
        case ("state-openvpn", nil, nil): return await state(latest)
        case ("disconnect-openvpn", nil, nil): return await disconnect([openVPN, silent])
        default: return .blocked("an unknown question")
        }
    }

    /// False unless every connection of this run has ended and owes no cleanup.
    func end() async -> Bool {
        _ = await disconnect([openVPN, silent, other])
        var isClean = true
        for id in [openVPN, silent, other] {
            switch await coordinator.state(of: id) {
            case .disconnected, .failed: break
            case let state:
                isClean = false
                try? FileHandle.standardError.write(contentsOf: Data("not ended: \(Self.word(state))\n".utf8))
            }
        }
        return isClean
    }

    /// The state's case alone: what it carries stays out of the output.
    private static func word(_ state: ProfileRuntimeState) -> String {
        switch state {
        case .disconnected: "disconnected"
        case .connecting: "connecting"
        case .finalizingCredentials: "finalizing credentials"
        case .disconnecting: "disconnecting"
        case .waitingForAuthentication: "waiting for authentication"
        case .waitingForCredentialAccess: "waiting for credential access"
        case .connected: "connected"
        case .connectedWithPersistenceWarning: "connected with a persistence warning"
        case .cleanupPending: "cleanup pending"
        case .failed: "failed"
        }
    }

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

    /// Only reads. The profile was made for this run, so nothing is approved.
    private func approvalOfOther() async -> Answer {
        do {
            let found = try await client.dnsApproval(DNSApprovalRequest(profileID: other))
            let version = await client.selectedProtocolVersion
            return Answer(
                result: "read", version: "0x" + String(version, radix: 16), openVPN: PrivilegedIPCWireContract.hasOpenVPN(version),
                approvals: found.approvals.count)
        } catch { return Answer(result: "failed", reason: "\(error)") }
    }

    /// Whether macOS lets this program use the group that holds the app's saved
    /// passwords. It asks for one made-up name and for no data, and a question
    /// to the user is forbidden. macOS answers "missing entitlement" to a
    /// program that may not use the group and "not found" to one that may. Any
    /// other answer, such as a locked Keychain, says nothing about it.
    private func keychain() -> Answer {
        guard let text = try? String(contentsOf: folder.appending(path: "keychain-group"), encoding: .utf8),
              case let group = text.trimmingCharacters(in: .newlines), let app = Bundle.main.bundleIdentifier, group.hasSuffix("." + app) else {
            return .blocked("the name of the app's Keychain group is not there")
        }
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecUseDataProtectionKeychain: true, kSecAttrSynchronizable: false,
            kSecAttrAccessGroup: group, kSecAttrService: "openvpn-lane-check", kSecAttrAccount: UUID().uuidString,
            kSecMatchLimit: kSecMatchLimitOne, kSecReturnData: false, kSecUseAuthenticationContext: context,
        ]
        switch SecItemCopyMatching(query as CFDictionary, nil) {
        case errSecMissingEntitlement: return Answer(result: "kept-out")
        case let status where status == errSecItemNotFound || status == errSecSuccess:
            return Answer(result: "not-kept-out", reason: "macOS answered \(status)")
        case let status: return .blocked("macOS answered \(status)")
        }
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
        let connection = transport.helperConnection
        let answer = await connect(openVPN)
        connectionOfSocket = answer.result == "connected" && transport.helperConnection == connection ? connection : nil
        guard case .failed(.helperTooOld) = await coordinator.state(of: openVPN) else { return answer }
        let version = await client.selectedProtocolVersion
        return Answer(
            result: "helper-cannot", by: PrivilegedIPCWireContract.hasOpenVPN(version) ? "answer" : "version",
            version: "0x" + String(version, radix: 16), sameConnection: transport.helperConnection == connectionOfOther)
    }

    /// The same start, with a pipe where the helper wants a socket. The helper
    /// gives no reason of its own for a wrong descriptor, so the start that
    /// worked before is what shows it.
    private func connectWithPipe() async -> Answer {
        guard let connectionOfSocket, transport.helperConnection == connectionOfSocket else {
            return .blocked("no start with a socket has worked on this connection")
        }
        latest = openVPN
        service.reset(sendingPipe: true)
        let answer = await connect(openVPN)
        guard case .failed = await coordinator.state(of: openVPN), case .refused(let failure) = service.lastStart else { return answer }
        guard transport.helperConnection == connectionOfSocket else { return .blocked("the helper connection changed meanwhile") }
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

    func dnsApprove(_ request: consuming DNSApproveRequest) async -> EngineCallOutcome<DNSApproveResult> {
        await client.dnsApprove(request)
    }
}
#endif
