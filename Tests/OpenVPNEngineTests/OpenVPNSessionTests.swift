import CredentialStore
import CredentialStoreTestSupport
import Darwin
import Foundation
import OpenVPNChannel
import os
import PrivilegedIPC
import ProfileStore
import TestFolders
import Testing
import VPNCore
@testable import OpenVPNEngine
@testable import VPNRuntime

/// The helper of a test. It keeps the runner's end of the channel, so the test
/// can be the runner.
private final class TestHelper: HelperEngineService, @unchecked Sendable {
    static let number = [UInt8](repeating: 9, count: 32)

    struct Start {
        let attempt: AttemptID
        let server: VPNEndpoint, transport: OpenVPN.Transport, address: IPAddressLiteral, trust: OpenVPNTrustDigest
        let policy: NetworkPolicy?
        let gateways: ProfileGateways?
        let channel: Int32
    }

    private let lock = NSLock()
    private var _starts: [Start] = []
    private var _stops = 0
    private var _status: EngineStatusResult?
    private var _answersSinceSaid = 0
    private var _failure: HelperFailure?
    private var _approvals: [DNSProposalDigest] = []
    private var holdsNextStatus = false
    private var heldStatus: CheckedContinuation<Void, Never>?
    private var holdsStop = false
    private var heldStop: CheckedContinuation<Void, Never>?

    var starts: [Start] { lock.withLock { _starts } }
    var stops: Int { lock.withLock { _stops } }
    func say(_ status: EngineStatusResult) { lock.withLock { (_status, _answersSinceSaid) = (status, 0) } }
    /// How often a status was asked for since the last `say`.
    var answersSinceSaid: Int { lock.withLock { _answersSinceSaid } }
    func refuse(_ failure: HelperFailure) { lock.withLock { _failure = failure } }

    /// The proposals that a yes came for.
    var approvals: [DNSProposalDigest] { lock.withLock { _approvals } }
    /// The next status keeps what it says at the time of the question until
    /// it is let go.
    var isHoldingStatus: Bool { lock.withLock { heldStatus != nil } }
    func holdNextStatus() { lock.withLock { holdsNextStatus = true } }
    func releaseStatus() {
        let held = lock.withLock {
            holdsNextStatus = false
            defer { heldStatus = nil }
            return heldStatus
        }
        held?.resume()
    }

    /// The next stop gets its answer only when it is let go.
    var isHoldingStop: Bool { lock.withLock { heldStop != nil } }
    func holdNextStop() { lock.withLock { holdsStop = true } }
    func releaseStop() {
        let held = lock.withLock {
            holdsStop = false
            defer { heldStop = nil }
            return heldStop
        }
        held?.resume()
    }

    /// Lets the held status go and holds the one after it.
    func holdTheOneAfter() {
        let held = lock.withLock {
            holdsNextStatus = true
            defer { heldStatus = nil }
            return heldStatus
        }
        held?.resume()
    }

    deinit { for start in _starts { close(start.channel) } }

    func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult> { .failed(.unavailable) }

    func engineStartOpenVPN(
        _ request: consuming EngineStartOpenVPNRequest, channel: FileHandle
    ) async -> EngineCallOutcome<EngineStartOpenVPNResult> {
        let start = Start(
            attempt: request.attemptID, server: request.server, transport: request.transport, address: request.gatewayAddress, trust: request.trustDigest,
            policy: try? NetworkPolicy(
                excludedRoutes: request.excludedRoutes, includedRoutes: request.includedRoutes, extraDomains: request.extraDomains,
                dnsServers: request.dnsServers, usesGatewayRoutes: request.usesGatewayRoutes, usesGatewayNames: request.usesGatewayNames),
            gateways: request.gateways, channel: dup(channel.fileDescriptor))
        let failure = lock.withLock {
            _starts.append(start)
            return _failure
        }
        if let failure { return .failed(failure) }
        return .success(try! EngineStartOpenVPNResult(engineState: .starting, number: Self.number))
    }

    func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult> {
        var status: EngineStatusResult?
        // One step under the lock: a release in between would find nothing.
        await withCheckedContinuation { (question: CheckedContinuation<Void, Never>) in
            let isHeld = lock.withLock {
                status = _stops > 0 ? Self.status(.exited) : _status ?? Self.status(.starting)
                _answersSinceSaid += 1
                defer { holdsNextStatus = false }
                if holdsNextStatus { heldStatus = question }
                return holdsNextStatus
            }
            if !isHeld { question.resume() }
        }
        return .success(status!)
    }

    func dnsApprove(_ request: consuming DNSApproveRequest) async -> EngineCallOutcome<DNSApproveResult> {
        let digest = request.digest
        lock.withLock { _approvals.append(digest) }
        return .success(.starting)
    }

    func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult> {
        await withCheckedContinuation { (question: CheckedContinuation<Void, Never>) in
            let isHeld = lock.withLock {
                defer { holdsStop = false }
                _stops += 1
                if holdsStop { heldStop = question }
                return holdsStop
            }
            if !isHeld { question.resume() }
        }
        return .success(try! EngineStopResult(engineState: .stopping))
    }

    static func status(
        _ state: EngineState, reason: EngineExitReason? = nil, metadata: EngineNetworkMetadata? = nil, note: OpenVPNNote? = nil,
        cleanupComplete: Bool = false, appended: UInt64? = nil, network: EngineNetworkReport? = nil
    ) -> EngineStatusResult {
        try! EngineStatusResult(
            engineState: state, interfaceName: metadata == nil ? nil : TunnelInterfaceName(rawValue: "utun256"), metadata: metadata,
            exitReason: reason, diagnostics: note.flatMap { EngineDiagnosticLine(rawValue: $0.rawValue) }.map { [$0] } ?? [],
            diagnosticsAppended: appended, network: network, cleanupComplete: cleanupComplete)
    }
}

private final class Heard: @unchecked Sendable {
    private let lock = NSLock()
    private var log: [EngineEventKind] = []
    var kinds: [EngineEventKind] { lock.withLock { log } }
    func add(_ kind: EngineEventKind) { lock.withLock { log.append(kind) } }
}

private let certificate = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"

/// Lets nobody through until it is opened, also not a task that was cancelled.
private final class Gate: Sendable {
    private let state = OSAllocatedUnfairLock<(isOpen: Bool, waiters: [CheckedContinuation<Void, Never>])>(initialState: (false, []))

    func open() {
        let waiters = state.withLock { state in
            defer { state = (true, []) }
            return state.waiters
        }
        for waiter in waiters { waiter.resume() }
    }

    func pass() async {
        await withCheckedContinuation { (waiter: CheckedContinuation<Void, Never>) in
            let isOpen = state.withLock { state in
                if !state.isOpen { state.waiters.append(waiter) }
                return state.isOpen
            }
            if isOpen { waiter.resume() }
        }
    }
}

private func eventually(_ condition: @Sendable () -> Bool) async -> Bool {
    let end = ContinuousClock.now + .seconds(20)
    while !condition() {
        guard ContinuousClock.now < end else { return false }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return true
}

/// A stored import, one attempt for it, and what the attempt said.
private struct World {
    let helper = TestHelper()
    let keychain = InMemoryCredentialBackend()
    let heard = Heard()
    let folder = TestFolders.run.appending(path: "openvpn-session-\(UUID().uuidString)")
    let paths: ProfileStorePaths
    let store: ProfileStore
    let profile: VPNProfile
    let lease = LeaseID(), attempt = AttemptID()
    let session: OpenVPNSession
    let listener: Task<Void, Never>

    /// The saved imports, as the app opens them.
    var imports: OpenVPNProfiles {
        OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: keychain), presence: OpenVPNPresence(paths: paths))
    }

    init(
        _ change: (inout OpenVPNSettings) -> Void = { _ in }, needsPassphrase: Bool = false, policy: NetworkPolicy? = nil,
        lookUp: @escaping @Sendable (String) async -> [IPAddressLiteral]? = { _ in
            ["2001:db8::1", "192.0.2.1", "192.0.2.2"].compactMap(IPAddressLiteral.init(rawValue:))
        },
        lookupLimits: OpenVPNSession.LookupLimits = .init(),
        questionReading: OpenVPNSession.QuestionReading = .init(),
        shuffle: @escaping @Sendable ([OpenVPNSettings.Server]) -> [OpenVPNSettings.Server] = { $0 }
    ) async throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        paths = ProfileStorePaths(baseDirectory: folder)
        store = ProfileStore(paths: paths)
        try await store.load()
        let credentials = CredentialStore(backend: keychain)
        var settings = OpenVPNSettings(
            servers: try ["a.example.com", "b.example.com"].map { .init(endpoint: try VPNEndpoint(host: $0, port: 1_194), transport: .udp) },
            trust: .authority(certificate, mark: .extendedKeyUsage, name: nil))
        settings.clientCertificate = certificate
        change(&settings)
        let added = try await OpenVPNProfiles(profiles: store, credentials: credentials, presence: OpenVPNPresence(paths: paths)).add(
            ImportedOpenVPN(
                settings: settings, certificate: nil, clientKey: SecretBytes(copying: Array("client key".utf8)),
                clientKeyNeedsPassphrase: needsPassphrase, controlKey: nil),
            name: "Work VPN")
        profile = try VPNProfile(
            id: added.id, displayName: added.displayName, backend: .openVPN, endpoints: added.endpoints, networkPolicyExtension: policy)
        let handle = EngineLeaseHandle(
            profileID: profile.id, leaseID: lease, attemptID: attempt,
            capability: try LeaseCapability(copying: [UInt8](repeating: 0x5A, count: LeaseCapability.byteCount)), service: helper)
        session = OpenVPNSession(
            profile: profile, attemptID: attempt, lease: handle, profiles: store, credentials: credentials, lookUp: lookUp,
            lookupLimits: lookupLimits, questionReading: questionReading, shuffle: shuffle)
        listener = Task { [session, heard] in for await event in session.events { heard.add(event.kind) } }
    }

    /// `binding` is the one of the profile's import unless the test says so.
    func start(
        _ binding: CredentialBinding? = nil, asked: EngineSignIn? = nil, entered: [CredentialSlotID: String] = [:],
        box: AttemptSecrets = AttemptSecrets()
    ) async {
        let now = await signIn()
        let signIn = asked ?? now
        let expected = signIn?.binding ?? CredentialBinding(profile: profile)
        for (slot, text) in entered { box.store(SecretBytes(copying: Array(text.utf8)), for: slot) }
        await session.start(credentials: AttemptCredentials(box: box, binding: binding ?? expected, importID: signIn?.importID))
    }

    /// What the user would be asked now.
    func signIn() async -> EngineSignIn? {
        await OpenVPNAdapter(profiles: store, credentials: CredentialStore(backend: keychain), lookUp: { _ in nil }).signIn(for: profile)
    }

    /// The user imports a file again: the same settings, apart from `change`.
    func importAgain(needsPassphrase: Bool = false, _ change: (inout OpenVPNSettings) -> Void = { _ in }) async throws {
        guard case .ready(let old) = try await store.openVPNRecord(for: profile.id) else { throw CancellationError() }
        var settings = old.settings
        change(&settings)
        try await imports.replace(profile.id, with: ImportedOpenVPN(
            settings: settings, certificate: nil, clientKey: SecretBytes(copying: Array("other client key".utf8)),
            clientKeyNeedsPassphrase: needsPassphrase, controlKey: nil))
    }

    func finish() async {
        await session.stop()
        await listener.value
        try? FileManager.default.removeItem(at: folder)
    }

    /// The runner's greeting, with another number if asked.
    func greet(number: [UInt8] = TestHelper.number) throws -> Int32 {
        let start = try #require(helper.starts.last)
        let greeting = try #require(OpenVPNGreeting(lease: lease, attempt: start.attempt, number: number))
        try OpenVPNChannel.greet(greeting, on: start.channel, until: .now + .seconds(20))
        return start.channel
    }

    /// What the attempt says when it cannot start at all.
    func reason() async -> EngineFailureReason? {
        await start()
        guard await eventually({ !heard.kinds.isEmpty }), heard.kinds.count == 1, case .failed(let reason) = heard.kinds[0] else {
            return nil
        }
        return reason
    }
}

@Suite("One OpenVPN attempt of the app", .offCooperativePool, .timeLimit(.minutes(1)))
struct OpenVPNSessionTests {
    private func metadata() throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: IPv4Assignment(
                address: #require(IPAddressLiteral(rawValue: "198.51.100.2")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.0"))),
            ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [], ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: #require(IPAddressLiteral(rawValue: "192.0.2.1")), overflow: [])
    }

    @Test func theRunnerGetsTheSettingsAndTheKeyAndTheAppFollowsIt() async throws {
        let world = try await World()
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        let start = try #require(world.helper.starts.first)
        #expect(start.server.host == "a.example.com" && start.transport == .udp)
        // The first IPv4 address.
        #expect(start.address.rawValue == "192.0.2.1")
        let runner = try world.greet()
        let message = try OpenVPNChannel.receiveStart(from: runner, until: .now + .seconds(20))
        let isForIt = message.isFor(start.server, transport: start.transport, trustDigest: start.trust)
        let key = switch message.clientKey {
        case .none: ""
        case .some(let secret): secret.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        }
        #expect(isForIt && key == "client key")
        await started

        let metadata = try metadata()
        world.helper.say(TestHelper.status(.up, metadata: metadata))
        let name = try #require(TunnelInterfaceName(rawValue: "utun256"))
        let up: [EngineEventKind] = [.metadataReceived(metadata), .authenticated, .tunnelUp(interfaceName: name)]
        #expect(await eventually { world.heard.kinds == up })
        world.helper.say(TestHelper.status(.reconnecting))
        #expect(await eventually { world.heard.kinds == up + [.reconnecting] })
        world.helper.say(TestHelper.status(.up, metadata: metadata))
        #expect(await eventually { world.heard.kinds == up + [.reconnecting, .metadataReceived(metadata)] })

        await world.finish()
        // The runner sees the end, too.
        try OpenVPNChannel.waitForEnd(of: runner)
        #expect(world.helper.stops == 1)
        #expect(!world.heard.kinds.contains { if case .failed = $0 { true } else { false } })
    }

    @Test func whatTheHelperSaysAboutTheEndIsTheReason() async throws {
        let world = try await World()
        world.helper.say(TestHelper.status(.exited, reason: .pinMismatch))
        async let started: Void = world.start()
        #expect(await eventually { world.heard.kinds == [.failed(.serverCertificate)] })
        await world.finish()
        await started
    }

    /// The server refuses the sign-in of a reconnect. It is the session that
    /// has ended, and the attempt must say so.
    @Test func aRefusalAfterTheConnectionIsNotARejectedSignIn() async throws {
        let world = try await World()
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        _ = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        await started
        world.helper.say(TestHelper.status(.up, metadata: try metadata()))
        #expect(await eventually { world.heard.kinds.count == 3 })
        world.helper.say(TestHelper.status(.exited, reason: .sessionRejected, note: .signInRejected))
        #expect(await eventually { world.heard.kinds.last == .failed(.sessionRejected) })
        #expect(!world.heard.kinds.contains(.authenticationRejected))
        await world.finish()
    }

    /// Held as the runtime holds it: a method that only looks like the
    /// protocol's would leave the yes to the default, which sends nothing.
    @Test func aYesReachesTheHelperAndOnlyALaterStatusCountsAsNewer() async throws {
        let world = try await World()
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        _ = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        await started
        let report = try EngineNetworkReport(
            installedRouteCount: 2, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 1, skipped: [], skippedOverflow: 0,
            dnsServersNotApplied: 1, dnsDomainsNotApplied: 0, failure: nil)
        world.helper.say(TestHelper.status(.up, metadata: try metadata(), network: report))
        #expect(await eventually { world.heard.kinds.contains { if case .tunnelUp = $0 { true } else { false } } })
        let session: any EngineSession = world.session, one = NamesAnswerID(), two = NamesAnswerID()
        let digest = try #require(DNSProposalDigest(rawValue: String(repeating: "a", count: 64)))
        func isStarting(_ outcome: EngineCallOutcome<DNSApproveResult>) -> Bool { if case .success(.starting) = outcome { true } else { false } }
        world.helper.holdNextStatus()
        #expect(await eventually { world.helper.isHoldingStatus })
        #expect(isStarting(await session.approveNames(digest, answer: one)))
        #expect(world.helper.approvals == [digest])
        // The held one was asked for before the first yes, the next one between the two.
        world.helper.holdTheOneAfter()
        #expect(await eventually { world.helper.isHoldingStatus })
        #expect(!world.heard.kinds.contains(.namesAnswerReported(one)))
        #expect(isStarting(await session.approveNames(digest, answer: two)))
        world.helper.holdTheOneAfter()
        #expect(await eventually { world.helper.isHoldingStatus && world.heard.kinds.contains(.namesAnswerReported(one)) })
        #expect(!world.heard.kinds.contains(.namesAnswerReported(two)))
        world.helper.releaseStatus()
        // The report itself is the same one all the time.
        #expect(await eventually { world.heard.kinds.contains(.namesAnswerReported(two)) })
        // One more whole status with the same answer: the second hold begins
        // only after the first status was taken in.
        world.helper.holdNextStatus()
        #expect(await eventually { world.helper.isHoldingStatus })
        world.helper.holdTheOneAfter()
        #expect(await eventually { world.helper.isHoldingStatus })
        world.helper.releaseStatus()
        await world.finish()
        // Every event was heard by now.
        #expect(world.heard.kinds.filter { $0 == .namesAnswerReported(one) }.count == 1)
        #expect(world.heard.kinds.filter { $0 == .namesAnswerReported(two) }.count == 1)
        #expect(world.heard.kinds.filter { $0 == .networkReported(report) }.count == 1)
        #expect(world.helper.approvals == [digest, digest])
    }

    private static let cookie = "CRV1:R,E:c3RhdGU=:dXNlci5h:Which colour?"

    private static func text(_ secret: borrowing SecretBytes?) -> String {
        switch secret {
        case .none: ""
        case .some(let secret): secret.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        }
    }

    /// A first runner that has its start and has said nothing yet.
    private func runningWorld(
        questionReading: OpenVPNSession.QuestionReading = .init(),
        lookUp: @escaping @Sendable (String) async -> [IPAddressLiteral] = { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
    ) async throws -> (World, runner: Int32) {
        let world = try await World({
            $0.asksForPassword = true
            $0.username = VPNUsername(rawValue: "user.a")
        }, needsPassphrase: true, lookUp: lookUp, questionReading: questionReading)
        async let started: Void = world.start(entered: [
            OpenVPNAdapter.password: "marker password", OpenVPNAdapter.keyPassphrase: "marker phrase",
        ])
        #expect(await eventually { world.helper.starts.count == 1 })
        let runner = try world.greet()
        _ = try OpenVPNChannel.receiveStart(from: runner, until: .now + .seconds(20))
        await started
        return (world, runner)
    }

    private static func leave(_ cookie: String, on runner: Int32) throws {
        try OpenVPNChannel.leave(question: SecretBytes(copying: Array(cookie.utf8)), on: runner, until: .now + .seconds(20))
    }

    /// A first runner that the server has asked something.
    private func askedWorld(
        _ cookie: String? = cookie, cleanupComplete: Bool = true, lookUp: @escaping @Sendable (String) async -> [IPAddressLiteral]
    ) async throws -> World {
        let (world, runner) = try await runningWorld(lookUp: lookUp)
        if let cookie { try Self.leave(cookie, on: runner) }
        shutdown(runner, SHUT_WR)
        world.helper.say(TestHelper.status(.exited, reason: .sessionRejected, note: .challenge, cleanupComplete: cleanupComplete))
        #expect(await eventually { world.heard.kinds.contains { if case .diagnosticsUpdated = $0 { false } else { true } } })
        return world
    }

    private func answer(_ text: String, _ prompt: UInt32 = 1) throws -> ChallengeResponse {
        var response = ChallengeResponse(promptID: try #require(ChallengePromptID(rawValue: prompt)))
        try response.setText(SecretBytes(copying: Array(text.utf8)), for: OpenVPNSession.answerField)
        return response
    }

    /// Nothing runs while the question is open. The answer goes to the address
    /// that asked, though the name has another one by then, without the password.
    @Test func theAnswerGoesOnceToTheAddressThatAsked() async throws {
        let lookups = OSAllocatedUnfairLock(initialState: 0)
        let world = try await askedWorld { _ in
            let number = lookups.withLock { $0 += 1; return $0 }
            return [IPAddressLiteral(rawValue: "192.0.2.\(number)")].compactMap(\.self)
        }
        guard case .authenticationChallenge(let form)? = world.heard.kinds.last else { Issue.record("no question"); return }
        #expect(form.message == "Which colour?" && form.fields.map(\.kind) == [.text] && form.isSecondFactor)
        #expect(world.helper.starts.count == 1)

        world.helper.say(TestHelper.status(.starting))
        let wrong = try await world.session.submitChallengeResponse(answer("blue", 2))
        #expect(wrong == .stalePrompt)
        let first = try await world.session.submitChallengeResponse(answer("blue"))
        let second = try await world.session.submitChallengeResponse(answer("red"))
        #expect(first == .accepted && second == .stalePrompt)
        #expect(await eventually { world.helper.starts.count == 2 })
        let starts = world.helper.starts
        #expect(starts[0].attempt == world.attempt && starts[1].attempt != world.attempt)
        #expect(starts[1].address == starts[0].address && starts[1].server == starts[0].server && starts[1].trust == starts[0].trust)
        #expect(lookups.withLock { $0 } == 1)

        let message = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        let parts = [Self.text(message.password), Self.text(message.code), Self.text(message.question), Self.text(message.keyPassphrase)]
        #expect(parts == ["", "blue", Self.cookie, "marker phrase"])
        world.helper.say(TestHelper.status(.up, metadata: try metadata()))
        #expect(await eventually { world.heard.kinds.contains(.authenticated) })

        // Neither the profile's files nor what the page can show has any of it.
        var places = String(describing: world.heard.kinds)
        let files = try #require(FileManager.default.enumerator(at: world.folder, includingPropertiesForKeys: nil)?.allObjects as? [URL])
        for file in files {
            places += (try? String(contentsOf: file, encoding: .utf8)) ?? ""
        }
        #expect(places.contains("user.a") && places.contains("Which colour?"))
        for marker in ["marker password", "marker phrase", "blue", "c3RhdGU="] { #expect(!places.contains(marker)) }
        await world.finish()
    }

    /// The next runner of `world` gets a question, too.
    private func askAgain(_ world: World, start: Int) async throws {
        #expect(await eventually { world.helper.starts.count == start })
        let runner = try world.greet()
        _ = try OpenVPNChannel.receiveStart(from: runner, until: .now + .seconds(20))
        try OpenVPNChannel.leave(question: SecretBytes(copying: Array(Self.cookie.utf8)), on: runner, until: .now + .seconds(20))
        shutdown(runner, SHUT_WR)
        world.helper.say(TestHelper.status(.exited, reason: .sessionRejected, note: .challenge, cleanupComplete: true))
    }

    private static func questions(_ world: World) -> Int {
        world.heard.kinds.count { if case .authenticationChallenge = $0 { true } else { false } }
    }

    @Test func onlyTheOpenQuestionCanBeCancelled() async throws {
        let world = try await askedWorld { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
        world.helper.say(TestHelper.status(.starting))
        let first = try await world.session.submitChallengeResponse(answer("blue"))
        #expect(first == .accepted)
        try await askAgain(world, start: 2)
        #expect(await eventually { Self.questions(world) == 2 })

        // The one before does not end the attempt: the open one still takes an answer.
        await world.session.cancelChallenge(promptID: try #require(ChallengePromptID(rawValue: 1)))
        world.helper.say(TestHelper.status(.starting))
        let second = try await world.session.submitChallengeResponse(answer("blue", 2))
        #expect(second == .accepted)
        try await askAgain(world, start: 3)
        #expect(await eventually { Self.questions(world) == 3 })

        await world.session.cancelChallenge(promptID: try #require(ChallengePromptID(rawValue: 3)))
        // The attempt is over, and says nothing more.
        let isOver = OSAllocatedUnfairLock(initialState: false)
        let watch = Task { [listener = world.listener] in
            await listener.value
            isOver.withLock { $0 = true }
        }
        #expect(await eventually { isOver.withLock { $0 } })
        let late = try await world.session.submitChallengeResponse(answer("blue", 3))
        #expect(late == .stalePrompt && world.helper.starts.count == 3)
        #expect(!world.heard.kinds.contains { if case .failed = $0 { true } else { false } })
        await world.finish()
        await watch.value
    }

    @Test func theNinthQuestionOfOneAttemptEndsIt() async throws {
        let world = try await askedWorld { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
        for number in 1...8 {
            #expect(await eventually { Self.questions(world) == number })
            world.helper.say(TestHelper.status(.starting))
            let delivery = try await world.session.submitChallengeResponse(answer("blue", UInt32(number)))
            try #require(delivery == .accepted)
            try await askAgain(world, start: number + 1)
        }
        #expect(await eventually { world.heard.kinds.last == .failed(.unsupportedForm) })
        #expect(Self.questions(world) == 8 && world.helper.starts.count == 9)
        await world.finish()
    }

    /// The first name is never found. The second server still gets its turn.
    @Test func aNameThatHangsLeavesTimeForTheNextServer() async throws {
        let world = try await World(lookUp: { host in
            guard host == "a.example.com" else { return [IPAddressLiteral(rawValue: "192.0.2.2")].compactMap(\.self) }
            try? await Task.sleep(for: .seconds(600))
            return []
        })
        let begin = ContinuousClock.now
        async let started: Void = world.start()
        #expect(await eventually { !world.helper.starts.isEmpty })
        #expect(ContinuousClock.now - begin >= .seconds(10))
        #expect(world.helper.starts.map(\.server.host) == ["b.example.com"])
        await world.finish()
        await started
    }

    @Test(arguments: [nil, "CRV1:E:c3RhdGU=:dXNlci5h:Read this", "CRV1:R", "other"] as [String?])
    func aQuestionThatCannotBeShownEndsTheAttempt(cookie: String?) async throws {
        let world = try await askedWorld(cookie) { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
        #expect(await eventually { world.heard.kinds.last == .failed(.unsupportedForm) })
        await world.finish()
    }

    /// The runner leaves the server's words in its channel, before the start
    /// was up or in a reconnect. Without them the end is the same.
    @Test(arguments: [("a.example.com", false), ("a.example.com", true), (nil, false)] as [(String?, Bool)])
    func anExclusionThatCannotBeReadIsAnEndOfItsOwn(range: String?, wasUp: Bool) async throws {
        let world = try await World()
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        let runner = try world.greet()
        _ = try OpenVPNChannel.receiveStart(from: runner, until: .now + .seconds(20))
        await started
        if wasUp {
            world.helper.say(TestHelper.status(.up, metadata: try metadata()))
            #expect(await eventually { world.heard.kinds.contains(.authenticated) })
        }
        if let range { try OpenVPNChannel.leave(range: range, on: runner, until: .now + .seconds(20)) }
        shutdown(runner, SHUT_WR)
        world.helper.say(TestHelper.status(.exited, reason: .invalidMetadata, note: .unreadableExclusion, cleanupComplete: true))
        #expect(await eventually { world.heard.kinds.last == .exclusionUnreadable(range: range) })
        #expect(world.helper.starts.count == 1)
        await world.finish()
    }

    /// The server that asked is gone. Another one does not know the question.
    @Test func theAnswerGoesToNoOtherServer() async throws {
        let world = try await askedWorld { _ in ["192.0.2.1", "192.0.2.2"].compactMap(IPAddressLiteral.init(rawValue:)) }
        world.helper.say(TestHelper.status(.starting))
        _ = try await world.session.submitChallengeResponse(answer("blue"))
        #expect(await eventually { world.helper.starts.count == 2 })
        _ = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        world.helper.say(TestHelper.status(.exited, reason: .gatewayUnreachable, note: .noAnswer, cleanupComplete: true))
        // It has got the password, so this counts as a sign-in.
        #expect(await eventually { world.heard.kinds.last == .failed(.serverLost) })
        #expect(world.helper.starts.count == 2)
        await world.finish()
    }

    /// A new import while the server's question is open.
    @Test func theAnswerIsNotForANewImport() async throws {
        let world = try await askedWorld { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
        let before = await world.signIn()?.binding
        try await world.importAgain(needsPassphrase: true)
        #expect(await world.signIn()?.binding == before)
        world.helper.say(TestHelper.status(.starting))
        let delivery = try await world.session.submitChallengeResponse(answer("blue"))
        #expect(delivery == .accepted)
        #expect(await eventually { world.heard.kinds.last == .failed(.importUnusable) })
        #expect(world.helper.starts.count == 1)
        await world.finish()
    }

    /// The runner and the helper hear the same about the server's routes.
    @Test(arguments: [nil, true, false] as [Bool?])
    func theRunnerKnowsWhetherTheServersRoutesAreUsed(isOn: Bool?) async throws {
        let policy = try isOn.map {
            try NetworkPolicy(excludedRoutes: [], includedRoutes: [#require(IPPrefix(rawValue: "198.51.100.0/24"))], usesGatewayRoutes: $0)
        }
        let world = try await World(policy: policy)
        world.helper.say(TestHelper.status(.exited, reason: .gatewayUnreachable, note: .noAnswer, cleanupComplete: true))
        async let started: Void = world.start()
        for number in 1...2 {
            #expect(await eventually { world.helper.starts.count == number })
            let uses = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20)).usesServerRoutes
            #expect(uses == (isOn ?? true))
            #expect(world.helper.starts.last?.policy?.usesGatewayRoutes ?? true == uses)
        }
        await world.finish()
        await started
    }

    /// What the user set for the profile goes to the helper, with every start.
    @Test func theUsersRoutesNamesAndServersGoAlong() async throws {
        let policy = try NetworkPolicy(
            excludedRoutes: [#require(IPPrefix(rawValue: "192.0.2.0/24"))], includedRoutes: [#require(IPPrefix(rawValue: "198.51.100.0/24"))],
            extraDomains: [#require(DNSDomain(rawValue: "a.example"))], dnsServers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))],
            usesGatewayRoutes: false)
        let world = try await World(policy: policy)
        world.helper.say(TestHelper.status(.exited, reason: .gatewayUnreachable, note: .noAnswer, cleanupComplete: true))
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        _ = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        #expect(await eventually { world.helper.starts.count == 2 })
        #expect(world.helper.starts.prefix(2).allSatisfy { $0.policy == policy })
        // One yes to the names is for all servers of the profile, by its rules.
        let digest = try #require(world.helper.starts.first?.trust)
        let gateways = ProfileGateways(endpoints: world.profile.endpoints, checks: [.openVPNTrust(digest)])
        #expect(gateways != nil && world.helper.starts.prefix(2).allSatisfy { $0.gateways == gateways })
        await world.finish()
        await started
    }

    // MARK: Several servers

    /// None of them has got the sign-in, so each gets the same one.
    @Test(arguments: [false, true])
    func aSilentServerLeadsToTheNext(isShuffled: Bool) async throws {
        let world = try await World({
            $0.shufflesServers = isShuffled
            $0.asksForPassword = true
            $0.username = VPNUsername(rawValue: "user.a")
            $0.challenge = .init(question: "Code", showsAnswer: true)
        }, shuffle: { $0.reversed() })
        world.helper.say(TestHelper.status(.exited, reason: .gatewayUnreachable, note: .noAnswer, cleanupComplete: true))
        async let started: Void = world.start(entered: [OpenVPNAdapter.password: "a password", OpenVPNAdapter.code: "123456"])
        for number in 1...4 {
            #expect(await eventually { world.helper.starts.count == number })
            let message = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
            let entered = [Self.text(message.password), Self.text(message.code)]
            #expect(entered == ["a password", "123456"])
        }
        await started
        #expect(await eventually { world.heard.kinds.last == .failed(.serverNotAnswering) })
        let starts = world.helper.starts, hosts = isShuffled ? ["b", "a"] : ["a", "b"]
        #expect(starts.map(\.server.host) == (hosts + hosts).map { "\($0).example.com" })
        #expect(starts.map(\.address.rawValue) == ["192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.2"])
        #expect(Set(starts.map(\.attempt)).count == 4)
        #expect(world.heard.kinds.filter { if case .failed = $0 { true } else { false } }.count == 1)
        await world.finish()
    }

    /// The helper counts the lines of each runner from 0. Whoever follows them
    /// sees one attempt, and would miss a line that does not raise the count.
    @Test func theLinesAreCountedOverAllStarts() async throws {
        let world = try await World()
        world.helper.say(TestHelper.status(.exited, reason: .gatewayUnreachable, note: .noAnswer, cleanupComplete: true, appended: 1))
        async let started: Void = world.start()
        for number in 1...4 {
            #expect(await eventually { world.helper.starts.count == number })
            _ = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        }
        await started
        #expect(await eventually { world.heard.kinds.last == .failed(.serverNotAnswering) })
        let counts = world.heard.kinds.compactMap { if case .diagnosticsUpdated(let lines) = $0 { lines.helperAppended } else { nil } }
        #expect(world.helper.starts.count == 4 && counts == [1, 2, 3, 4])
        await world.finish()
    }

    /// The server may have got the sign-in, something may still run, or the
    /// answer is one that another server would not change.
    @Test(arguments: [
        (.gatewayUnreachable, .serverLost, true, .failed(.serverLost)), (.gatewayUnreachable, nil, true, .failed(.serverLost)),
        (.gatewayUnreachable, .noAnswer, false, .failed(.serverNotAnswering)), (.sessionRejected, .signInRejected, true, .authenticationRejected),
        (.pinMismatch, .serverCertificate, true, .failed(.serverCertificate)),
    ] as [(EngineExitReason, OpenVPNNote?, Bool, EngineEventKind)])
    func anyOtherEndLeadsToNoOtherServer(reason: EngineExitReason, note: OpenVPNNote?, isClean: Bool, end: EngineEventKind) async throws {
        let world = try await World()
        world.helper.say(TestHelper.status(.exited, reason: reason, note: note, cleanupComplete: isClean))
        async let started: Void = world.start()
        #expect(await eventually { world.heard.kinds.last == end })
        await world.finish()
        await started
        #expect(world.helper.starts.count == 1)
    }

    @Test func aNameWithoutAnAddressLeadsToTheNextServer() async throws {
        let world = try await World(lookUp: { host in
            host == "a.example.com" ? [] : [IPAddressLiteral(rawValue: "192.0.2.9")].compactMap(\.self)
        })
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        #expect(world.helper.starts.first?.server.host == "b.example.com")
        await world.finish()
        await started
    }

    /// The helper has not proven that nothing of the runner is left.
    @Test func nobodyIsAskedWithoutAProvenCleanup() async throws {
        let world = try await askedWorld(cleanupComplete: false) { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
        #expect(await eventually { world.heard.kinds.last == .failed(.engineExited) })
        #expect(world.helper.starts.count == 1)
        await world.finish()
    }

    /// The user edits the profile while the question is open.
    @Test func anAnswerForOtherSettingsStartsNothing() async throws {
        let world = try await askedWorld { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
        try await world.imports.setUsername(#require(VPNUsername(rawValue: "user.b")), for: world.profile.id)
        let delivery = try await world.session.submitChallengeResponse(answer("blue"))
        #expect(delivery == .accepted)
        #expect(await eventually { world.heard.kinds.last == .failed(.importUnusable) })
        #expect(world.helper.starts.count == 1)
        await world.finish()
    }

    @Test func aStopClosesTheQuestion() async throws {
        let world = try await askedWorld { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
        #expect(await world.session.mayHoldQuestion)
        await world.session.stop()
        #expect(await !world.session.mayHoldQuestion)
        await world.finish()
        let delivery = try await world.session.submitChallengeResponse(answer("blue"))
        #expect(delivery == .stalePrompt && world.helper.starts.count == 1)
    }

    private static let asked = TestHelper.status(.exited, reason: .sessionRejected, note: .challenge, cleanupComplete: true)

    /// The helper has said that there is a question, but the app has not heard
    /// it yet.
    @Test func aStopBeforeTheReadingReadsNothing() async throws {
        let hasBegun = OSAllocatedUnfairLock(initialState: false)
        let (world, runner) = try await runningWorld(questionReading: .init { channel, limit in
            hasBegun.withLock { $0 = true }
            return await channel.question(within: limit)
        })
        try Self.leave(Self.cookie, on: runner)
        world.helper.holdNextStatus()
        #expect(await eventually { world.helper.isHoldingStatus })
        world.helper.say(Self.asked)
        world.helper.holdTheOneAfter()
        #expect(await eventually { world.helper.isHoldingStatus })
        await world.session.stop()
        world.helper.releaseStatus()
        await world.session.untilPollingEnded()
        #expect(!hasBegun.withLock { $0 })
        #expect(await !world.session.mayHoldQuestion)
        #expect(Self.questions(world) == 0)
        await world.finish()
    }

    /// The runner left nothing and keeps its end open, so only the stop can end
    /// the reading.
    @Test func aStopEndsTheReadingOfAQuestion() async throws {
        let hasBegun = OSAllocatedUnfairLock(initialState: false)
        let (world, _) = try await runningWorld(questionReading: .init(limit: .seconds(600)) { channel, limit in
            hasBegun.withLock { $0 = true }
            return await channel.question(within: limit)
        })
        world.helper.say(Self.asked)
        #expect(await eventually { hasBegun.withLock { $0 } })
        let clock = ContinuousClock.now
        await world.session.stop()
        #expect(ContinuousClock.now - clock < .seconds(20))
        #expect(await !world.session.mayHoldQuestion)
        #expect(Self.questions(world) == 0)
        await world.finish()
    }

    /// The question is out of the channel, and the session has not gone on yet.
    @Test func aStopWaitsUntilAQuestionThatWasReadIsDropped() async throws {
        let wasRead = OSAllocatedUnfairLock(initialState: false), hasStopped = OSAllocatedUnfairLock(initialState: false)
        let gate = Gate()
        let (world, runner) = try await runningWorld(questionReading: .init(limit: .seconds(600)) { channel, limit in
            let question = await channel.question(within: limit)
            let isThere = question != nil
            wasRead.withLock { $0 = isThere }
            await gate.pass()
            return question
        })
        try Self.leave(Self.cookie, on: runner)
        world.helper.say(Self.asked)
        #expect(await eventually { wasRead.withLock { $0 } })
        let stop = Task {
            await world.session.stop()
            hasStopped.withLock { $0 = true }
        }
        let clock = ContinuousClock.now
        while await !world.session.isStopWaitingForReading, ContinuousClock.now - clock < .seconds(20) {
            try? await Task.sleep(for: .milliseconds(5))
        }
        #expect(await world.session.isStopWaitingForReading)
        #expect(!hasStopped.withLock { $0 })
        gate.open()
        await stop.value
        #expect(await !world.session.mayHoldQuestion)
        #expect(Self.questions(world) == 0)
        await world.finish()
    }

    /// The second runner never greets, so the thread that sends has the answer
    /// and the cookie when the stop comes, and the stop waits for it.
    @Test func aStopEndsTheSendingOfAnAnswer() async throws {
        let world = try await askedWorld { _ in [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self) }
        let delivery = try await world.session.submitChallengeResponse(answer("blue"))
        #expect(delivery == .accepted)
        #expect(await eventually { world.helper.starts.count == 2 })
        // The holder of the first start is no longer looked at by now.
        var clock = ContinuousClock.now
        while await !world.session.isSendingStart, ContinuousClock.now - clock < .seconds(20) {
            try? await Task.sleep(for: .milliseconds(5))
        }
        #expect(await world.session.isSendingStart)
        clock = .now
        await world.session.stop()
        #expect(ContinuousClock.now - clock < .seconds(20))
        #expect(await !world.session.mayHoldQuestion)
        await world.finish()
    }

    /// A reading that does not end holds up a stop only for its limit, and
    /// nobody sees what it still brings.
    @Test func aStopDoesNotHangWithTheReading() async throws {
        let wasRead = OSAllocatedUnfairLock(initialState: false)
        let gate = Gate()
        let (world, runner) = try await runningWorld(questionReading: .init(limit: .milliseconds(100)) { channel, _ in
            let question = await channel.question(within: .seconds(20))
            let isThere = question != nil
            wasRead.withLock { $0 = isThere }
            await gate.pass()
            return question
        })
        try Self.leave(Self.cookie, on: runner)
        world.helper.say(Self.asked)
        #expect(await eventually { wasRead.withLock { $0 } })
        // Ends a test that fails.
        let deadline = Task {
            try? await Task.sleep(for: .seconds(20))
            gate.open()
        }
        let clock = ContinuousClock.now
        await world.session.stop()
        #expect(ContinuousClock.now - clock < .seconds(20))
        #expect(await world.session.mayHoldQuestion)
        gate.open()
        deadline.cancel()
        await world.session.untilPollingEnded()
        #expect(await !world.session.mayHoldQuestion)
        #expect(Self.questions(world) == 0)
        await world.finish()
    }

    /// The helper ends a late start by itself: first "stopping", then why.
    @Test func theReasonIsTheOneAtTheEndOfTheStopping() async throws {
        let world = try await World()
        world.helper.say(TestHelper.status(.stopping))
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        // The second question comes only after the first answer was taken in.
        #expect(await eventually { world.helper.answersSinceSaid >= 2 })
        #expect(world.heard.kinds.isEmpty)
        world.helper.say(TestHelper.status(.exited, reason: .gatewayUnreachable, note: .unreachable))
        // The runner's note is a line of the diagnostics, too.
        #expect(await eventually { world.heard.kinds.last == .failed(.gatewayUnreachable) && world.heard.kinds.count == 2 })
        await started

        // A greeting that comes after the end gets nothing.
        #expect(throws: OpenVPNChannelError.closed) {
            _ = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        }
        await world.finish()
    }

    @Test(arguments: [
        (.gatewayUnreachable, .serverLost, .serverLost), (.gatewayUnreachable, .oldCipher, .serverLost),
        (.gatewayUnreachable, .noAnswer, .serverNotAnswering), (.gatewayUnreachable, .unreachable, .gatewayUnreachable),
        (.sessionRejected, .clientCertificate, .clientCertificate), (.engineExited, .noCommonCipher, .noCommonCipher),
        (.engineExited, .serverTooOld, .serverTooOld), (.engineExited, .serverCompression, .serverCompression),
        (.engineExited, .handshake, .handshakeFailed), (.engineExited, .endedByServer, .serverEnded),
        (.engineExited, .invalidConfiguration, .importUnusable), (.engineExited, .other, .engineExited),
        (.ipChangedOnReconnect, .settingsChanged, .networkSettingsChanged), (.ipChangedOnReconnect, .oldCipher, .networkSettingsChanged),
        (.helperStopped, .endedByServer, .helperStopped), (.engineCrashed, .handshake, .engineCrashed),
        // A note never changes the helper's reason into another one.
        (.helperStopped, .noCommonCipher, .helperStopped), (.engineCrashed, .noAnswer, .engineCrashed),
    ] as [(EngineExitReason, OpenVPNNote, EngineFailureReason)])
    func theNoteOnlySaysMoreAboutTheReason(exit: EngineExitReason, note: OpenVPNNote, expected: EngineFailureReason) throws {
        let line = try #require(EngineDiagnosticLine(rawValue: note.rawValue))
        let status = try EngineStatusResult(
            engineState: .exited, interfaceName: nil, metadata: nil, exitReason: exit, diagnostics: [line])
        #expect(OpenVPNSession.reason(status) == expected)
    }

    /// The server may end the connection while the user does.
    @Test func aStopByTheUserIsNotCalledAnEndByTheServer() async throws {
        let world = try await World()
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        _ = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        await started
        world.helper.say(TestHelper.status(.up, metadata: try metadata()))
        #expect(await eventually { world.heard.kinds.count == 3 })
        // The app has asked, and the answer that names the server is on its
        // way when the user stops.
        world.helper.holdNextStatus()
        #expect(await eventually { world.helper.isHoldingStatus })
        world.helper.say(TestHelper.status(.exited, reason: .engineExited, note: .endedByServer, cleanupComplete: true))
        world.helper.holdTheOneAfter()
        #expect(await eventually { world.helper.isHoldingStatus })
        // The stop waits too, so the attempt can still say something.
        world.helper.holdNextStop()
        async let stopped: Void = world.session.stop()
        #expect(await eventually { world.helper.isHoldingStop })
        world.helper.releaseStatus()
        await world.session.untilPollingEnded()
        world.helper.releaseStop()
        await stopped
        await world.finish()
        #expect(world.heard.kinds.count == 3)
    }

    /// Everything that was asked for reaches the runner, and nothing of it the
    /// helper.
    @Test func whatWasEnteredGoesToTheRunner() async throws {
        let world = try await World({
            $0.asksForPassword = true
            $0.username = VPNUsername(rawValue: "user.a")
            $0.challenge = .init(question: "Code", showsAnswer: true)
        }, needsPassphrase: true)
        let box = AttemptSecrets()
        async let started: Void = world.start(entered: [
            OpenVPNAdapter.password: "marker password", OpenVPNAdapter.code: "123456", OpenVPNAdapter.keyPassphrase: "marker phrase",
        ], box: box)
        #expect(await eventually { world.helper.starts.count == 1 })
        // Only the message for the runner still has them.
        #expect(box.slots.isEmpty)
        let message = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        let parts = [Self.text(message.password), Self.text(message.code), Self.text(message.keyPassphrase)]
        #expect(parts == ["marker password", "123456", "marker phrase"])
        #expect(message.record.settings.username?.rawValue == "user.a")
        await started
        await world.finish()
    }

    @Test(arguments: [
        (.sessionRejected, .signInRejected, .authenticationRejected), (.engineExited, .keyPassphrase, .failed(.keyPassphrase)),
        (.sessionRejected, .signInNeeded, .failed(.sessionRejected)), (.sessionRejected, .challenge, .failed(.sessionRejected)),
        // A note alone rejects nothing.
        (.helperStopped, .signInRejected, .failed(.helperStopped)),
    ] as [(EngineExitReason, OpenVPNNote, EngineEventKind)])
    func aRejectedSignInIsAnEndOfItsOwn(exit: EngineExitReason, note: OpenVPNNote, expected: EngineEventKind) throws {
        let line = try #require(EngineDiagnosticLine(rawValue: note.rawValue))
        let status = try EngineStatusResult(
            engineState: .exited, interfaceName: nil, metadata: nil, exitReason: exit, diagnostics: [line])
        #expect(OpenVPNSession.end(status) == expected)
    }

    /// Only what the settings ask for, and a code can never be remembered.
    @Test func theQuestionsComeFromTheImport() throws {
        func slots(_ change: (inout OpenVPNSettings) -> Void, locked: Bool = false) -> [CredentialSlotDescriptor] {
            var settings = OpenVPNSettings(servers: [], trust: .authority(certificate, mark: .extendedKeyUsage, name: nil))
            change(&settings)
            return OpenVPNAdapter.slots(OpenVPNRecord(importID: OpenVPNImportID(), settings: settings, clientKeyNeedsPassphrase: locked))
        }
        #expect(slots { _ in }.isEmpty)
        let all = slots({
            $0.asksForPassword = true
            $0.challenge = .init(question: "Your\u{202E} code\n", showsAnswer: false)
        }, locked: true)
        #expect(all.map(\.id) == [OpenVPNAdapter.keyPassphrase, OpenVPNAdapter.password, OpenVPNAdapter.code])
        #expect(all.map(\.persistencePolicy) == [.allowed, .allowed, .forbidden])
        #expect(all.last?.label == "Your code")
        for question in [" \n", String(repeating: "\u{1F511}", count: 64), String(repeating: "x", count: 256)] {
            let slot = slots { $0.challenge = .init(question: question, showsAnswer: true) }.first
            #expect(slot?.id == OpenVPNAdapter.code && slot?.label.isEmpty == false)
        }
    }

    /// Without the settings of the import there is no Connect, and no lease.
    @Test func aProfileWithoutItsImportIsIncomplete() async throws {
        let world = try await World()
        let adapter = OpenVPNAdapter(profiles: world.store, credentials: CredentialStore(backend: world.keychain), lookUp: { _ in nil })
        #expect(await adapter.readiness(for: world.profile) == .ready)
        let other = try VPNProfile(displayName: "Other VPN", backend: .openVPN, endpoints: world.profile.endpoints)
        #expect(await adapter.readiness(for: other) == .incomplete)
        #expect(await adapter.signIn(for: world.profile) != nil)
        #expect(await adapter.signIn(for: other) == nil)
        // What may be saved for it can still be found and forgotten.
        #expect(adapter.credentialSlots(for: other).map(\.id) == [OpenVPNAdapter.keyPassphrase, OpenVPNAdapter.password])
        let moved = try VPNProfile(
            id: world.profile.id, displayName: "Work VPN", backend: .openVPN,
            endpoints: [VPNEndpoint(host: "c.example.com", port: 1_194)])
        #expect(await adapter.signIn(for: moved) == nil)

        // A Keychain that is locked or refuses to answer is not a missing key.
        for failure in [CredentialStoreError.interactionNotAllowed, .keychainFailure(status: -1)] {
            world.keychain.setMatchFailure(failure)
            #expect(await adapter.readiness(for: world.profile) == .ready)
        }
        world.keychain.setMatchFailure(nil)
        _ = try world.keychain.deleteAll(forProfile: world.profile.id)
        #expect(await adapter.readiness(for: world.profile) == .incomplete)
        await world.finish()

        // The server asks for a name that Zeo does not know yet.
        let nameless = try await World({ $0.asksForPassword = true })
        let second = OpenVPNAdapter(profiles: nameless.store, credentials: CredentialStore(backend: nameless.keychain), lookUp: { _ in nil })
        #expect(await second.readiness(for: nameless.profile) == .incomplete)
        #expect(await second.signIn(for: nameless.profile) == nil)
        await nameless.finish()
    }

    /// A new import while the user is asked: what was entered for the old
    /// server must not go to the new one.
    @Test func otherSettingsThanAtTheStartOfTheAttemptStartNothing() async throws {
        let world = try await World()
        guard case .ready(let record) = try await world.store.openVPNRecord(for: world.profile.id) else { throw CancellationError() }
        let before = CredentialBinding(openVPNSignIn: record.settings)
        var settings = record.settings
        settings.trust = .authority(certificate + certificate, mark: .extendedKeyUsage, name: nil)
        try await world.store.saveOpenVPNRecord(
            OpenVPNRecord(importID: record.importID, settings: settings, clientKeyNeedsPassphrase: false), for: world.profile.id)
        guard case .ready = try await world.store.openVPNRecord(for: world.profile.id) else { throw CancellationError() }
        await world.start(before)
        #expect(await eventually { world.heard.kinds == [.failed(.importUnusable)] })
        #expect(world.helper.starts.isEmpty)
        await world.finish()

        // Another user name: the password was entered for the old one.
        let named = try await World({
            $0.asksForPassword = true
            $0.username = VPNUsername(rawValue: "user.a")
        })
        guard case .ready(let old) = try await named.store.openVPNRecord(for: named.profile.id) else { throw CancellationError() }
        try await named.imports.setUsername(#require(VPNUsername(rawValue: "user.b")), for: named.profile.id)
        await named.start(CredentialBinding(openVPNSignIn: old.settings), entered: [OpenVPNAdapter.password: "p"])
        #expect(await eventually { named.heard.kinds == [.failed(.importUnusable)] })
        #expect(named.helper.starts.isEmpty)
        await named.finish()
    }

    /// The new file is for the same server and user, so a saved password stays
    /// good. What was typed for the old file still goes nowhere.
    @Test(arguments: [false, true])
    func aNewImportWhileTheUserIsAskedStartsNothing(asksSomethingElse: Bool) async throws {
        let world = try await World({
            $0.asksForPassword = true
            $0.username = VPNUsername(rawValue: "user.a")
            $0.challenge = OpenVPNSettings.Challenge(question: "Code from your app", showsAnswer: false)
        })
        let asked = try #require(await world.signIn())
        try await world.importAgain { if asksSomethingElse { $0.challenge = .init(question: "Your PIN", showsAnswer: false) } }
        let now = try #require(await world.signIn())
        #expect(now.binding == asked.binding && now.importID != asked.importID)
        #expect((now.slots != asked.slots) == asksSomethingElse)
        await world.start(asked: asked, entered: [OpenVPNAdapter.password: "p", OpenVPNAdapter.code: "123456"])
        #expect(await eventually { world.heard.kinds == [.failed(.importUnusable)] })
        #expect(world.helper.starts.isEmpty)
        await world.finish()
    }

    // MARK: Nothing is started

    enum Fault: CaseIterable {
        case nothingEntered, noKey, lockedKeychain, otherServers, noSettings, noAddress
    }

    @Test(arguments: Fault.allCases)
    func anImportThatCannotBeUsedStartsNothing(fault: Fault) async throws {
        let world = switch fault {
        case .nothingEntered: try await World(needsPassphrase: true)
        case .noAddress: try await World(lookUp: { _ in [IPAddressLiteral(rawValue: "2001:db8::1")!] })
        default: try await World()
        }
        let expected: EngineFailureReason
        switch fault {
        case .nothingEntered: expected = .launchFailed
        case .noAddress: expected = .gatewayUnreachable
        case .noKey:
            _ = try world.keychain.deleteAll(forProfile: world.profile.id)
            expected = .importUnusable
        case .lockedKeychain:
            world.keychain.setReadLocked(true)
            expected = .keychainLocked
        case .noSettings:
            let files = try FileManager.default.subpathsOfDirectory(atPath: world.folder.path)
            let file = try #require(files.first { $0.lowercased().contains("openvpn/") })
            try FileManager.default.removeItem(at: world.folder.appendingPathComponent(file))
            expected = .importUnusable
        case .otherServers:
            // An import that the shared file does not know yet.
            guard case .ready(let record) = try await world.store.openVPNRecord(for: world.profile.id) else { throw CancellationError() }
            var settings = record.settings
            settings.servers.removeLast()
            try await world.store.saveOpenVPNRecord(
                OpenVPNRecord(importID: record.importID, settings: settings, clientKeyNeedsPassphrase: false), for: world.profile.id)
            expected = .importUnusable
        }
        #expect(await world.reason() == expected)
        #expect(world.helper.starts.isEmpty)
        await world.finish()
        #expect(world.helper.stops == 0)
    }

    @Test(arguments: [
        (HelperFailure.protocolError(.unknownOperation), EngineFailureReason.helperTooOld),
        (.protocolError(.conflict), .launchFailed), (.unavailable, .helperStopped), (.malformedResponse, .engineCrashed),
    ] as [(HelperFailure, EngineFailureReason)])
    func aRefusedStartSaysWhyAndSendsNothing(failure: HelperFailure, expected: EngineFailureReason) async throws {
        let world = try await World()
        world.helper.refuse(failure)
        #expect(await world.reason() == expected)
        await world.finish()
        // After a lost answer there may be an engine, so it is stopped.
        if case .protocolError = failure { #expect(world.helper.stops == 0) } else { #expect(world.helper.stops == 1) }
        try OpenVPNChannel.waitForEnd(of: #require(world.helper.starts.first).channel)
    }

    /// Only the runner that the helper started knows the number.
    @Test func aGreetingWithAnotherNumberGetsNoSecret() async throws {
        let world = try await World()
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        let runner = try world.greet(number: [UInt8](repeating: 8, count: 32))
        #expect(await eventually { world.heard.kinds == [.failed(.runnerUntrusted)] })
        // The end, and no byte before it.
        try OpenVPNChannel.waitForEnd(of: runner)
        await started
        await world.finish()
        #expect(world.helper.stops == 1)
    }

    // MARK: Stop

    /// Ends only when it is cancelled, as a lookup without an answer does.
    private static func silence() async -> [IPAddressLiteral]? {
        while !Task.isCancelled { try? await Task.sleep(for: .seconds(40)) }
        return nil
    }

    /// The lookup's own limit is far away, so only the stop can end it.
    @Test func aStopEndsTheNameLookupAtOnce() async throws {
        let state = OSAllocatedUnfairLock(initialState: (begun: 0, ended: 0))
        let world = try await World(lookUp: { _ in
            state.withLock { $0.begun += 1 }
            defer { state.withLock { $0.ended += 1 } }
            return await Self.silence()
        }, lookupLimits: .init(oneServer: .seconds(600), severalServers: .seconds(600)))
        async let started: Void = world.start()
        #expect(await eventually { state.withLock { $0.begun } == 1 })
        let clock = ContinuousClock.now
        await world.finish()
        await started
        #expect(ContinuousClock.now - clock < .seconds(20))
        // No second name is asked for, and nothing of the first goes on.
        #expect(state.withLock { $0.begun == 1 && $0.ended == 1 })
        #expect(world.helper.starts.isEmpty && world.heard.kinds.isEmpty)
    }

    @Test(arguments: [true, false])
    func aNameWithoutAnAnswerIsSaidSo(hasSeveralServers: Bool) async throws {
        // The limit that does not apply would end the test by its own.
        let limits = hasSeveralServers
            ? OpenVPNSession.LookupLimits(oneServer: .seconds(600), severalServers: .milliseconds(50))
            : OpenVPNSession.LookupLimits(oneServer: .milliseconds(50), severalServers: .seconds(600))
        let world = try await World(
            { if !hasSeveralServers { $0.servers.removeLast() } }, lookUp: { _ in await Self.silence() }, lookupLimits: limits)
        await world.start()
        #expect(await eventually { world.heard.kinds == [.failed(.nameNotAnswered)] })
        #expect(world.helper.starts.isEmpty)
        await world.finish()
    }

    /// Silence of any name is what the user hears, if no server was tried.
    @Test(arguments: [true, false])
    func aSilentNameCountsMoreThanOneThatDoesNotExist(isFirst: Bool) async throws {
        let world = try await World(lookUp: { host in
            (host == "a.example.com") == isFirst ? await Self.silence() : []
        }, lookupLimits: .init(severalServers: .milliseconds(50)))
        await world.start()
        #expect(await eventually { world.heard.kinds == [.failed(.nameNotAnswered)] })
        await world.finish()
    }

    /// The first server was tried, so its end stays the reason.
    @Test func aSilentNameAfterATriedServerChangesNoReason() async throws {
        let world = try await World(lookUp: { host in
            host == "b.example.com" ? await Self.silence() : [IPAddressLiteral(rawValue: "192.0.2.1")].compactMap(\.self)
        }, lookupLimits: .init(severalServers: .milliseconds(50)))
        world.helper.say(TestHelper.status(.exited, reason: .gatewayUnreachable, note: .noAnswer, cleanupComplete: true))
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        _ = try OpenVPNChannel.receiveStart(from: world.greet(), until: .now + .seconds(20))
        await started
        #expect(await eventually { world.heard.kinds.last == .failed(.serverNotAnswering) })
        #expect(world.helper.starts.count == 1)
        await world.finish()
    }

    @Test func aStopEndsTheWaitForASilentRunner() async throws {
        let world = try await World()
        async let started: Void = world.start()
        #expect(await eventually { world.helper.starts.count == 1 })
        let clock = ContinuousClock.now
        await world.finish()
        await started
        #expect(ContinuousClock.now - clock < .seconds(20))
        #expect(world.helper.stops == 1 && world.heard.kinds.isEmpty)
        try OpenVPNChannel.waitForEnd(of: #require(world.helper.starts.first).channel)
    }
}
