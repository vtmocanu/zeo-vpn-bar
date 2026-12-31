#if DEBUG
import AppControl
import AppKit
import CredentialStore
import CredentialStoreTestSupport
import Foundation
import PrivilegedIPC
import ProfileStore
import SwiftUI
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// What the stand-in for the window checks starts with.
enum WindowScene: String {
    /// One VPN that asks for a password, one that connects, one whose server
    /// asks a question, one with a wrong pin.
    case cards
    /// Five that connect and reconnect by themselves.
    case reconnect
    /// More than fit in the popover or in the smallest window.
    case many
    /// The demo mode's examples, for pictures.
    case examples
    /// Without any VPN: the setup page.
    case empty

    static let password = "Work VPN", plain = "Lab", question = "Client Portal", wrongPin = "Staging"

    var names: [String] {
        switch self {
        case .cards: [Self.password, Self.plain, Self.question, Self.wrongPin]
        case .reconnect: ["Work VPN", "Lab", "Office", "Data Centre", "Backup Site"]
        case .many: (1...16).map { "Site " + ($0 < 10 ? "0" : "") + "\($0)" }
        case .examples, .empty: []
        }
    }
}

/// One line for the check, as ``signInEvent(_:_:)`` writes it. `word` is a fixed
/// word, or one with the place of a VPN in the scene, never a name.
private func say(_ word: String, _ value: Int = 1) {
    FileHandle.standardOutput.write(Data("\(word) \(value)\n".utf8))
}

/// The scripted gateways, which the check can stop, and the open connections.
private final class WindowGateways: @unchecked Sendable {
    private let lock = NSLock()
    private var areDown = false
    private var starts: [Int: Int] = [:]
    private var sessions: [Int: WindowSession] = [:]

    var isDown: Bool {
        get { lock.withLock { areDown } }
        set { lock.withLock { areDown = newValue } }
    }

    func started(_ index: Int, _ session: WindowSession) {
        let count = lock.withLock {
            starts[index, default: 0] += 1
            sessions[index] = session
            return starts[index, default: 0]
        }
        say("start-\(index)", count)
    }

    func drop(_ index: Int) { lock.withLock { sessions[index] }?.drop() }
}

/// Leases that the runtime holds: none may stay after a connection has ended.
private actor WindowHelper: HelperStatusSource, HelperLeaseService {
    private var leases: Set<LeaseID> = []
    func observe() async -> HelperObservation {
        HelperObservation(registration: .enabled, probe: .healthy(mode: .active, activeLeaseCount: UInt16(clamping: leases.count)))
    }
    func register() async -> HelperRegistrationResult { .submitted }
    @MainActor func openSystemSettings() {}
    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        guard let capability = try? LeaseCapability(copying: [UInt8](repeating: 0x5A, count: LeaseCapability.byteCount)) else {
            preconditionFailure("a fixed capability is valid")
        }
        let lease = LeaseID()
        leases.insert(lease)
        say("leases", leases.count)
        return .created(leaseID: lease, capability: capability)
    }
    func leaseRemove(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability) async -> LeaseReleaseOutcome {
        let found = leases.remove(leaseID) != nil
        say("leases", leases.count)
        return found ? .removed : .alreadyAbsent
    }
    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome { .alreadyAbsent }
}

private struct WindowEngine: EngineAdapter {
    let backend = VPNBackend.openConnect
    let gateways: WindowGateways
    let names: [String]
    static let slots = [CredentialSlotID(rawValue: "login-password").flatMap {
        try? CredentialSlotDescriptor(id: $0, kind: .password, persistencePolicy: .forbidden, label: WindowCheck.passwordLabel)
    }].compactMap(\.self)

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { profile.displayName == WindowScene.password && names.count == 4 ? Self.slots : [] }
    func readiness(for profile: VPNProfile) -> EngineProfileReadiness { .ready }
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        let course: WindowSession.Course = names.count != 4 ? .connects : switch profile.displayName {
        case WindowScene.question: .asks
        case WindowScene.wrongPin: .wrongPin
        default: .connects
        }
        return WindowSession(attemptID, index: names.firstIndex(of: profile.displayName) ?? -1, course, gateways)
    }
}

private final class WindowSession: EngineSession, Sendable {
    enum Course { case connects, asks, wrongPin }
    let events: AsyncStream<EngineEvent>
    private let continuation: AsyncStream<EngineEvent>.Continuation
    private let attemptID: AttemptID
    private let index: Int
    private let course: Course
    private let gateways: WindowGateways

    init(_ attemptID: AttemptID, index: Int, _ course: Course, _ gateways: WindowGateways) {
        (self.attemptID, self.index, self.course, self.gateways) = (attemptID, index, course, gateways)
        (events, continuation) = AsyncStream.makeStream()
    }

    private func emit(_ kind: EngineEventKind) { continuation.yield(EngineEvent(attemptID: attemptID, kind: kind)) }

    private static func form() throws -> GatewayAuthForm {
        guard let prompt = ChallengePromptID(rawValue: 1), let id = GatewayFormID(rawValue: GatewayAuthForm.challengeFormID),
              let code = GatewayAuthFieldName(rawValue: "code") else { throw AXObservationFailure.unavailable }
        return try GatewayAuthForm(promptID: prompt, formID: id, message: "Enter the 6-digit code from your authenticator app.", banner: nil,
                                   errorText: nil, fields: [.init(name: code, label: WindowCheck.codeLabel, kind: .password)])
    }

    private func connect() {
        guard let details = try? AXFixtures.runtimeDetails(), let metadata = details.metadata, let interface = details.interfaceName else {
            return emit(.failed(.engineCrashed))
        }
        emit(.authenticated)
        emit(.metadataReceived(metadata))
        emit(.tunnelUp(interfaceName: interface))
    }

    func start(credentials: borrowing AttemptCredentials) async {
        gateways.started(index, self)
        if gateways.isDown { return emit(.failed(.gatewayUnreachable)) }
        switch course {
        case .connects: connect()
        case .wrongPin: emit(.failed(.pinMismatch))
        case .asks:
            guard let form = try? Self.form() else { return emit(.failed(.engineCrashed)) }
            emit(.authenticationChallenge(form))
        }
    }
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        _ = consume response
        say("answer")
        connect()
        return .accepted
    }
    func cancelChallenge(promptID: ChallengePromptID) async {}
    func stop() async { continuation.finish() }
    func drop() { emit(.failed(.gatewayUnreachable)) }
}

/// The pauses between automatic tries. Says how long each should be, and lets
/// it pass as told: as in the app, at once, or only when told.
private final class WindowPace: @unchecked Sendable {
    enum Mode: String { case real, fast, held }
    private let lock = NSLock()
    private var current = Mode.real
    var mode: Mode {
        get { lock.withLock { current } }
        set { lock.withLock { current = newValue } }
    }

    func pass(_ delay: Duration) async throws {
        say("pause", Int((delay / .seconds(1)).rounded()))
        if mode == .real { return try await Task.sleep(for: delay, clock: .continuous) }
        while mode == .held { try await Task.sleep(for: .milliseconds(20)) }
        try await Task.sleep(for: .milliseconds(200))
    }
}

@MainActor
private struct WindowApp: App {
    static var model: AppModel?

    var body: some Scene {
        MenuBarExtra {
            if let model = Self.model { PopoverView(model: model) }
        } label: {
            if let model = Self.model { MenuBarLabel(model: model) }
        }
        .menuBarExtraStyle(.window)
        Window(MainWindow.title, id: MainWindow.id) {
            if let model = Self.model { MainWindowView(model: model) }
        }
        .commands { if let model = Self.model { QuitCommand(model: model) } }
    }
}

/// What must live as long as the program.
@MainActor
private struct WindowParts {
    let model: AppModel
    var ids: [ProfileID] = []
    var control: AppControlEndpoint?
    var demo: Demo?
    var gateways = WindowGateways()
    var pace = WindowPace()

    /// One command from the check: a word and what it is about.
    func obey(_ words: [String]) async {
        let number = words.count == 2 ? Int(words[1]) : nil
        let id = number.flatMap { ids.indices.contains($0) ? ids[$0] : nil }
        switch (words.first, words.last) {
        case ("gateways", _): gateways.isDown = number == 0
        case ("drop", _): if let number { gateways.drop(number) }
        case ("connect", _): if let id { await model.connect(id) }
        case ("disconnect", _): if let id { await model.disconnect(id) }
        case ("pace", let mode?): if let mode = WindowPace.Mode(rawValue: mode) { pace.mode = mode }
        case ("letters", _): _ = await model.setAppPreference(.showMenuBarLetters, to: number != 0)
        case ("look", let look?): NSApplication.shared.appearance = MainWindowAppearance(rawValue: look).flatMap { NSAppearance(named: $0.name) }
        default: return say("unknown-command")
        }
    }
}

/// The production popover and main window over invented VPNs that reach no
/// network. The check steers it by lines on standard input, one after the
/// other, and each is answered with "done". An accepted quit is only said.
@MainActor
func runWindowHost(_ folder: RehearsalFolder, _ scene: WindowScene) throws {
    let gone = try endWithParent(owning: folder)
    final class Prepared { var result: Result<WindowParts, any Error>? }
    let prepared = Prepared()
    Task { @MainActor in
        do { prepared.result = .success(try await prepareWindow(folder, scene)) } catch { prepared.result = .failure(error) }
    }
    while prepared.result == nil { RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.05)) }
    guard let parts = try prepared.result?.get() else { throw AXObservationFailure.unavailable }
    WindowApp.model = parts.model
    let (lines, commands) = AsyncStream<String>.makeStream()
    FileHandle.standardInput.readabilityHandler = { handle in
        let data = handle.availableData
        guard !data.isEmpty else { handle.readabilityHandler = nil; return }
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") { commands.yield(String(line)) }
    }
    Task { @MainActor in
        var count = 0
        for await line in lines {
            await parts.obey(line.split(separator: " ").map(String.init))
            count += 1
            say("done", count)
        }
    }
    NSApplication.shared.setActivationPolicy(.accessory)
    DispatchQueue.main.async { say("ready") }
    withExtendedLifetime((gone, parts)) { WindowApp.main() }
}

@MainActor
private func prepareWindow(_ folder: RehearsalFolder, _ scene: WindowScene) async throws -> WindowParts {
    if scene == .examples || scene == .empty {
        let (model, demo) = try await prepareExamples(folder.url, isEmpty: scene == .empty)
        return WindowParts(model: model, demo: demo)
    }
    guard let pin = ServerPin(rawValue: RehearsalApp.pin) else { throw AXObservationFailure.unavailable }
    let paths = ProfileStorePaths(baseDirectory: folder.store), store = ProfileStore(paths: paths)
    try await store.load()
    var ids: [ProfileID] = []
    for name in scene.names {
        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
                                               username: VPNUsername(rawValue: "alex"), serverPins: [pin], clientIdentityID: nil)
        let profile = try VPNProfile(displayName: name, backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
                                     backendExtension: .openConnect(settings))
        try await store.upsert(profile)
        if scene == .reconnect { try await store.setReconnectAutomatically(true, for: profile.id) }
        ids.append(profile.id)
    }
    let helper = WindowHelper(), gateways = WindowGateways(), pace = WindowPace()
    let model = AppModel(dependencies: AppDependencies(
        profileStore: ProfileStore(paths: paths), credentialStore: CredentialStore(backend: InMemoryCredentialBackend()),
        helperLeaseService: helper, helperStatusSource: helper,
        adapters: EngineAdapterRegistry(adapters: [WindowEngine(gateways: gateways, names: scene.names)]),
        clock: ContinuousClock(), timeouts: .default, terminate: { say("quit") },
        // The production page over the folder. It has no check, so none runs.
        checks: AppComposition.make(profileStorePaths: paths).checks
    ))
    model.reconnectSleep = { try await pace.pass($0) }
    await model.start()
    // Silent, whatever the scene does to its connections.
    for sound in [AppPreference.playSoundWhenDropped, .playSoundWhenConnected] {
        guard await model.setAppPreference(sound, to: false) == nil else { throw AXObservationFailure.unavailable }
    }
    guard let control = AppControlEndpoint.start(model: model, location: folder.control) else { throw AXObservationFailure.unavailable }
    return WindowParts(model: model, ids: ids, control: control, gateways: gateways, pace: pace)
}
#endif
