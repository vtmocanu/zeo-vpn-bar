#if DEBUG
import AppControl
import AppKit
import Darwin
import CredentialStore
import CredentialStoreTestSupport
import Foundation
import PrivilegedIPC
import ProfileStore
import SwiftUI
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// A stand-in app for practising the live check: the production popover and
/// main window in a real menu bar item, over a scripted engine and helper.
/// Everything it writes, its control socket included, is in one private
/// temporary folder. It has no bundle, or, for the check that opens it again,
/// one with an identifier of its own, so it shares no identity, preferences or
/// Keychain service with the installed app.
struct RehearsalFolder {
    /// The stand-in's state. Empty when it starts.
    let url: URL
    /// Holds the state and the program; made for one run and removed with it.
    var root: URL { url.deletingLastPathComponent() }
    var bundle: URL { root.appendingPathComponent(Self.bundleName, isDirectory: true) }
    static let bundleName = "Stand-in.app"
    static let rootPrefix = "zr-"
    /// Names the process that made the root. Only that run may remove it.
    private var maker: URL { root.appendingPathComponent("maker") }
    func wasMade(by process: pid_t) -> Bool { (try? String(contentsOf: maker, encoding: .utf8)) == "\(process)" }

    static func new() -> RehearsalFolder {
        RehearsalFolder(url: FileManager.default.temporaryDirectory.appendingPathComponent(rootPrefix + UUID().uuidString.prefix(8) + "/h"))
    }

    /// The folder this very program was put in for one run, or nil. Taken from
    /// where the program is, never from an argument.
    static func ofThisProgram() -> RehearsalFolder? {
        // Without a bundle this is the folder the program is in.
        let place = Bundle.main.bundleURL.resolvingSymlinksInPath()
        let root = place.lastPathComponent == bundleName ? place.deletingLastPathComponent() : place
        guard root.lastPathComponent.hasPrefix(rootPrefix) else { return nil }
        return RehearsalFolder(url: root.appendingPathComponent("h", isDirectory: true))
    }
    var store: URL { url.appendingPathComponent("s", isDirectory: true) }
    var control: ControlEndpointLocation { ControlEndpointLocation(directory: url.path + "/c") }
    /// While this file exists the scripted gateways do not answer.
    var gatewaysStopped: URL { url.appendingPathComponent("gateways-stopped") }

    /// Makes the root, which must not exist yet, with a copy of this program,
    /// `bundled` as an app that macOS can open. Started without arguments, as
    /// macOS would, that copy only reports a wrong role. Returns the copy. After
    /// an error nothing is left, and nothing that was there before is touched.
    func make(from program: URL, bundled: Bool) throws -> URL {
        let files = FileManager.default, mode: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try files.createDirectory(at: root, withIntermediateDirectories: false, attributes: mode)
        do {
            try Data("\(getpid())".utf8).write(to: maker, options: .withoutOverwriting)
            try files.createDirectory(at: url, withIntermediateDirectories: false, attributes: mode)
            guard bundled else {
                let copy = root.appendingPathComponent(program.lastPathComponent)
                try files.copyItem(at: program, to: copy)
                return copy
            }
            let contents = bundle.appendingPathComponent("Contents"), programs = contents.appendingPathComponent("MacOS")
            try files.createDirectory(at: programs, withIntermediateDirectories: true, attributes: mode)
            let copy = programs.appendingPathComponent(program.lastPathComponent)
            try files.copyItem(at: program, to: copy)
            let info: [String: Any] = [
                "CFBundleIdentifier": LiveTarget.bundleID + ".rehearsal", "CFBundleName": "Zeo VPN Bar Stand-in",
                "CFBundleExecutable": copy.lastPathComponent, "CFBundlePackageType": "APPL", "LSUIElement": true,
            ]
            try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: contents.appendingPathComponent("Info.plist"))
            return copy
        } catch {
            remove()
            throw error
        }
    }

    /// Only for the run that made the root, or the stand-in inside it. True
    /// when nothing is left.
    @discardableResult
    func remove() -> Bool {
        try? FileManager.default.removeItem(at: root)
        return !FileManager.default.fileExists(atPath: root.path)
    }
}

struct RehearsalHelper: HelperStatusSource, HelperLeaseService {
    func observe() async -> HelperObservation {
        HelperObservation(registration: .enabled, probe: .healthy(mode: .active, activeLeaseCount: 0))
    }
    func register() async -> HelperRegistrationResult { .submitted }
    @MainActor func openSystemSettings() {}
    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        guard let capability = try? LeaseCapability(copying: [UInt8](repeating: 0x5A, count: LeaseCapability.byteCount)) else {
            preconditionFailure("a fixed capability is valid")
        }
        return .created(leaseID: LeaseID(), capability: capability)
    }
    func leaseRemove(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability) async -> LeaseReleaseOutcome { .removed }
    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome { .alreadyAbsent }
}

/// Slot A connects, slot B asks a question, and neither reaches a network.
struct RehearsalEngine: EngineAdapter {
    let backend = VPNBackend.openConnect
    let gatewaysStopped: URL
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { [] }
    func readiness(for profile: VPNProfile) -> EngineProfileReadiness { .ready }
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        RehearsalSession(attemptID: attemptID, asks: profile.displayName == RehearsalApp.nameB, gatewaysStopped: gatewaysStopped)
    }
}

private final class RehearsalSession: EngineSession, Sendable {
    let events: AsyncStream<EngineEvent>
    private let continuation: AsyncStream<EngineEvent>.Continuation
    private let attemptID: AttemptID
    private let asks: Bool
    private let gatewaysStopped: URL

    init(attemptID: AttemptID, asks: Bool, gatewaysStopped: URL) {
        self.attemptID = attemptID
        self.asks = asks
        self.gatewaysStopped = gatewaysStopped
        (events, continuation) = AsyncStream.makeStream()
    }

    private func emit(_ kind: EngineEventKind) { continuation.yield(EngineEvent(attemptID: attemptID, kind: kind)) }

    func start(credentials: borrowing AttemptCredentials) async {
        if FileManager.default.fileExists(atPath: gatewaysStopped.path) { return emit(.failed(.gatewayUnreachable)) }
        guard let form = try? AXFixtures.form(), let details = try? AXFixtures.runtimeDetails(),
              let metadata = details.metadata, let interface = details.interfaceName else { return emit(.failed(.engineCrashed)) }
        if asks { return emit(.authenticationChallenge(form)) }
        emit(.authenticated)
        emit(.metadataReceived(metadata))
        emit(.tunnelUp(interfaceName: interface))
    }
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        _ = consume response
        return .stalePrompt
    }
    func cancelChallenge(promptID: ChallengePromptID) async {}
    func stop() async { continuation.finish() }
}

/// Answers being opened again with the app's own code.
@MainActor
final class RehearsalDelegate: ReopeningDelegate {
    override var shownModel: AppModel? { RehearsalApp.model }
}

@MainActor
struct RehearsalApp: App {
    @NSApplicationDelegateAdaptor(RehearsalDelegate.self) private var delegate
    nonisolated static let nameA = "Fixture Gateway A"
    nonisolated static let nameB = "Fixture Gateway B"
    nonisolated static let pin = "pin-sha256:" + String(repeating: "A", count: 43) + "="
    /// Set by `runRehearsalHost` before the app starts.
    static var model: AppModel?

    var body: some Scene {
        MenuBarExtra {
            if let model = Self.model { PopoverView(model: model) }
        } label: {
            if let model = Self.model { MenuBarLabel(model: model) }
        }
        .menuBarExtraStyle(.window)
        Window("Zeo VPN Bar", id: MainWindow.id) {
            if let model = Self.model { MainWindowView(model: model) }
        }
    }
}

/// Seeds the two profiles, writes the setup record the check reads, serves the
/// control socket in the folder, and runs until it is terminated.
@MainActor
func runRehearsalHost(_ given: RehearsalFolder) throws {
    // Nothing in the state yet, so no link leads elsewhere.
    guard let folder = RehearsalFolder.ofThisProgram(), given.url.resolvingSymlinksInPath().path == folder.url.path,
          LiveCheck.isPrivateFolder(folder.root), LiveCheck.isPrivateFolder(folder.url),
          try FileManager.default.contentsOfDirectory(atPath: folder.url.path).isEmpty else { throw AXObservationFailure.identity }
    // However the run ends, killed included, its stand-in goes with it. Only
    // the run that made the folder may start this, so it is never another's.
    let parent = getppid()
    guard folder.wasMade(by: parent) else { throw AXObservationFailure.identity }
    let gone = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .global())
    gone.setEventHandler { folder.remove(); exit(0) }
    gone.resume()
    guard parent > 1, getppid() == parent else { throw AXObservationFailure.identity }
    // The app must not start inside an async call: that would hold the main
    // queue for good, and nothing on the main actor would ever answer.
    final class Prepared { var result: Result<(AppModel, AppControlEndpoint), any Error>? }
    let prepared = Prepared()
    Task { @MainActor in
        do { prepared.result = .success(try await prepareRehearsal(folder)) } catch { prepared.result = .failure(error) }
    }
    while prepared.result == nil { RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.05)) }
    guard let (model, control) = try prepared.result?.get() else { throw AXObservationFailure.unavailable }
    RehearsalApp.model = model
    // A menu bar app without a Dock icon, like the real one.
    NSApplication.shared.setActivationPolicy(.accessory)
    withExtendedLifetime((control, gone)) { RehearsalApp.main() }
}

/// The stand-in's model with its two profiles, already serving its socket.
@MainActor
private func prepareRehearsal(_ folder: RehearsalFolder) async throws -> (AppModel, AppControlEndpoint) {
    let paths = ProfileStorePaths(baseDirectory: folder.store)
    let store = ProfileStore(paths: paths)
    try await store.load()
    // The settings the real fixture profiles have; the scripted engine never uses them.
    func profile(_ name: String, port: UInt16) throws -> VPNProfile {
        guard let pin = ServerPin(rawValue: RehearsalApp.pin) else { throw AXObservationFailure.unavailable }
        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
                                               username: VPNUsername(rawValue: "fixture-user"), serverPins: [pin], clientIdentityID: nil)
        return try VPNProfile(displayName: name, backend: .openConnect, endpoints: [VPNEndpoint(host: LiveFixtureProfiles.host, port: Int(port))],
                              backendExtension: .openConnect(settings))
    }
    let a = try profile(RehearsalApp.nameA, port: LiveFixtureProfiles.ports[0])
    let b = try profile(RehearsalApp.nameB, port: LiveFixtureProfiles.ports[1])
    try await store.upsert(a)
    try await store.upsert(b)
    let helper = RehearsalHelper()
    let model = AppModel(dependencies: AppDependencies(
        profileStore: ProfileStore(paths: paths), credentialStore: CredentialStore(backend: InMemoryCredentialBackend()),
        helperLeaseService: helper, helperStatusSource: helper,
        adapters: EngineAdapterRegistry(adapters: [RehearsalEngine(gatewaysStopped: folder.gatewaysStopped)]),
        clock: ContinuousClock(), timeouts: .default,
        // The production page over the folder. It has no check, so none runs.
        checks: AppComposition.make(profileStorePaths: paths).checks,
        // The check chooses a certificate in the real file dialog.
        systemActions: LiveSystemActions()
    ))
    await model.start()
    guard let control = AppControlEndpoint.start(model: model, location: folder.control) else { throw AXObservationFailure.unavailable }
    let record = try JSONEncoder().encode(["profileA": a.id.rawValue, "profileB": b.id.rawValue])
    try record.write(to: folder.url.appendingPathComponent("setup-state.json"), options: .atomic)
    return (model, control)
}

/// Answers the three `zeovpn` commands the check uses, from the folder's socket.
func runRehearsalTool(_ folder: RehearsalFolder, _ arguments: [String]) -> Int32 {
    let client = ControlSocketClient(location: folder.control, answerTimeoutSeconds: 5)
    do {
        switch arguments {
        case ["status", "--json"]:
            FileHandle.standardOutput.write(try JSONEncoder().encode(client.status()))
        case let list where list.count == 3 && list[0] == "disconnect" && list[1] == "--json":
            // The exit statuses of the real tool.
            switch try client.action(.disconnect, profile: list[2], progress: { _ in }).outcome {
            case .reached: return 0
            case .failed: return 2
            default: return 5
            }
        case let list where list.count == 4 && list[0] == "profile" && list[1] == "show" && list[2] == "--json":
            FileHandle.standardOutput.write(try JSONEncoder().encode(client.showProfile(list[3])))
        default: return 64
        }
        return 0
    } catch { return 1 }
}

/// The app that was in front before a run.
private struct FormerApp {
    let pid: pid_t
    private let launched: Date
    private let element: AXUIElement

    init?() {
        guard let app = NSWorkspace.shared.frontmostApplication, let launched = app.launchDate else { return nil }
        (pid, self.launched) = (app.processIdentifier, launched)
        element = AXUIElementCreateApplication(pid)
        AXUIElementSetMessagingTimeout(element, 1)
    }

    /// The same process, not a later one with its number.
    var isStillRunning: Bool { NSRunningApplication(processIdentifier: pid)?.launchDate == launched }
    /// Asked before and after: the answer must be about this very process.
    var isInFront: Bool { isStillRunning && isFrontmost(element) == true && isStillRunning }
    func bringToFront() { AXUIElementSetAttributeValue(element, kAXFrontmostAttribute as CFString, kCFBooleanTrue) }
}

private func isFrontmost(_ app: AXUIElement) -> Bool? {
    var value: CFTypeRef?
    guard AXUIElementCopyAttributeValue(app, kAXFrontmostAttribute as CFString, &value) == .success else { return nil }
    return value as? Bool
}

/// Asks an app about a hundred times a second whether it is in front, on a
/// thread of its own, so that a short moment there is seen too.
private final class FrontWatch: @unchecked Sendable {
    private let lock = NSLock()
    private let app: AXUIElement
    private var wasInFront = false, ended = false
    private var last: ContinuousClock.Instant?, gap = Duration.zero

    init(_ app: AXUIElement) {
        self.app = app
        Thread.detachNewThread { [self] in
            while look() { Thread.sleep(forTimeInterval: 0.01) }
        }
    }

    private func look() -> Bool {
        let answer = isFrontmost(app)
        return lock.withLock {
            guard !ended else { return false }
            if let answer {
                wasInFront = wasInFront || answer
                let now = ContinuousClock.now
                if let last { gap = max(gap, last.duration(to: now)) }
                last = now
            }
            return true
        }
    }

    /// The first answer has come, and the app is not in front.
    var hasBegun: Bool { lock.withLock { last != nil && !wasInFront } }

    /// Whether the app was seen in front, and the longest time without an answer.
    @discardableResult
    func end() -> (inFront: Bool, gap: Duration) {
        lock.withLock {
            if !ended, let last { gap = max(gap, last.duration(to: .now)) }
            ended = true
            return (wasInFront, gap)
        }
    }
}

extension LiveCheck {
    /// Runs the whole live check against the stand-in app.
    static func rehearse(evidence: URL?) -> LiveExit {
        withStandIn(bundled: false) { check($0, host: $1, lane: $2, evidence: evidence, clock: $3) }
    }

    /// Closes the stand-in's window, opens the running app once more, as Finder
    /// does, and expects the window in front and, at the end, no second app. If it
    /// started without a window, opening it again before it ever had one is a check of
    /// its own; after that the popover's button gets the window. Then the same with
    /// the window in the Dock, and once in the background, where the app that was in
    /// front stays there.
    static func reopen() -> LiveExit {
        // Read before the stand-in exists; it gets that place back below.
        let former = FormerApp()
        return withStandIn(bundled: true) { folder, host, lane, clock in
            guard started(folder, host: host) else { return .notReady }
            let c = LiveContext(target(folder, host: host, lane: lane), evidence: nil, clock: clock, cleanUp: LiveCleanUp())
            return reopen(c, former: former)
        }
    }

    /// The installed app gets the same request, but as an event to its very
    /// process: `open` would start the app if it had just ended. The window has to
    /// come back; whether it comes in front, only the stand-in shows. No VPN may be
    /// on, and at the end the window is as it was, or the run is not clean.
    static func reopenInstalled(_ app: URL) -> LiveExit {
        guard AXIsProcessTrusted() else {
            axReport("permission-accessibility", "blocked", "not-granted")
            return .accessibilityMissing
        }
        watchLiveSignals()
        let c: LiveContext, before: LiveStatus, windowWasOpen: Bool
        do {
            let target = try LiveTarget.installed(app)
            c = LiveContext(target, evidence: nil, clock: newClock(), cleanUp: LiveCleanUp())
            guard target.servesItsSocket else { throw LiveStop.failed("another-app-answers-zeovpn") }
            before = try c.status()
            guard before.profiles.allSatisfy(\.isAtRest) else { throw LiveStop.failed("a-vpn-is-not-off") }
            guard try !PopoverDriver(c: c).hasOtherWindow(), try c.editor() == nil else { throw LiveStop.failed("another-window-is-open") }
            let window = try c.mainWindow()
            guard window.map({ c.value($0, kAXMinimizedAttribute) as? Bool == false }) != false else { throw LiveStop.failed("window-in-the-dock") }
            windowWasOpen = window != nil
        } catch {
            if case LiveStop.failed(let reason) = error { axReport("ready", "fail", "\(reason)") } else { axReport("ready", "fail", "app-did-not-answer") }
            return .notReady
        }
        c.cleanUp.add("main-window-as-before") {
            // An answer that was given up can still come.
            Thread.sleep(forTimeInterval: 1)
            guard windowWasOpen else { return try c.closeMainWindow() }
            func isOpen() throws -> Bool { try c.mainWindow().map { c.value($0, kAXMinimizedAttribute) as? Bool == false } == true }
            if try !isOpen() { try c.askToOpenAgain() }
            _ = try c.clock.wait(5, "window-did-not-come-back") { try isOpen() ? true : nil }
        }
        let result = reopen(c, former: nil)
        c.clock.begin(last: lastLookSeconds)
        // Asked again after the answer: it must come from this very app.
        guard c.isAnswering, let after = try? c.status(), after == before, c.isAnswering, (try? c.clock.check()) != nil else {
            axReport("vpns-as-before", "fail", "status-changed-or-unknown")
            return .notClean
        }
        return result
    }

    /// Without `former` the background is left out.
    private static func reopen(_ c: LiveContext, former: FormerApp?) -> LiveExit {
        let clock = c.clock
        var firstFailed = false
        c.cleanUp.add("popover-left-open") { try PopoverDriver(c: c).leaveClosed() }
        func closeWindow() throws {
            let close = try c.clock.wait(8, "no-window-to-close") { try c.mainWindow().flatMap { c.value($0, kAXCloseButtonAttribute) } }
            try c.press(close as! AXUIElement, "close-button")
            _ = try c.clock.wait(4, "window-did-not-close") { try c.mainWindow() == nil ? true : nil }
            // Long enough for `--live-state` beside this run to read it closed.
            Thread.sleep(forTimeInterval: 2)
            guard try c.mainWindow() == nil else { throw LiveStop.failed("window-came-back-by-itself") }
        }
        /// Opens the app again and expects `shown`, and no second app: also
        /// without a window, since a second app explains one.
        func openAgain(inBackground: Bool = false, _ reason: StaticString, _ shown: () throws -> Bool) throws {
            let running = try c.appProcesses()
            if c.isStandIn { try c.openAgain(inBackground: inBackground) } else { try c.askToOpenAgain() }
            let result = Result { try c.clock.wait(8, reason) { try shown() ? true : nil } }
            Thread.sleep(forTimeInterval: 1)
            guard try c.appProcesses().subtracting(running).isEmpty else { throw LiveStop.failed("second-app-started") }
            _ = try result.get()
        }
        let again = LiveStep(id: "window-open-again", seconds: 60) {
            _ = try c.clock.wait(5, "app-did-not-answer") { try c.windows() }
            // The trial starts from a window that was seen open and then
            // seen gone. If the app started without one, get it first.
            let atStart = Date().addingTimeInterval(3)
            while try c.mainWindow() == nil, Date() < atStart { try c.clock.check(); Thread.sleep(forTimeInterval: 0.1) }
            if try c.mainWindow() == nil {
                var opened = true
                do { try openAgain("no-window") { try c.mainWindow() != nil } } catch LiveStop.failed(let reason) {
                    guard "\(reason)" == "no-window" else { throw LiveStop.failed(reason) }
                    opened = false
                }
                axReport("window-open-first", opened ? "pass" : "fail", opened ? "ok" : "no-window")
                if !opened { firstFailed = true; try PopoverDriver(c: c).openMainWindow() }
            }
            try closeWindow()
            try openAgain("window-not-in-front") { try c.mainWindow() != nil && (c.isInFront || !c.isStandIn) }
        }
        let fromDock = LiveStep(id: "window-from-dock", seconds: 40) {
            if try c.mainWindow() == nil { try PopoverDriver(c: c).openMainWindow() }
            guard let window = try c.mainWindow() else { throw LiveStop.blocked("no-window-for-the-dock") }
            // This very window throughout: another one would prove nothing.
            func isInDock() -> Bool? { c.value(window, kAXMinimizedAttribute) as? Bool }
            func hasKeyboard() -> Bool { c.isInFront && c.value(c.app, kAXFocusedWindowAttribute).map { CFEqual($0, window) } == true }
            guard isInDock() == false,
                  AXUIElementSetAttributeValue(window, kAXMinimizedAttribute as CFString, kCFBooleanTrue) == .success else {
                throw LiveStop.blocked("window-cannot-go-to-the-dock")
            }
            _ = try c.clock.wait(5, "window-did-not-go-to-the-dock") { isInDock() == true ? true : nil }
            // Its way there is drawn for a moment.
            Thread.sleep(forTimeInterval: 1)
            guard isInDock() == true else { throw LiveStop.blocked("window-left-the-dock-early") }
            try openAgain("window-stayed-in-the-dock") { isInDock() == false && (hasKeyboard() || !c.isStandIn) }
        }
        let inBackground = LiveStep(id: "window-open-in-background", seconds: 40) {
            guard let former, former.pid != c.pid else { throw LiveStop.blocked("no-other-app-was-in-front") }
            func otherIsInFront() -> Bool { former.isInFront && !c.isInFront }
            if try c.mainWindow() != nil { try closeWindow() }
            if !otherIsInFront() {
                // Right before: its number could belong to another app by now.
                guard former.isStillRunning else { throw LiveStop.blocked("other-app-ended") }
                former.bringToFront()
            }
            do { _ = try c.clock.wait(4, "other-app-not-in-front") { otherIsInFront() ? true : nil } } catch LiveStop.failed(let reason) { throw LiveStop.blocked(reason) }
            let watch = FrontWatch(c.app)
            defer { watch.end() }
            do { _ = try c.clock.wait(2, "front-app-not-watched") { watch.hasBegun ? true : nil } } catch LiveStop.failed(let reason) { throw LiveStop.blocked(reason) }
            try openAgain(inBackground: true, "no-window-in-background") { try c.mainWindow() != nil }
            // Bringing the window forward waits up to a second for the app.
            Thread.sleep(forTimeInterval: 1)
            let seen = watch.end()
            guard !seen.inFront else { throw LiveStop.failed("keyboard-taken-from-the-other-app") }
            guard seen.gap < .milliseconds(100) else { throw LiveStop.blocked("front-app-not-watched-closely") }
            guard try c.mainWindow() != nil else { throw LiveStop.failed("window-did-not-stay") }
            guard former.isStillRunning else { throw LiveStop.blocked("other-app-ended") }
            // The user can have changed to a third app.
            guard otherIsInFront() else { throw LiveStop.blocked("another-app-came-to-the-front") }
        }
        let result = LiveRunner.run(c.isStandIn ? [again, fromDock, inBackground] : [again, fromDock], clock: clock, cleanUp: c.cleanUp, secondsEach: cleanUpSecondsEach, report: { axReport("\($0)", $1, $2) })
        let clean = c.cleanUp.runAll(clock: clock, secondsEach: cleanUpSecondsEach) { axReport("\($0)", $1, $2) }
        PopoverDriver(c: c).noteIconPlace()
        let disturbed = clock.noticeOthers()
        if disturbed { axReport("nobody-else-uses-the-mac", "blocked", "other-input-this-run-does-not-count") }
        return (result == .passed && firstFailed ? .checksFailed : result).ending(clean: clean, disturbed: disturbed)
    }

    /// Starts a stand-in, runs `body` with it, and ends it however that went.
    private static func withStandIn(bundled: Bool, _ body: (RehearsalFolder, Process, URL, LiveClock) -> LiveExit) -> LiveExit {
        // Before anything appears on screen.
        guard AXIsProcessTrusted() else {
            axReport("permission-accessibility", "blocked", "not-granted")
            return .accessibilityMissing
        }
        watchLiveSignals()
        let clock = newClock()
        let folder = RehearsalFolder.new()
        guard let lane = Bundle.main.executableURL, let program = try? folder.make(from: lane, bundled: bundled) else {
            axReport("ready", "fail", "rehearsal-host-did-not-start")
            return .notReady
        }
        let host = Process()
        host.executableURL = program
        host.arguments = ["--rehearsal-host", folder.url.path]
        host.standardOutput = FileHandle.standardError
        guard (try? host.run()) != nil else {
            folder.remove()
            return .notReady
        }
        // The host is this run's own child; nothing else is ever stopped.
        // The end of the run and the hard stop can both come here; one does it.
        let ending = NSLock()
        @Sendable func endHost() -> Bool {
            ending.lock()
            defer { ending.unlock() }
            for signal in [SIGTERM, SIGKILL] where host.isRunning {
                kill(host.processIdentifier, signal)
                let end = Date().addingTimeInterval(2)
                while host.isRunning, Date() < end { Thread.sleep(forTimeInterval: 0.05) }
            }
            let ended = !host.isRunning
            return ended && folder.remove()
        }
        atHardStop = { _ = endHost() }
        let result = body(folder, host, lane, clock)
        let gone = endHost()
        axReport("rehearsal-host-ended", gone ? "pass" : "fail", gone ? "ok" : "left-over")
        return gone ? result : .notClean
    }

    private static func started(_ folder: RehearsalFolder, host: Process) -> Bool {
        let end = Date().addingTimeInterval(20)
        while host.isRunning, liveSignal == 0, Date() < end, !FileManager.default.fileExists(atPath: folder.url.path + "/setup-state.json") {
            Thread.sleep(forTimeInterval: 0.1)
        }
        // The menu bar item appears after the record is written; the first step waits for it.
        guard host.isRunning, liveSignal == 0, FileManager.default.fileExists(atPath: folder.url.path + "/setup-state.json") else {
            axReport("ready", "fail", "rehearsal-host-did-not-start")
            return false
        }
        return true
    }

    private static func target(_ folder: RehearsalFolder, host: Process, lane: URL) -> LiveTarget {
        LiveTarget(pid: host.processIdentifier, bundle: folder.bundle, tool: lane, toolPrefix: ["--rehearsal-tool", folder.url.path], control: folder.control,
                   store: folder.store.appendingPathComponent("ProfileStore"))
    }

    private static func check(_ folder: RehearsalFolder, host: Process, lane: URL, evidence: URL?, clock: LiveClock) -> LiveExit {
        guard started(folder, host: host) else { return .notReady }
        let gateways = LiveGateways(
            answer: { Array(repeating: !FileManager.default.fileExists(atPath: folder.gatewaysStopped.path), count: 2) },
            control: .init(stop: { _ in FileManager.default.createFile(atPath: folder.gatewaysStopped.path, contents: nil) },
                           start: { _ in (try? FileManager.default.removeItem(at: folder.gatewaysStopped)) != nil })
        )
        return run(target(folder, host: host, lane: lane), fixtureState: folder.url, pins: [RehearsalApp.pin, RehearsalApp.pin], evidence: evidence, gateways: gateways, clock: clock)
    }
}
#endif
