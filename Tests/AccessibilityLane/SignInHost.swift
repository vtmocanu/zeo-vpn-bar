#if DEBUG
import AppKit
import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import SwiftUI
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// One line per event for the check that started this program: a fixed word and
/// a number, never text.
func signInEvent(_ name: StaticString, _ value: Int = 1) {
    FileHandle.standardOutput.write(Data("\(name) \(value)\n".utf8))
}

/// Ends this program with the run that started it, killed included.
func endWithParent(_ last: @escaping @Sendable () -> Void = {}) throws -> any DispatchSourceProcess {
    let parent = getppid()
    let gone = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .global())
    gone.setEventHandler { last(); _exit(0) }
    gone.resume()
    guard parent > 1, getppid() == parent else { throw AXObservationFailure.identity }
    return gone
}

/// The same for a stand-in with a folder, which goes too. Checked before anything
/// can remove it: only the run that made the folder, which is this program's
/// parent, may name it, and it holds nothing else yet.
func endWithParent(owning folder: RehearsalFolder) throws -> any DispatchSourceProcess {
    guard LiveCheck.isPrivateFolder(folder.url), folder.url.lastPathComponent.hasPrefix(SignInCheck.folderPrefix),
          try FileManager.default.contentsOfDirectory(atPath: folder.url.path) == [SignInCheck.makerFile],
          try String(contentsOf: folder.url.appendingPathComponent(SignInCheck.makerFile), encoding: .utf8) == "\(getppid())"
    else { throw AXObservationFailure.identity }
    return try endWithParent { try? FileManager.default.removeItem(at: folder.url) }
}

/// Asks for two secrets, says how long the ones it gets are, and then fails: it
/// reaches no network. With `asksItself` they are a server's question, which
/// also has a list to choose from.
private struct SignInEngine: EngineAdapter {
    let asksItself: Bool
    static let slots: [CredentialSlotDescriptor] = {
        do {
            guard let first = CredentialSlotID(rawValue: "check.first"), let second = CredentialSlotID(rawValue: "check.second") else { return [] }
            return [try CredentialSlotDescriptor(id: first, kind: .password, persistencePolicy: .forbidden, label: SignInCheck.fields[0]),
                    try CredentialSlotDescriptor(id: second, kind: .passphrase, persistencePolicy: .forbidden, label: SignInCheck.fields[1])]
        } catch { return [] }
    }()
    static let answers = ["first", "second"].compactMap(GatewayAuthFieldName.init(rawValue:))
    let backend = VPNBackend.openConnect
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { asksItself ? [] : Self.slots }
    func readiness(for profile: VPNProfile) -> EngineProfileReadiness { .ready }
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession { Session(attemptID, asksItself) }

    private final class Session: EngineSession, Sendable {
        let events: AsyncStream<EngineEvent>
        private let continuation: AsyncStream<EngineEvent>.Continuation
        private let attemptID: AttemptID
        private let asksItself: Bool
        init(_ attemptID: AttemptID, _ asksItself: Bool) {
            self.asksItself = asksItself
            self.attemptID = attemptID
            (events, continuation) = AsyncStream.makeStream()
        }
        private static func question() throws -> GatewayAuthForm? {
            guard let prompt = ChallengePromptID(rawValue: 1), let id = GatewayFormID(rawValue: GatewayAuthForm.challengeFormID),
                  let list = GatewayAuthFieldName(rawValue: "method") else { return nil }
            let secrets = try zip(SignInEngine.answers, SignInCheck.fields).map { try GatewayAuthForm.Field(name: $0, label: $1, kind: .password) }
            let options = try SignInCheck.methods.enumerated().map { try GatewayAuthForm.Option(index: UInt8($0), label: $1) }
            return try GatewayAuthForm(promptID: prompt, formID: id, message: "Enter both answers", banner: nil, errorText: nil,
                                       fields: [GatewayAuthForm.Field(name: list, label: SignInCheck.list, kind: .select(options))] + secrets)
        }
        func start(credentials: borrowing AttemptCredentials) async {
            if asksItself {
                if let form = try? Self.question() { continuation.yield(EngineEvent(attemptID: attemptID, kind: .authenticationChallenge(form))) }
                return
            }
            for (index, slot) in SignInEngine.slots.enumerated() {
                signInEvent(index == 0 ? "engine-first-length" : "engine-second-length", credentials.withSecret(slot.id) { $0.count } ?? -1)
            }
            signInEvent("engine-started")
            continuation.yield(EngineEvent(attemptID: attemptID, kind: .failed(.gatewayUnreachable)))
        }
        func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
            for (index, name) in SignInEngine.answers.enumerated() {
                signInEvent(index == 0 ? "engine-first-length" : "engine-second-length", response.withText(for: name) { $0.count } ?? -1)
            }
            signInEvent("engine-started")
            continuation.yield(EngineEvent(attemptID: attemptID, kind: .failed(.gatewayUnreachable)))
            return .accepted
        }
        func cancelChallenge(promptID: ChallengePromptID) async {}
        func stop() async { continuation.finish() }
    }
}

/// Looks at the popover's password fields: how much is in them, and what is left
/// right after the app emptied them.
@MainActor
private final class SignInObserver {
    let model: AppModel
    let profileID: ProfileID
    /// Connect as it was last shown, and what it was shown with.
    private var connect: (key: PromptSession.Key, press: () -> Void)?
    /// The fields and the text editor that held typed text.
    private var typed: (fields: [NSSecureTextField], editor: NSTextView?) = ([], nil)
    private var length = -1
    /// The sessions of the popovers that had a window, and what was last said
    /// about the newest: one more means that the menu bar made the popover anew.
    private var sessions: [PromptSession] = []
    private var state: [Int] = []
    private var hasEnded = false
    private var timer: Timer?
    private var tokens: [any NSObjectProtocol] = []
    private var keys: Any?

    init(model: AppModel, profileID: ProfileID) {
        self.model = model
        self.profileID = profileID
    }

    var probe: PopoverSignInProbe {
        PopoverSignInProbe(shown: { [weak self] in
            self?.connect = ($0, $1)
            signInEvent("prompt-shown")
        }, emptied: { [weak self] in self?.emptied($0, $1, $2) }, attached: { [weak self] isWatched, session in
            guard let self else { return }
            if !sessions.contains(where: { $0 === session }) { sessions.append(session) }
            signInEvent("watched", isWatched ? 1 : 0)
            saySession()
        })
    }

    func start() {
        timer = Timer.scheduledTimer(withTimeInterval: 0.05, repeats: true) { [weak self] _ in MainActor.assumeIsolated { self?.look() } }
        for (name, value) in [(NSApplication.didBecomeActiveNotification, 1), (NSApplication.didResignActiveNotification, 0)] {
            tokens.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { _ in signInEvent("active", value) })
        }
        // Seen before the app handles the key; the block runs after it did. A
        // press that sends begins its submission at once, which replaces the
        // fields and with them the key they are shown with.
        keys = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard event.keyCode == 36 else { return event }
            MainActor.assumeIsolated {
                // Only a Return that goes to a field of the open prompt. A key
                // without a window goes to the one that has the keyboard.
                guard let self, let session = self.sessions.last, let identity = session.identity, self.model.promptIdentity(self.profileID) == identity,
                      let (window, fields) = self.popover(), window === event.window ?? NSApplication.shared.keyWindow,
                      let editor = window.firstResponder as? NSTextView, fields.contains(where: { $0.currentEditor() === editor }) else { return }
                let before = session.key
                DispatchQueue.main.async { signInEvent("return-began", session.key == before && !session.isSubmitting ? 0 : 1) }
            }
            return event
        }
    }

    private static func secureFields(in view: NSView?) -> [NSSecureTextField] {
        guard let view else { return [] }
        return (view as? NSSecureTextField).map { [$0] } ?? view.subviews.flatMap { secureFields(in: $0) }
    }

    /// The text in a field, or in the editor that is typing into it.
    private static func length(of field: NSSecureTextField) -> Int { max(field.currentEditor()?.string.count ?? 0, field.stringValue.count) }

    private func popover() -> (NSWindow, [NSSecureTextField])? {
        for window in NSApplication.shared.windows where window.title != MainWindow.title {
            let fields = Self.secureFields(in: window.contentView)
            if fields.count == SignInEngine.slots.count { return (window, fields) }
        }
        return nil
    }

    /// Whether sign-in is offered in the newest popover and a prompt is open there.
    private func saySession() {
        guard let session = sessions.last else { return }
        let now = [sessions.count, model.offersPopoverSignIn(in: session) ? 1 : 0, session.identity == nil ? 0 : 1]
        guard now != state else { return }
        state = now
        signInEvent("popovers", now[0])
        signInEvent("offered", now[1])
        signInEvent("prompt-open", now[2])
    }

    /// Says how much is typed when that changed, and remembers where.
    private func look() {
        saySession()
        // From here on this attempt takes no answer any more.
        if !hasEnded, case .failed? = model.runtimeStates[profileID] {
            hasEnded = true
            signInEvent("attempt-ended")
        }
        guard let (window, fields) = popover() else { return }
        let now = fields.map(Self.length).reduce(0, +)
        guard now != length else { return }
        length = now
        if now > 0 {
            let editor = window.firstResponder as? NSTextView
            typed = (fields, editor?.isFieldEditor == true ? editor : nil)
            // The control: the look below must find the text while it is there.
            signInEvent("nothing-left", nothingIsLeft(in: window) ? 1 : 0)
        }
        signInEvent("typed", now)
    }

    /// Whether neither an old field nor an old editor holds a character, and
    /// nothing in the window is being edited.
    private func nothingIsLeft(in window: NSWindow?) -> Bool {
        let editing = (window?.firstResponder as? NSTextView)?.isFieldEditor == true
        return typed.fields.allSatisfy { Self.length(of: $0) == 0 } && (typed.editor?.string.count ?? 0) == 0 && !editing
    }

    /// In the same turn as the signal, after the app has emptied the fields.
    private func emptied(_ trigger: PromptSession.Trigger, _ session: PromptSession, _ window: NSWindow?) {
        // Only the first signal after typing; closing gives more than one.
        guard !typed.fields.isEmpty else { return }
        signInEvent("signal", PromptSession.Trigger.allCases.firstIndex(of: trigger) ?? -1)
        signInEvent("nothing-left", nothingIsLeft(in: window) ? 1 : 0)
        typed = ([], nil)
        // The button of the fields that are gone, pressed now: the press that was
        // on its way. The notice is what the guard against it leaves.
        guard let connect, connect.key != session.key, connect.key.identity == session.identity, session.notice == nil else {
            return signInEvent("old-press-refused", -1)
        }
        let before = session.key
        connect.press()
        signInEvent("old-press-refused", session.notice == .signInInterrupted(partlySent: false) ? 1 : 0)
        // No wait is needed: an accepted press begins its submission before it
        // returns, and nothing reaches the engine without one.
        let isAsked = session.identity != nil && model.promptIdentity(profileID) == session.identity && session.key == before && !session.isSubmitting
        signInEvent("still-asked", isAsked ? SignInCheck.fields.count : 0)
    }
}

@MainActor
private struct SignInApp: App {
    static var model: AppModel?
    static var probe: PopoverSignInProbe?

    var body: some Scene {
        MenuBarExtra {
            if let model = Self.model { PopoverView(model: model, probe: Self.probe) }
        } label: {
            if let model = Self.model { MenuBarLabel(model: model) }
        }
        .menuBarExtraStyle(.window)
        Window(MainWindow.title, id: MainWindow.id) {
            if let model = Self.model { MainWindowView(model: model) }
        }
    }
}

/// The production popover and window over one invented profile that waits for its
/// two secrets, asked by the app or, with `asksItself`, by its server. The only program that switches sign-in in the popover on.
@MainActor
func runSignInHost(_ folder: RehearsalFolder, asksItself: Bool) throws {
    let gone = try endWithParent(owning: folder)
    final class Prepared { var result: Result<SignInObserver, any Error>? }
    let prepared = Prepared()
    Task { @MainActor in
        do { prepared.result = .success(try await prepareSignIn(folder, asksItself)) } catch { prepared.result = .failure(error) }
    }
    while prepared.result == nil { RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.05)) }
    guard let observer = try prepared.result?.get() else { throw AXObservationFailure.unavailable }
    let model = observer.model
    let pauses = SystemPauseObserver(report: { model.emptyTypedText(for: $0) }, unlocked: { Task { await model.keychainMayHaveUnlocked() } })
    model.sleepIsReported = pauses.start()
    guard model.sleepIsReported else { throw AXObservationFailure.unavailable }
    model.popoverSignInIsProven = true
    SignInApp.model = model
    SignInApp.probe = observer.probe
    observer.start()
    NSApplication.shared.setActivationPolicy(.accessory)
    DispatchQueue.main.async { signInEvent("ready") }
    withExtendedLifetime((gone, observer, pauses)) { SignInApp.main() }
}

@MainActor
private func prepareSignIn(_ folder: RehearsalFolder, _ asksItself: Bool) async throws -> SignInObserver {
    guard SignInEngine.slots.count == 2, let pin = ServerPin(rawValue: RehearsalApp.pin) else { throw AXObservationFailure.unavailable }
    let paths = ProfileStorePaths(baseDirectory: folder.store), store = ProfileStore(paths: paths)
    try await store.load()
    let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
                                           username: VPNUsername(rawValue: "fixture-user"), serverPins: [pin], clientIdentityID: nil)
    let profile = try VPNProfile(displayName: SignInCheck.profileName, backend: .openConnect,
                                 endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], backendExtension: .openConnect(settings))
    try await store.upsert(profile)
    let helper = RehearsalHelper()
    let model = AppModel(dependencies: AppDependencies(
        profileStore: ProfileStore(paths: paths), credentialStore: CredentialStore(backend: InMemoryCredentialBackend()),
        helperLeaseService: helper, helperStatusSource: helper, adapters: EngineAdapterRegistry(adapters: [SignInEngine(asksItself: asksItself)]),
        clock: ContinuousClock(), timeouts: .default
    ))
    await model.start()
    await model.connect(profile.id)
    let end = Date().addingTimeInterval(10)
    func asks() -> Bool {
        if asksItself, case .challenge? = model.promptIdentity(profile.id) { return true }
        return !asksItself && model.promptedSlots(profile.id).count == SignInCheck.fields.count
    }
    while !asks() {
        guard Date() < end else { throw AXObservationFailure.unavailable }
        try await Task.sleep(for: .milliseconds(50))
    }
    return SignInObserver(model: model, profileID: profile.id)
}

/// Another app: one plain window, one menu bar item with a menu, and a window
/// that covers a given place. Standard input tells it when to cover that place
/// and when to bring the plain window forward.
@MainActor
func runSignInOther() throws {
    final class Delegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
        func applicationDidBecomeActive(_ notification: Notification) { signInEvent("active", 1) }
        func applicationDidResignActive(_ notification: Notification) { signInEvent("active", 0) }
        func menuWillOpen(_ menu: NSMenu) { signInEvent("menu", 1) }
        func menuDidClose(_ menu: NSMenu) { signInEvent("menu", 0) }
    }
    let gone = try endWithParent()
    let app = NSApplication.shared, delegate = Delegate()
    app.setActivationPolicy(.regular)
    app.delegate = delegate
    func window(_ frame: NSRect, _ style: NSWindow.StyleMask) -> NSWindow {
        let window = NSWindow(contentRect: frame, styleMask: style, backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        return window
    }
    let place = NSScreen.screens.first?.visibleFrame ?? .zero
    let plain = window(NSRect(x: place.minX + 40, y: place.minY + 40, width: 260, height: 160), [.titled])
    plain.title = SignInCheck.otherWindow
    let cover = window(.zero, [.borderless])
    cover.level = NSWindow.Level(rawValue: NSWindow.Level.popUpMenu.rawValue + 1)
    cover.backgroundColor = .darkGray
    cover.isOpaque = true
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    item.button?.title = "CHECK"
    let menu = NSMenu()
    menu.addItem(withTitle: "Check item", action: nil, keyEquivalent: "")
    menu.delegate = delegate
    item.menu = menu
    // "cover x y width height" from the top left of the first screen, "uncover",
    // or "front", which leaves the keyboard where it is.
    let input = FileHandle.standardInput
    input.readabilityHandler = { handle in
        let data = handle.availableData
        guard !data.isEmpty else { handle.readabilityHandler = nil; return }
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let parts = line.split(separator: " "), numbers = parts.dropFirst().compactMap { Double($0) }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    if parts.first == "cover", numbers.count == 4, let top = NSScreen.screens.first?.frame.maxY {
                        cover.setFrame(NSRect(x: numbers[0], y: top - numbers[1] - numbers[3], width: numbers[2], height: numbers[3]), display: true)
                        cover.orderFrontRegardless()
                        signInEvent("cover", 1)
                    } else if parts.first == "uncover" {
                        cover.orderOut(nil)
                        signInEvent("cover", 0)
                    } else if parts.first == "front" {
                        plain.orderFrontRegardless()
                        signInEvent("front", 1)
                    }
                }
            }
        }
    }
    DispatchQueue.main.async {
        plain.orderFrontRegardless()
        // Said at the start too, so that "not active" is never a guess.
        signInEvent("active", app.isActive ? 1 : 0)
        signInEvent("ready")
    }
    withExtendedLifetime((gone, delegate, plain, cover, item)) { app.run() }
}
#endif
