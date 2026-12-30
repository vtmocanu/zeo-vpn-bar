#if DEBUG
import AppKit
import ApplicationServices
import Darwin
import Foundation

/// The fixture gateways: whether each answers, and how to stop and start them.
struct LiveGateways {
    struct Control {
        /// Each returns when done, true if it worked.
        let stop: (LiveContext) throws -> Bool
        let start: (LiveContext) throws -> Bool
    }
    let answer: () -> [Bool]
    /// Nil when the caller gave no commands; the failed-connection check is then left out.
    let control: Control?

    var bothAnswer: Bool { answer().allSatisfy { $0 } }
    var bothSilent: Bool { answer().allSatisfy { !$0 } }

    /// Whether something listens on each fixture port of this Mac. Whose it
    /// is, the app proves: it refuses a gateway without the pinned key, and the
    /// profiles must have the pins the caller gave.
    static func listening() -> [Bool] {
        LiveFixtureProfiles.ports.map { port in
            let descriptor = socket(AF_INET, SOCK_STREAM, 0)
            guard descriptor >= 0 else { return false }
            defer { close(descriptor) }
            var address = sockaddr_in()
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = port.bigEndian
            address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
            return withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            } == 0
        }
    }
}

/// The two fixture profiles, the only ones the checks act on.
struct LiveFixtureProfiles {
    static let ports: [UInt16] = [18443, 18444]
    /// The IPv4 loopback address, as the fixture setup derives it.
    static let host = stride(from: 24, through: 0, by: -8).map { String(INADDR_LOOPBACK >> UInt32($0) & 0xFF) }.joined(separator: ".")

    /// `zeovpn profile show --json`.
    /// Whether a profile surely has nothing that makes the app act by itself.
    /// A retry shows in the status only a moment after the connection failed,
    /// so it must be ruled out before the first click. Reads one file of the
    /// app and changes nothing; no when unsure.
    static func hasNoAutomaticAction(_ id: String, store: URL) -> Bool {
        let file = store.appendingPathComponent("local-preferences.json").path
        var info = stat()
        if lstat(file, &info) != 0 { return errno == ENOENT }
        guard info.st_mode & S_IFMT == S_IFREG, info.st_size <= 262_144, let data = FileManager.default.contents(atPath: file),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any], root["schemaVersion"] as? Int == 1 else { return false }
        guard let profiles = root["profiles"] else { return true }
        guard let profiles = profiles as? [String: Any] else { return false }
        guard let entry = profiles[id] else { return true }
        guard let entry = entry as? [String: Any] else { return false }
        guard let automatic = entry["automatic"] else { return true }
        guard let automatic = automatic as? [String: Any] else { return false }
        return automatic.values.allSatisfy { $0 as? Bool == false }
    }

    struct Settings: Decodable, Equatable {
        struct Endpoint: Decodable, Equatable { let host: String; let port: String }
        let id: String
        let name: String
        let engineProtocol: String?
        let gpEntry: String?
        let authGroup: String?
        let username: String?
        let endpoints: [Endpoint]
        let serverPins: [String]

        /// Still the profile the setup made: this Mac's own gateway and nothing else.
        func isFixture(_ profile: LiveStatus.Profile, port: UInt16, pin: String) -> Bool {
            id == profile.id && name == profile.name && engineProtocol == "anyConnect" && gpEntry == nil && authGroup == nil
                && username == "fixture-user" && endpoints == [Endpoint(host: LiveFixtureProfiles.host, port: String(port))] && serverPins == [pin]
        }
    }

    let a: LiveStatus.Profile
    let b: LiveStatus.Profile
}

/// What the popover must say for a status, worked out apart from the app's own code.
enum LiveExpectation {
    /// "1 of 2 connected, 1 needs you, 1 failed"
    static func counts(_ profiles: [LiveStatus.Profile]) -> (header: String, icon: String) {
        let tunnels = profiles.filter { ["connected", "connectedWithPersistenceWarning"].contains($0.state) }
        let up = tunnels.filter { $0.connection?.reconnecting != true }
        let connected = up.count
        // A retry can still be listed for a moment in another state; the app
        // then shows that state.
        let retrying = Set(profiles.filter {
            $0.reconnect != nil && ["disconnected", "failed", "connecting", "finalizingCredentials"].contains($0.state)
        }.map(\.id))
        let recovering = tunnels.count - connected + retrying.count
        let connecting = profiles.count { ["connecting", "finalizingCredentials"].contains($0.state) && !retrying.contains($0.id) }
        let waiting = profiles.count { ["waitingForCredentials", "waitingForChallenge", "waitingForKeychain", "cleanupPending"].contains($0.state) }
        let failed = profiles.count { $0.state == "failed" && $0.failureCause != "userCancelled" && !retrying.contains($0.id) }
        var parts = ["\(connected) of \(profiles.count) connected"]
        if waiting > 0 { parts.append(waiting == 1 ? "1 needs you" : "\(waiting) need you") }
        let header = parts.joined(separator: " · ")
        if failed > 0 { parts.append("\(failed) failed") }
        if connecting > 0 { parts.append("\(connecting) connecting") }
        if recovering > 0 { parts.append("\(recovering) reconnecting") }
        guard connected > 0 else { return (header, "Zeo VPN Bar: " + parts.joined(separator: ", ")) }
        parts[0] = "Zeo VPN Bar, \(connected) connected: " + up.map(\.name).joined(separator: ", ")
        return (header, parts.joined(separator: "; "))
    }

    /// Whether the menu bar icon is the shield alone. Then the first profile
    /// that connects always makes it wider, with its letter, or with "+1" if
    /// no letter was free for it.
    static func iconIsBare(_ profiles: [LiveStatus.Profile]) -> Bool {
        let active: Set<String> = ["connected", "connectedWithPersistenceWarning", "connecting", "finalizingCredentials",
                                   "waitingForCredentials", "waitingForChallenge", "waitingForKeychain"]
        return !profiles.contains { active.contains($0.state) || $0.reconnect != nil }
    }

    /// Whether each text appears in an element after the one before it.
    static func inOrder(_ expected: [String], in elements: [[String]]) -> Bool {
        var next = elements.startIndex
        for text in expected {
            guard let found = elements[next...].firstIndex(where: { $0.contains { $0.contains(text) } }) else { return false }
            next = found + 1
        }
        return true
    }

    /// Under the icon, overlapping it, and wholly on that icon's screen.
    static func isPlaced(_ popover: CGRect, under icon: CGRect, screens: [CGRect]) -> Bool {
        guard let screen = screens.first(where: { $0.contains(CGPoint(x: icon.midX, y: icon.midY)) }) else { return false }
        return screen.contains(popover) && popover.minY >= icon.minY && popover.minY - icon.maxY < 24
            && popover.minX < icon.maxX && popover.maxX > icon.minX
    }

    /// Wholly at the top of one screen; no menu bar is 50 points high.
    static func isInMenuBar(_ icon: CGRect, screens: [CGRect]) -> Bool {
        icon.width > 0 && icon.height > 0 && screens.contains { $0.contains(icon) && icon.maxY <= $0.minY + 50 }
    }

    static func screens() -> [CGRect] {
        var displays = [CGDirectDisplayID](repeating: 0, count: 16)
        var count: UInt32 = 0
        guard CGGetActiveDisplayList(16, &displays, &count) == .success else { return [] }
        return displays.prefix(Int(count)).map(CGDisplayBounds)
    }
}

/// Opens the popover and finds things in it. A popover that is gone when it
/// should be open was closed by something else.
final class PopoverDriver {
    let c: LiveContext
    /// The popover window last found, to tell its closing from a bad read.
    private var window: AXUIElement?

    init(c: LiveContext) { self.c = c }

    func icon() throws -> AXUIElement {
        guard let bar = c.value(c.app, "AXExtrasMenuBar"), CFGetTypeID(bar) == AXUIElementGetTypeID(),
              let item = try c.children(bar as! AXUIElement).first else { throw LiveStop.unreadable }
        return item
    }

    /// Whether the icon can be clicked: wholly in the menu bar of one screen
    /// and nothing over it. A menu bar manager may have hidden it.
    func iconIsVisible() throws -> Bool {
        let item = try icon()
        guard let frame = c.frame(item), LiveExpectation.isInMenuBar(frame, screens: LiveExpectation.screens()) else { return false }
        return c.isInside(at: CGPoint(x: frame.midX, y: frame.midY), item)
    }

    /// The window that has the popover's own Quit and New profile buttons.
    func current() throws -> AXUIElement? {
        let windows = try c.windows()
        if let window, windows.contains(where: { CFEqual($0, window) }) { return window }
        window = try windows.first { window in
            guard try c.identity(window, kAXTitleAttribute) != LiveContext.windowTitle else { return false }
            return try c.find(kAXButtonRole, "New profile", in: window) != nil
        }
        return window
    }

    /// Whether any window but the main one is there, also one whose content
    /// could not be read. A sheet is never the popover.
    func hasOtherWindow() throws -> Bool {
        try c.windows().contains { window in
            try c.identity(window, kAXRoleAttribute) != kAXSheetRole && c.identity(window, kAXTitleAttribute) != LiveContext.windowTitle
        }
    }

    func open() throws -> AXUIElement {
        if let open = try current() { return open }
        let item = try c.clock.wait(5, "menu-bar-icon-missing") { try icon() }
        guard let frame = c.frame(item) else { throw LiveStop.failed("frame-unavailable") }
        let centre = CGPoint(x: frame.midX, y: frame.midY)
        var clicked = false
        let late = c.cleanUp.add("late-popover") { [self] in
            // It may still open after the wait below gave up. None is right too.
            guard clicked else { return }
            do { _ = try c.clock.wait(3, "no-late-popover") { try current() } } catch LiveStop.failed {
                guard try !hasOtherWindow() else { throw LiveStop.failed("unknown-window-left") }
                return
            }
            try close()
        }
        try c.click(at: centre) {
            // A click on the icon of an open popover would close it.
            guard try !hasOtherWindow() else { throw LiveStop.blocked("popover-already-open") }
            return try iconIsVisible() && c.isInside(at: centre, item)
        }
        // Only now: a click that was refused opened nothing.
        clicked = true
        let opened = try c.clock.wait(5, "popover-did-not-open") { try current() }
        clicked = false
        try late.run()
        return opened
    }

    func close() throws {
        guard try current() != nil else { return }
        try c.key(53)
        try waitClosed("popover-did-not-close")
    }

    /// For the end of a run: a window that is not known for sure is not clean.
    func leaveClosed() throws {
        try close()
        guard try !hasOtherWindow() else { throw LiveStop.failed("unknown-window-left") }
    }

    func waitClosed(_ reason: StaticString) throws {
        _ = try c.clock.wait(5, reason) { try current() == nil ? true : nil }
    }

    /// Waits for a control of the open popover.
    func control(_ role: String, _ name: String, _ reason: StaticString, seconds: Double = 5) throws -> AXUIElement {
        try c.clock.wait(seconds, reason) {
            guard let popover = try current() else { throw LiveStop.blocked("popover-closed-early") }
            return try c.find(role, name, in: popover)
        }
    }

    /// A real click on a control that brings the main window to the front:
    /// macOS may not let an app come forward after an accessibility press.
    func click(_ role: String, _ name: String, _ reason: StaticString) throws {
        _ = try open()
        let element = try control(role, name, reason)
        guard let frame = c.frame(element) else { throw LiveStop.failed("frame-unavailable") }
        let centre = CGPoint(x: frame.midX, y: frame.midY)
        try c.click(at: centre) { c.isInside(at: centre, element) }
    }

    @discardableResult
    func press(_ name: String, _ reason: StaticString) throws -> Bool {
        _ = try open()
        return try c.press(control(kAXButtonRole, name, reason), reason)
    }

    @discardableResult
    func waitSwitch(_ profile: LiveStatus.Profile, on: Bool, _ reason: StaticString) throws -> AXUIElement {
        try c.clock.wait(5, reason) {
            guard let popover = try current() else { throw LiveStop.blocked("popover-closed-early") }
            guard let toggle = try c.find(kAXCheckBoxRole, profile.name + " connection", in: popover),
                  c.isEnabled(toggle), c.isOn(toggle) == on else { return nil }
            return toggle
        }
    }

    /// Waits for a row whose combined text has the name and every given part.
    func waitRow(_ profile: LiveStatus.Profile, _ parts: [String], _ reason: StaticString) throws {
        _ = try c.clock.wait(5, reason) {
            guard let popover = try current() else { throw LiveStop.blocked("popover-closed-early") }
            return try c.descendants(popover).contains { element in
                c.names(element).contains { text in ([profile.name] + parts).allSatisfy(text.contains) }
            } ? true : nil
        }
    }
}

/// The popover's checks (PRD #41, issue #52), on the fixture profiles only.
func popoverSteps(_ c: LiveContext, fixtures: LiveFixtureProfiles, gateways: LiveGateways) -> [LiveStep] {
    let popover = PopoverDriver(c: c)
    let a = fixtures.a, b = fixtures.b
    let sidebar: Set<String> = [kAXOutlineRole, kAXListRole]

    /// The window is in front and its detail, not only its sidebar, shows the profile.
    func waitSelected(_ profile: LiveStatus.Profile, _ reason: StaticString) throws {
        _ = try c.clock.wait(8, reason) { () -> Bool? in
            guard try c.editor() == nil, let window = try c.mainWindow(), c.isInFront else { return nil }
            return try c.descendants(window, skipping: sidebar).contains { c.names($0).contains(profile.name) } ? true : nil
        }
    }
    /// The app's own pages come last in the sidebar, after a profile that may
    /// have the same name.
    func selectRow(_ name: String, last: Bool = false) throws {
        guard let window = try c.mainWindow(), let list = try c.descendants(window).first(where: { sidebar.contains(c.role($0)) }) else {
            throw LiveStop.failed("sidebar-missing")
        }
        let rows = try c.descendants(list).filter { element in
            try c.role(element) == kAXRowRole && c.descendants(element).contains { c.names($0).contains(name) }
        }
        guard let row = last ? rows.last : rows.first,
              AXUIElementSetAttributeValue(row, kAXSelectedAttribute as CFString, kCFBooleanTrue) == .success else {
            throw LiveStop.failed("sidebar-row-not-selectable")
        }
    }
    func select(_ profile: LiveStatus.Profile) throws {
        try selectRow(profile.name)
        try waitSelected(profile, "sidebar-selection-not-shown")
    }
    /// Selects one of the app's own pages and waits for something only it has.
    /// Presses nothing on it.
    func showPage(_ name: String, has part: String, _ reason: StaticString) throws {
        try selectRow(name, last: true)
        _ = try c.clock.wait(5, reason) { () -> Bool? in
            guard let window = try c.mainWindow() else { return nil }
            return try c.descendants(window, skipping: sidebar).contains { c.names($0).contains(part) } ? true : nil
        }
    }
    func iconWidth() throws -> CGFloat {
        guard let width = c.frame(try popover.icon())?.width else { throw LiveStop.unreadable }
        return width
    }
    /// Opens a new-profile editor. The returned action cancels that editor
    /// and no other, also when it appears late.
    func openEditor() throws -> LiveCleanUp.Action {
        guard try c.editor() == nil else { throw LiveStop.blocked("editor-already-open") }
        _ = try popover.open()
        let add = try popover.control(kAXButtonRole, "New profile", "add-button-missing")
        var opened: AXUIElement?
        var clicked = false, confirmed = false
        let undo = c.cleanUp.add("editor-cancel") {
            guard clicked else { return }
            if opened == nil {
                // Fails when no editor comes: it may still open later.
                let sheet = try c.clock.wait(4, "add-click-without-a-known-effect") { try c.editor() }
                // Without a confirmed click it may be somebody else's.
                guard confirmed else { throw LiveStop.failed("open-editor-may-not-be-ours") }
                opened = sheet
            }
            guard let opened, let current = try c.editor(), CFEqual(current, opened) else { return }
            guard let cancel = try c.find(kAXButtonRole, "Cancel", in: current) else { throw LiveStop.failed("editor-cancel-missing") }
            try c.press(cancel, "editor-cancel-not-pressable")
            _ = try c.clock.wait(5, "editor-did-not-close") { try c.editor() == nil ? true : nil }
        }
        guard try c.editor() == nil else { throw LiveStop.blocked("editor-already-open") }
        clicked = true
        confirmed = try c.press(add, "add-button-missing")
        guard confirmed else { throw LiveStop.blocked("add-click-not-confirmed") }
        opened = try c.clock.wait(8, "editor-did-not-open") {
            guard let sheet = try c.editor(), try c.find(kAXButtonRole, "Save", in: sheet) != nil else { return nil }
            return sheet
        }
        try popover.waitClosed("popover-stayed-open-after-add")
        return undo
    }
    /// Starts a connection by flipping the switch, and registers its end.
    func start(_ profile: LiveStatus.Profile, _ undoID: StaticString, _ reason: StaticString) throws -> LiveAttempt {
        try c.requireAtRest(profile.id)
        _ = try popover.open()
        let toggle = try popover.waitSwitch(profile, on: false, reason)
        return try c.startAttempt(profile.id, by: toggle, reason) { attempt in c.cleanUp.add(undoID) { try c.end(attempt) } }
    }
    /// Leaves gateway B's sign-in question waiting.
    func askQuestion() throws -> LiveAttempt {
        let attempt = try start(b, "fixture-b-settle", "fixture-b-switch")
        try c.waitForState(b.id, ["waitingForChallenge"], seconds: 20, "fixture-b-did-not-ask")
        try popover.waitRow(b, ["Server asks a question"], "question-row-text")
        return attempt
    }
    /// The question itself, not only the profile: its Submit button in the window.
    func waitQuestion(_ reason: StaticString) throws {
        try waitSelected(b, reason)
        _ = try c.clock.wait(3, reason) { try c.mainWindow().flatMap { try c.find(kAXButtonRole, "Submit", in: $0, skipping: sidebar) } }
    }
    func waitIcon(_ reason: StaticString) throws {
        let label = LiveExpectation.counts(try c.status().profiles).icon
        _ = try c.clock.wait(3, reason) { c.names(try popover.icon()).contains(label) ? true : nil }
    }
    /// A picture for a person to judge; without one the check goes on.
    func picture(_ id: String, _ take: () throws -> Void) throws {
        // It takes up to 3 seconds; the rest is for what the step still has to do.
        guard c.clock.stepHasSpare(18) else { return axReport("screenshot-" + id, "blocked", "no-time-left") }
        do { try take(); axReport("screenshot-" + id, "pass", "ok") }
        catch LiveStop.blocked(let reason) { axReport("screenshot-" + id, "blocked", "\(reason)") }
    }
    func openWindow() throws {
        try popover.click(kAXButtonRole, "Open Zeo VPN Bar…", "open-button-missing")
        try popover.waitClosed("popover-stayed-open-after-open")
        _ = try c.clock.wait(8, "window-not-in-front") {
            try c.mainWindow() != nil && c.isInFront ? true : nil
        }
    }

    return [
        LiveStep(id: "popover-open", seconds: 12, needed: true) {
            try popover.close()
            _ = try popover.open()
        },
        LiveStep(id: "popover-place", seconds: 10) {
            let window = try popover.open()
            guard let icon = c.frame(try popover.icon()), let frame = c.frame(window) else { throw LiveStop.failed("frame-unavailable") }
            guard LiveExpectation.isPlaced(frame, under: icon, screens: LiveExpectation.screens()) else { throw LiveStop.failed("popover-misplaced") }
        },
        LiveStep(id: "popover-escape", seconds: 10) {
            _ = try popover.open()
            try c.key(53)
            try popover.waitClosed("escape-did-not-close")
        },
        LiveStep(id: "popover-labels-order", seconds: 12) {
            let window = try popover.open()
            let status = try c.status()
            let counts = LiveExpectation.counts(status.profiles)
            guard c.names(try popover.icon()).contains(counts.icon) else { throw LiveStop.failed("icon-label") }
            // Each row reads its name, then its switch; the footer comes last.
            let rows = status.profiles.filter { [a.id, b.id].contains($0.id) }.flatMap { [$0.name, $0.name + " connection"] }
            let expected = ["Zeo VPN", counts.header, "New profile"] + rows + ["Helper", "Version ", "Open Zeo VPN Bar", "Quit"]
            let elements = try c.descendants(window)
            guard LiveExpectation.inOrder(expected, in: elements.map(c.names)) else { throw LiveStop.failed("popover-reading-order") }
            // Rows can be read although no part of the list shows.
            guard let list = elements.first(where: { c.role($0) == kAXScrollAreaRole }) else { return }
            guard let height = c.frame(list)?.height, height >= 40 else { throw LiveStop.failed("popover-list-not-visible") }
        },
        LiveStep(id: "popover-open-window", seconds: 12) {
            try openWindow()
            guard try c.editor() == nil else { throw LiveStop.failed("open-showed-an-editor") }
        },
        // Only here: if the installed app ended right before, this would start it.
        LiveStep(id: "window-open-again", seconds: 22, required: c.isStandIn) {
            guard c.isStandIn else { throw LiveStop.blocked("open-again-only-in-the-rehearsal") }
            guard try c.editor() == nil else { throw LiveStop.blocked("editor-already-open") }
            let running = try c.appProcesses()
            try c.closeMainWindow()
            _ = try c.clock.wait(4, "window-did-not-close") { try c.mainWindow() == nil ? true : nil }
            try c.openAgain()
            let shown = Result { try c.clock.wait(8, "window-not-in-front") { try c.mainWindow() != nil && c.isInFront ? true : nil } }
            // First, and also without a window: a second app explains one.
            Thread.sleep(forTimeInterval: 1)
            guard try c.appProcesses().subtracting(running).isEmpty else { throw LiveStop.failed("second-app-started") }
            _ = try shown.get()
            guard try c.editor() == nil else { throw LiveStop.failed("open-showed-an-editor") }
        },
        LiveStep(id: "window-pages", seconds: 36) {
            if try c.mainWindow() == nil || !c.isInFront { try openWindow() }
            func capture(_ name: StaticString) throws {
                try picture("\(name)") {
                    guard let window = try c.mainWindow() else { throw LiveStop.blocked("window-missing") }
                    try c.capture(window: window, as: name)
                }
            }
            try showPage("Helper", has: "Helper status", "helper-page-not-shown")
            try capture("page-helper")
            try showPage("Checks", has: "New Check…", "checks-page-not-shown")
            try capture("page-checks")
            try showPage("Settings", has: "Open Zeo VPN Bar when I log in", "settings-page-not-shown")
            try capture("page-settings")
        },
        LiveStep(id: "popover-add", seconds: 20) {
            let undo = try openEditor()
            guard let editor = try c.editor(), let name = try c.find(kAXTextFieldRole, "Name", in: editor) else { throw LiveStop.failed("editor-name-missing") }
            guard c.string(name, kAXValueAttribute) == "" else { throw LiveStop.failed("editor-not-empty") }
            try undo.run()
        },
        // Ends with A disconnected, so the failure in the next step is a new one.
        LiveStep(id: "popover-connect", seconds: 35) {
            let bare = LiveExpectation.iconIsBare(try c.status().profiles)
            let width = bare ? try c.clock.wait(3, "icon-frame-unavailable") { try iconWidth() } : 0
            let attempt = try start(a, "fixture-a-settle", "fixture-a-switch")
            let up = try c.waitForState(a.id, ["connected"], seconds: 20, "fixture-a-did-not-connect")
            guard let interface = up.connection?.interface else { throw LiveStop.failed("no-interface-reported") }
            try popover.waitRow(a, ["Connected", interface, "192.0.2.10"], "connected-row-text")
            let toggle = try popover.waitSwitch(a, on: true, "switch-not-on")
            try waitIcon("icon-label-connected")
            // The letter cannot be read, only that something stands beside the shield.
            if bare { _ = try c.clock.wait(3, "icon-not-wider") { try iconWidth() >= width + 10 ? true : nil } }
            try picture("popover-connected") { try c.capture(window: popover.open(), as: "popover-connected") }
            try picture("icon-connected") { try c.capture(area: popover.icon(), as: "icon-connected") }
            attempt.asked = try c.press(toggle, "fixture-a-switch-off")
            try c.waitForState(a.id, ["disconnected"], seconds: 12, "fixture-a-did-not-disconnect")
            attempt.ended = true
            try popover.waitSwitch(a, on: false, "switch-not-off")
            // The shield's own variants may differ by a point or two.
            if bare { _ = try c.clock.wait(3, "icon-stayed-wider") { try abs(iconWidth() - width) <= 3 ? true : nil } }
            axReport("icon-wider-while-connected", bare ? "pass" : "blocked", bare ? "ok" : "another-profile-is-active")
        },
        LiveStep(id: "popover-failed-details", seconds: 40, required: gateways.control != nil) {
            guard let control = gateways.control else { throw LiveStop.blocked("no-gateway-commands") }
            guard try c.profile(a.id).state == "disconnected" else { throw LiveStop.blocked("fixture-a-not-disconnected") }
            let restart = c.cleanUp.add("gateways-start") {
                guard try gateways.bothAnswer || control.start(c) else { throw LiveStop.failed("gateways-did-not-start") }
                _ = try c.clock.wait(5, "gateways-do-not-answer") { gateways.bothAnswer ? true : nil }
            }
            guard try control.stop(c), gateways.bothSilent else { throw LiveStop.failed("gateways-did-not-stop") }
            let attempt = try start(a, "fixture-a-settle", "fixture-a-switch")
            let failed = try c.waitForState(a.id, ["failed"], seconds: 20, "fixture-a-did-not-fail")
            guard failed.failureCause == "gatewayUnreachable" else { throw LiveStop.failed("wrong-failure-cause") }
            attempt.ended = true
            try popover.waitRow(a, ["Connection failed"], "failed-row-text")
            try restart.run()
            // Drawn as a link, which is also its role.
            try popover.click("AXLink", "Details for " + a.name, "details-missing")
            try popover.waitClosed("popover-stayed-open-after-details")
            try waitSelected(a, "details-showed-another-profile")
        },
        LiveStep(id: "popover-answer", seconds: 35) {
            try openWindow()
            try select(a)
            let attempt = try askQuestion()
            _ = try popover.control(kAXButtonRole, "Cancel, " + b.name, "cancel-missing")
            try waitIcon("icon-label-waiting")
            try picture("popover-waiting") { try c.capture(window: popover.open(), as: "popover-waiting") }
            try popover.click(kAXButtonRole, "Answer, " + b.name, "answer-missing")
            try popover.waitClosed("popover-stayed-open-after-answer")
            try waitQuestion("answer-did-not-show-the-question")
            // Cancel ends the attempt; the one-time code is never entered.
            attempt.asked = try popover.press("Cancel, " + b.name, "cancel-not-pressable")
            try c.waitForState(b.id, ["failed", "disconnected"], seconds: 12, "cancel-did-not-end-the-attempt")
            attempt.ended = true
            try popover.waitRow(b, ["Cancelled"], "cancelled-row-text")
        },
        LiveStep(id: "popover-answer-keeps-draft", seconds: 40) {
            try openWindow()
            try select(a)
            let attempt = try askQuestion()
            let cancel = try openEditor()
            guard let editor = try c.editor(), let name = try c.find(kAXTextFieldRole, "Name", in: editor) else { throw LiveStop.failed("editor-name-missing") }
            let draft = "Draft kept"
            try c.type(draft, into: name, "editor-name-not-typable")
            _ = try c.clock.wait(3, "editor-name-not-typed") { c.string(name, kAXValueAttribute) == draft ? true : nil }
            try popover.click(kAXButtonRole, "Answer, " + b.name, "answer-missing")
            try popover.waitClosed("popover-stayed-open-after-answer")
            guard let kept = try c.editor(), CFEqual(kept, editor), let field = try c.find(kAXTextFieldRole, "Name", in: kept),
                  c.string(field, kAXValueAttribute) == draft else { throw LiveStop.failed("draft-lost") }
            _ = try c.clock.wait(3, "editor-lost-the-keyboard") {
                try c.isInFront && c.focused().map { c.isInside($0, kept) } == true ? true : nil
            }
            try cancel.run()
            try waitQuestion("question-not-shown-after-editor")
            try c.end(attempt)
        },
        LiveStep(id: "popover-close", seconds: 10) { try popover.close() },
    ]
}
#endif
