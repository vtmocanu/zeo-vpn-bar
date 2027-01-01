#if DEBUG
import AppKit
import ApplicationServices
import Foundation

/// One of the two programs the check starts, and what it said so far.
final class SignInChild: @unchecked Sendable {
    let process = Process()
    private let lock = NSLock()
    private let input = Pipe()
    private var values: [String: Int] = [:]
    private var log: [(String, Int)] = []
    private var rest = ""

    init(_ program: URL, _ arguments: [String]) throws {
        let output = Pipe()
        process.executableURL = program
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = output
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil } else { self?.take(String(decoding: data, as: UTF8.self)) }
        }
        try process.run()
    }

    private func take(_ text: String) {
        lock.lock()
        defer { lock.unlock() }
        rest += text
        while let end = rest.firstIndex(of: "\n") {
            let parts = rest[..<end].split(separator: " ")
            if parts.count == 2, let value = Int(parts[1]) {
                values[String(parts[0])] = value
                log.append((String(parts[0]), value))
            }
            rest.removeSubrange(...end)
        }
    }

    /// The last value ever said.
    func value(_ event: String) -> Int? { lock.lock(); defer { lock.unlock() }; return values[event] }
    /// The values said since `startLog`.
    func said(_ event: String) -> [Int] { lock.lock(); defer { lock.unlock() }; return log.filter { $0.0 == event }.map(\.1) }
    /// Everything since `startLog`: fixed words and numbers.
    var story: String { lock.lock(); defer { lock.unlock() }; return log.map { "\($0.0)=\($0.1)" }.joined(separator: " ") }
    func startLog() { lock.lock(); log = []; lock.unlock() }
    func tell(_ line: String) { try? input.fileHandleForWriting.write(contentsOf: Data((line + "\n").utf8)) }

    /// Only this run's own child is ever stopped. True when it is gone.
    func end() -> Bool {
        for signal in [SIGTERM, SIGKILL] where process.isRunning {
            kill(process.processIdentifier, signal)
            let end = Date().addingTimeInterval(2)
            while process.isRunning, Date() < end { Thread.sleep(forTimeInterval: 0.05) }
        }
        return !process.isRunning
    }
}

/// Command and Tab as the keyboard sends them. What lets go of them is made
/// before anything is pressed, and the hard stop of the run does it too.
final class CommandTabKeys: @unchecked Sendable {
    static let shared = CommandTabKeys()
    private let lock = NSLock()
    private var owed: [CGEvent] = []
    private var stopped = false

    static var areUp: Bool {
        !CGEventSource.flagsState(.combinedSessionState).contains(.maskCommand)
            && ![48, 54, 55].contains { CGEventSource.keyState(.combinedSessionState, key: $0) }
    }

    private static func event(_ code: CGKeyCode, _ down: Bool, _ flags: CGEventFlags) -> CGEvent? {
        let event = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down)
        event?.flags = flags
        return event
    }

    /// Nothing is pressed unless everything could be made and both keys are up.
    func press() throws {
        guard let commandDown = Self.event(55, true, .maskCommand), let commandUp = Self.event(55, false, []),
              let tabDown = Self.event(48, true, .maskCommand), let tabUp = Self.event(48, false, .maskCommand) else {
            throw LiveStop.blocked("key-event-unavailable")
        }
        defer { release() }
        try post([commandDown], owing: [commandUp])
        try post([tabDown], owing: [tabUp, commandUp])
        Thread.sleep(forTimeInterval: 0.05)
    }

    /// Escape, for whatever macOS shows over all apps. One press, never more.
    func pressEscape() throws {
        guard let down = Self.event(53, true, []), let up = Self.event(53, false, []) else { throw LiveStop.blocked("key-event-unavailable") }
        defer { release() }
        try post([down], owing: [up])
        Thread.sleep(forTimeInterval: 0.05)
    }

    private func post(_ events: [CGEvent], owing: [CGEvent]) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !stopped else { throw LiveStop.blocked("run-has-ended") }
        owed = owing
        for event in events { event.post(tap: .cghidEventTap) }
    }

    /// Lets go of what is held. After `forGood` nothing is pressed any more.
    func release(forGood: Bool = false) {
        lock.lock()
        defer { lock.unlock() }
        if forGood { stopped = true }
        for event in owed { event.post(tap: .cghidEventTap) }
        owed = []
    }
}

/// Types into the popover's password prompt, closes the popover in one way, and
/// looks at what is left (PRD #45). Only on the stand-in.
final class SignInCheck {
    /// Which part runs. `person` needs one, for Command-Tab. `away` presses it
    /// itself, for a Mac that nobody uses. `mission` opens and closes Mission
    /// Control there, in a run of its own, since a failed step could leave that
    /// open. `question` is the server's question.
    enum Way: String { case alone, person, away, mission, question }

    static let profileName = "Work VPN"
    static let fields = ["Password", "Certificate passphrase"]
    static let list = "Method", methods = ["App", "Phone"]
    static let otherWindow = "Sign-in check, other app"
    static let folderPrefix = "zs-"
    /// Names the process that made the folder; only its child may use it.
    static let makerFile = "maker"
    private static let letters = (first: 3, second: 4)

    private let c: LiveContext
    /// The other app, for its elements; it shares the clock.
    private let o: LiveContext
    private let host: SignInChild
    private let other: SignInChild
    private let popover: PopoverDriver
    /// The open popover's number in the window server's own list.
    private var number: Int?
    /// A person was asked to close Mission Control: from then on this run sends
    /// no key and no click, and only ends its own two programs.
    private var handedOver = false
    private var openedMissionControl = false
    /// What the run without a person did to Mission Control. `asked`: the command
    /// was sent, and Mission Control was not seen open yet: nothing is known.
    private enum MissionControlAlone { case untouched, asked, opened }
    private var missionControlAlone = MissionControlAlone.untouched
    private let way: Way
    /// The button in the row that opens the prompt.
    private var enterButton: String { (way == .question ? "Answer, " : "Enter, ") + Self.profileName }

    init(c: LiveContext, o: LiveContext, host: SignInChild, other: SignInChild, way: Way) {
        self.way = way
        (self.c, self.o, self.host, self.other) = (c, o, host, other)
        popover = PopoverDriver(c: c)
    }

    // MARK: The prompt

    /// The popover's window, whatever it shows.
    private func window() throws -> AXUIElement? {
        try c.windows().first { try c.identity($0, kAXRoleAttribute) != kAXSheetRole && c.identity($0, kAXTitleAttribute) != LiveContext.windowTitle }
    }

    /// The two password fields, in order, or nil when the prompt is not there.
    private func prompt() throws -> [AXUIElement]? {
        guard let window = try window() else { return nil }
        let found = try c.descendants(window).filter { c.string($0, kAXSubroleAttribute) == kAXSecureTextFieldSubrole }
        return found.count == Self.fields.count ? found : nil
    }

    private struct Shown {
        let number: Int
        let owner: pid_t
        let layer: Int
        let alpha: Double
        let frame: CGRect
    }

    /// What the window server shows, front first, apart from what an app says.
    private func shownWindows() throws -> [Shown] {
        guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]], !list.isEmpty else { throw LiveStop.unreadable }
        return try list.map { info in
            guard let number = info[kCGWindowNumber as String] as? Int, let owner = info[kCGWindowOwnerPID as String] as? pid_t,
                  let layer = info[kCGWindowLayer as String] as? Int, let bounds = info[kCGWindowBounds as String] as? NSDictionary,
                  let frame = CGRect(dictionaryRepresentation: bounds) else { throw LiveStop.unreadable }
            return Shown(number: number, owner: owner, layer: layer, alpha: info[kCGWindowAlpha as String] as? Double ?? 0, frame: frame)
        }
    }

    /// Finds the open popover in that list by its owner and place, so that its
    /// absence later means something. More than one match is no match.
    private func findOnScreen() throws {
        number = try need(3, "popover-not-found-on-screen") {
            guard let frame = try window().flatMap(c.frame) else { return nil }
            let found = try shownWindows().filter {
                $0.owner == c.pid && abs($0.frame.minX - frame.minX) < 2 && abs($0.frame.minY - frame.minY) < 2
                    && abs($0.frame.width - frame.width) < 2 && abs($0.frame.height - frame.height) < 2
            }
            return found.count == 1 ? found[0].number : nil
        }
    }

    private func isOnScreen() throws -> Bool {
        guard let number else { throw LiveStop.blocked("popover-not-found-on-screen") }
        return try shownWindows().contains { $0.number == number && $0.owner == c.pid }
    }

    /// One solid window of the other app lies in front of the whole popover.
    private func isCovered() throws -> Bool {
        let all = try shownWindows()
        guard let index = all.firstIndex(where: { $0.number == number && $0.owner == c.pid }) else { return false }
        return all[..<index].contains { $0.owner == o.pid && $0.alpha == 1 && $0.frame.contains(all[index].frame) }
    }

    /// Something the check itself needs; without it the app is not at fault.
    private func need<T>(_ seconds: Double, _ reason: StaticString, _ attempt: () throws -> T?) throws -> T {
        do { return try c.clock.wait(seconds, reason, for: attempt) } catch LiveStop.failed(let why) { throw LiveStop.blocked(why) }
    }

    private func clickIcon(of driver: PopoverDriver, _ context: LiveContext) throws {
        let icon = try need(5, "menu-bar-icon-missing") { try driver.icon() }
        guard let frame = context.frame(icon) else { throw LiveStop.blocked("frame-unavailable") }
        let centre = CGPoint(x: frame.midX, y: frame.midY)
        try context.click(at: centre) { try driver.iconIsVisible() && context.isInside(at: centre, icon) }
    }

    /// Shows the popover, by a click on the icon unless it is still open, and
    /// expects the same prompt at once: empty, with the cursor, taking a letter.
    /// Enter is never pressed here: that could hide text that was kept.
    private func reopen() throws {
        let stayed = try window() != nil
        if !stayed {
            try clickIcon(of: popover, c)
            _ = try need(5, "popover-did-not-open") { try window() }
        }
        let fields = try c.clock.wait(3, "prompt-not-there-again") { try prompt() }
        func isFocused() -> Bool { c.focused().map { CFEqual($0, fields[0]) } == true }
        func look(_ seconds: Double) throws { _ = try c.clock.wait(seconds, "field-without-the-cursor") { isFocused() ? true : nil } }
        do { try look(stayed ? 1.5 : 3) } catch LiveStop.failed where stayed {
            // It stayed on screen without the keyboard. A click gives it back.
            guard let frame = c.frame(fields[0]) else { throw LiveStop.blocked("frame-unavailable") }
            let centre = CGPoint(x: frame.midX, y: frame.midY)
            try c.click(at: centre) { c.isInside(at: centre, fields[0]) }
            try look(3)
        }
        // The host looks twenty times a second.
        _ = try c.clock.wait(1, "field-not-empty-again") {
            host.value("typed") == 0 && fields.allSatisfy { (c.string($0, kAXValueAttribute) ?? "").isEmpty } ? true : nil
        }
        try c.send("a")
        _ = try c.clock.wait(3, "letter-did-not-arrive") { host.value("typed") == 1 ? true : nil }
    }

    /// Why the fields are not there after Enter. The app is at fault only where
    /// it said so itself: the press may also have done nothing.
    private func whyNoPrompt() throws -> LiveStop {
        FileHandle.standardError.write(Data("after Enter: \(host.story); offered \(host.value("offered") ?? -1)\n".utf8))
        let shown = try window()
        let isListed = try shown.flatMap { try c.find(kAXButtonRole, enterButton, in: $0) } != nil
        if !host.said("prompt-shown").isEmpty {
            // The app showed the prompt after this press and has the list again.
            if isListed { return .failed("prompt-did-not-stay-open") }
            return .blocked(shown == nil ? "popover-closed-after-the-prompt" : "prompt-fields-not-found")
        }
        // The host meets every other condition, so the popover's window is not watched.
        if host.value("offered") == 0 { return .failed("sign-in-not-offered") }
        return .blocked(shown == nil ? "popover-closed-without-a-prompt" : isListed ? "enter-did-nothing" : "prompt-did-not-open")
    }

    /// Shows the prompt and fills both fields. The host must find the text with
    /// the same look that later has to find none.
    private func fill() throws {
        if try prompt() == nil {
            if try window() == nil {
                try clickIcon(of: popover, c)
                _ = try need(5, "popover-did-not-open") { try window() }
            }
            // Only the first time: later the prompt is still there.
            if try prompt() == nil {
                let enter = try need(3, "enter-missing") { try window().flatMap { try c.find(kAXButtonRole, enterButton, in: $0) } }
                host.startLog()
                try c.press(enter, "enter-not-pressable")
            }
        }
        let fields: [AXUIElement]
        do { fields = try need(3, "prompt-did-not-open") { try prompt() } } catch LiveStop.blocked { throw try whyNoPrompt() }
        for (index, wanted) in [Self.letters.first, Self.letters.second].enumerated() {
            let field = fields[index]
            // Focusing a field again could select its text, which typing replaces.
            if c.focused().map({ CFEqual($0, field) }) != true,
               AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue) != .success { throw LiveStop.blocked("field-not-focusable") }
            _ = try need(3, "field-not-focused") { c.focused().map { CFEqual($0, field) } == true ? true : nil }
            let present = (c.string(field, kAXValueAttribute) ?? "").count
            guard present <= wanted else { throw LiveStop.blocked("field-not-as-expected") }
            try c.send(String(repeating: "a", count: wanted - present))
            _ = try need(3, "text-not-typed") { (c.string(field, kAXValueAttribute) ?? "").count == wanted ? true : nil }
        }
        _ = try need(3, "text-not-seen") { host.value("typed") == Self.letters.first + Self.letters.second ? true : nil }
        guard host.value("nothing-left") == 0 else { throw LiveStop.blocked("check-cannot-see-typed-text") }
        try findOnScreen()
    }

    // MARK: One way of closing

    /// `act` closes the popover and returns once it is certain that this happened
    /// and nothing else. `mayStay`: the popover can stay on screen, emptied.
    private func closing(_ id: StaticString, seconds: Double = 25, mayStay: Bool = false, prepare: @escaping () throws -> Void = {}, undo: @escaping () throws -> Void = {}, _ act: @escaping () throws -> Void) -> LiveStep {
        LiveStep(id: id, seconds: seconds) { [self] in
            try prepare()
            try fill()
            host.startLog()
            other.startLog()
            let back = c.cleanUp.add(id, undo)
            try act()
            _ = try c.clock.wait(3, "typed-text-was-not-emptied") { host.said("signal").isEmpty ? nil : true }
            _ = try need(3, "old-press-not-tried") { host.said("still-asked").isEmpty ? nil : true }
            guard host.said("nothing-left").first == 1 else { throw LiveStop.failed("typed-text-left") }
            switch host.said("old-press-refused").first {
            case 1: break
            case 0: throw LiveStop.failed("old-press-not-refused")
            default: throw LiveStop.blocked("old-press-not-tried")
            }
            guard host.said("engine-started").isEmpty, host.said("still-asked").first == Self.fields.count else { throw LiveStop.failed("old-press-sent-something") }
            if !mayStay { _ = try c.clock.wait(3, "popover-stayed-open") { try isOnScreen() ? nil : true } }
            try back.run()
            try reopen()
        }
    }

    /// Says which app's window is on top at a point: the name of the app, never
    /// a title or what the window shows.
    private func noteCover(at point: CGPoint) {
        let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
        let top = list.first { info in
            guard let bounds = info[kCGWindowBounds as String] as? NSDictionary, let frame = CGRect(dictionaryRepresentation: bounds) else { return false }
            return info[kCGWindowAlpha as String] as? Double != 0 && frame.contains(point)
        }
        say("covered by: \(top?[kCGWindowOwnerName as String] as? String ?? "unknown")")
    }

    private func say(_ line: String) { FileHandle.standardError.write(Data((line + "\n").utf8)) }

    private func seen(_ reason: StaticString, _ condition: () throws -> Bool) throws { _ = try need(3, reason) { try condition() ? true : nil } }

    /// Clicks the title bar of our main window, right of the buttons, where a
    /// click changes nothing.
    private func clickOwnWindow() throws {
        guard let window = try c.mainWindow(), let frame = c.frame(window) else { throw LiveStop.blocked("window-missing") }
        let bar = CGPoint(x: frame.midX, y: frame.minY + 10)
        try c.click(at: bar) { c.isInside(at: bar, window) }
        try seen("own-window-not-focused") {
            guard let focused = c.value(c.app, kAXFocusedWindowAttribute) else { return false }
            return CFEqual(focused, window)
        }
    }

    private func missionControl() throws {
        guard try c.tool(URL(fileURLWithPath: "/usr/bin/open"), ["-a", "Mission Control"], reading: false, seconds: 5)?.exit == 0 else {
            throw LiveStop.blocked("mission-control-did-not-start")
        }
    }

    /// While Mission Control is open, the Dock has an element of its own for it.
    /// Its other windows, a menu for one, say nothing.
    private func missionControlIsOpen() throws -> Bool {
        guard let dock = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.dock").first else { throw LiveStop.unreadable }
        return try c.children(AXUIElementCreateApplication(dock.processIdentifier)).contains { try c.identity($0, kAXIdentifierAttribute) == "mc" }
    }

    /// The Dock's windows that lie over the apps and cover a whole screen.
    private func dockWindows() throws -> Set<Int> {
        guard let dock = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.dock").first else { throw LiveStop.unreadable }
        let screens = NSScreen.screens.compactMap { ($0.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? CGDirectDisplayID).map(CGDisplayBounds) }
        guard !screens.isEmpty else { throw LiveStop.unreadable }
        return Set(try shownWindows().filter { shown in
            shown.owner == dock.processIdentifier && shown.layer > 0 && screens.contains { shown.frame.contains($0) }
        }.map(\.number))
    }

    /// Opens Mission Control once, for a Mac that nobody uses. Only the Dock's
    /// own element for it counts as seen open. A new window of the Dock over a
    /// whole screen is printed and decides nothing: other things may have one.
    private func openMissionControlAlone() throws {
        guard try !missionControlIsOpen() else { throw LiveStop.blocked("mission-control-already-open") }
        guard let keyboard = appWithKeyboard(), keyboard == c.pid || keyboard == o.pid else { throw LiveStop.blocked("another-app-has-the-keyboard") }
        let before = try dockWindows()
        try c.clock.check()
        missionControlAlone = .asked
        try missionControl()
        defer { say("new windows of the Dock over a whole screen: \((try? dockWindows().subtracting(before).count) ?? -1)") }
        try seen("mission-control-not-seen-open") { try missionControlIsOpen() }
        // So that the look for other input before Escape is not blind: it does
        // not notice any within 0.3 seconds of the check's own.
        Thread.sleep(forTimeInterval: 1)
        missionControlAlone = .opened
    }

    /// Closes only the Mission Control that this run opened, while it is seen
    /// open and nobody else has touched the Mac. Otherwise nothing more is sent.
    /// Escape, since the command that closes it could also open it.
    private func closeMissionControlAlone() throws {
        guard missionControlAlone != .untouched else { return }
        guard !handedOver, missionControlAlone == .opened, CommandTabKeys.areUp, (try? missionControlIsOpen()) == true, !c.clock.noticeOthers() else {
            handedOver = true
            say("Mission Control may be open. This check sends nothing more.")
            throw LiveStop.blocked("mission-control-left-alone")
        }
        // Not twice, also if it stays open.
        handedOver = true
        let pressed = Result { try CommandTabKeys.shared.pressEscape() }
        c.clock.sentInput()
        try pressed.get()
        _ = try need(5, "mission-control-stayed-open") { try missionControlIsOpen() ? nil : true }
        (missionControlAlone, handedOver) = (.untouched, false)
    }

    /// Input events since login, of the given kinds, from the devices themselves.
    private static func count(_ types: [CGEventType]) -> [UInt32] { types.map { CGEventSource.counterForEventType(.hidSystemState, eventType: $0) } }
    private static let keys: [CGEventType] = [.keyDown, .keyUp, .flagsChanged]
    private static let pointer: [CGEventType] = [
        .mouseMoved, .leftMouseDown, .leftMouseUp, .leftMouseDragged, .rightMouseDown, .rightMouseUp, .rightMouseDragged,
        .otherMouseDown, .otherMouseUp, .otherMouseDragged, .scrollWheel, .tabletPointer, .tabletProximity,
    ]

    /// The process that has the keyboard, asked from the system.
    private func appWithKeyboard() -> pid_t? {
        var value: CFTypeRef?
        var pid: pid_t = 0
        guard AXUIElementCopyAttributeValue(AXUIElementCreateSystemWide(), kAXFocusedApplicationAttribute as CFString, &value) == .success,
              let value, CFGetTypeID(value) == AXUIElementGetTypeID(), AXUIElementGetPid(value as! AXUIElement, &pid) == .success else { return nil }
        return pid
    }

    private var ready: LiveStep {
        LiveStep(id: "sign-in-ready", seconds: 30, needed: true) { [self] in
            _ = try need(15, "icon-not-visible") { try popover.iconIsVisible() ? true : nil }
            _ = try need(5, "other-icon-not-visible") { try PopoverDriver(c: o).iconIsVisible() ? true : nil }
            try popover.openMainWindow()
            // Away from the popover and from the other app's window.
            guard let window = try c.mainWindow() else { throw LiveStop.blocked("window-missing") }
            var origin = CGPoint(x: 40, y: 60), size = CGSize(width: 860, height: 560)
            if let place = AXValueCreate(.cgPoint, &origin) { AXUIElementSetAttributeValue(window, kAXPositionAttribute as CFString, place) }
            if let extent = AXValueCreate(.cgSize, &size) { AXUIElementSetAttributeValue(window, kAXSizeAttribute as CFString, extent) }
        }
    }

    /// The control for the refused presses: the same prompt does send, once, when
    /// nothing emptied it. Last, because it ends the attempt.
    private var connects: LiveStep {
        LiveStep(id: way == .question ? "sign-in-submit-sends" : "sign-in-return-sends", seconds: 15) { [self] in
            try fill()
            host.startLog()
            try c.key(36)
            // Said once the app has handled the key. Where Return does send, the
            // same words must say so; otherwise a 0 would prove nothing.
            let began = try need(3, "return-not-handled") { host.said("return-began").first }
            if way == .question {
                // Return never answers a server.
                guard began == 0, host.said("engine-started").isEmpty else { throw LiveStop.failed("return-sent-the-answers") }
                guard let button = try window().flatMap({ try c.find(kAXButtonRole, "Submit", in: $0) }) else { throw LiveStop.blocked("submit-missing") }
                try c.press(button, "submit-not-pressable")
            } else {
                guard began == 1 else { throw LiveStop.failed("return-began-nothing") }
            }
            _ = try c.clock.wait(5, "return-sent-nothing") { host.said("engine-started").isEmpty ? nil : true }
            // An answer that was sent twice has reached the engine by then.
            _ = try c.clock.wait(5, "attempt-did-not-end") { host.said("attempt-ended").isEmpty ? nil : true }
            guard host.said("engine-started").count == 1, host.said("engine-first-length") == [Self.letters.first],
                  host.said("engine-second-length") == [Self.letters.second] else {
                throw LiveStop.failed("wrong-answer-sent")
            }
        }
    }

    func closePopover() throws {
        guard !handedOver else { throw LiveStop.failed("left-to-the-person") }
        guard try window() != nil else { return }
        try c.key(53)
        _ = try c.clock.wait(5, "popover-did-not-close") { try window() == nil ? true : nil }
    }

    /// A list of the server's to choose from is a menu of our own. Opening it,
    /// leaving it and choosing in it must keep the prompt and what is typed.
    private var choosing: LiveStep {
        LiveStep(id: "list-keeps-the-prompt", seconds: 30) { [self] in
            try fill()
            host.startLog()
            for wanted in [nil, Self.methods[1]] {
                guard let list = try window().flatMap({ try c.find(kAXPopUpButtonRole, Self.list, in: $0) }) else { throw LiveStop.blocked("list-missing") }
                func items() throws -> [AXUIElement] { try c.descendants(list).filter { c.string($0, kAXRoleAttribute) == kAXMenuItemRole } }
                let back = c.cleanUp.add("list-left-open") { [self] in if try !items().isEmpty { try c.key(53) } }
                try c.press(list, "list-not-pressable")
                let open = try need(3, "list-did-not-open") { try items().count == Self.methods.count ? items() : nil }
                Thread.sleep(forTimeInterval: 0.3)
                if let wanted {
                    guard let item = open.first(where: { c.string($0, kAXTitleAttribute) == wanted }) else { throw LiveStop.blocked("choice-missing") }
                    try c.press(item, "choice-not-pressable")
                } else {
                    try c.key(53)
                }
                _ = try need(3, "list-did-not-close") { try items().isEmpty ? true : nil }
                try back.run()
                let expected = wanted ?? Self.methods[0]
                _ = try c.clock.wait(3, "choice-not-shown") { c.string(list, kAXValueAttribute) == expected ? true : nil }
                // A fixed wait: the system does not say that nothing more will
                // follow from a menu that closed.
                Thread.sleep(forTimeInterval: 0.3)
                guard host.said("signal").isEmpty, host.value("typed") == Self.letters.first + Self.letters.second, try isOnScreen() else {
                    throw LiveStop.failed("list-emptied-the-prompt")
                }
            }
        }
    }

    /// The steps of this run.
    var steps: [LiveStep] {
        switch way {
        case .alone: alone
        case .person: withPerson
        case .away: [ready, commandTab, connects]
        case .mission: [ready, missionControlIsRecognised, emptiedByMissionControl, connects]
        case .question: [ready, choosing] + alone.dropFirst()
        }
    }

    /// Everything a program can do alone on a Mac that somebody may be using.
    var alone: [LiveStep] {
        return [
            ready,
            closing("closed-by-escape") { [self] in try c.key(53) },
            closing("closed-by-own-icon") { [self] in try clickIcon(of: popover, c) },
            closing("closed-by-other-icon", undo: { [self] in
                guard other.value("menu") == 1 else { return }
                if let menu = try o.children(PopoverDriver(c: o).icon()).first { AXUIElementPerformAction(menu, kAXCancelAction as CFString) }
                _ = try c.clock.wait(3, "menu-did-not-close") { other.value("menu") == 0 ? true : nil }
            }) { [self] in
                try clickIcon(of: PopoverDriver(c: o), o)
                try seen("other-menu-did-not-open") { other.said("menu").contains(1) }
            },
            closing("closed-by-other-window", prepare: { [self] in
                // Windows of other apps may have come over it since the start.
                other.startLog()
                other.tell("front")
                try seen("other-window-not-brought-forward") { other.said("front").contains(1) }
            }) { [self] in
                guard let window = try o.windows().first(where: { try o.identity($0, kAXTitleAttribute) == Self.otherWindow }), let frame = o.frame(window) else {
                    throw LiveStop.blocked("other-window-missing")
                }
                let centre = CGPoint(x: frame.midX, y: frame.midY)
                try o.click(at: centre) {
                    if o.isInside(at: centre, window) { return true }
                    noteCover(at: centre)
                    return false
                }
                try seen("other-app-not-active") { other.said("active").contains(1) }
            },
            closing("closed-by-own-window") { [self] in
                try clickOwnWindow()
            },
            closing("closed-by-hiding", undo: { [self] in
                AXUIElementSetAttributeValue(c.app, kAXHiddenAttribute as CFString, kCFBooleanFalse)
                _ = try c.clock.wait(3, "app-stayed-hidden") { c.value(c.app, kAXHiddenAttribute) as? Bool == false ? true : nil }
            }) { [self] in
                AXUIElementSetAttributeValue(c.app, kAXHiddenAttribute as CFString, kCFBooleanTrue)
                try seen("app-not-hidden") { c.value(c.app, kAXHiddenAttribute) as? Bool == true }
            },
            closing("emptied-when-covered", mayStay: true, undo: { [self] in
                other.tell("uncover")
                _ = try c.clock.wait(3, "cover-did-not-go") { other.value("cover") == 0 ? true : nil }
            }) { [self] in
                guard try !isCovered() else { throw LiveStop.blocked("popover-already-covered") }
                guard let frame = try window().flatMap(c.frame) else { throw LiveStop.blocked("frame-unavailable") }
                let cover = frame.insetBy(dx: -30, dy: -30)
                other.tell("cover \(cover.minX) \(cover.minY) \(cover.width) \(cover.height)")
                try seen("popover-not-covered") { try other.said("cover").contains(1) && isCovered() }
            },
            connects,
        ]
    }

    /// First without the popover: that it can be seen open, closed and seen
    /// closed. Otherwise the prompt is not tried at all.
    private var missionControlIsRecognised: LiveStep {
        LiveStep(id: "mission-control-recognised", seconds: 25, needed: true) { [self] in
            let back = c.cleanUp.add("mission-control-recognised") { [self] in try closeMissionControlAlone() }
            try openMissionControlAlone()
            try back.run()
        }
    }

    private var emptiedByMissionControl: LiveStep {
        closing("emptied-by-mission-control", mayStay: true, undo: { [self] in try closeMissionControlAlone() }) { [self] in try openMissionControlAlone() }
    }

    private var missionControlStep: LiveStep {
        closing("emptied-by-mission-control", mayStay: true, undo: { [self] in
            guard openedMissionControl else { return }
            guard !handedOver else { throw LiveStop.failed("mission-control-left-to-the-person") }
            // The same command opens and closes it, so it is sent again only
            // while Mission Control is seen open. Otherwise the person closes
            // it, and from then on this run never touches it again.
            guard (try? missionControlIsOpen()) == true else {
                handedOver = true
                say("YOU: if Mission Control is open, close it with Escape.")
                throw LiveStop.failed("mission-control-left-to-the-person")
            }
            // Not twice, also if it stays open.
            handedOver = true
            try missionControl()
            _ = try c.clock.wait(5, "mission-control-stayed-open") { try missionControlIsOpen() ? nil : true }
            (openedMissionControl, handedOver) = (false, false)
        }) { [self] in
            guard try !missionControlIsOpen() else { throw LiveStop.blocked("mission-control-already-open") }
            openedMissionControl = true
            try missionControl()
            try seen("mission-control-not-seen-open") { try missionControlIsOpen() }
        }
    }

    /// Command-Tab from this program, as the keyboard would send it. The other
    /// app was used last, so macOS goes to it. No key is meant for another app:
    /// if macOS goes elsewhere, the run ends there.
    private var commandTab: LiveStep {
        closing("closed-by-command-tab", seconds: 40, prepare: { [self] in
            guard let window = try o.windows().first(where: { try o.identity($0, kAXTitleAttribute) == Self.otherWindow }), let frame = o.frame(window) else {
                throw LiveStop.blocked("other-window-missing")
            }
            let centre = CGPoint(x: frame.midX, y: frame.midY)
            try o.click(at: centre) { o.isInside(at: centre, window) }
            try seen("other-app-not-active") { appWithKeyboard() == o.pid }
        }) { [self] in
            guard appWithKeyboard() == c.pid, let field = try prompt()?.last, c.focused().map({ CFEqual($0, field) }) == true else {
                throw LiveStop.blocked("prompt-without-the-keyboard")
            }
            try pressCommandTab()
            try seen("command-tab-changed-nothing") { appWithKeyboard().map { $0 != c.pid } ?? false }
            guard appWithKeyboard() == o.pid else { throw LiveStop.blocked("command-tab-went-elsewhere") }
        }
    }

    private func pressCommandTab() throws {
        try c.clock.check()
        guard CommandTabKeys.areUp else { throw LiveStop.blocked("keys-already-held") }
        let pressed = Result { try CommandTabKeys.shared.press() }
        // Now, not after the wait below: input by somebody else then must count.
        c.clock.sentInput()
        try pressed.get()
        try seen("keys-still-held") { CommandTabKeys.areUp }
    }

    /// Command-Tab pressed by a person, and Mission Control, which a person
    /// closes if the check does not recognise it.
    var withPerson: [LiveStep] {
        return [
            ready,
            closing("closed-by-command-tab", seconds: 50) { [self] in
                func held() -> (command: Bool, tab: Bool) {
                    (CGEventSource.flagsState(.hidSystemState).contains(.maskCommand), CGEventSource.keyState(.hidSystemState, key: 48))
                }
                // The switch must start in the prompt, with both keys up.
                guard appWithKeyboard() == c.pid, let field = try prompt()?.last, c.focused().map({ CFEqual($0, field) }) == true else {
                    throw LiveStop.blocked("prompt-without-the-keyboard")
                }
                guard held() == (false, false) else { throw LiveStop.blocked("keys-already-held") }
                try c.clock.withPerson {
                    let keysBefore = Self.count(Self.keys), pointerBefore = Self.count(Self.pointer)
                    say("YOU: press Command-Tab once, now (20 seconds). Do not touch the mouse.")
                    let end = Date().addingTimeInterval(20)
                    var pressed = false
                    while true {
                        try c.clock.check()
                        let (command, tab) = held()
                        if command, tab { pressed = true }
                        guard Self.count(Self.pointer) == pointerBefore else { throw LiveStop.blocked("mouse-was-used") }
                        // Both keys up again, and another app has the keyboard.
                        if pressed, !command, !tab, let now = appWithKeyboard(), now != c.pid { break }
                        guard Date() < end else { throw LiveStop.blocked(pressed ? "command-tab-changed-nothing" : "command-tab-not-pressed") }
                        Thread.sleep(forTimeInterval: 0.005)
                    }
                    // One key down and up, which was Tab, and Command down and up.
                    guard zip(Self.count(Self.keys), keysBefore).map({ $0 &- $1 }) == [1, 1, 2] else { throw LiveStop.blocked("other-keys-were-pressed") }
                }
            },
            missionControlStep,
            connects,
        ]
    }
}

extension LiveCheck {
    /// Makes a private folder that names this process, for a child to use. After
    /// an error nothing of it is left, and what was there before is untouched.
    static func makeOwnFolder(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        do { try Data("\(getpid())".utf8).write(to: url.appendingPathComponent(SignInCheck.makerFile), options: .withoutOverwriting) } catch {
            try? FileManager.default.removeItem(at: url)
            throw error
        }
    }

    /// Runs `body` with a private folder and a way to start programs of its own,
    /// and ends all of them however the run ends.
    static func withStandIns(_ body: (RehearsalFolder, LiveClock, ([String]) -> SignInChild?) -> LiveExit) -> LiveExit {
        guard AXIsProcessTrusted() else {
            axReport("permission-accessibility", "blocked", "not-granted")
            return .accessibilityMissing
        }
        watchLiveSignals()
        // Writing to a child that has ended must not end this program.
        signal(SIGPIPE, SIG_IGN)
        let clock = newClock()
        let folder = RehearsalFolder(url: FileManager.default.temporaryDirectory.appendingPathComponent(SignInCheck.folderPrefix + UUID().uuidString.prefix(8)))
        guard let lane = Bundle.main.executableURL, (try? makeOwnFolder(folder.url)) != nil else { return .notReady }
        // The end of the run and the hard stop can both come here; one does it.
        final class Children: @unchecked Sendable {
            private let lock = NSLock()
            private var all: [SignInChild] = []
            private var ended = false
            func start(_ make: () throws -> SignInChild) -> SignInChild? {
                lock.lock()
                defer { lock.unlock() }
                guard !ended, let child = try? make() else { return nil }
                all.append(child)
                return child
            }
            func end(_ folder: URL) -> Bool {
                lock.lock()
                defer { lock.unlock() }
                ended = true
                let gone = all.map { $0.end() }.allSatisfy { $0 }
                if gone { try? FileManager.default.removeItem(at: folder) }
                return gone && !FileManager.default.fileExists(atPath: folder.path)
            }
        }
        let children = Children()
        atHardStop = {
            // Before the wait for the programs: a held key would reach the user.
            CommandTabKeys.shared.release(forGood: true)
            _ = children.end(folder.url)
        }
        let result = body(folder, clock) { arguments in children.start { try SignInChild(lane, arguments) } }
        let gone = children.end(folder.url)
        axReport("own-programs-ended", gone ? "pass" : "fail", gone ? "ok" : "left-over")
        return gone ? result : .notClean
    }

    static func areReady(_ children: [SignInChild]) -> Bool {
        let end = Date().addingTimeInterval(20)
        while children.contains(where: { $0.value("ready") == nil }) {
            guard children.allSatisfy(\.process.isRunning), liveSignal == 0, Date() < end else {
                axReport("ready", "fail", "own-programs-did-not-start")
                return false
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        return true
    }

    static func standIn(_ child: SignInChild, _ folder: RehearsalFolder, _ clock: LiveClock, _ cleanUp: LiveCleanUp, evidence: URL? = nil) -> LiveContext {
        // No `zeovpn` command is used here; the prefix marks a stand-in.
        LiveContext(LiveTarget(pid: child.process.processIdentifier, bundle: folder.url, tool: URL(fileURLWithPath: "/usr/bin/false"),
                               toolPrefix: ["none"], control: folder.control, store: folder.store), evidence: evidence, clock: clock, cleanUp: cleanUp)
    }

    /// Runs the sign-in check against two programs of its own.
    static func signIn(_ way: SignInCheck.Way) -> LiveExit {
        withStandIns { folder, clock, start in
            guard let host = start(["--sign-in-host", folder.url.path] + (way == .question ? ["question"] : [])), let other = start(["--sign-in-other"]), areReady([host, other]) else { return .notReady }
            let cleanUp = LiveCleanUp()
            let check = SignInCheck(c: standIn(host, folder, clock, cleanUp), o: standIn(other, folder, clock, cleanUp), host: host, other: other, way: way)
            cleanUp.add("popover-left-open") { try check.closePopover() }
            let report: LiveRunner.Report = { axReport("\($0)", $1, $2) }
            return finish(LiveRunner.run(check.steps, clock: clock, cleanUp: cleanUp, secondsEach: cleanUpSecondsEach, report: report),
                          clock, cleanUp, report)
        }
    }

    /// Puts back what is owed and says what the run is worth.
    static func finish(_ result: LiveExit, _ clock: LiveClock, _ cleanUp: LiveCleanUp, _ report: LiveRunner.Report) -> LiveExit {
        let clean = cleanUp.runAll(clock: clock, secondsEach: cleanUpSecondsEach, report: report)
        let disturbed = clock.noticeOthers()
        if disturbed { axReport("nobody-else-uses-the-mac", "blocked", "other-input-this-run-does-not-count") }
        return result.ending(clean: clean, disturbed: disturbed)
    }
}
#endif
