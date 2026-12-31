#if DEBUG
import AppControl
import AppKit
import ApplicationServices
import Darwin
import Foundation

/// `zeovpn status --json`, as far as the checks need it.
struct LiveStatus: Decodable, Equatable {
    struct App: Decodable, Equatable { let helper: String; let store: String }
    struct Cleanup: Decodable, Equatable { let scope: String }
    struct Connection: Decodable, Equatable { let interface: String?; let reconnecting: Bool }
    /// Only that there is one: the seconds it counts down are not a change.
    struct Reconnect: Decodable, Equatable { let limit: Int }
    struct Profile: Decodable, Equatable {
        let id: String
        let name: String
        let state: String
        let failureCause: String?
        let cleanup: Cleanup?
        let connection: Connection?
        var reconnect: Reconnect?

        /// No attempt runs, none is about to start by itself, and nothing is owed.
        var isAtRest: Bool { ["disconnected", "failed"].contains(state) && cleanup == nil && connection == nil && reconnect == nil }
    }
    let app: App
    let profiles: [Profile]
}

/// The app under check, and the tool that reports its state.
struct LiveTarget {
    static let bundleID = "io.github.vtmocanu.zeo-vpn-bar"
    let pid: pid_t
    let bundle: URL
    let tool: URL
    var toolPrefix: [String] = []
    /// The control socket `tool` talks to.
    let control: ControlEndpointLocation
    /// The rehearsal's own app, where a mistake can touch nothing of the user's.
    var isStandIn: Bool { !toolPrefix.isEmpty }
    /// Where this app keeps its profiles.
    let store: URL
    /// Its copies of imported certificates.
    var identities: URL { store.appendingPathComponent("identities") }

    /// The one running app at this path, with the `zeovpn` inside it.
    static func installed(_ bundle: URL) throws -> LiveTarget {
        let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
        guard running.count == 1, let found = running.first,
              found.bundleURL?.resolvingSymlinksInPath() == bundle.resolvingSymlinksInPath() else {
            throw LiveStop.failed("one-running-app-at-that-path-required")
        }
        guard let control = ControlEndpointLocation.standard() else { throw LiveStop.failed("no-control-socket-location") }
        return LiveTarget(pid: found.processIdentifier, bundle: bundle, tool: bundle.appendingPathComponent("Contents/Helpers/zeovpn"), control: control,
                          store: FileManager.default.homeDirectoryForCurrentUser
                              .appendingPathComponent("Library/Application Support/" + bundleID + "/ProfileStore"))
    }

    /// Every running process of a program with this file name, wherever it is:
    /// a second copy of the app counts too.
    static func processes(named name: String) -> Set<pid_t> {
        // Room for processes that start between the two calls.
        var pids = [pid_t](repeating: 0, count: max(0, Int(proc_listallpids(nil, 0))) + 256)
        let count = pids.withUnsafeMutableBytes { proc_listallpids($0.baseAddress, Int32($0.count)) }
        return Set(pids.prefix(max(0, Int(count))).filter { pid in
            var path = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
            let length = path.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
            return length > 0 && String(decoding: path.prefix(Int(length)), as: UTF8.self).hasSuffix("/" + name)
        })
    }

    /// Whether the app that is clicked is also the one that answers `tool`.
    var servesItsSocket: Bool {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = Array(control.socketPath.utf8)
        guard path.count < MemoryLayout.size(ofValue: address.sun_path) else { return false }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path) }
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        var peer: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        return connected == 0 && getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &peer, &length) == 0 && peer == pid
    }
}

/// An attempt a step started with a click. Only one that is provably this
/// run's is ever disconnected, and only once.
final class LiveAttempt {
    let profileID: String
    /// The profile right before the click; any change after it is the click's effect.
    fileprivate var before: LiveStatus.Profile?
    fileprivate(set) var clicked = false
    /// The app confirmed the click, on a profile that was at rest right before it.
    fileprivate(set) var confirmed = false
    /// It was told to stop, by the step's own click or by the clean-up.
    var asked = false
    /// The app was told not to reconnect after it.
    fileprivate var disarmed = false
    /// The step saw it end; whatever runs later is somebody else's.
    var ended = false
    fileprivate init(_ profileID: String) { self.profileID = profileID }
}

/// Everything a live step may use. Text read from the app stays in here: a
/// step compares it and reports a literal.
final class LiveContext {
    static let windowTitle = "Zeo VPN Bar"

    let clock: LiveClock
    let cleanUp: LiveCleanUp
    let pid: pid_t
    let app: AXUIElement
    private let target: LiveTarget
    var identities: URL { target.identities }
    var isStandIn: Bool { target.isStandIn }
    /// Whether the app that is clicked still is the one that answers `zeovpn`.
    var isAnswering: Bool { target.servesItsSocket }
    /// Set while the system's open dialog can be there: it shows the user's
    /// files, and may be exposed anywhere, so evidence then holds no window.
    var fileDialogMayBeOpen = false
    /// Private folder for screenshots; nil when none was given.
    private let evidence: URL?
    init(_ target: LiveTarget, evidence: URL?, clock: LiveClock, cleanUp: LiveCleanUp) {
        self.target = target
        pid = target.pid
        app = AXUIElementCreateApplication(pid)
        // The system-wide element sets the limit for every element.
        AXUIElementSetMessagingTimeout(AXUIElementCreateSystemWide(), 2)
        self.evidence = evidence
        self.clock = clock
        self.cleanUp = cleanUp
    }

    // MARK: Reading

    func value(_ element: AXUIElement, _ attribute: String) -> CFTypeRef? {
        var value: CFTypeRef?
        return AXUIElementCopyAttributeValue(element, attribute as CFString, &value) == .success ? value : nil
    }

    func string(_ element: AXUIElement, _ attribute: String) -> String? { value(element, attribute) as? String }

    func role(_ element: AXUIElement) -> String { string(element, kAXRoleAttribute) ?? "" }

    /// For telling what an element is: nil only when the app says there is no
    /// such text; a read that failed throws.
    func identity(_ element: AXUIElement, _ attribute: String) throws -> String? {
        var value: CFTypeRef?
        switch AXUIElementCopyAttributeValue(element, attribute as CFString, &value) {
        case .success: return value as? String
        case .noValue, .attributeUnsupported: return nil
        default: throw LiveStop.unreadable
        }
    }

    /// Empty only when the app says so; a read that failed throws.
    private func elements(_ element: AXUIElement, _ attribute: String) throws -> [AXUIElement] {
        var value: CFTypeRef?
        switch AXUIElementCopyAttributeValue(element, attribute as CFString, &value) {
        case .success:
            guard let found = value as? [AXUIElement] else { throw LiveStop.unreadable }
            return found
        case .noValue, .attributeUnsupported: return []
        default: throw LiveStop.unreadable
        }
    }

    func children(_ element: AXUIElement) throws -> [AXUIElement] { try elements(element, kAXChildrenAttribute) }

    /// The texts an element is known by: title, label, text value, and the
    /// element that labels it.
    func names(_ element: AXUIElement) -> [String] {
        var names = [kAXTitleAttribute, kAXDescriptionAttribute, kAXValueAttribute].compactMap { string(element, $0) }
        if let label = value(element, kAXTitleUIElementAttribute), CFGetTypeID(label) == AXUIElementGetTypeID() {
            names += [kAXTitleAttribute, kAXValueAttribute].compactMap { string(label as! AXUIElement, $0) }
        }
        return names.filter { !$0.isEmpty }
    }

    /// Depth first, in the order the app gives its elements.
    func descendants(_ root: AXUIElement, skipping roles: Set<String> = []) throws -> [AXUIElement] {
        var found: [AXUIElement] = []
        func visit(_ element: AXUIElement, _ depth: Int) throws {
            guard depth < 40, found.count < 2000 else { throw LiveStop.failed("too-many-elements") }
            try clock.check()
            for child in try children(element) {
                if !roles.isEmpty, roles.contains(try identity(child, kAXRoleAttribute) ?? "") { continue }
                found.append(child)
                try visit(child, depth + 1)
            }
        }
        try visit(root, 0)
        return found
    }

    /// The first element with this role and exact accessibility name.
    func find(_ role: String, _ name: String, in root: AXUIElement, skipping roles: Set<String> = []) throws -> AXUIElement? {
        try descendants(root, skipping: roles).first { self.role($0) == role && names($0).contains(name) }
    }

    func frame(_ element: AXUIElement) -> CGRect? {
        guard let position = value(element, kAXPositionAttribute), CFGetTypeID(position) == AXValueGetTypeID(),
              let size = value(element, kAXSizeAttribute), CFGetTypeID(size) == AXValueGetTypeID() else { return nil }
        var rect = CGRect.zero
        guard AXValueGetValue(position as! AXValue, .cgPoint, &rect.origin),
              AXValueGetValue(size as! AXValue, .cgSize, &rect.size) else { return nil }
        return rect
    }

    func isEnabled(_ element: AXUIElement) -> Bool { value(element, kAXEnabledAttribute) as? Bool ?? false }

    func isOn(_ toggle: AXUIElement) -> Bool? { (value(toggle, kAXValueAttribute) as? NSNumber)?.boolValue }

    // MARK: Acting

    /// True when the app confirmed it. An unconfirmed press can still take effect.
    @discardableResult
    func press(_ element: AXUIElement, _ reason: StaticString) throws -> Bool {
        try clock.check()
        guard isEnabled(element) else { throw LiveStop.failed(reason) }
        // A press that opens something can answer late although it worked; the
        // caller always waits for the result it expects.
        let code = AXUIElementPerformAction(element, kAXPressAction as CFString)
        guard code == .success || code == .cannotComplete else { throw LiveStop.failed(reason) }
        return code == .success
    }

    /// Sends a key to the app only, never to whatever is in front.
    func key(_ code: CGKeyCode, _ flags: CGEventFlags = []) throws {
        try clock.check()
        for down in [true, false] {
            guard let event = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down) else { throw LiveStop.blocked("key-event-unavailable") }
            event.flags = flags
            event.postToPid(pid)
            clock.sentInput()
        }
    }

    /// Focuses a field, secure ones included, and types into it as a person would.
    func type(_ text: String, into field: AXUIElement, _ reason: StaticString) throws {
        guard AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue) == .success else { throw LiveStop.failed(reason) }
        _ = try clock.wait(3, reason) { value(field, kAXFocusedAttribute) as? Bool == true ? true : nil }
        try send(text)
        // The app reads keys in its own time. Without this wait the next press
        // could come before the last characters. A secure field shows dots.
        let secure = string(field, kAXSubroleAttribute) == kAXSecureTextFieldSubrole
        _ = try clock.wait(3, "typed-text-missing") { () -> Bool? in
            guard let shown = string(field, kAXValueAttribute) else { return nil }
            return (secure ? shown.count == text.count : shown == text) ? true : nil
        }
    }

    /// Types into whatever has the keyboard in the app, and only there.
    func send(_ text: String) throws {
        for character in text {
            try clock.check()
            let units = Array(String(character).utf16)
            for down in [true, false] {
                guard let event = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: down) else { throw LiveStop.blocked("key-event-unavailable") }
                event.keyboardSetUnicodeString(stringLength: units.count, unicodeString: units)
                event.postToPid(pid)
                clock.sentInput()
            }
        }
    }

    // MARK: The app's windows

    /// Asked from the app itself: the workspace's own answer only changes
    /// while a run loop runs, and this check has none.
    var isInFront: Bool { value(app, kAXFrontmostAttribute) as? Bool ?? false }

    func windows() throws -> [AXUIElement] { try elements(app, kAXWindowsAttribute) }

    func mainWindow() throws -> AXUIElement? { try windows().first { try identity($0, kAXTitleAttribute) == Self.windowTitle } }

    func closeMainWindow() throws {
        guard let window = try mainWindow() else { return }
        guard let button = value(window, kAXCloseButtonAttribute), CFGetTypeID(button) == AXUIElementGetTypeID() else { throw LiveStop.failed("close-button-missing") }
        try press(button as! AXUIElement, "close-button")
        _ = try clock.wait(4, "window-did-not-close") { try mainWindow() == nil ? true : nil }
    }

    /// Asks this very process to open again, with the event a running app gets
    /// from macOS. It cannot start an app. Where macOS would first ask the user
    /// whether this program may send it, nothing is sent and nothing is asked.
    func askToOpenAgain() throws {
        try clock.check()
        guard target.servesItsSocket else { throw LiveStop.blocked("app-not-running") }
        let event = NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEReopenApplication),
            targetDescriptor: NSAppleEventDescriptor(processIdentifier: pid),
            returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID)
        )
        let doNotPrompt = NSAppleEventDescriptor.SendOptions(rawValue: UInt(kAEDoNotPromptForUserConsent))
        do { _ = try event.sendEvent(options: [.noReply, doNotPrompt], timeout: 1) } catch { throw LiveStop.blocked("open-event-not-allowed") }
    }

    /// Opens the running app once more, as Finder does. Asked right before:
    /// without this very process, macOS would start a new one.
    /// `inBackground` asks macOS to leave the app in front where it is.
    func openAgain(inBackground: Bool = false) throws {
        guard target.servesItsSocket else { throw LiveStop.blocked("app-not-running") }
        guard try tool(URL(fileURLWithPath: "/usr/bin/open"), (inBackground ? ["-g"] : []) + [target.bundle.path], reading: false, seconds: 8)?.exit == 0 else {
            throw LiveStop.blocked("open-command-failed")
        }
    }

    /// The app's processes, the clicked one among them.
    func appProcesses() throws -> Set<pid_t> {
        guard let program = Bundle(url: target.bundle)?.executableURL?.lastPathComponent else { throw LiveStop.blocked("app-program-unknown") }
        let found = LiveTarget.processes(named: program)
        guard found.contains(pid) else { throw LiveStop.failed("app-process-gone") }
        return found
    }

    /// The editor, which the main window shows as a sheet.
    func editor() throws -> AXUIElement? { try mainWindow().flatMap { try children($0).first { try identity($0, kAXRoleAttribute) == kAXSheetRole } } }

    // MARK: zeovpn

    private static let maximumOutput = 1_048_576

    /// Runs a tool to its end within the limit; nil if it did not end in time
    /// or its output was not complete. The output stays in memory, at most
    /// 1 MiB of it. Without `reading`, a process the tool leaves running
    /// cannot hold the output open.
    func tool(_ executable: URL, _ arguments: [String] = [], reading: Bool = true, seconds: Double) throws -> (exit: Int32, output: Data)? {
        try clock.check()
        let process = Process(), pipe = Pipe()
        process.executableURL = executable
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = reading ? pipe : FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        let descriptor = pipe.fileHandleForReading.fileDescriptor
        guard fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0, (try? process.run()) != nil else { return nil }
        let limit = clock.limit(seconds)
        var complete = !reading
        var output = Data()
        var buffer = [UInt8](repeating: 0, count: 65_536)
        func drain() {
            while !complete, output.count <= Self.maximumOutput, clock.time < limit {
                let count = read(descriptor, &buffer, buffer.count)
                if count == 0 { complete = true }
                guard count > 0 else { return }
                output.append(contentsOf: buffer[..<count])
            }
        }
        func end() {
            process.terminate()
            Thread.sleep(forTimeInterval: 0.3)
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
        }
        while process.isRunning {
            drain()
            do { try clock.check() } catch { end(); throw error }
            guard clock.time < limit, output.count <= Self.maximumOutput else { end(); return nil }
            Thread.sleep(forTimeInterval: 0.02)
        }
        while !complete, output.count <= Self.maximumOutput, clock.time < limit {
            drain()
            if !complete { Thread.sleep(forTimeInterval: 0.01) }
        }
        try clock.check()
        guard complete, output.count <= Self.maximumOutput, clock.time < limit else { return nil }
        return (process.terminationStatus, output)
    }

    private func zeovpn(_ arguments: [String], seconds: Double) throws -> (exit: Int32, output: Data)? {
        try tool(target.tool, target.toolPrefix + arguments, seconds: seconds)
    }

    /// A `zeovpn` command's JSON answer.
    func answer<T: Decodable>(_ type: T.Type, _ arguments: [String], seconds: Double = 5, _ reason: StaticString) throws -> T {
        guard let result = try zeovpn(arguments, seconds: seconds), result.exit == 0,
              let answer = try? JSONDecoder().decode(type, from: result.output) else { throw LiveStop.failed(reason) }
        return answer
    }

    func status() throws -> LiveStatus { try answer(LiveStatus.self, ["status", "--json"], "status-unavailable") }

    func profile(_ id: String) throws -> LiveStatus.Profile {
        guard let profile = try status().profiles.first(where: { $0.id == id }) else { throw LiveStop.failed("profile-missing") }
        return profile
    }

    @discardableResult
    func waitForState(_ id: String, _ states: Set<String>, seconds: Double, _ reason: StaticString) throws -> LiveStatus.Profile {
        try clock.wait(seconds, reason) {
            let profile = try profile(id)
            return states.contains(profile.state) ? profile : nil
        }
    }

    /// An attempt that is there before a step starts is not this run's to end.
    func requireAtRest(_ id: String) throws {
        guard try profile(id).isAtRest else { throw LiveStop.blocked("fixture-in-use") }
    }

    /// Clicks a control that connects a profile, which must be at rest right
    /// before. `register` adds the clean-up between the two.
    func startAttempt(_ id: String, by control: AXUIElement, _ reason: StaticString, register: (LiveAttempt) -> Void) throws -> LiveAttempt {
        let attempt = LiveAttempt(id)
        register(attempt)
        let before = try profile(id)
        guard before.isAtRest else { throw LiveStop.blocked("fixture-in-use") }
        attempt.before = before
        attempt.clicked = true
        do { attempt.confirmed = try press(control, reason) } catch {
            attempt.clicked = false
            throw error
        }
        guard attempt.confirmed else { throw LiveStop.blocked("connect-click-not-confirmed") }
        return attempt
    }

    /// Ends the attempt if it still runs, and any retry after it. When it
    /// cannot be told whose the running one is, or whether the click arrived,
    /// the profile is left alone and the clean-up fails. It fails too when the
    /// click never showed an effect: that may still come.
    func end(_ attempt: LiveAttempt) throws {
        guard attempt.clicked else { return }
        guard attempt.confirmed else { throw LiveStop.failed("attempt-may-not-be-ours") }
        var restSince: ContinuousClock.Instant?
        var seen = false
        _ = try clock.wait(14, "attempt-did-not-end") { () -> Bool? in
            let now = try profile(attempt.profileID)
            if now != attempt.before { seen = true }
            if now.isAtRest {
                if attempt.ended || seen {
                    // An automatic retry shows only a moment after a failure.
                    // At rest, a disconnect cancels it and does nothing else.
                    if !attempt.disarmed {
                        // It exits with 0 for a disconnected profile and 2 for a failed
                        // one; anything else means the app may not have done it.
                        let answer = try zeovpn(["disconnect", "--json", attempt.profileID], seconds: 8)
                        attempt.disarmed = [0, 2].contains(answer?.exit)
                        return nil
                    }
                    return true
                }
                let since = restSince ?? clock.time
                restSince = since
                guard clock.time < since.advanced(by: .seconds(4)) else { throw LiveStop.failed("click-without-a-known-effect") }
                return nil
            }
            restSince = nil
            if attempt.asked { return nil }
            guard !attempt.ended else { throw LiveStop.failed("running-attempt-may-not-be-ours") }
            attempt.asked = true
            _ = try zeovpn(["disconnect", "--json", attempt.profileID], seconds: 8)
            return nil
        }
        attempt.ended = true
    }

    // MARK: Evidence

    /// Saves what the app showed when a step did not pass: roles, labels and
    /// frames of its icon and windows, for at most three seconds. What is in a
    /// field is never read, and an open dialog is left out. It holds profile
    /// names, so it goes to the private folder only.
    func saveTree(_ step: StaticString) {
        // Never from the time that belongs to clean-up.
        guard let evidence, clock.hasSpare(4) else { return }
        let system = AXUIElementCreateSystemWide()
        AXUIElementSetMessagingTimeout(system, 0.2)
        defer { AXUIElementSetMessagingTimeout(system, 2) }
        var lines: [String] = []
        let end = clock.time.advanced(by: .seconds(3))
        func text(_ element: AXUIElement, _ attribute: String) -> String? { clock.time < end ? string(element, attribute) : nil }
        func visit(_ element: AXUIElement, _ depth: Int, sheets: Int = 0) {
            guard depth < 40, lines.count < 3000, let role = text(element, kAXRoleAttribute) else { return }
            let sheets = role == kAXSheetRole ? sheets + 1 : sheets
            // The editor is the only sheet; one on top of it is not the app's own.
            guard sheets < 2 else { return lines.append(String(repeating: "  ", count: depth) + "(another sheet)") }
            // Only plain text and switches have a value that is a label or a state.
            var texts = [text(element, kAXTitleAttribute), text(element, kAXDescriptionAttribute)].compactMap { $0 }
            if role == kAXStaticTextRole { texts += [text(element, kAXValueAttribute)].compactMap { $0 } }
            if role == kAXCheckBoxRole, clock.time < end { texts += [isOn(element).map { "\($0)" }].compactMap { $0 } }
            let place = clock.time < end ? frame(element).map { "\($0)" } ?? "-" : "-"
            lines.append(String(repeating: "  ", count: depth) + "\(role) \(text(element, kAXSubroleAttribute) ?? "") \(texts) \(place)")
            guard clock.time < end else { return }
            for child in (try? children(element)) ?? [] { visit(child, depth + 1, sheets: sheets) }
        }
        if let bar = value(app, "AXExtrasMenuBar"), CFGetTypeID(bar) == AXUIElementGetTypeID() { visit(bar as! AXUIElement, 0) }
        if fileDialogMayBeOpen { lines.append("(windows left out: an open dialog may be there)") } else if clock.time < end {
            for window in (try? windows()) ?? [] { visit(window, 0) }
        }
        FileManager.default.createFile(atPath: evidence.appendingPathComponent("tree-\(step).txt").path,
                                       contents: Data(lines.joined(separator: "\n").utf8), attributes: [.posixPermissions: 0o600])
    }

    /// Which kinds of elements have the keyboard, from the focused one up, and
    /// the app's windows. Roles only: an open dialog lists the user's files.
    func saveFocus(_ name: String) {
        guard let evidence, clock.hasSpare(4) else { return }
        // At most two seconds, whatever the app answers.
        let system = AXUIElementCreateSystemWide(), end = clock.time.advanced(by: .seconds(2))
        AXUIElementSetMessagingTimeout(system, 0.2)
        defer { AXUIElementSetMessagingTimeout(system, 2) }
        func kind(_ element: AXUIElement) -> String { role(element) + " " + (string(element, kAXSubroleAttribute) ?? "") }
        var lines = ["focused, going up:"], current = focused()
        while let element = current, lines.count < 40, clock.time < end {
            lines.append("  " + kind(element))
            current = value(element, kAXParentAttribute).flatMap { CFGetTypeID($0) == AXUIElementGetTypeID() ? ($0 as! AXUIElement) : nil }
        }
        lines.append("windows:")
        for window in clock.time < end ? (try? windows()) ?? [] : [] {
            guard clock.time < end else { break }
            lines.append("  " + kind(window))
            for child in ((try? children(window)) ?? []).prefix(40) where clock.time < end { lines.append("    " + kind(child)) }
        }
        FileManager.default.createFile(atPath: evidence.appendingPathComponent("focus-\(name).txt").path,
                                       contents: Data(lines.joined(separator: "\n").utf8), attributes: [.posixPermissions: 0o600])
    }

    // MARK: Screenshots

    /// One window of the app, never the screen.
    func capture(window: AXUIElement, as name: StaticString) throws {
        let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
        guard let frame = frame(window), let number = list.first(where: { info in
            guard info[kCGWindowOwnerPID as String] as? pid_t == pid,
                  let bounds = info[kCGWindowBounds as String] as? NSDictionary,
                  let rect = CGRect(dictionaryRepresentation: bounds as CFDictionary) else { return false }
            return abs(rect.minX - frame.minX) < 2 && abs(rect.minY - frame.minY) < 2
                && abs(rect.width - frame.width) < 2 && abs(rect.height - frame.height) < 2
        })?[kCGWindowNumber as String] as? Int else { throw LiveStop.blocked("window-not-on-screen") }
        try capture(["-o", "-l\(number)"], as: name)
    }

    /// Exactly the area of one element, for the menu bar icon.
    func capture(area element: AXUIElement, as name: StaticString) throws {
        guard let frame = frame(element)?.integral, frame.width > 0, frame.width <= 200, frame.height <= 60 else {
            throw LiveStop.blocked("icon-frame-unavailable")
        }
        try capture(["-R\(Int(frame.minX)),\(Int(frame.minY)),\(Int(frame.width)),\(Int(frame.height))"], as: name)
    }

    private func capture(_ arguments: [String], as name: StaticString) throws {
        guard let evidence else { throw LiveStop.blocked("no-evidence-folder") }
        guard CGPreflightScreenCaptureAccess() else { throw LiveStop.blocked("screen-recording-not-granted") }
        let file = evidence.appendingPathComponent("\(name).png")
        guard !FileManager.default.fileExists(atPath: file.path) else { throw LiveStop.blocked("evidence-file-exists") }
        guard let result = try tool(URL(fileURLWithPath: "/usr/sbin/screencapture"), ["-x"] + arguments + [file.path], reading: false, seconds: 3),
              result.exit == 0, FileManager.default.fileExists(atPath: file.path) else { throw LiveStop.blocked("screenshot-failed") }
    }
}
#endif
