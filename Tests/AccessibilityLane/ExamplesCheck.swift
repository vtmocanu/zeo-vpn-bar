#if DEBUG
import AppKit
import ApplicationServices
import Foundation

/// Checks on the demo mode's examples that need a real screen: quitting while a
/// check form is open, the mark of a failed check, the switch that hides a VPN,
/// and the line about shared addresses. Only on two stand-ins.
final class ExamplesCheck {
    private static let host = "intranet.example.com"
    private static let question = "Quit Zeo VPN Bar? Any unsaved changes will be lost."
    private static let failed = "1 check failed"
    private static let failedHost = "db.example.com"
    private static let otherHosts = [host, "wiki.example.com"]
    private static let hidden = "Backup Site"
    private static let shared = ["Work VPN", "Lab"]
    private static let sidebar: Set<String> = [kAXOutlineRole, kAXListRole]
    private static let links: Set<String> = [kAXButtonRole, "AXLink"]
    private static let returnKey: CGKeyCode = 36, escape: CGKeyCode = 53, q: CGKeyCode = 12

    /// The stand-in without a VPN, and the one with all examples.
    private let e: LiveContext
    private let x: LiveContext
    private let empty: SignInChild
    private let emptyPopover: PopoverDriver
    private let popover: PopoverDriver

    init(empty: SignInChild, _ e: LiveContext, examples x: LiveContext) {
        (self.empty, self.e, self.x) = (empty, e, x)
        emptyPopover = PopoverDriver(c: e)
        popover = PopoverDriver(c: x)
    }

    /// The check itself could not do its part; the app is not at fault.
    private func need<T>(_ c: LiveContext, _ seconds: Double, _ reason: StaticString, _ attempt: () throws -> T?) throws -> T {
        do { return try c.clock.wait(seconds, reason, for: attempt) } catch LiveStop.failed(let why) { throw LiveStop.blocked(why) }
    }

    func closePopovers() throws {
        try emptyPopover.leaveClosed()
        try popover.leaveClosed()
    }

    // MARK: ⌘Q while a check form is open above the sheet with the checks

    /// The sheets below an element, at any depth.
    private func sheets(_ c: LiveContext, in root: AXUIElement) throws -> [AXUIElement] {
        try c.descendants(root).filter { try c.identity($0, kAXRoleAttribute) == kAXSheetRole }
    }

    /// The one sheet with the form's own field and button and no sheet of its
    /// own. The sheet with the checks can count the form as a part of itself.
    private func form() throws -> AXUIElement? {
        guard let window = try e.mainWindow() else { return nil }
        let found = try sheets(e, in: window).filter { sheet in
            try e.find(kAXTextFieldRole, "Host", in: sheet) != nil && e.find(kAXButtonRole, "Add Check", in: sheet) != nil
                && sheets(e, in: sheet).isEmpty
        }
        return found.count == 1 ? found[0] : nil
    }

    private func hostField() throws -> AXUIElement? { try form().flatMap { try e.find(kAXTextFieldRole, "Host", in: $0) } }

    private func isAsked() throws -> Bool {
        guard let form = try form() else { return false }
        return try e.descendants(form).contains { e.names($0).contains(Self.question) }
    }

    /// ⌘Q, and the question where it belongs: once, in the form, which waits.
    private func ask() throws {
        if try !isAsked() {
            _ = try need(e, 3, "keyboard-not-in-the-form") { () -> Bool? in
                guard let form = try form(), let focused = e.focused() else { return nil }
                return e.isInside(focused, form) ? true : nil
            }
            try e.key(Self.q, .maskCommand)
        }
        _ = try e.clock.wait(3, "no-question-in-the-form") { try isAsked() ? true : nil }
        guard let window = try e.mainWindow(), let field = try hostField() else { throw LiveStop.failed("form-gone") }
        let answers = try e.descendants(window).filter { e.role($0) == kAXButtonRole && e.names($0).contains("Keep Editing") }
        guard answers.count == 1 else { throw LiveStop.failed("question-not-asked-once") }
        guard !e.isEnabled(field) else { throw LiveStop.failed("form-can-be-used-behind-the-question") }
        guard empty.said("quit").isEmpty else { throw LiveStop.failed("quit-without-an-answer") }
    }

    /// The question is gone, nothing was lost, and typing can go on.
    private func requireKept() throws {
        _ = try e.clock.wait(3, "question-stayed") { try isAsked() ? nil : true }
        guard let field = try hostField() else { throw LiveStop.failed("form-gone") }
        guard e.string(field, kAXValueAttribute) == Self.host else { throw LiveStop.failed("typed-text-lost") }
        _ = try e.clock.wait(3, "field-without-the-cursor") { () -> Bool? in
            guard let focused = e.focused(), let field = try hostField() else { return nil }
            return CFEqual(focused, field) ? true : nil
        }
        guard empty.said("quit").isEmpty else { throw LiveStop.failed("quit-without-an-answer") }
    }

    var quitting: [LiveStep] {
        [
            LiveStep(id: "check-form-opens", seconds: 40, needed: true) { [self] in
                _ = try need(e, 15, "icon-not-visible") { try emptyPopover.iconIsVisible() ? true : nil }
                empty.startLog()
                try emptyPopover.openMainWindow()
                let checks = try e.clock.wait(5, "checks-button-missing") { try e.mainWindow().flatMap { try e.find(kAXButtonRole, "Checks…", in: $0) } }
                try e.press(checks, "checks-button-not-pressable")
                let add = try e.clock.wait(5, "checks-sheet-did-not-open") { try e.editor().flatMap { try e.find(kAXButtonRole, "New Check…", in: $0) } }
                try e.press(add, "new-check-not-pressable")
                let field = try e.clock.wait(5, "check-form-did-not-open") { try hostField() }
                try e.type(Self.host, into: field, "host-not-focusable")
            },
            LiveStep(id: "command-q-escape-keeps-the-form", seconds: 12) { [self] in
                try ask()
                try e.key(Self.escape)
                try requireKept()
            },
            LiveStep(id: "command-q-return-keeps-the-form", seconds: 12) { [self] in
                try ask()
                try e.key(Self.returnKey)
                try requireKept()
            },
            LiveStep(id: "command-q-twice-is-no-answer", seconds: 12) { [self] in
                try ask()
                try e.key(Self.q, .maskCommand)
                // Long enough for a wrongly taken answer to show.
                Thread.sleep(forTimeInterval: 0.6)
                guard try isAsked() else { throw LiveStop.failed("question-gone") }
                guard empty.said("quit").isEmpty else { throw LiveStop.failed("quit-without-an-answer") }
                try e.key(Self.escape)
                try requireKept()
            },
            // Last: from here on the model takes no new attempt.
            LiveStep(id: "command-q-quit-quits", seconds: 12) { [self] in
                try ask()
                guard let quit = try form().flatMap({ try e.find(kAXButtonRole, "Quit", in: $0) }) else { throw LiveStop.failed("quit-button-missing") }
                try e.press(quit, "quit-button-not-pressable")
                _ = try e.clock.wait(3, "quit-did-nothing") { empty.said("quit").isEmpty ? nil : true }
                Thread.sleep(forTimeInterval: 0.3)
                guard empty.said("quit").count == 1 else { throw LiveStop.failed("quit-more-than-once") }
            },
        ]
    }

    // MARK: The examples

    private func contains(_ text: String, in root: AXUIElement, skipping roles: Set<String> = []) throws -> Bool {
        try x.descendants(root, skipping: roles).contains { x.names($0).contains(text) }
    }

    private func link(_ name: String, in root: AXUIElement) throws -> AXUIElement? {
        try x.descendants(root).first { Self.links.contains(x.role($0)) && x.names($0).contains(name) }
    }

    /// Clicks a line of the popover that opens the main window.
    private func follow(_ name: String, _ reason: StaticString) throws {
        _ = try popover.open()
        let found = try x.clock.wait(5, reason) { try popover.current().flatMap { try link(name, in: $0) } }
        guard let frame = x.frame(found) else { throw LiveStop.blocked("frame-unavailable") }
        let centre = CGPoint(x: frame.midX, y: frame.midY)
        try x.click(at: centre) { x.isInside(at: centre, found) }
        try popover.waitClosed("popover-stayed-open-after-the-line")
        _ = try x.clock.wait(8, "window-not-in-front") { try x.mainWindow() != nil && x.isInFront ? true : nil }
    }

    /// The page beside the sidebar has this text.
    private func waitPage(_ text: String, _ reason: StaticString) throws {
        _ = try x.clock.wait(8, reason) { try x.mainWindow().flatMap { try contains(text, in: $0, skipping: Self.sidebar) ? true : nil } }
    }

    private func select(_ name: String) throws {
        guard let window = try x.mainWindow(), let list = try x.descendants(window).first(where: { Self.sidebar.contains(x.role($0)) }),
              let row = try x.descendants(list).first(where: { try x.role($0) == kAXRowRole && contains(name, in: $0) }),
              AXUIElementSetAttributeValue(row, kAXSelectedAttribute as CFString, kCFBooleanTrue) == .success else {
            throw LiveStop.failed("sidebar-row-not-selectable")
        }
        try waitPage(name, "page-did-not-open")
    }

    private func iconSays(_ text: String) throws -> Bool { x.names(try popover.icon()).contains { $0.contains(text) } }

    /// A picture for a person to judge; without one the check goes on.
    private func picture(_ name: StaticString, _ take: () throws -> Void) throws {
        do { try take(); axReport("screenshot-\(name)", "pass", "ok") } catch LiveStop.blocked(let reason) { axReport("screenshot-\(name)", "blocked", "\(reason)") }
    }

    private func pictureOfPopover(_ name: StaticString) throws { try picture(name) { try x.capture(window: popover.open(), as: name) } }

    private func hasRow(_ name: String) throws -> Bool { try x.find(kAXCheckBoxRole, name + " connection", in: popover.open()) != nil }

    private func popupSwitch() throws -> AXUIElement? { try x.mainWindow().flatMap { try x.find(kAXCheckBoxRole, "Show in menu bar popup", in: $0) } }

    /// Sets the switch on the VPN's page and sees it there.
    private func showInPopover(_ shows: Bool) throws {
        try popover.openMainWindow()
        try select(Self.hidden)
        let toggle = try x.clock.wait(5, "hide-switch-missing") { try popupSwitch() }
        guard x.isOn(toggle) != shows else { return }
        try x.press(toggle, "hide-switch-not-pressable")
        _ = try x.clock.wait(3, "hide-switch-did-not-change") { try popupSwitch().flatMap { x.isOn($0) == shows ? true : nil } }
    }

    var examples: [LiveStep] {
        [
            LiveStep(id: "hide-switch", seconds: 35) { [self] in
                _ = try need(x, 15, "icon-not-visible") { try popover.iconIsVisible() ? true : nil }
                guard try !hasRow(Self.hidden), try contains("1 hidden", in: popover.open()) else { throw LiveStop.failed("hidden-vpn-is-listed") }
                let back = x.cleanUp.add("hide-switch-back") { [self] in try showInPopover(false) }
                try showInPopover(true)
                guard try hasRow(Self.hidden), try !contains("1 hidden", in: popover.open()) else { throw LiveStop.failed("shown-vpn-is-not-listed") }
                try back.run()
                guard try !hasRow(Self.hidden), try contains("1 hidden", in: popover.open()) else { throw LiveStop.failed("vpn-is-listed-after-hiding") }
            },
            LiveStep(id: "shared-address-line", seconds: 35) { [self] in
                #if ZEOVPN_ROUTE_SLICE
                let (first, second) = (Self.shared[0], Self.shared[1])
                func line() throws -> (page: String, other: String)? {
                    let texts = try x.descendants(popover.open()).flatMap(x.names)
                    for (page, other) in [(first, second), (second, first)]
                    where texts.contains(where: { $0.hasPrefix("\(page) and \(other) both have routes for some of the same addresses.") }) { return (page, other) }
                    return nil
                }
                let shown = try x.clock.wait(8, "shared-address-line-missing") { try line() }
                try pictureOfPopover("shared-address-line")
                try follow("Details about the shared addresses", "details-button-missing")
                try waitPage(shown.page, "wrong-page")
                try waitPage("Same addresses as " + shown.other, "shared-addresses-not-on-the-page")
                _ = try popover.open()
                let off = try x.clock.wait(3, "turn-off-button-missing") { try popover.current().flatMap { try link("Don't show again", in: $0) } }
                try x.press(off, "turn-off-button-not-pressable")
                _ = try x.clock.wait(3, "shared-address-line-stayed") { try line() == nil ? true : nil }
                // Only the line is off; the page still says it.
                try popover.close()
                try waitPage("Same addresses as " + shown.other, "shared-addresses-gone-from-the-page")
                #else
                throw LiveStop.blocked("build-without-routes")
                #endif
            },
            LiveStep(id: "failed-check-badge", seconds: 35) { [self] in
                _ = try x.clock.wait(5, "icon-does-not-say-it") { try iconSays(Self.failed) ? true : nil }
                try popover.close()
                try picture("icon-with-badge") { try x.capture(area: popover.icon(), as: "icon-with-badge") }
                try follow(Self.failed, "failed-check-line-missing")
                try waitPage("New Check…", "checks-page-did-not-open")
                /// The checks on the page, from one look: which hosts are
                /// named, and how many checks have a button to delete them.
                func listed() throws -> (hosts: Set<String>, count: Int) {
                    guard let window = try x.mainWindow() else { throw LiveStop.unreadable }
                    let seen = try x.descendants(window, skipping: Self.sidebar.union([kAXSheetRole]))
                    let names = seen.flatMap(x.names)
                    return (Set((Self.otherHosts + [Self.failedHost]).filter { host in names.contains { $0.contains(host) } }),
                            seen.filter { x.role($0) == kAXButtonRole && x.names($0).contains("Delete…") }.count)
                }
                _ = try x.clock.wait(3, "not-the-three-example-checks") {
                    let now = try listed()
                    return now.hosts.count == 3 && now.count == 3 ? true : nil
                }
                let delete = try x.clock.wait(3, "failed-check-row-missing") { () -> AXUIElement? in
                    guard let window = try x.mainWindow() else { return nil }
                    // Known by the host, and with one check's buttons only.
                    let buttons = try x.descendants(window, skipping: Self.sidebar).compactMap { row -> AXUIElement? in
                        guard x.names(row).contains(where: { $0.contains(Self.failedHost) }) else { return nil }
                        let found = try x.descendants(row).filter { x.role($0) == kAXButtonRole && x.names($0).contains("Delete…") }
                        return found.count == 1 ? found[0] : nil
                    }
                    guard let first = buttons.first, buttons.allSatisfy({ CFEqual($0, first) }) else { return nil }
                    return first
                }
                try x.press(delete, "delete-not-pressable")
                func question() throws -> AXUIElement? {
                    guard let window = try x.mainWindow() else { return nil }
                    let questions = try sheets(x, in: window).filter { try x.find(kAXButtonRole, "Delete Check", in: $0) != nil }
                    guard questions.count == 1 else { return nil }
                    // It must name the check that failed, and no other.
                    guard try x.descendants(questions[0]).contains(where: { x.names($0).contains { $0.contains(Self.failedHost) } }) else {
                        throw LiveStop.failed("delete-question-about-another-check")
                    }
                    return questions[0]
                }
                _ = try x.clock.wait(3, "delete-question-missing", for: question)
                // The question slides in. Its button counts once the question
                // stood still between two looks.
                var place: CGRect?
                _ = try x.clock.wait(5, "delete-question-does-not-stand-still") { () -> Bool? in
                    let now = try question().flatMap(x.frame)
                    defer { place = now }
                    return now != nil && now == place ? true : nil
                }
                let confirm = try x.clock.wait(3, "delete-check-switched-off") { () -> AXUIElement? in
                    guard let button = try question().flatMap({ try x.find(kAXButtonRole, "Delete Check", in: $0) }), x.isEnabled(button) else { return nil }
                    return button
                }
                // The button goes with its question, so the answer to a press
                // proves nothing: it is noted, and the result decides. When the
                // press did nothing, a click as a person makes it follows, once.
                try x.clock.check()
                let answer = AXUIElementPerformAction(confirm, kAXPressAction as CFString)
                var worked = true
                do { _ = try x.clock.wait(2, "still-asked") { try x.mainWindow().flatMap { try sheets(x, in: $0).isEmpty ? true : nil } } } catch LiveStop.failed { worked = false }
                axReport("delete-check-press", worked ? "pass" : "fail", "\(worked ? "question-closed" : "no-effect-within-2s") code \(answer.rawValue)")
                if !worked {
                    guard try listed().hosts.contains(Self.failedHost) else { throw LiveStop.failed("deleted-but-the-question-stayed") }
                    let button = try x.clock.wait(3, "delete-check-gone-before-the-click") { try question().flatMap { try x.find(kAXButtonRole, "Delete Check", in: $0) } }
                    guard let frame = x.frame(button) else { throw LiveStop.blocked("frame-unavailable") }
                    let centre = CGPoint(x: frame.midX, y: frame.midY)
                    try x.click(at: centre) { x.isInside(at: centre, button) }
                }
                _ = try x.clock.wait(3, "delete-question-stayed") { try x.mainWindow().flatMap { try sheets(x, in: $0).isEmpty ? true : nil } }
                // That check is gone, and only that one.
                _ = try x.clock.wait(3, "failed-check-stayed") { try listed().hosts.contains(Self.failedHost) ? nil : true }
                Thread.sleep(forTimeInterval: 0.3)
                let left = try x.clock.wait(3, "checks-unreadable") { try listed() }
                guard left.hosts == Set(Self.otherHosts), left.count == 2 else { throw LiveStop.failed("other-checks-changed") }
                // After a click it stays open which of the two deleted it.
                axReport("delete-check-result", "pass", worked ? "deleted-after-press" : "deleted-after-press-and-fallback-click")
                // The mark goes with the check that failed.
                _ = try x.clock.wait(3, "icon-still-says-it") { try iconSays("check failed") ? nil : true }
                try picture("icon-without-badge") { try x.capture(area: popover.icon(), as: "icon-without-badge") }
                guard try link(Self.failed, in: popover.open()) == nil else { throw LiveStop.failed("failed-check-line-stayed") }
            },
        ]
    }
}

extension LiveCheck {
    /// Runs the checks on the examples against two programs of its own.
    static func examples(evidence: URL?) -> LiveExit {
        if let evidence, !isPrivateFolder(evidence) { return .notReady }
        return withStandIns { folder, clock, start in
            func child(_ name: String) -> SignInChild? {
                let own = folder.url.appendingPathComponent(SignInCheck.folderPrefix + name)
                guard (try? makeOwnFolder(own)) != nil else { return nil }
                return start(["--examples-host", own.path, name])
            }
            guard let empty = child("empty"), let examples = child("examples"), areReady([empty, examples]) else { return .notReady }
            let cleanUp = LiveCleanUp()
            let check = ExamplesCheck(empty: empty, standIn(empty, folder, clock, cleanUp), examples: standIn(examples, folder, clock, cleanUp, evidence: evidence))
            cleanUp.add("popover-left-open") { try check.closePopovers() }
            let report: LiveRunner.Report = { axReport("\($0)", $1, $2) }
            func run(_ steps: [LiveStep]) -> LiveExit { LiveRunner.run(steps, clock: clock, cleanUp: cleanUp, secondsEach: cleanUpSecondsEach, report: report) }
            // The two parts have nothing in common, so one can fail alone.
            var result = run(check.quitting)
            if [.passed, .checksFailed].contains(result) {
                let second = run(check.examples)
                if second != .passed { result = second }
            }
            return finish(result, clock, cleanUp, report)
        }
    }
}
#endif
