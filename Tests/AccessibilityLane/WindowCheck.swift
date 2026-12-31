#if DEBUG
import AppKit
import ApplicationServices
import Foundation

/// The checks of the popover, the main window, the reconnect and the icon that
/// need no VPN of the user's (issue #52), in parts that each fit into one run.
/// Only on a stand-in.
final class WindowCheck {
    enum Part: String, CaseIterable {
        case cards, reconnect, many, icon, light, dark, setup

        var scene: WindowScene {
            switch self {
            case .cards: .cards
            case .reconnect, .icon: .reconnect
            case .many: .many
            case .light, .dark: .examples
            case .setup: .empty
            }
        }
    }

    static let passwordLabel = "Login password", codeLabel = "Code"
    private static let sidebar: Set<String> = [kAXOutlineRole, kAXListRole]
    private static let returnKey: CGKeyCode = 36, escape: CGKeyCode = 53, tab: CGKeyCode = 48, q: CGKeyCode = 12, o: CGKeyCode = 31
    private static let quitQuestion = "Quit Zeo VPN Bar? This disconnects "

    private let c: LiveContext
    private let host: SignInChild
    private let popover: PopoverDriver
    private let part: Part
    private let wantsPictures: Bool
    private var missingPictures = 0
    private var names: [String] { part.scene.names }
    private var told = 0

    init(_ c: LiveContext, host: SignInChild, part: Part, wantsPictures: Bool) {
        (self.c, self.host, self.part, self.wantsPictures) = (c, host, part, wantsPictures)
        popover = PopoverDriver(c: c)
    }

    func closePopover() throws { try popover.leaveClosed() }

    var steps: [LiveStep] {
        let ready = LiveStep(id: "icon-ready", seconds: 20, needed: true) { [self] in
            do { _ = try c.clock.wait(15, "icon-not-visible") { try popover.iconIsVisible() ? true : nil } } catch LiveStop.failed(let reason) {
                popover.noteIconPlace()
                throw LiveStop.blocked(reason)
            }
        }
        return [ready] + (switch part {
        case .cards: cards
        case .reconnect: reconnect
        case .many: many
        case .icon: icon
        case .light, .dark: pictures
        case .setup: setup
        }) + [LiveStep(id: "all-pictures-taken", seconds: 5) { [self] in
            guard missingPictures == 0 else { throw LiveStop.blocked("a-picture-is-missing") }
        }]
    }

    // MARK: The stand-in

    /// Tells the stand-in something and waits until it is done.
    private func tell(_ line: String) throws {
        told += 1
        let number = told
        host.tell(line)
        do { _ = try c.clock.wait(8, "stand-in-did-not-answer") { host.value("done").map { $0 >= number } == true ? true : nil } } catch LiveStop.failed(let reason) {
            throw LiveStop.blocked(reason)
        }
        guard host.value("unknown-command") == nil else { throw LiveStop.blocked("stand-in-does-not-know-this") }
    }

    private func index(_ name: String) -> Int { names.firstIndex(of: name) ?? -1 }
    private func starts(_ name: String) -> Int { host.value("start-\(index(name))") ?? 0 }

    private func waitStarts(_ name: String, _ count: Int, _ reason: StaticString) throws {
        _ = try c.clock.wait(5, reason) { starts(name) >= count ? true : nil }
        // Long enough for a second attempt that nobody asked for.
        Thread.sleep(forTimeInterval: 0.8)
        try c.clock.check()
        guard starts(name) == count else { throw LiveStop.failed("more-attempts-than-asked-for") }
    }

    // MARK: Reading the window

    /// What is beside the sidebar.
    private func page() throws -> [AXUIElement] {
        guard let window = try c.mainWindow() else { return [] }
        return try c.descendants(window, skipping: Self.sidebar)
    }

    private func pageHas(_ text: String) throws -> Bool { try page().contains { c.names($0).contains(text) } }

    private func waitPage(_ text: String, _ reason: StaticString) throws { _ = try c.clock.wait(8, reason) { try pageHas(text) ? true : nil } }

    private func card() throws -> AXUIElement? { try page().first { c.names($0).contains("Status") } }

    /// Texts of the card at the top of the page, titles and buttons included.
    private func cardTexts() throws -> [String] { try card().map { try c.descendants($0).flatMap(c.names) } ?? [] }

    private func waitCard(_ text: String, seconds: Double = 6, _ reason: StaticString) throws {
        _ = try c.clock.wait(seconds, reason) { try cardTexts().contains { $0.hasPrefix(text) } ? true : nil }
    }

    private func cardButton(_ name: String, _ reason: StaticString) throws -> AXUIElement {
        try c.clock.wait(5, reason) { () -> AXUIElement? in
            guard let button = try card().flatMap({ try c.find(kAXButtonRole, name, in: $0) }), c.isEnabled(button) else { return nil }
            return button
        }
    }

    private func pressCard(_ name: String, _ reason: StaticString) throws { try c.press(cardButton(name, reason), reason) }

    private func list() throws -> AXUIElement {
        guard let window = try c.mainWindow(), let list = try c.descendants(window).first(where: { Self.sidebar.contains(c.role($0)) }) else { throw LiveStop.unreadable }
        return list
    }

    /// Rows of the sidebar with this name, last ones last.
    private func rows(_ name: String) throws -> [AXUIElement] {
        try c.descendants(list()).filter { row in
            try c.role(row) == kAXRowRole && c.descendants(row).contains { c.names($0).contains(name) }
        }
    }

    private func sidebarSays(_ name: String, _ state: String) throws -> Bool {
        try rows(name).contains { row in
            try c.descendants(row).contains { c.names($0).contains(name) && c.names($0).contains { $0.hasPrefix(state) } }
        }
    }

    private func waitSidebar(_ name: String, _ state: String, _ reason: StaticString) throws {
        _ = try c.clock.wait(5, reason) { try sidebarSays(name, state) ? true : nil }
    }

    /// Selects a VPN, or one of the app's own pages, which come last.
    private func select(_ name: String, showing part: String? = nil) throws {
        guard let row = try rows(name).last,
              AXUIElementSetAttributeValue(row, kAXSelectedAttribute as CFString, kCFBooleanTrue) == .success else {
            throw LiveStop.failed("sidebar-row-not-selectable")
        }
        try waitPage(part ?? name, "page-did-not-open")
    }

    private func openWindow() throws { if try c.mainWindow() == nil || !c.isInFront { try popover.openMainWindow() } }

    /// The card, the sidebar and the popover say the same.
    private func requireEverywhere(_ name: String, card title: String, sidebar line: String, isOn: Bool) throws {
        try waitCard(title, "card-does-not-say-it")
        try waitSidebar(name, line, "sidebar-does-not-say-it")
        _ = try popover.open()
        _ = try c.clock.wait(5, "popover-does-not-say-it") { () -> Bool? in
            guard let open = try popover.current(), let toggle = try c.find(kAXCheckBoxRole, name + " connection", in: open) else { return nil }
            return c.isOn(toggle) == isOn ? true : nil
        }
        try popover.close()
    }

    /// A picture for a person to judge. Without one the check goes on, and the
    /// part does not pass at the end.
    private func picture(_ name: StaticString, _ take: () throws -> Void) throws {
        guard wantsPictures else { return }
        do { try take(); axReport("screenshot-\(name)", "pass", "ok") } catch LiveStop.blocked(let reason) {
            missingPictures += 1
            axReport("screenshot-\(name)", "blocked", "\(reason)")
        }
    }

    private func pictureOfWindow(_ name: StaticString) throws {
        // The page moves for a moment after a change.
        Thread.sleep(forTimeInterval: 0.4)
        try picture(name) {
            guard let window = try c.mainWindow() else { throw LiveStop.blocked("window-not-there") }
            try c.capture(window: window, as: name)
        }
    }

    private func pictureOfPopover(_ name: StaticString) throws { try picture(name) { try c.capture(window: popover.open(), as: name) } }

    private func field(_ label: String, _ reason: StaticString) throws -> AXUIElement {
        try c.clock.wait(5, reason) { try page().first { c.role($0) == kAXTextFieldRole && c.names($0).contains(label) } }
    }

    private func sheet(having button: String) throws -> AXUIElement? {
        guard let window = try c.mainWindow() else { return nil }
        return try c.descendants(window).first { try c.identity($0, kAXRoleAttribute) == kAXSheetRole && c.find(kAXButtonRole, button, in: $0) != nil }
    }

    /// Return answers whatever has the keyboard, so that is looked at right before.
    private func returnKey(if isExpected: Bool) throws {
        guard isExpected else { throw LiveStop.blocked("keyboard-is-elsewhere") }
        try c.key(Self.returnKey)
    }

    // MARK: cards

    private var cards: [LiveStep] {
        let plain = WindowScene.plain, password = WindowScene.password, asking = WindowScene.question, wrongPin = WindowScene.wrongPin
        return [
            LiveStep(id: "connect-and-disconnect-from-the-card", seconds: 30) { [self] in
                try openWindow()
                try select(plain)
                try requireEverywhere(plain, card: "Disconnected", sidebar: "Disconnected", isOn: false)
                try pressCard("Connect", "connect-missing")
                try requireEverywhere(plain, card: "Connected", sidebar: "Connected", isOn: true)
                try pressCard("Disconnect", "disconnect-missing")
                try requireEverywhere(plain, card: "Disconnected", sidebar: "Disconnected", isOn: false)
                guard starts(plain) == 1 else { throw LiveStop.failed("more-attempts-than-asked-for") }
            },
            LiveStep(id: "enter-leads-to-the-password", seconds: 30) { [self] in
                _ = try popover.open()
                let toggle = try popover.control(kAXCheckBoxRole, password + " connection", "switch-missing")
                try c.press(toggle, "switch-not-pressable")
                _ = try popover.control(kAXButtonRole, "Enter, " + password, "enter-missing")
                try pictureOfPopover("popover-needs-credentials")
                try popover.click(kAXButtonRole, "Enter, " + password, "enter-missing")
                try popover.waitClosed("popover-stayed-open-after-enter")
                try waitCard("Needs credentials", "no-prompt-in-the-card")
                let entry = try field(Self.passwordLabel, "password-field-missing")
                guard starts(password) == 0 else { throw LiveStop.failed("started-without-a-password") }
                try c.type("not-a-secret", into: entry, "password-field-not-focusable")
                try pictureOfWindow("card-password")
                try pressCard("Submit", "submit-missing")
                try waitCard("Connected", "password-did-not-connect")
                try waitStarts(password, 1, "password-did-not-connect")
                try pressCard("Disconnect", "disconnect-missing")
                try waitCard("Disconnected", "did-not-disconnect")
            },
            LiveStep(id: "cancel-ends-the-password", seconds: 20) { [self] in
                try openWindow()
                try select(password)
                let before = starts(password)
                try pressCard("Connect", "connect-missing")
                try waitCard("Needs credentials", "no-prompt-in-the-card")
                try c.press(c.clock.wait(3, "cancel-missing") { try c.mainWindow().flatMap { try c.find(kAXButtonRole, "Cancel", in: $0, skipping: Self.sidebar) } }, "cancel-not-pressable")
                _ = try cardButton("Connect", "attempt-did-not-end")
                try waitStarts(password, before, "attempt-did-not-end")
            },
            LiveStep(id: "server-question", seconds: 30) { [self] in
                try openWindow()
                try select(asking)
                host.startLog()
                try pressCard("Connect", "connect-missing")
                try waitCard("Server asks a question", "no-question-in-the-card")
                try pictureOfWindow("card-question")
                let code = try field(Self.codeLabel, "code-field-missing")
                try c.type("123456", into: code, "code-field-not-focusable")
                // Return is never an answer to the server.
                try returnKey(if: c.focused().map { CFEqual($0, code) } == true)
                Thread.sleep(forTimeInterval: 0.6)
                guard host.said("answer").isEmpty else { throw LiveStop.failed("return-sent-the-answer") }
                try pressCard("Submit", "submit-missing")
                try waitCard("Connected", "answer-did-not-connect")
                guard host.said("answer").count == 1 else { throw LiveStop.failed("answer-not-sent-once") }
                try pressCard("Disconnect", "disconnect-missing")
                try waitCard("Disconnected", "did-not-disconnect")
                try pressCard("Connect", "connect-missing")
                try waitCard("Server asks a question", "no-second-question")
                try pressCard("Cancel", "cancel-missing")
                _ = try cardButton("Connect", "attempt-did-not-end")
                guard host.said("answer").count == 1 else { throw LiveStop.failed("cancel-sent-an-answer") }
            },
            LiveStep(id: "wrong-pin-and-try-again", seconds: 20) { [self] in
                try openWindow()
                try select(wrongPin)
                try pressCard("Connect", "connect-missing")
                try waitCard("The server's public key failed this profile's pin check", "pin-text-missing")
                try waitStarts(wrongPin, 1, "no-attempt")
                try pictureOfWindow("card-wrong-pin")
                try pressCard("Try again", "try-again-missing")
                try waitStarts(wrongPin, 2, "try-again-did-nothing")
                try waitCard("The server's public key failed this profile's pin check", "pin-text-missing-after-try-again")
            },
            // Last: it takes a VPN away.
            LiveStep(id: "delete-names-the-vpn", seconds: 25) { [self] in
                try openWindow()
                try select(wrongPin)
                let delete = try c.clock.wait(3, "delete-missing") { try page().first { c.role($0) == kAXButtonRole && c.names($0).contains("Delete…") } }
                // Out of view at the end of the page; a press needs no place.
                try c.press(delete, "delete-not-pressable")
                func asked() throws -> AXUIElement? { try sheet(having: "Delete Profile") }
                let question = try c.clock.wait(4, "delete-question-missing", for: asked)
                guard try c.descendants(question).contains(where: { c.names($0).contains("Delete \(wrongPin)?") }) || c.names(question).contains("Delete \(wrongPin)?") else {
                    throw LiveStop.failed("delete-question-without-the-name")
                }
                // It slides in. Its button counts once it stood still.
                var place: CGRect?
                _ = try c.clock.wait(4, "delete-question-does-not-stand-still") { () -> Bool? in
                    let now = try asked().flatMap(c.frame)
                    defer { place = now }
                    return now != nil && now == place ? true : nil
                }
                try pictureOfWindow("delete-question")
                guard let confirm = try c.find(kAXButtonRole, "Delete Profile", in: question) else { throw LiveStop.blocked("delete-button-unreadable") }
                // The question closes under the press, which can then answer
                // with an error although it worked; the list below decides.
                do { try c.press(confirm, "delete-not-pressable") } catch LiveStop.failed {}
                _ = try c.clock.wait(6, "vpn-stayed-in-the-list") { try asked() == nil && rows(wrongPin).isEmpty ? true : nil }
                Thread.sleep(forTimeInterval: 0.5)
                guard try card() == nil else { throw LiveStop.failed("another-vpn-got-selected") }
                guard try [plain, password, asking].allSatisfy({ try rows($0).count == 1 }) else { throw LiveStop.failed("another-vpn-is-gone") }
            },
        ]
    }

    // MARK: reconnect

    /// Connects a VPN from the stand-in and ends its connection with the
    /// gateways stopped; the pause before the first try then lasts until told.
    private func dropAndWait(_ name: String) throws {
        try tell("pace held")
        try tell("gateways 1")
        try openWindow()
        try select(name)
        try tell("connect \(index(name))")
        try waitCard("Connected", "did-not-connect")
        try tell("gateways 0")
        try tell("drop \(index(name))")
        try waitCard("Reconnecting, try 1 of 5", "no-countdown-in-the-card")
    }

    /// The retry is off: no try comes when the pause is let go, and no lease is held.
    private func requireNoRetry(_ name: String) throws {
        let before = starts(name)
        _ = try c.clock.wait(5, "retry-did-not-end") { try cardTexts().contains { $0.hasPrefix("Reconnecting") } ? nil : true }
        try tell("gateways 1")
        try tell("pace fast")
        Thread.sleep(forTimeInterval: 1.5)
        try c.clock.check()
        guard starts(name) == before else { throw LiveStop.failed("a-try-came-after-the-cancel") }
        _ = try c.clock.wait(3, "lease-left") { host.value("leases") == 0 ? true : nil }
        guard try cancelled(name) else { throw LiveStop.failed("state-still-says-a-retry") }
    }

    private func cancelled(_ name: String) throws -> Bool { try c.status().profiles.first { $0.name == name }?.isAtRest == true }

    private var reconnect: [LiveStep] {
        [
            LiveStep(id: "gateway-lost-and-back", seconds: 30) { [self] in
                let name = names[0]
                try dropAndWait(name)
                try waitSidebar(name, "Reconnecting, try 1 of 5", "sidebar-does-not-say-it")
                for (look, window, menu): (String, StaticString, StaticString) in [("light", "card-waiting-light", "popover-waiting-light"), ("dark", "card-waiting-dark", "popover-waiting-dark")] {
                    try tell("look " + look)
                    try pictureOfWindow(window)
                    try pictureOfPopover(menu)
                    guard try popover.current().map({ try c.descendants($0).contains { c.names($0).contains { $0.contains("Reconnecting, try 1 of 5") } } }) == true else {
                        throw LiveStop.failed("popover-does-not-say-it")
                    }
                    try popover.close()
                }
                try tell("gateways 1")
                try tell("pace fast")
                try waitCard("Connected", "did-not-reconnect")
                try waitStarts(name, 2, "no-new-attempt")
                try tell("disconnect \(index(name))")
                try waitCard("Disconnected", "did-not-disconnect")
            },
            LiveStep(id: "cancel-in-the-card", seconds: 20) { [self] in
                try dropAndWait(names[1])
                try pressCard("Cancel reconnecting", "cancel-missing")
                try requireNoRetry(names[1])
            },
            LiveStep(id: "cancel-in-the-popover", seconds: 20) { [self] in
                try dropAndWait(names[2])
                try popover.press("Cancel, " + names[2], "cancel-missing")
                try popover.close()
                try requireNoRetry(names[2])
            },
            LiveStep(id: "cancel-by-command", seconds: 20) { [self] in
                try dropAndWait(names[3])
                guard let id = try c.status().profiles.first(where: { $0.name == names[3] })?.id else { throw LiveStop.blocked("profile-unknown") }
                try c.disconnectByCommand(id)
                try requireNoRetry(names[3])
            },
            // The VPN of the cancel in the card: its next sequence starts anew.
            LiveStep(id: "connect-during-a-pause-starts-once", seconds: 20) { [self] in
                let name = names[1]
                try dropAndWait(name)
                let before = starts(name)
                try tell("gateways 1")
                try pressCard("Connect", "connect-missing")
                try waitCard("Connected", "did-not-connect")
                try tell("pace fast")
                try waitStarts(name, before + 1, "no-new-attempt")
                try tell("disconnect \(index(name))")
                try waitCard("Disconnected", "did-not-disconnect")
            },
            LiveStep(id: "gives-up-after-five-tries", seconds: 25) { [self] in
                let name = names[4]
                try dropAndWait(name)
                host.startLog()
                try tell("pace fast")
                try waitCard("Gave up after 5 tries", seconds: 15, "did-not-give-up")
                try waitStarts(name, 6, "not-five-tries")
                // The first pause was asked for before the log began.
                guard host.said("pause") == [5, 15, 30, 60] else { throw LiveStop.failed("pauses-do-not-grow-as-planned") }
                _ = try c.clock.wait(3, "lease-left") { host.value("leases") == 0 ? true : nil }
                try pictureOfWindow("card-gave-up")
            },
        ]
    }

    // MARK: many

    private func isWhole(_ element: AXUIElement, in window: AXUIElement) -> Bool {
        guard let inner = c.frame(element), let outer = c.frame(window), inner.width > 0, inner.height > 0 else { return false }
        return outer.insetBy(dx: -1, dy: -1).contains(inner) && c.isInside(at: CGPoint(x: inner.midX, y: inner.midY), element)
    }

    private func asksToQuit() throws -> Bool {
        guard let open = try popover.current() else { return false }
        return try c.descendants(open).contains { c.names($0).contains { $0.hasPrefix(Self.quitQuestion) } }
    }

    /// Asked from the app: which of its windows gets the keys.
    private func popoverHasTheKeyboard() throws -> Bool {
        guard let open = try popover.current(), let key = c.value(c.app, kAXFocusedWindowAttribute) else { return false }
        return CFEqual(key, open)
    }

    private func askToQuit() throws {
        _ = try popover.open()
        try c.key(Self.q, .maskCommand)
        _ = try c.clock.wait(3, "no-quit-question") { try asksToQuit() ? true : nil }
        // Long enough for a wrongly taken answer to show.
        Thread.sleep(forTimeInterval: 0.4)
        guard host.said("quit").isEmpty else { throw LiveStop.failed("quit-without-an-answer") }
    }

    private var many: [LiveStep] {
        [
            LiveStep(id: "popover-rows-scroll", seconds: 25) { [self] in
                let open = try popover.open()
                let first = try popover.control(kAXCheckBoxRole, names[0] + " connection", "first-row-missing")
                let last = try popover.control(kAXCheckBoxRole, names[names.count - 1] + " connection", "last-row-missing")
                func requireFrame() throws {
                    for name in ["New profile", "Open Zeo VPN Bar…", "Quit"] {
                        guard isWhole(try popover.control(kAXButtonRole, name, "button-missing"), in: open) else { throw LiveStop.failed("button-out-of-view") }
                    }
                }
                guard isWhole(first, in: open), !isWhole(last, in: open) else { throw LiveStop.failed("rows-do-not-overflow") }
                try requireFrame()
                try pictureOfPopover("popover-many-top")
                guard AXUIElementPerformAction(last, "AXScrollToVisible" as CFString) == .success else { throw LiveStop.blocked("row-cannot-be-scrolled-to") }
                _ = try c.clock.wait(3, "last-row-stays-out-of-view") { isWhole(last, in: open) ? true : nil }
                try requireFrame()
                try pictureOfPopover("popover-many-end")
                try popover.close()
            },
            LiveStep(id: "tab-reaches-the-controls", seconds: 25) { [self] in
                _ = try popover.open()
                var seen: Set<String> = []
                let wanted: Set<String> = ["New profile", names[0] + " connection", names[names.count - 1] + " connection", "Open Zeo VPN Bar…", "Quit"]
                for _ in 0..<(names.count + 8) where !wanted.isSubset(of: seen) {
                    try c.key(Self.tab)
                    Thread.sleep(forTimeInterval: 0.12)
                    if let focused = c.focused() { seen.formUnion(c.names(focused)) }
                }
                // Where macOS moves the keyboard to buttons only with a setting
                // of the user's, nothing here can be told.
                guard !seen.isDisjoint(with: wanted) else { throw LiveStop.blocked("tab-moves-to-no-control") }
                guard wanted.isSubset(of: seen) else { throw LiveStop.failed("tab-leaves-a-control-out") }
                try popover.close()
            },
            LiveStep(id: "command-o-opens-the-window", seconds: 20) { [self] in
                _ = try popover.open()
                try c.key(Self.o, .maskCommand)
                try popover.waitClosed("popover-stayed-open-after-command-o")
                _ = try c.clock.wait(8, "window-not-in-front") { try c.mainWindow() != nil && c.isInFront ? true : nil }
            },
            LiveStep(id: "new-profile-in-the-smallest-window", seconds: 20) { [self] in
                try openWindow()
                guard let window = try c.mainWindow() else { throw LiveStop.unreadable }
                var size = CGSize(width: 100, height: 100)
                guard let value = AXValueCreate(.cgSize, &size), AXUIElementSetAttributeValue(window, kAXSizeAttribute as CFString, value) == .success else {
                    throw LiveStop.blocked("window-cannot-be-resized")
                }
                Thread.sleep(forTimeInterval: 0.6)
                guard let frame = c.frame(window), frame.width > 100 || frame.height > 100 else { throw LiveStop.failed("window-without-a-smallest-size") }
                let add = try c.clock.wait(3, "new-profile-missing") { try c.find(kAXButtonRole, "New Profile", in: window) }
                guard isWhole(add, in: window) else { throw LiveStop.failed("new-profile-out-of-view") }
                try pictureOfWindow("window-smallest")
            },
            // Last: from the quit on the model takes no new attempt.
            LiveStep(id: "quit-question-in-the-popover", seconds: 30) { [self] in
                try tell("connect 0")
                _ = try c.clock.wait(5, "did-not-connect") { try c.status().profiles.first?.state == "connected" ? true : nil }
                host.startLog()
                try askToQuit()
                guard try c.descendants(popover.open()).contains(where: { c.names($0).contains { $0.hasPrefix(Self.quitQuestion) && $0.contains(names[0]) } }) else {
                    throw LiveStop.failed("quit-question-without-the-name")
                }
                try pictureOfPopover("popover-quit-question")
                // A second one is no answer.
                try askToQuit()
                guard try popoverHasTheKeyboard() else { throw LiveStop.blocked("keyboard-is-elsewhere") }
                try c.key(Self.escape)
                _ = try c.clock.wait(3, "quit-question-stayed") { try asksToQuit() ? nil : true }
                guard host.said("quit").isEmpty, try c.status().profiles.first?.state == "connected" else { throw LiveStop.failed("escape-was-taken-as-quit") }
                try askToQuit()
                try returnKey(if: asksToQuit() && popoverHasTheKeyboard())
                _ = try c.clock.wait(5, "return-did-not-quit") { host.said("quit").isEmpty ? nil : true }
                Thread.sleep(forTimeInterval: 0.3)
                guard host.said("quit").count == 1 else { throw LiveStop.failed("quit-more-than-once") }
            },
        ]
    }

    // MARK: icon

    private func iconSays(_ text: String, _ reason: StaticString) throws {
        _ = try c.clock.wait(5, reason) { c.names(try popover.icon()).contains { $0.hasPrefix(text) } ? true : nil }
    }

    /// Once it stood still between two looks.
    private func iconWidth() throws -> CGFloat {
        var last: CGFloat?
        return try c.clock.wait(4, "icon-width-does-not-settle") {
            let now = c.frame(try popover.icon())?.width
            defer { last = now }
            Thread.sleep(forTimeInterval: 0.2)
            return now != nil && now == last ? now : nil
        }
    }

    private func pictureOfIcon(_ name: StaticString) throws { try picture(name) { try c.capture(area: popover.icon(), as: name) } }

    private var icon: [LiveStep] {
        [
            LiveStep(id: "letters-follow-the-connections", seconds: 60) { [self] in
                let idle = try iconWidth()
                try pictureOfIcon("icon-idle")
                var widths = [idle]
                let pictures: [StaticString] = ["icon-1-connected", "icon-2-connected", "icon-3-connected", "icon-4-connected", "icon-5-connected"]
                for index in names.indices {
                    try tell("connect \(index)")
                    try iconSays("Zeo VPN Bar, \(index + 1) connected: " + names[...index].joined(separator: ", "), "icon-does-not-name-the-connected")
                    let width = try iconWidth()
                    guard width <= 150 else { throw LiveStop.failed("icon-too-wide") }
                    widths.append(width)
                    try pictureOfIcon(pictures[index])
                }
                guard widths[1] > idle, widths[2] > widths[1] else { throw LiveStop.failed("icon-does-not-grow") }
                try tell("letters 0")
                _ = try c.clock.wait(4, "letters-stayed") { try iconWidth() == idle ? true : nil }
                try iconSays("Zeo VPN Bar, 5 connected: ", "icon-forgets-the-names-without-letters")
                try pictureOfIcon("icon-without-letters")
                try tell("letters 1")
                _ = try c.clock.wait(4, "letters-did-not-come-back") { try iconWidth() == widths[5] ? true : nil }
                // Narrower again, step by step.
                for index in stride(from: names.count - 1, through: 1, by: -1) { try tell("disconnect \(index)") }
                try iconSays("Zeo VPN Bar, 1 connected: " + names[0], "icon-keeps-a-name")
                _ = try c.clock.wait(4, "icon-stays-wide") { try iconWidth() == widths[1] ? true : nil }
            },
            LiveStep(id: "icon-says-a-failure", seconds: 25) { [self] in
                try tell("gateways 0")
                try tell("connect 1")
                try iconSays("Zeo VPN Bar, 1 connected: \(names[0]); 1 failed", "icon-does-not-say-the-failure")
                try pictureOfIcon("icon-failed")
            },
        ]
    }

    // MARK: Pictures only

    private typealias Shot = (light: StaticString, dark: StaticString)
    private func name(_ shot: Shot) -> StaticString { part == .dark ? shot.dark : shot.light }

    private var pictures: [LiveStep] {
        /// One page of the window; a page that does not come fails its own step only.
        func page(_ id: StaticString, _ row: String, showing part: String, _ shot: Shot) -> LiveStep {
            LiveStep(id: id, seconds: 20) { [self] in
                try openWindow()
                try select(row, showing: part)
                try pictureOfWindow(name(shot))
            }
        }
        return [
            LiveStep(id: "look", seconds: 10, needed: true) { [self] in try tell("look " + part.rawValue) },
            LiveStep(id: "picture-popover", seconds: 20) { [self] in
                try pictureOfPopover(name(("popover-light", "popover-dark")))
                try popover.close()
            },
            page("picture-connected", "Work VPN", showing: "Connected", ("page-connected-light", "page-connected-dark")),
            page("picture-helper", "Helper", showing: "Helper status", ("page-helper-light", "page-helper-dark")),
            page("picture-settings", "Settings", showing: "Show a letter for each connected VPN in the menu bar", ("page-settings-light", "page-settings-dark")),
            page("picture-checks", "Checks", showing: "New Check…", ("page-checks-light", "page-checks-dark")),
            LiveStep(id: "picture-check-form", seconds: 20) { [self] in
                try openWindow()
                try select("Checks", showing: "New Check…")
                let add = try c.clock.wait(3, "new-check-missing") { try c.mainWindow().flatMap { try c.find(kAXButtonRole, "New Check…", in: $0) } }
                let undo = c.cleanUp.add("check-form-cancel") { [self] in try cancelSheet(having: "Add Check") }
                try c.press(add, "new-check-not-pressable")
                _ = try c.clock.wait(4, "check-form-did-not-open") { try sheet(having: "Add Check") }
                try pictureOfWindow(name(("check-form-light", "check-form-dark")))
                try undo.run()
            },
            LiveStep(id: "editor-tabs-and-certificate", seconds: 45) { [self] in try editor() },
        ]
    }

    private func cancelSheet(having button: String) throws {
        guard let open = try sheet(having: button) else { return }
        guard let cancel = try c.find(kAXButtonRole, "Cancel", in: open) else { throw LiveStop.failed("cancel-missing") }
        try c.press(cancel, "cancel-not-pressable")
        _ = try c.clock.wait(4, "sheet-did-not-close") { try sheet(having: button) == nil ? true : nil }
    }

    /// Every tab of an example's editor. The stand-in gives a certificate file
    /// without a dialog, so its passphrase and Return are checked here, too.
    private func editor() throws {
        try openWindow()
        try select("Data Centre")
        let edit = try c.clock.wait(3, "edit-missing") { try page().first { c.role($0) == kAXButtonRole && c.names($0).contains { $0.hasPrefix("Edit") } } }
        let undo = c.cleanUp.add("editor-cancel") { [self] in try cancelSheet(having: "Save") }
        try c.press(edit, "edit-not-pressable")
        func open() throws -> AXUIElement { try c.clock.wait(4, "editor-did-not-open") { try sheet(having: "Save") } }
        func show(_ tab: String, _ part: String, _ reason: StaticString) throws {
            let found = try c.clock.wait(3, reason) { try c.descendants(open()).first { c.names($0).contains(tab) && [kAXButtonRole, kAXRadioButtonRole].contains(c.role($0)) } }
            try c.press(found, reason)
            _ = try c.clock.wait(4, reason) { try c.descendants(open()).contains { c.names($0).contains(part) } ? true : nil }
        }
        _ = try open()
        try pictureOfWindow(name(("editor-general-light", "editor-general-dark")))
        #if ZEOVPN_ROUTE_SLICE
        // Not shown before this VPN has reported its routes.
        try show("Routes and DNS", "Names", "routes-tab-missing")
        try pictureOfWindow(name(("editor-routes-light", "editor-routes-dark")))
        #endif
        try show("Sign-in and trust", "Import client certificate", "sign-in-tab-missing")
        let choose = try c.clock.wait(3, "import-missing") { try c.find(kAXButtonRole, "Import client certificate", in: open()) }
        try c.press(choose, "import-not-pressable")
        // The cursor goes to the passphrase by itself.
        let entry = try c.clock.wait(4, "passphrase-without-the-cursor") { () -> AXUIElement? in
            guard let focused = c.focused(), c.string(focused, kAXSubroleAttribute) == kAXSecureTextFieldSubrole else { return nil }
            return focused
        }
        try c.type("not-a-secret", into: entry, "passphrase-not-focusable")
        try returnKey(if: c.focused().map { CFEqual($0, entry) } == true)
        _ = try c.clock.wait(6, "certificate-not-imported") { try c.descendants(open()).contains { c.names($0).contains("Alex Example") } ? true : nil }
        guard try c.find(kAXButtonRole, "Replace client certificate", in: open()) != nil else { throw LiveStop.failed("certificate-not-in-the-card") }
        try pictureOfWindow(name(("editor-certificate-light", "editor-certificate-dark")))
        // Nothing was saved: the profile still has no certificate.
        try undo.run()
        guard try !pageHas("Alex Example") else { throw LiveStop.failed("certificate-saved-without-save") }
    }

    private var setup: [LiveStep] {
        [LiveStep(id: "picture-setup", seconds: 40) { [self] in
            for (look, picture): (String, StaticString) in [("light", "setup-light"), ("dark", "setup-dark")] {
                try tell("look " + look)
                try openWindow()
                _ = try c.clock.wait(5, "setup-page-missing") { try c.mainWindow().flatMap { try c.find(kAXButtonRole, "Checks…", in: $0) } }
                try pictureOfWindow(picture)
            }
        }]
    }
}

extension LiveContext {
    /// `zeovpn disconnect` for a profile of the stand-in that waits for a try.
    func disconnectByCommand(_ id: String) throws {
        guard isStandIn else { throw LiveStop.blocked("only-on-a-stand-in") }
        // What it did is judged by the app's state, not by its answer.
        guard try zeovpn(["disconnect", "--json", id], seconds: 8) != nil else { throw LiveStop.failed("disconnect-command-did-not-end") }
    }
}

extension LiveCheck {
    /// Runs one part of the window checks against a program of its own.
    static func windows(_ part: WindowCheck.Part, evidence: URL?) -> LiveExit {
        if let evidence, !isPrivateFolder(evidence) { return .notReady }
        return withStandIns { folder, clock, start in
            guard let lane = Bundle.main.executableURL, let host = start(["--window-host", folder.url.path, part.scene.rawValue]), areReady([host]) else { return .notReady }
            let cleanUp = LiveCleanUp()
            let target = LiveTarget(pid: host.process.processIdentifier, bundle: folder.url, tool: lane, toolPrefix: ["--rehearsal-tool", folder.url.path],
                                    control: folder.control, store: folder.store)
            let c = LiveContext(target, evidence: evidence, clock: clock, cleanUp: cleanUp)
            let check = WindowCheck(c, host: host, part: part, wantsPictures: evidence != nil)
            cleanUp.add("popover-left-open") { try check.closePopover() }
            let report: LiveRunner.Report = { axReport("\($0)", $1, $2) }
            return finish(LiveRunner.run(check.steps, clock: clock, cleanUp: cleanUp, secondsEach: cleanUpSecondsEach, notPassed: c.saveTree, report: report),
                          clock, cleanUp, report)
        }
    }
}
#endif
