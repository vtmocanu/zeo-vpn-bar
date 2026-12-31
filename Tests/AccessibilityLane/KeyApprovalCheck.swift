#if DEBUG
import ApplicationServices
import Foundation
@testable import ZeoVPNBarUI

/// The two questions about a server's key where only a real screen shows it:
/// as sheets, with the keys as the keyboard sends them. The server is invented.
/// Nothing here moves or clicks the pointer: keys and presses go to the
/// stand-in alone, so no other app can get them.
final class KeyApprovalCheck {
    private static let returnKey: CGKeyCode = 36, escape: CGKeyCode = 53
    private static let sidebar: Set<String> = [kAXOutlineRole, kAXListRole]
    private static let notTrusted = "macOS does not trust this certificate for " + KeyApprovalServer.host
    private static let trusted = "macOS trusts this certificate for " + KeyApprovalServer.host
    private static let added = "only because of an issuer or certificate that was added to this Mac"
    private static let review = "Review Server Key…"

    private let c: LiveContext
    private let host: SignInChild
    private let editor: EditorChecks

    init(_ c: LiveContext, host: SignInChild) {
        self.c = c
        self.host = host
        editor = EditorChecks(c: c)
    }

    // MARK: The stand-in

    private func show(_ certificate: KeyApprovalServer.Certificate) throws {
        host.startLog()
        host.tell("server \(certificate.rawValue)")
        _ = try c.clock.wait(3, "stand-in-did-not-answer") { host.said("server") == [certificate.rawValue] ? true : nil }
    }

    private struct Stored: Equatable {
        let profiles: Int
        /// Of the profile that was there from the start, and of the new one.
        let changed, new: KeyApprovalPin
    }

    /// What is in the store now.
    private func stored() throws -> Stored {
        host.startLog()
        host.tell("stored")
        return try c.clock.wait(3, "stand-in-did-not-answer") {
            guard let profiles = host.said("profiles").first, let changed = host.said("changed-pin").first.flatMap(KeyApprovalPin.init(rawValue:)),
                  let new = host.said("new-pin").first.flatMap(KeyApprovalPin.init(rawValue:)) else { return nil }
            return Stored(profiles: profiles, changed: changed, new: new)
        }
    }

    /// Only after the work that could change it has ended: `saveHasEnded` or
    /// the closed editor for a new key, `reviewHasClosed` for a changed one.
    private func requireStored(_ expected: Stored, _ reason: StaticString) throws {
        guard try stored() == expected else { throw LiveStop.failed(reason) }
    }

    // MARK: The sheets

    private func sheets(in root: AXUIElement) throws -> [AXUIElement] {
        try c.descendants(root).filter { try c.identity($0, kAXRoleAttribute) == kAXSheetRole }
    }

    private func says(_ text: String, in root: AXUIElement, skipping roles: Set<String> = []) throws -> Bool {
        try c.descendants(root, skipping: roles).contains { c.names($0).contains { $0.contains(text) } }
    }

    /// The innermost sheet with this title. The editor counts its question as a
    /// part of itself.
    private func sheet(_ title: String) throws -> AXUIElement? {
        guard let window = try c.mainWindow() else { return nil }
        let found = try sheets(in: window).filter { try says(title, in: $0) && sheets(in: $0).isEmpty }
        return found.count == 1 ? found[0] : nil
    }

    private func waitSheet(_ title: String, says text: String, _ reason: StaticString) throws -> AXUIElement {
        try c.clock.wait(5, reason) {
            guard let sheet = try sheet(title), try says(text, in: sheet) else { return nil }
            return sheet
        }
    }

    /// Sends a key to the sheet, which must close.
    private func close(_ title: String, with key: CGKeyCode, _ reason: StaticString) throws {
        guard let shown = try sheet(title) else { throw LiveStop.failed("question-gone-before-the-key") }
        // Without the keyboard in the sheet the key would prove nothing.
        do {
            _ = try c.clock.wait(3, "question-without-the-keyboard") { () -> Bool? in
                guard c.isInFront, let focused = c.value(c.app, kAXFocusedWindowAttribute), CFGetTypeID(focused) == AXUIElementGetTypeID() else { return nil }
                return CFEqual(focused, shown) || c.focused().map { c.isInside($0, shown) } == true ? true : nil
            }
        } catch LiveStop.failed(let why) { throw LiveStop.blocked(why) }
        try c.key(key)
        _ = try c.clock.wait(3, reason) { try sheet(title) == nil ? true : nil }
    }

    private func approval(_ title: String, in sheet: AXUIElement) throws -> AXUIElement? { try c.find(kAXButtonRole, title, in: sheet) }

    /// A picture for a person to judge; without one the check goes on.
    private func picture(_ name: StaticString) throws {
        do {
            guard let window = try c.mainWindow() else { throw LiveStop.blocked("main-window-missing") }
            try c.capture(window: window, as: name)
            axReport("screenshot-\(name)", "pass", "ok")
        } catch LiveStop.blocked(let reason) { axReport("screenshot-\(name)", "blocked", "\(reason)") }
    }

    // MARK: A new profile

    private func draft() throws -> LiveEditor {
        let draft = try editor.openDraft(usesPointer: false)
        try c.type(KeyApprovalServer.newName, into: editor.control("Name"), "name-not-focusable")
        try c.type(KeyApprovalServer.host, into: editor.control("Server 1 host"), "host-not-focusable")
        return draft
    }

    /// Save, and the question with this text above the editor.
    private func ask(_ text: String) throws -> AXUIElement {
        let save = try c.clock.wait(3, "save-switched-off") { () -> AXUIElement? in
            let save = try editor.control("Save")
            return c.isEnabled(save) ? save : nil
        }
        try c.press(save, "save-not-pressable")
        return try waitSheet(ServerKeyQuestion.title, says: text, "question-missing")
    }

    /// Save is switched off from its press until all its work is done, also
    /// that of an answer which was wrongly taken. An editor that closed saved.
    private func saveHasEnded() throws {
        _ = try c.clock.wait(10, "save-did-not-end") { () -> Bool? in
            guard try c.editor() != nil else { throw LiveStop.failed("editor-closed-without-an-approval") }
            return try c.isEnabled(editor.control("Save")) ? true : nil
        }
    }

    /// The question went without an approval: nothing is stored, and the editor
    /// is still there with what was typed.
    private func requireKept() throws {
        try saveHasEnded()
        try requireStored(Stored(profiles: 1, changed: .saved, new: .noProfile), "stored-without-an-approval")
        guard c.string(try editor.control("Name"), kAXValueAttribute) == KeyApprovalServer.newName,
              c.string(try editor.control("Server 1 host"), kAXValueAttribute) == KeyApprovalServer.host else { throw LiveStop.failed("typed-text-lost") }
    }

    private func firstKeyNotTrusted() throws {
        try show(.notTrusted)
        let draft = try draft()
        var question = try ask(Self.notTrusted)
        guard let off = try approval("Trust and Save", in: question), !c.isEnabled(off) else { throw LiveStop.failed("approval-without-a-comparison") }
        guard try says(KeyApprovalServer.shownPin, in: question) else { throw LiveStop.failed("pin-not-shown") }
        try picture("key-question-not-trusted")
        try close(ServerKeyQuestion.title, with: Self.returnKey, "return-did-not-cancel")
        try requireKept()

        for key in [Self.returnKey, Self.escape] {
            question = try ask(Self.notTrusted)
            guard let box = try c.find(kAXCheckBoxRole, ServerKeyQuestion.comparedLabel, in: question), c.isOn(box) == false else {
                throw LiveStop.failed("comparison-box-missing-or-ticked")
            }
            try c.press(box, "comparison-box-not-pressable")
            _ = try c.clock.wait(3, "approval-stayed-off") {
                try sheet(ServerKeyQuestion.title).flatMap { try approval("Trust and Save", in: $0) }.flatMap { c.isEnabled($0) ? true : nil }
            }
            try close(ServerKeyQuestion.title, with: key, "key-did-not-cancel")
            try requireKept()
        }
        try draft.cancel.run()
    }

    private func firstKeyTrusted() throws {
        try show(.trustedByAddedIssuer)
        let draft = try draft()
        _ = try ask(Self.added)
        try close(ServerKeyQuestion.title, with: Self.returnKey, "return-did-not-cancel")
        try requireKept()
        try show(.trusted)
        let question = try ask(Self.trusted)
        guard try !says(Self.added, in: question), try c.find(kAXCheckBoxRole, ServerKeyQuestion.comparedLabel, in: question) == nil else {
            throw LiveStop.failed("wrong-question-for-a-trusted-certificate")
        }
        try picture("key-question-trusted")
        guard let approve = try approval("Trust and Save", in: question) else { throw LiveStop.failed("approval-missing") }
        try c.press(approve, "approval-not-pressable")
        _ = try c.clock.wait(5, "editor-stayed-open") { try c.editor() == nil ? true : nil }
        try requireStored(Stored(profiles: 2, changed: .saved, new: .shown), "shown-pin-not-stored")
        try draft.cancel.run()
    }

    // MARK: A changed key

    private func pageButton(_ names: [String]) throws -> AXUIElement? {
        guard let window = try c.mainWindow() else { return nil }
        return try c.descendants(window, skipping: Self.sidebar.union([kAXSheetRole])).first { element in
            c.role(element) == kAXButtonRole && c.isEnabled(element) && names.contains { c.names(element).contains($0) }
        }
    }

    private func selectProfile() throws {
        guard let window = try c.mainWindow(), let list = try c.descendants(window).first(where: { Self.sidebar.contains(c.role($0)) }),
              let row = try c.descendants(list).first(where: { try c.role($0) == kAXRowRole && says(KeyApprovalServer.profileName, in: $0) }),
              AXUIElementSetAttributeValue(row, kAXSelectedAttribute as CFString, kCFBooleanTrue) == .success else {
            throw LiveStop.failed("sidebar-row-not-selectable")
        }
        _ = try c.clock.wait(5, "page-did-not-open") {
            try c.mainWindow().flatMap { try says(KeyApprovalServer.profileName, in: $0, skipping: Self.sidebar) ? true : nil }
        }
    }

    /// The review loses its title while it saves, but its sheet stays until the
    /// save has ended. A press that came through although the sheet had closed
    /// is what the stand-in waits for before it reads the store.
    private func reviewHasClosed() throws {
        _ = try c.clock.wait(10, "review-stayed-open") { try c.mainWindow().flatMap { try sheets(in: $0).isEmpty ? true : nil } }
    }

    /// The review, after a sign-in that the changed key ended.
    private func openReview(_ text: String) throws -> AXUIElement {
        if try pageButton([Self.review]) == nil {
            let connect = try c.clock.wait(5, "connect-missing") { try pageButton(["Connect", "Try again"]) }
            try c.press(connect, "connect-not-pressable")
        }
        let open = try c.clock.wait(8, "review-not-offered") { try pageButton([Self.review]) }
        try c.press(open, "review-not-pressable")
        let sheet = try waitSheet(ServerKeyReview.title, says: text, "review-missing")
        guard try says(KeyApprovalServer.savedPin, in: sheet), try says(KeyApprovalServer.shownPin, in: sheet) else {
            throw LiveStop.failed("not-both-pins-shown")
        }
        return sheet
    }

    private func changedKeyNotTrusted() throws {
        let before = try stored()
        guard before.changed == .saved else { throw LiveStop.failed("saved-pin-missing-at-the-start") }
        try show(.notTrusted)
        try selectProfile()
        let review = try openReview(ServerKeyReview.notTrusted)
        guard try approval("Trust and Connect", in: review) == nil else { throw LiveStop.failed("approval-for-a-key-that-is-not-trusted") }
        try close(ServerKeyReview.title, with: Self.returnKey, "return-did-not-close")
        try reviewHasClosed()
        try requireStored(before, "pin-replaced-without-an-approval")
    }

    private func changedKeyTrusted() throws {
        let before = try stored()
        guard before.changed == .saved else { throw LiveStop.failed("saved-pin-missing-at-the-start") }
        try show(.trusted)
        try selectProfile()
        for key in [Self.returnKey, Self.escape] {
            let review = try openReview(Self.trusted)
            guard let approve = try approval("Trust and Connect", in: review), c.isEnabled(approve) else { throw LiveStop.failed("approval-missing") }
            if key == Self.returnKey { try picture("key-changed") }
            try close(ServerKeyReview.title, with: key, "key-did-not-cancel")
            try reviewHasClosed()
            try requireStored(before, "pin-replaced-without-an-approval")
        }
        let review = try openReview(Self.trusted)
        guard let approve = try approval("Trust and Connect", in: review) else { throw LiveStop.failed("approval-missing") }
        host.startLog()
        try c.press(approve, "approval-not-pressable")
        _ = try c.clock.wait(8, "password-not-asked-again") {
            try c.mainWindow().flatMap { try says("Enter credentials", in: $0, skipping: Self.sidebar) ? true : nil }
        }
        try reviewHasClosed()
        guard host.said("password-used").isEmpty else { throw LiveStop.failed("saved-password-used-for-the-new-key") }
        try requireStored(Stored(profiles: before.profiles, changed: .shown, new: before.new), "pin-not-replaced")
    }

    var steps: [LiveStep] {
        [
            LiveStep(id: "key-window", seconds: 30, needed: true) { [self] in
                host.tell("window")
                do {
                    _ = try c.clock.wait(15, "window-not-in-front") { () -> Bool? in
                        guard try c.mainWindow() != nil else { return nil }
                        if c.isInFront { return true }
                        // Names this app only. Right after its start it can take more than one.
                        AXUIElementSetAttributeValue(c.app, kAXFrontmostAttribute as CFString, kCFBooleanTrue)
                        return nil
                    }
                } catch LiveStop.failed(let why) { throw LiveStop.blocked(why) }
            },
            LiveStep(id: "first-key-not-trusted", seconds: 35) { [self] in try firstKeyNotTrusted() },
            LiveStep(id: "first-key-trusted", seconds: 25) { [self] in try firstKeyTrusted() },
            LiveStep(id: "changed-key-not-trusted", seconds: 20) { [self] in try changedKeyNotTrusted() },
            LiveStep(id: "changed-key-trusted", seconds: 30) { [self] in try changedKeyTrusted() },
        ]
    }
}

extension LiveCheck {
    /// Runs the checks on key approval against one program of its own.
    static func keyApproval(evidence: URL?) -> LiveExit {
        if let evidence, !isPrivateFolder(evidence) { return .notReady }
        return withStandIns { folder, clock, start in
            guard let host = start(["--key-approval-host", folder.url.path]), areReady([host]) else { return .notReady }
            let cleanUp = LiveCleanUp()
            let check = KeyApprovalCheck(standIn(host, folder, clock, cleanUp, evidence: evidence), host: host)
            let report: LiveRunner.Report = { axReport("\($0)", $1, $2) }
            return finish(LiveRunner.run(check.steps, clock: clock, cleanUp: cleanUp, secondsEach: cleanUpSecondsEach, report: report),
                          clock, cleanUp, report)
        }
    }
}
#endif
