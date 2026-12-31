#if DEBUG
import ApplicationServices
import CoreGraphics
import Foundation

/// The profile editor in the running app. Every step opens a new draft, never
/// saves it, and cancels it, so no profile of the user is touched. A drag
/// needs the real pointer, and nothing can promise where it ends once another
/// window gets in the way, so only the rehearsal drags. The import is done by
/// hand: the check has not found the path field of the open dialog yet. The
/// rehearsal goes on trying; only a clean-up that fails decides its result.
func editorSteps(_ c: LiveContext) -> [LiveStep] {
    let checks = EditorChecks(c: c)
    let steps = [
        LiveStep(id: "editor-window", seconds: 24, run: checks.window),
        LiveStep(id: "editor-names-and-order", seconds: 8, run: checks.namesAndOrder),
        LiveStep(id: "editor-move-server", seconds: 8, run: checks.moveServer),
        LiveStep(id: "editor-import-with-return", seconds: 18, required: false) {
            guard c.isStandIn else { throw LiveStop.blocked("by-hand") }
            try checks.importWithReturn()
        },
        LiveStep(id: "editor-screenshots", seconds: 6, required: false, run: checks.screenshots),
    ]
    return c.isStandIn ? steps + [LiveStep(id: "editor-drag-server", seconds: 10, run: checks.dragServer)] : steps
}

/// A test certificate with a fresh key and passphrase, in a private folder.
struct LiveCertificate {
    let folder: URL
    let file: URL
    let passphrase: String

    /// The system's own tool writes the older PKCS#12 encryption, the only one
    /// macOS imports. The folder's removal is registered before it is filled.
    static func make(_ c: LiveContext) throws -> (LiveCertificate, LiveCleanUp.Action) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-live-check-" + UUID().uuidString)
        let removal = c.cleanUp.add("test-certificate-folder") {
            if FileManager.default.fileExists(atPath: folder.path) { try FileManager.default.removeItem(at: folder) }
        }
        let secret = UUID().uuidString.lowercased()
        let made = LiveCertificate(folder: folder, file: folder.appendingPathComponent("zeo-check-" + UUID().uuidString + ".p12"), passphrase: secret)
        let key = folder.appendingPathComponent("key.pem").path, certificate = folder.appendingPathComponent("certificate.pem").path
        let secretFile = folder.appendingPathComponent("passphrase").path
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        } catch { throw LiveStop.blocked("test-certificate-unavailable") }
        guard FileManager.default.createFile(atPath: secretFile, contents: Data(secret.utf8), attributes: [.posixPermissions: 0o600]) else {
            throw LiveStop.blocked("test-certificate-unavailable")
        }
        let openssl = URL(fileURLWithPath: "/usr/bin/openssl")
        for arguments in [
            ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test certificate", "-keyout", key, "-out", certificate],
            ["pkcs12", "-export", "-inkey", key, "-in", certificate, "-passout", "file:" + secretFile, "-out", made.file.path],
        ] {
            guard try c.tool(openssl, arguments, seconds: 5)?.exit == 0 else { throw LiveStop.blocked("test-certificate-unavailable") }
        }
        return (made, removal)
    }
}

/// The app's folder of imported copies. The names of the user's own copies are
/// compared, never reported, and those files are never opened.
struct LiveIdentityFolder {
    let url: URL

    func file(_ name: String) -> URL { url.appendingPathComponent(name) }

    func names() throws -> Set<String> {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        do { return Set(try FileManager.default.contentsOfDirectory(atPath: url.path)) }
        catch { throw LiveStop.failed("identity-folder-unreadable") }
    }
}

/// The one editor a step opened, and what cancels it.
struct LiveEditor {
    let sheet: AXUIElement
    let cancel: LiveCleanUp.Action
}

struct EditorChecks {
    let c: LiveContext
    var folder: LiveIdentityFolder { LiveIdentityFolder(url: c.identities) }

    static let imported = "The new certificate is imported. It is used for connections once you save this profile."
    /// Never read what the open dialog lists: it can be long, and is the user's.
    static let fileLists: Set<String> = [kAXOutlineRole, kAXTableRole, kAXBrowserRole, kAXListRole, kAXGridRole]
    static let footer = ["Cancel", "Save", "Save and connect"]
    static let tabs = ["General", "Sign-in and trust", "Checks"]

    // MARK: Steps

    /// The main window in front, also when the popover's own step for it did not pass.
    func window() throws {
        if try c.mainWindow() != nil, c.isInFront { return }
        try PopoverDriver(c: c).click(kAXButtonRole, "Open Zeo VPN Bar…", "open-button-missing")
        _ = try c.clock.wait(8, "window-not-in-front") { try c.mainWindow() != nil && c.isInFront ? true : nil }
    }

    func namesAndOrder() throws {
        let draft = try openDraft()
        try requireOrder(Self.tabs + ["Name", "Menu bar letter", "Engine", "Protocol", "Server 1 host", "Server 1 port",
                                      "Remove server 1", "Add backup server"] + Self.footer, absent: "Server pin 1")
        try show(tab: "Sign-in and trust", until: "Import client certificate")
        try requireOrder(Self.tabs + ["Import client certificate", "Add pin"] + Self.footer, absent: "Server 1 host")
        try draft.cancel.run()
    }

    func importWithReturn() throws {
        let before = try folder.names()
        let (certificate, removeCertificate) = try LiveCertificate.make(c)
        // Registered first, so it runs after the editor was cancelled.
        let removed = c.cleanUp.add("editor-imported-copy") {
            _ = try c.clock.wait(3, "imported-copy-left") { try folder.names() == before ? true : nil }
        }
        let draft = try openDraft()
        // The copy goes when the editor does, and the file is needed until then.
        removed.waits(for: draft.cancel)
        removeCertificate.waits(for: removed)
        // Without a name and a server the app refuses to save this draft,
        // whatever Return does. Nothing below types into another tab.
        for name in ["Name", "Server 1 host"] {
            guard c.string(try control(name), kAXValueAttribute) == "" else { throw LiveStop.failed("draft-not-empty") }
        }
        try show(tab: "Sign-in and trust", until: "Import client certificate")
        try pick(certificate.file, by: "Import client certificate", in: draft)

        let field = try c.clock.wait(5, "passphrase-field-missing") { try found("Certificate passphrase") }
        _ = try c.clock.wait(3, "passphrase-field-not-focused") {
            c.value(field, kAXFocusedAttribute) as? Bool == true ? true : nil
        }
        try c.type(certificate.passphrase, into: field, "passphrase-field")
        let imported = try pressReturn(in: field, of: draft)
        try imported.run()
        guard try found(Self.imported) != nil else { throw LiveStop.failed("certificate-not-imported") }
        // Return must not have saved or closed the editor.
        guard try found("Save and connect") != nil else { throw LiveStop.failed("editor-closed-by-return") }
        guard try folder.names().subtracting(before).count == 1 else { throw LiveStop.failed("imported-copy-missing") }
        try draft.cancel.run()
        try removed.run()
        try removeCertificate.run()
    }

    /// The buttons, which work without a pointer.
    func moveServer() throws {
        let draft = try twoServers()
        try c.press(try control("Move server 2 up"), "move-button")
        try waitSwapped()
        try draft.cancel.run()
    }

    func dragServer() throws {
        let draft = try twoServers()
        try c.drag(from: try handle("Server 2 host"), to: try handle("Server 1 host"), inside: draft.sheet)
        try waitSwapped()
        try draft.cancel.run()
    }

    private func twoServers() throws -> LiveEditor {
        let draft = try openDraft()
        try c.press(try control("Add backup server"), "add-server")
        let second = try c.clock.wait(3, "second-server-missing") { try found("Server 2 host") }
        let first = try control("Server 1 host")
        try c.type("vpn-a.example.com", into: first, "server-1-host")
        try c.type("vpn-b.example.com", into: second, "server-2-host")
        return draft
    }

    private func waitSwapped() throws {
        _ = try c.clock.wait(3, "servers-not-swapped") { () -> Bool? in
            guard let top = try found("Server 1 host"), let bottom = try found("Server 2 host") else { return nil }
            return c.string(top, kAXValueAttribute) == "vpn-b.example.com"
                && c.string(bottom, kAXValueAttribute) == "vpn-a.example.com" ? true : nil
        }
    }

    func screenshots() throws {
        let draft = try openDraft()
        guard let window = try c.mainWindow() else { throw LiveStop.failed("main-window-missing") }
        try c.capture(window: window, as: "editor-general")
        try show(tab: "Sign-in and trust", until: "Import client certificate")
        try c.capture(window: window, as: "editor-sign-in-and-trust")
        try draft.cancel.run()
    }

    // MARK: Parts

    /// A new AnyConnect draft on the General tab. Without `usesPointer` it is
    /// blocked where only the popover, and so a real click, could open it.
    func openDraft(usesPointer: Bool = true) throws -> LiveEditor {
        guard let window = try c.mainWindow() else { throw LiveStop.blocked("main-window-missing") }
        guard try c.editor() == nil else { throw LiveStop.blocked("an-editor-is-already-open") }
        // The toolbar button may be in the overflow menu; the popover has one too.
        let button = try c.find(kAXButtonRole, "New Profile", in: window)
        guard usesPointer || button != nil else { throw LiveStop.blocked("new-profile-button-not-in-the-window") }
        let draft = try openEditor(by: button)
        // What follows needs the keyboard and the pointer.
        try PopoverDriver(c: c).waitClosed("popover-stayed-open-after-add")
        _ = try c.clock.wait(3, "editor-app-not-in-front") { c.isInFront ? true : nil }
        try c.press(try control("Configure OpenConnect"), "configure-button")
        // Configuring may show the other tab.
        _ = try c.clock.wait(3, "not-configured") { try found("Configure OpenConnect") == nil ? true : nil }
        try show(tab: "General", until: "Server 1 host")
        let picker = try control("Protocol")
        if c.string(picker, kAXValueAttribute) != "AnyConnect compatible" {
            try c.choose("AnyConnect compatible", from: picker, "protocol-picker")
        }
        return draft
    }

    /// Opens the editor with the window's own button or, without one, a real
    /// click in the popover: an accessibility press there may leave the app
    /// behind. Its action cancels that editor and no other, also when it
    /// appears late.
    func openEditor(by button: AXUIElement?) throws -> LiveEditor {
        var opened: AXUIElement?
        var clicked = false, confirmed = false
        let undo = c.cleanUp.add("editor-cancel") {
            guard clicked else { return }
            if opened == nil {
                // Fails when no editor comes: it may still open later.
                let sheet = try c.clock.wait(4, "editor-click-without-a-known-effect") { try c.editor() }
                guard confirmed else { throw LiveStop.failed("open-editor-may-not-be-ours") }
                opened = sheet
            }
            guard let opened, let current = try c.editor(), CFEqual(current, opened) else { return }
            guard let cancel = try c.find(kAXButtonRole, "Cancel", in: current) else { throw LiveStop.failed("editor-cancel-missing") }
            try c.press(cancel, "editor-cancel-not-pressable")
            _ = try c.clock.wait(5, "editor-did-not-close") { try c.editor() == nil ? true : nil }
        }
        guard try c.editor() == nil else { throw LiveStop.blocked("an-editor-is-already-open") }
        if let button {
            clicked = true
            confirmed = try c.press(button, "open-editor-button")
        } else {
            // A real click that was refused opened nothing.
            try PopoverDriver(c: c).click(kAXButtonRole, "New profile", "new-profile-button")
            clicked = true
            confirmed = true
        }
        guard confirmed else { throw LiveStop.blocked("editor-click-not-confirmed") }
        let sheet = try c.clock.wait(5, "editor-missing") { try c.editor() }
        opened = sheet
        return LiveEditor(sheet: sheet, cancel: undo)
    }

    func show(tab: String, until name: String) throws {
        try c.press(try control(tab), "tab-button")
        _ = try c.clock.wait(3, "tab-not-shown") { try found(name) }
    }

    /// Any element of the editor with this exact name.
    func found(_ name: String) throws -> AXUIElement? {
        guard let editor = try c.editor() else { return nil }
        return try c.descendants(editor).first { c.names($0).contains(name) }
    }

    /// The same, for something to press or type into.
    func control(_ name: String) throws -> AXUIElement {
        let roles: Set<String> = [kAXButtonRole, kAXTextFieldRole, kAXPopUpButtonRole, kAXRadioButtonRole]
        guard let editor = try c.editor(),
              let element = try c.descendants(editor).first(where: { roles.contains(c.role($0)) && c.names($0).contains(name) }) else {
            throw LiveStop.failed("editor-control-missing")
        }
        return element
    }

    /// The names must come in this order; others may stand between them.
    private func requireOrder(_ names: [String], absent: String) throws {
        guard let editor = try c.editor() else { throw LiveStop.failed("editor-missing") }
        let seen = try c.descendants(editor).map(c.names)
        var rest = seen[...]
        for name in names {
            guard let index = rest.firstIndex(where: { $0.contains(name) }) else { throw LiveStop.failed("name-missing-or-out-of-order") }
            rest = rest[(index + 1)...]
        }
        guard !seen.contains(where: { $0.contains(absent) }) else { throw LiveStop.failed("hidden-tab-exposed") }
    }

    /// The handle has no accessibility element: it sits 48 points from the
    /// editor's left edge, level with its row's fields.
    private func handle(_ host: String) throws -> CGPoint {
        guard let editor = try c.editor().flatMap(c.frame), let field = c.frame(try control(host)) else {
            throw LiveStop.failed("server-row-frame")
        }
        return CGPoint(x: editor.minX + 48, y: field.midY)
    }

    /// Presses Return in the passphrase field, only while that field has the
    /// focus in this editor. The returned action succeeds when the import has
    /// ended, either way; until then the editor must not be closed.
    func pressReturn(in field: AXUIElement, of editor: LiveEditor) throws -> LiveCleanUp.Action {
        guard let current = try c.editor(), CFEqual(current, editor.sheet), c.isInside(field, current),
              let focused = c.focused(), CFEqual(focused, field), c.string(field, kAXValueAttribute)?.isEmpty == false else {
            throw LiveStop.failed("passphrase-field-not-ready")
        }
        let ended = c.cleanUp.add("certificate-import-end") {
            _ = try c.clock.wait(8, "certificate-import-unresolved") { () -> Bool? in
                guard let current = try c.editor(), CFEqual(current, editor.sheet) else { return nil }
                if try found(Self.imported) != nil { return true }
                // The app empties the field when it starts, and Save waits for the end.
                guard let field = try found("Certificate passphrase"), c.string(field, kAXValueAttribute) == "",
                      let save = try c.find(kAXButtonRole, "Save", in: current), c.isEnabled(save) else { return nil }
                return true
            }
        }
        editor.cancel.waits(for: ended)
        try c.key(36)
        return ended
    }

    /// Every window and sheet of the app.
    private func surfaces() throws -> [AXUIElement] {
        try c.windows().flatMap { window in
            [window] + (try c.descendants(window, skipping: Self.fileLists).filter { try c.identity($0, kAXRoleAttribute) == kAXSheetRole })
        }
    }

    /// Whether the open dialog has this one file selected. Its name is unique,
    /// so nothing of the user's can match.
    private func isSelected(_ file: URL, in dialog: AXUIElement) throws -> Bool {
        let name = file.deletingPathExtension().lastPathComponent
        for list in try c.descendants(dialog) where Self.fileLists.contains(c.role(list)) {
            for attribute in [kAXSelectedRowsAttribute, kAXSelectedChildrenAttribute] {
                for item in c.value(list, attribute) as? [AXUIElement] ?? [] {
                    if try ([item] + c.descendants(item)).contains(where: { c.names($0).contains { $0.hasPrefix(name) } }) { return true }
                }
            }
        }
        return false
    }

    /// Opens the system's open dialog with a button of the editor and chooses
    /// one file: Go to Folder, the path, then Open. The dialog runs in another
    /// process, so how much of it the app exposes is still unknown.
    func pick(_ file: URL, by name: String, in editor: LiveEditor) throws {
        let button = try control(name), before = try surfaces()
        guard before.contains(where: { CFEqual($0, editor.sheet) }) else { throw LiveStop.failed("editor-missing") }
        var opened: AXUIElement?
        var clicked = false, confirmed = false
        /// A surface that came with the click and has an Open button.
        func newDialog() throws -> AXUIElement? {
            try surfaces().first { surface in
                guard !before.contains(where: { CFEqual($0, surface) }) else { return false }
                return try c.find(kAXButtonRole, "Open", in: surface, skipping: Self.fileLists) != nil
            }
        }
        func isGone(_ dialog: AXUIElement) throws -> Bool { try !surfaces().contains { CFEqual($0, dialog) } }
        let closed = c.cleanUp.add("open-dialog-cancel") {
            guard clicked else { return }
            if opened == nil {
                // Fails when no dialog comes: it may still open later.
                let dialog = try c.clock.wait(4, "import-click-without-a-known-effect") { try newDialog() }
                guard confirmed else { throw LiveStop.failed("open-dialog-may-not-be-ours") }
                opened = dialog
            }
            guard let dialog = opened else { return }
            _ = try c.clock.wait(6, "open-dialog-did-not-close") { () -> Bool? in
                if try isGone(dialog) { return true }
                // Go to Folder covers the dialog's own buttons; Escape closes it first.
                if let cancel = try c.find(kAXButtonRole, "Cancel", in: dialog, skipping: Self.fileLists), c.isEnabled(cancel) {
                    try c.press(cancel, "open-dialog-cancel-button")
                } else if let focused = c.focused(), c.isInside(focused, dialog) {
                    try c.key(53)
                }
                Thread.sleep(forTimeInterval: 0.4)
                return nil
            }
            c.fileDialogMayBeOpen = false
        }
        editor.cancel.waits(for: closed)
        guard c.isInFront else { throw LiveStop.blocked("app-not-in-front") }
        clicked = true
        c.fileDialogMayBeOpen = true
        confirmed = try c.press(button, "import-button")
        guard confirmed else { throw LiveStop.blocked("import-click-not-confirmed") }
        let dialog = try c.clock.wait(5, "open-dialog-missing") { try newDialog() }
        opened = dialog

        do {
            _ = try c.clock.wait(3, "open-dialog-not-focused") { c.focused().map { c.isInside($0, dialog) } == true ? true : nil }
        } catch LiveStop.failed(let reason) where "\(reason)" == "open-dialog-not-focused" {
            guard c.isInFront else { throw LiveStop.failed("open-dialog-app-not-in-front") }
            throw LiveStop.failed(c.focused() == nil ? "open-dialog-no-focused-element" : "open-dialog-focus-elsewhere")
        }
        try c.key(5, [.maskCommand, .maskShift])
        // Only a field known to be part of this dialog: a path typed into
        // anything else would be the user's problem.
        func pathField() -> AXUIElement? {
            guard let focused = c.focused(), [kAXTextFieldRole, kAXComboBoxRole].contains(c.role(focused)), c.isInside(focused, dialog) else { return nil }
            return focused
        }
        let path: AXUIElement
        do { path = try c.clock.wait(2, "go-to-folder-missing") { pathField() } } catch LiveStop.failed {
            // The other way in: a slash, typed into the dialog.
            guard c.focused().map({ c.isInside($0, dialog) }) == true else {
                c.saveFocus("go-to-folder")
                throw LiveStop.failed("go-to-folder-focus-elsewhere")
            }
            try c.send("/")
            do { path = try c.clock.wait(3, "go-to-folder-missing") { pathField() } } catch {
                c.saveFocus("go-to-folder")
                throw error
            }
        }
        try c.type(file.path, into: path, "go-to-folder")
        _ = try c.clock.wait(3, "go-to-folder-path") {
            pathField().map { CFEqual($0, path) && c.string($0, kAXValueAttribute) == file.path } == true ? true : nil
        }
        try c.key(36)
        let open = try c.clock.wait(4, "file-not-selected") { () -> AXUIElement? in
            guard try isSelected(file, in: dialog), let button = try c.find(kAXButtonRole, "Open", in: dialog, skipping: Self.fileLists),
                  c.isEnabled(button) else { return nil }
            return button
        }
        try c.press(open, "open-button")
        _ = try c.clock.wait(5, "open-dialog-still-open") { try isGone(dialog) ? true : nil }
        try closed.run()
    }
}
#endif
