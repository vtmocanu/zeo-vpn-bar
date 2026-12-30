import AppKit
import SwiftUI
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// The server rows in the real editor view, in a window that is never shown:
/// after a row moves, what the fields show, what the draft holds and what is
/// saved must agree, also while one of the fields is being edited.
@Suite("Server list fields", .timeLimit(.minutes(1)))
@MainActor
struct ServerListFieldTests {
    struct Row: Equatable, CustomStringConvertible {
        var host: String, port: String
        var description: String { host + ":" + port }
    }
    nonisolated static let a = Row(host: "vpn-a.example.com", port: "443"), b = Row(host: "vpn-b.example.com", port: "8443")

    /// Where the user types something new last, and stays: a row's host or port.
    enum Typing: String, CaseIterable {
        case nowhere, firstHost, secondHost, firstPort, secondPort

        /// Both rows with the new text.
        var rows: [Row] {
            var rows = [a, b]
            switch self {
            case .nowhere: break
            case .firstHost: rows[0].host = "vpn-new.example.com"
            case .secondHost: rows[1].host = "vpn-new.example.com"
            case .firstPort: rows[0].port = "9443"
            case .secondPort: rows[1].port = "9443"
            }
            return rows
        }
    }

    @MainActor
    private final class Mounted {
        let editor: ProfileEditor
        let window: NSWindow

        init(_ editor: ProfileEditor) {
            self.editor = editor
            window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 680), styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: ProfileEditorView(editor: editor))
            window.layoutIfNeeded()
        }

        /// The host or port fields, top row first.
        func fields(_ placeholder: String) -> [NSTextField] {
            func all(_ view: NSView) -> [NSTextField] { ((view as? NSTextField).map { [$0] } ?? []) + view.subviews.flatMap(all) }
            return all(window.contentView!).filter { $0.placeholderString == placeholder }
                .sorted { $0.convert($0.bounds, to: nil).midY > $1.convert($1.bounds, to: nil).midY }
        }
        /// What a person sees: the text being edited, or the field's own.
        var shown: [Row] {
            func text(_ field: NSTextField) -> String { field.currentEditor()?.string ?? field.stringValue }
            return zip(fields("Host"), fields("Port")).map { Row(host: text($0), port: text($1)) }
        }
        var draft: [Row] { editor.draft.endpoints.map { Row(host: $0.host, port: $0.port) } }

        /// Types into the field as the keyboard does, and leaves it in use.
        func type(_ text: String, into field: NSTextField) throws {
            try #require(window.makeFirstResponder(field))
            let typing = try #require(field.currentEditor() as? NSTextView)
            typing.selectAll(nil)
            for character in text { typing.insertText(String(character), replacementRange: typing.selectedRange()) }
        }
        func settle() async throws {
            for _ in 0..<10 { try await Task.sleep(for: .milliseconds(20)); window.layoutIfNeeded() }
        }
    }

    private func mounted(_ h: UIHarness, typing: Typing) async throws -> Mounted {
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Profile A", endpoints: [.init(host: Self.a.host, port: Self.a.port), .init(host: Self.b.host, port: Self.b.port)])
        let view = Mounted(editor)
        try await view.settle()
        #expect(view.shown == [Self.a, Self.b])
        switch typing {
        case .nowhere: break
        case .firstHost: try view.type(typing.rows[0].host, into: view.fields("Host")[0])
        case .secondHost: try view.type(typing.rows[1].host, into: view.fields("Host")[1])
        case .firstPort: try view.type(typing.rows[0].port, into: view.fields("Port")[0])
        case .secondPort: try view.type(typing.rows[1].port, into: view.fields("Port")[1])
        }
        // The new text is in the draft while its field is still in use. No wait
        // here: a window that is never shown does not keep the focus for long.
        #expect(view.draft == typing.rows && view.shown == typing.rows)
        #expect((view.fields("Host") + view.fields("Port")).contains { $0.currentEditor() != nil } == (typing != .nowhere))
        return view
    }

    /// Fields, draft and saved profile, then again after the field is left.
    private func expect(_ rows: [Row], in view: Mounted, _ h: UIHarness) async throws {
        try await view.settle()
        #expect(view.draft == rows, "draft after the change")
        #expect(view.shown == rows, "fields after the change")
        view.window.makeFirstResponder(nil)
        try await view.settle()
        #expect(view.draft == rows, "draft after leaving the field")
        #expect(view.shown == rows, "fields after leaving the field")
        #expect(await view.editor.save())
        #expect(h.model.profiles.first?.endpoints.map { Row(host: $0.host, port: String($0.port)) } == rows, "saved profile")
    }

    /// What the up button of row 2 and the down button of row 1 call. A window
    /// that is never shown has no accessibility tree to press them in.
    @Test("a server moved up or down keeps its host and port", arguments: Typing.allCases, [1, 0])
    func move(typing: Typing, source: Int) async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let view = try await mounted(h, typing: typing)
        view.editor.moveEndpoint(from: source, to: 1 - source)
        try await expect(typing.rows.reversed(), in: view, h)
    }

    @Test("a server moved by a drop keeps its host and port", arguments: Typing.allCases)
    func drop(typing: Typing) async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let view = try await mounted(h, typing: typing)
        #expect(view.editor.dropEndpoint(view.editor.endpointDragPayload(row: 1), onto: 0))
        try await expect(typing.rows.reversed(), in: view, h)
    }

    @Test("removing the first server leaves the second one's host and port", arguments: Typing.allCases)
    func remove(typing: Typing) async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let view = try await mounted(h, typing: typing)
        view.editor.removeEndpoint(at: 0)
        try await expect([typing.rows[1]], in: view, h)
    }
}
