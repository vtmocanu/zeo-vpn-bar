import Foundation
import Testing
import VPNCore
@testable import ZeoVPNBarUI

@Suite("Metadata render contracts")
struct MetadataRenderContractTests {
    private static var root: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Sources/ZeoVPNBar")
    }

    private static func source(_ file: String) throws -> String {
        try String(contentsOf: root.appendingPathComponent(file), encoding: .utf8)
    }

    private static let compositionSites = [
        "GatewayDisplayText($0.rawValue, maximumCharacters: 32)",
        "GatewayDisplayText($0.rawValue, maximumCharacters: EngineDiagnosticLine.maximumBytes)",
        "GatewayDisplayText($0, maximumCharacters: 253)",
    ]
    private static func compositionViolations(_ source: String) -> [String] {
        compositionSites.filter { !source.contains($0) }
    }

    private static func sinkViolations(_ source: String, values: [String]) -> [String] {
        var violations: [String] = []
        for value in values {
            let sink = "Text(verbatim: \(value))"
            if source.components(separatedBy: sink).count != 3 { violations.append(sink) }
            let accessible = ".accessibilityLabel(\(sink))"
            if !source.contains(accessible) { violations.append(accessible) }
        }
        for forbidden in ["OpenConnect", "NSPasteboard", "windowTitle", ".help(", "RuntimeConnectionDetails"] {
            if source.contains(forbidden) { violations.append(forbidden) }
        }
        return violations
    }

    @Test("typed diagnostic/domain tokens reject invisible scalars upstream; the display composition still sanitizes every token")
    func typedComposition() throws {
        for value in ["line\u{202E}tail", "line\n", "line\u{200B}tail"] {
            #expect(EngineDiagnosticLine(rawValue: value) == nil)
            #expect(DNSDomain(rawValue: value) == nil)
        }
        #expect(EngineDiagnosticLine(rawValue: "**literal**") != nil)
        #expect(DNSDomain(rawValue: "domain.example.com") != nil)
        let builder = try Self.source("Model/ConnectionDisplay.swift")
        #expect(Self.compositionViolations(builder).isEmpty)
        for site in Self.compositionSites {
            let planted = builder.replacingOccurrences(of: site, with: "UnvalidatedText(raw)")
            #expect(Self.compositionViolations(planted) == [site])
        }
    }

    @Test("each shared details/diagnostic sink uses the typed value verbatim and for its accessible label")
    func sharedViewSinks() throws {
        let files = [
            ("Views/ConnectionDetailsView.swift", ["interface.value", "value.value"]),
            ("Views/DiagnosticsView.swift", ["line.value"]),
        ]
        for (file, values) in files {
            let source = try Self.source(file)
            #expect(Self.sinkViolations(source, values: values).isEmpty)
            for value in values {
                let sink = "Text(verbatim: \(value))"
                let accessible = ".accessibilityLabel(\(sink))"
                let planted = source.replacingOccurrences(of: accessible, with: ".accessibilityLabel(Text(\(value)))")
                #expect(Self.sinkViolations(planted, values: values).contains(accessible))
            }
        }
        let details = try Self.source("Views/ConnectionDetailsView.swift")
        #expect(details.contains("Reported by the VPN gateway") && !details.contains("not applied"))
        #expect(details.contains("Host address and MTU applied"))
        let diagnostics = try Self.source("Views/DiagnosticsView.swift")
        #expect(diagnostics.contains("clear when the attempt ends"))
        #expect(diagnostics.contains("lines.suffix(16)"))
    }

    @Test("the portal hint is adjacent to the entry picker and only backend settings choose the engine section")
    func portalHintAndSeam() throws {
        let source = try Self.source("Views/OpenConnectSettingsSection.swift")
        let picker = try #require(source.range(of: "Picker(\"GlobalProtect entry\""))
        let hint = try #require(source.range(of: "Text(verbatim: Self.portalHint)"))
        #expect(picker.lowerBound < hint.lowerBound)
        // Typed binding: Swift 6.4 times out type-checking `contains` inline in #expect.
        let portalHint: String = OpenConnectSettingsSection.portalHint
        #expect(portalHint.contains("every gateway"))
        #expect(portalHint.contains("host is not listed"))
        let editor = try Self.source("Views/ProfileEditorView.swift")
        #expect(editor.contains("switch editor.draft.backend"))
        #expect(editor.contains("case .openConnect: OpenConnectSettingsSection(editor: editor)"))
        #expect(editor.contains("case .openVPN: EmptyView()"))
        for field in [".gpEntry", ".username", ".authGroup", ".serverPin(index)", ".serverPinCount", ".clientIdentity"] {
            #expect(source.contains("error(\(field))"))
        }
        // When a change counts stands once, in the footer, which never scrolls.
        let footer = try #require(editor.range(of: "private var footer: some View"))
        #expect(editor.components(separatedBy: "Self.appliesNote(on: tab, of: editor)").count == 2)
        #expect(editor[footer.upperBound...].contains("Self.appliesNote(on: tab, of: editor)"))
        // The footer counts the marked fields instead of a caption here.
        #expect(editor.contains("editor.fieldErrorSummary"))
        #expect(editor.contains("OpenConnectIncompleteNotice(editor: editor)"))
        #expect(source.contains("Configure and save this profile before connecting."))
        #expect(!source.contains("Configure them to enable Connect."))
    }
}
