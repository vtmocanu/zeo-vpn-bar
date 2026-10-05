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

    @Test("typed diagnostic/domain tokens reject invisible scalars upstream; the display composition still sanitizes every token")
    func typedComposition() throws {
        for value in ["line\u{202E}tail", "line\n", "line\u{200B}tail"] {
            #expect(EngineDiagnosticLine(rawValue: value) == nil)
            #expect(DNSDomain(rawValue: value) == nil)
        }
        #expect(EngineDiagnosticLine(rawValue: "**literal**") != nil)
        #expect(DNSDomain(rawValue: "domain.example.com") != nil)
        let builder = try Self.source("Model/ConnectionDisplay.swift")
        let sites = [
            "GatewayDisplayText($0.rawValue, maximumCharacters: 32)",
            "GatewayDisplayText($0.rawValue, maximumCharacters: EngineDiagnosticLine.maximumBytes)",
            "GatewayDisplayText($0, maximumCharacters: 253)",
        ]
        for site in sites {
            #expect(builder.contains(site))
            let planted = builder.replacingOccurrences(of: site, with: "UnvalidatedText(raw)")
            #expect(!planted.contains(site))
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
            for value in values {
                let sink = "Text(verbatim: \(value))"
                #expect(source.components(separatedBy: sink).count == 3)
                let accessible = ".accessibilityLabel(\(sink))"
                #expect(source.contains(accessible))
                let planted = source.replacingOccurrences(of: accessible, with: ".accessibilityLabel(Text(\(value)))")
                #expect(!planted.contains(accessible))
            }
            for forbidden in ["OpenConnect", "NSPasteboard", "windowTitle", ".help(", "RuntimeConnectionDetails"] {
                #expect(!source.contains(forbidden))
            }
        }
        let details = try Self.source("Views/ConnectionDetailsView.swift")
        #expect(details.contains("Received, not applied"))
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
        #expect(OpenConnectSettingsSection.portalHint.contains("every gateway"))
        #expect(OpenConnectSettingsSection.portalHint.contains("host is not listed"))
        let editor = try Self.source("Views/ProfileEditorView.swift")
        #expect(editor.contains("switch editor.draft.backend"))
        #expect(editor.contains("case .openConnect: OpenConnectSettingsSection(editor: editor)"))
        #expect(editor.contains("case .openVPN: EmptyView()"))
        for field in [".gpEntry", ".username", ".authGroup", ".serverPin(index)", ".serverPinCount", ".clientIdentity"] {
            #expect(source.contains("error(\(field))"))
        }
        #expect(source.contains("try Save again"))
    }
}
