import Foundation
import Testing
import VPNCore
@testable import ZeoVPNBarUI

@Suite("Gateway render boundary")
struct GatewayRenderBoundaryTests {
    @Test("the sole display initializer sanitizes, caps, and preserves literal Markdown")
    func displayType() {
        #expect(GatewayDisplayText("**literal**\u{202E}x", maximumCharacters: 64).value == "**literal**�x")
        #expect(GatewayDisplayText(String(repeating: "x", count: 2_000), maximumCharacters: 256).value.count == 256)
        #expect(GatewayDisplayText("value", maximumCharacters: -1).value.isEmpty)
    }

    @Test("every form descriptor channel receives its distinctive hostile value through the typed boundary")
    func descriptorChannels() throws {
        let text = GatewayAuthFieldName(rawValue: "text")!
        let password = GatewayAuthFieldName(rawValue: "password")!
        let select = GatewayAuthFieldName(rawValue: "select")!
        let form = try GatewayAuthForm(promptID: ChallengePromptID(rawValue: 1)!,
            formID: GatewayFormID(rawValue: "_challenge")!,
            message: "**message-marker**\u{202E}tail",
            banner: "banner-marker\u{200B}tail", errorText: "error-marker\u{2028}tail",
            fields: [
                GatewayAuthForm.Field(name: text, label: "text-label-marker\u{7}tail", kind: .text),
                GatewayAuthForm.Field(name: password, label: "password-label-marker\u{2066}tail", kind: .password),
                GatewayAuthForm.Field(name: select, label: "select-label-marker\u{2029}tail", kind: .select([
                    GatewayAuthForm.Option(index: 1, label: "option-a-marker\u{202E}tail"),
                    GatewayAuthForm.Option(index: 4, label: "option-b-marker\u{200B}tail"),
                ])),
            ])
        let display = GatewayChallengeDisplay(form)
        #expect(display.message?.value == "**message-marker**�tail")
        #expect(display.banner?.value == "banner-marker�tail")
        #expect(display.error?.value == "error-marker�tail")
        #expect(display.fields.map(\.displayLabel.value) == ["text-label-marker�tail", "password-label-marker�tail", "select-label-marker�tail"])
        #expect(display.fields.map(\.name) == [text, password, select])
        #expect(display.fields[0].kind == .text)
        #expect(display.fields[1].kind == .password)
        if case .select(let options) = display.fields[2].kind {
            #expect(options.map(\.index) == [1, 4])
            #expect(options.map(\.displayLabel.value) == ["option-a-marker�tail", "option-b-marker�tail"])
        } else { Issue.record("the selected field did not reach its descriptor channel") }
    }

    private static var sourceRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Sources/ZeoVPNBar")
    }

    private static let scopedIdentity = ".id(GatewayChallengeIdentity(profileID: profileID, attemptID: attemptID, promptID: form.promptID))"
    private static func identityViolations(_ source: String) -> [String] {
        source.contains(scopedIdentity) ? [] : ["prompt identity"]
    }
    private static let localBinding = "Binding(get: { entries[name, default: \"\"] }, set: { entries[name] = $0 })"
    private static func bindingViolations(_ source: String) -> [String] {
        source.contains(localBinding) ? [] : ["view-local binding"]
    }
    private static func sinkViolations(_ source: String, sink: String, count: Int) -> [String] {
        source.components(separatedBy: sink).count - 1 == count ? [] : [sink]
    }

    @Test("prompt numbers reused by another profile or attempt have distinct view identities; the detail renderer uses that key")
    func promptIdentity() throws {
        let a = ProfileID()
        let b = ProfileID()
        let first = AttemptID()
        let second = AttemptID()
        let prompt = ChallengePromptID(rawValue: 1)!
        #expect(Set([
            GatewayChallengeIdentity(profileID: a, attemptID: first, promptID: prompt),
            GatewayChallengeIdentity(profileID: b, attemptID: first, promptID: prompt),
            GatewayChallengeIdentity(profileID: a, attemptID: second, promptID: prompt),
            GatewayChallengeIdentity(profileID: a, attemptID: first, promptID: ChallengePromptID(rawValue: 2)!),
        ]).count == 4)
        let source = try String(contentsOf: Self.sourceRoot.appendingPathComponent("Views/ProfileDetailView.swift"), encoding: .utf8)
        #expect(Self.identityViolations(source).isEmpty)
        let planted = source.replacingOccurrences(of: Self.scopedIdentity, with: ".id(form.promptID)")
        #expect(Self.identityViolations(planted) == ["prompt identity"])
    }

    @Test("shared prompt source accepts typed descriptors and uses verbatim text and accessible labels, without gateway help or copy sinks")
    func renderSourceContract() throws {
        let source = try String(contentsOf: Self.sourceRoot.appendingPathComponent("Views/GatewayChallengeView.swift"), encoding: .utf8)
        let sinks = ["Text(verbatim: text.value)": 2, "Text(verbatim: field.displayLabel.value)": 3,
                     "Text(verbatim: option.displayLabel.value)": 2]
        for (sink, count) in sinks {
            let expression = try NSRegularExpression(pattern: NSRegularExpression.escapedPattern(for: sink))
            let matches = expression.matches(in: source, range: NSRange(source.startIndex..., in: source))
            #expect(Self.sinkViolations(source, sink: sink, count: count).isEmpty)
            // Removing any one instance must fire, even if siblings remain.
            for match in matches {
                let range = try #require(Range(match.range, in: source))
                var planted = source
                planted.replaceSubrange(range, with: sink.replacingOccurrences(of: "verbatim: ", with: ""))
                #expect(Self.sinkViolations(planted, sink: sink, count: count) == [sink])
            }
        }
        #expect(source.contains("let form: GatewayChallengeDisplay"))
        #expect(source.contains("@State private var entries: [GatewayAuthFieldName: String]"))
        #expect(Self.bindingViolations(source).isEmpty)
        #expect(source.components(separatedBy: "text: binding(for: field.name)").count == 3)
        #expect(source.contains("model.submitAnswers(&entries"))
        let sending = try String(contentsOf: Self.sourceRoot.appendingPathComponent("Model/AppModel+Challenges.swift"), encoding: .utf8)
        #expect(sending.contains("ChallengeEntry.take(form: form, entries: &entries"))
        #expect(source.contains(".onDisappear { clearEntries() }"))
        let plantedBinding = source.replacingOccurrences(of: Self.localBinding, with: "Binding(get: { model.secret }, set: { model.secret = $0 })")
        #expect(Self.bindingViolations(plantedBinding) == ["view-local binding"])
        #expect(source.contains("Label(\"Requested by the VPN server\", systemImage: \"network\")"))
        #expect(source.contains(".font(.subheadline.weight(.semibold))"))
        #expect(source.contains(".accessibilityLabel(Text(verbatim: text.value))"))
        #expect(source.contains(".accessibilityLabel(Text(verbatim: field.displayLabel.value))"))
        #expect(source.contains(".accessibilityLabel(Text(verbatim: option.displayLabel.value))"))
        for forbidden in [".help(", "NSPasteboard", "windowTitle", "OpenConnect", "GatewayAuthForm"] {
            #expect(!source.contains(forbidden), "unexpected shared-view source channel: \(forbidden)")
        }
        let builder = try String(contentsOf: Self.sourceRoot.appendingPathComponent("Model/ConnectionDisplay.swift"), encoding: .utf8)
        let typeSource = try #require(builder.components(separatedBy: "struct ConnectionDisplayRow").first)
        let initializers = try NSRegularExpression(pattern: #"\binit\s*\("#)
        #expect(initializers.numberOfMatches(in: typeSource, range: NSRange(typeSource.startIndex..., in: typeSource)) == 1)
        #expect(typeSource.contains("let value: String"))
        let plantedInitializer = typeSource + "\ninit(unsanitized text: String) { value = text }\n"
        #expect(initializers.numberOfMatches(in: plantedInitializer, range: NSRange(plantedInitializer.startIndex..., in: plantedInitializer)) == 2)
        let extensions = try NSRegularExpression(pattern: #"\bextension\s+GatewayDisplayText\b"#)
        for (_, source) in ProductionSourceScanAcceptanceTests.swiftFiles() {
            #expect(extensions.numberOfMatches(in: source, range: NSRange(source.startIndex..., in: source)) == 0)
        }
        let plantedExtension = "extension   GatewayDisplayText {}"
        #expect(extensions.numberOfMatches(in: plantedExtension, range: NSRange(plantedExtension.startIndex..., in: plantedExtension)) == 1)
        #expect(builder.contains("DisplayText.sanitize(text)"))
        #expect(builder.contains(".prefix(max(0, maximumCharacters))"))
    }

    private static func displayLabelViolations(_ files: [(relative: String, text: String)]) throws -> (count: Int, paths: [String]) {
        let declaration = try NSRegularExpression(pattern: #"\b(?:let|var)\s+displayLabel\b([^\n]*)"#)
        let typed = try NSRegularExpression(pattern: #"^\s*:\s*GatewayDisplayText\s*(?:$|[={;]|//)"#)
        var count = 0
        var paths: [String] = []
        for (path, source) in files {
            for match in declaration.matches(in: source, range: NSRange(source.startIndex..., in: source)) {
                count += 1
                let range = try #require(Range(match.range(at: 1), in: source))
                let suffix = String(source[range])
                if typed.numberOfMatches(in: suffix, range: NSRange(suffix.startIndex..., in: suffix)) != 1 {
                    paths.append(path)
                }
            }
        }
        return (count, paths)
    }

    @Test("displayLabel declarations cannot bypass the lexical label scan with a raw or inferred String")
    func displayLabelTypeContract() throws {
        let actual = try Self.displayLabelViolations(ProductionSourceScanAcceptanceTests.swiftFiles())
        #expect(actual.count >= 2)
        #expect(actual.paths.isEmpty)
        for declaration in ["var displayLabel: String", "let displayLabel = source.label"] {
            let planted = try Self.displayLabelViolations([("Model/Planted.swift", declaration)])
            #expect(planted.count == 1)
            #expect(planted.paths == ["Model/Planted.swift"])
        }
        let safe = try Self.displayLabelViolations([("Model/Typed.swift", "let displayLabel: GatewayDisplayText")])
        #expect(safe.count == 1)
        #expect(safe.paths.isEmpty)
    }
}
