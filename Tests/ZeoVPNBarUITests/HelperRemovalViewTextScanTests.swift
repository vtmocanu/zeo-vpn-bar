import Foundation
import Testing

/// Brief amendment A20-1: the lease cleanup section renders only the lines
/// the model chooses, so the model's helper-aware text is what the user sees.
/// Reads the view source directly.
@Suite("Helper removal view text scan")
struct HelperRemovalViewTextScanTests {
    static func section(in text: String) -> String? {
        guard let start = text.range(of: "struct LeaseCleanupSection: View {") else { return nil }
        let rest = text[start.lowerBound...]
        guard let end = rest.range(of: "\n}\n") else { return nil }
        return String(rest[..<end.upperBound])
    }

    /// Text views in the section that do not render a model-chosen line.
    static func unchosenText(_ section: String) -> [String] {
        let regex = try! NSRegularExpression(pattern: #"Text\((?!verbatim:\s*(headline|detail)\))[^\n]*"#)
        let range = NSRange(section.startIndex..., in: section)
        return regex.matches(in: section, range: range).compactMap { Range($0.range, in: section).map { String(section[$0]) } }
    }

    @Test("the lease cleanup section renders only the model's lines")
    func rendersOnlyModelLines() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/ZeoVPNBar/Views/ProfileDetailView.swift")
        let section = try #require(Self.section(in: try String(contentsOf: url, encoding: .utf8)))
        #expect(section.contains("model.leaseCleanupLines("))
        // The only things those two names can be.
        #expect(section.components(separatedBy: "headline =").count == 2 && section.contains("if let headline = lines.headline {"))
        #expect(section.components(separatedBy: "detail in").count == 2 && section.contains("ForEach(Array(lines.details.enumerated()), id: \\.offset) { _, detail in"))
        #expect(Self.unchosenText(section) == [])
    }

    @Test("control: a literal or a direct failure text in the section is caught")
    func control() {
        let planted = """
        struct LeaseCleanupSection: View {
            var body: some View {
                Text("The helper lease of the last connection was not released.")
                Text(verbatim: UIText.cleanupFailure(failure))
                Text(verbatim: headline)
            }
        }

        """
        #expect(Self.unchosenText(Self.section(in: planted)!).count == 2)
    }
}
