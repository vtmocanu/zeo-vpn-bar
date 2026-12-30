import Foundation
import Testing

/// Brief D1, D3, D4, D11.4: the app target's sources contain no test double,
/// no engine implementation except demo mode's, no DEBUG branch, and name the service-management API in
/// one file only. Reads the files directly, so it holds for every build
/// configuration, including ones CI never compiles.
@Suite("Acceptance: production source scan")
struct ProductionSourceScanAcceptanceTests {
    struct Rule {
        let name: String
        let pattern: String
        /// Path suffixes (relative to `Sources/ZeoVPNBar/`) allowed to match.
        let allowedIn: Set<String>
    }

    static let rules: [Rule] = [
        Rule(name: "in-memory Keychain double", pattern: #"InMemoryCredentialBackend"#, allowedIn: []),
        Rule(name: "in-process helper transport", pattern: #"InProcessTransport"#, allowedIn: []),
        Rule(name: "debug-only branch", pattern: #"#if\s+DEBUG"#, allowedIn: []),
        Rule(name: "engine conformance", pattern: #"(class|struct|enum|actor|extension)\s+\w+[^{\n]*:[^{\n]*\bEngine(Adapter|Session)\b"#, allowedIn: ["Demo/DemoEngine.swift"]),
        // The one engine in the app that connects nothing stays within demo mode.
        Rule(name: "demo part", pattern: #"\bDemo(Engine|Session|Script|CredentialBackend|Helper|LoginItem|SystemActions|Composition|ServerKey)\b"#,
             allowedIn: ["Demo/DemoComposition.swift", "Demo/DemoEngine.swift", "Demo/DemoExamples.swift", "Demo/DemoParts.swift", "Demo/DemoServerKey.swift", "Demo/ShownModel.swift"]),
        Rule(name: "service management", pattern: #"SMAppService|ServiceManagement"#, allowedIn: ["Helper/LiveHelperStatusSource.swift", "Composition/SystemLoginItem.swift"]),
        Rule(name: "logging", pattern: #"\bprint\(|\bNSLog\b|\bos_log\b|\bLogger\b"#, allowedIn: []),
        Rule(name: "preferences", pattern: #"UserDefaults|@AppStorage"#, allowedIn: []),
        Rule(name: "direct manifest mutation", pattern: #"cleanupSteps:|markCleanupStep|removeCleanupEntry|recordLeaseIntent|clearLeaseIntent"#, allowedIn: []),
        Rule(name: "bytes to text", pattern: #"String\(decoding"#, allowedIn: []),
        Rule(name: "UTF-8 view", pattern: #"\.utf8\b"#, allowedIn: ["Credentials/SecretEntry.swift", "Demo/DemoFolder.swift"]),
    ]

    static var sourceRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // Acceptance
            .deletingLastPathComponent() // ZeoVPNBarUITests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repository root
            .appendingPathComponent("Sources/ZeoVPNBar", isDirectory: true)
    }

    static func swiftFiles() -> [(relative: String, text: String)] {
        let root = sourceRoot.standardizedFileURL.path + "/"
        guard let walker = FileManager.default.enumerator(at: sourceRoot, includingPropertiesForKeys: nil) else { return [] }
        return walker.compactMap { $0 as? URL }
            .filter { $0.pathExtension == "swift" }
            .compactMap { url in
                guard let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
                return (String(url.standardizedFileURL.path.dropFirst(root.count)), text)
            }
            .sorted { $0.relative < $1.relative }
    }

    /// Every `file: rule` violation in `files`.
    static func violations(_ files: [(relative: String, text: String)]) -> [String] {
        var found: [String] = []
        for rule in rules {
            let regex = try! NSRegularExpression(pattern: rule.pattern)
            for file in files where !rule.allowedIn.contains(file.relative) {
                let range = NSRange(file.text.startIndex..., in: file.text)
                if regex.firstMatch(in: file.text, range: range) != nil {
                    found.append("\(file.relative): \(rule.name)")
                }
            }
        }
        return found
    }

    @Test("the app target's sources contain no forbidden token outside its allowed file")
    func sourcesAreClean() {
        let files = Self.swiftFiles()
        // Positive evidence the scan read the tree it claims to.
        let names = Set(files.map(\.relative))
        #expect(names.isSuperset(of: ["ZeoVPNBarApp.swift", "Composition/AppComposition.swift", "Credentials/SecretEntry.swift", "Helper/LiveHelperStatusSource.swift", "Model/AppModel.swift"]))
        #expect(Self.violations(files) == [])
    }

    /// Positive control: each rule fires on a planted line in an otherwise
    /// clean file, and an allowed file stays exempt only for its own rule.
    @Test("control: every rule fires on a planted token", arguments: [
        "let b = InMemoryCredentialBackend()",
        "let t = InProcessTransport()",
        "#if DEBUG\n#endif",
        "final class Fake: NSObject, EngineAdapter {",
        "extension Fake: EngineSession {",
        "let e = DemoEngine(scripts: [:], other: script)",
        "import ServiceManagement",
        "print(value)",
        "NSLog(\"x\")",
        "let log = Logger()",
        "UserDefaults.standard",
        "@AppStorage(\"k\") var k = 0",
        "try await store.deleteProfile(id: id, cleanupSteps: [])",
        "try await store.markCleanupStep(profileID: id, index: 0, status: .completed)",
        "try await store.recordLeaseIntent(profileID: id, operation: op)",
        "String(decoding: bytes, as: UTF8.self)",
        "let n = entry.utf8.count",
    ])
    func controlRulesFire(planted: String) {
        #expect(Self.violations([("Model/Planted.swift", "struct Planted {}\n" + planted)]).count == 1)
    }

    @Test("control: the allowlist exempts only the named file")
    func controlAllowlist() {
        #expect(Self.violations([("Helper/LiveHelperStatusSource.swift", "import ServiceManagement")]).isEmpty)
        #expect(Self.violations([("Composition/SystemLoginItem.swift", "import ServiceManagement")]).isEmpty)
        #expect(Self.violations([("Helper/HelperStatus.swift", "import ServiceManagement")]) == ["Helper/HelperStatus.swift: service management"])
        #expect(Self.violations([("Helper/LiveHelperStatusSource.swift", "print(x)")]) == ["Helper/LiveHelperStatusSource.swift: logging"])
    }
}
