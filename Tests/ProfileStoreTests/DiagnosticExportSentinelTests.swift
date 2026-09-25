import Foundation
import Testing
@testable import ProfileStore

/// Brief D7: the recovery diagnostic export never carries a credential or a
/// lease capability that sat in the corrupt profiles file, in any of the
/// planted forms, whatever the recovery reason.
@Suite("Security: diagnostic export sentinels")
struct DiagnosticExportSentinelTests {
    static let credential = "sentinel-diagnostic-credential-5b7e"
    static let capability = [UInt8](repeating: 0x9C, count: 32)

    static func base64URL(_ bytes: [UInt8]) -> String {
        Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// The planted forms: the credential as text, hex, and base64; the
    /// capability as base64url, base64, and hex. The capability is never
    /// planted as raw text: 0x9C bytes are not valid UTF-8.
    static let forms: [String] = [
        credential,
        hex(Array(credential.utf8)),
        Data(credential.utf8).base64EncodedString(),
        base64URL(capability),
        Data(capability).base64EncodedString(),
        hex(capability),
        hex(capability).uppercased(),
    ]

    static func leaks(_ text: String) -> [String] {
        forms.filter(text.contains)
    }

    static let profile = #"{"backend":"openConnect","backendExtension":null,"displayName":"Work VPN","endpoints":[{"host":"vpn.example.com","port":443}],"id":"11111111-1111-4111-8111-111111111111","networkPolicyExtension":null}"#

    /// Corrupt profiles files, one per recovery reason, each holding every form.
    static let planted: [(reason: String, contents: String)] = {
        let all = forms.map { "\"\($0)\"" }.joined(separator: ",")
        return [
            ("malformedJSON", "{\"schemaVersion\":1,\"profiles\":[\(all)"),
            ("unknownKeys", "{\"profiles\":[],\"schemaVersion\":1,\"password\":[\(all)]}"),
            ("duplicateKeys", "{\"profiles\":[],\"schemaVersion\":1,\"schemaVersion\":1,\"x\":[\(all)]}"),
            ("validationFailed:invalidDisplayName", "{\"profiles\":[\(profile.replacingOccurrences(of: "\"Work VPN\"", with: "\"\(credential)\\u0007\""))],\"schemaVersion\":1}"),
            ("validationFailed:invalidHost", "{\"profiles\":[\(profile.replacingOccurrences(of: "vpn.example.com", with: "\(credential)_\(hex(capability))"))],\"schemaVersion\":1}"),
        ]
    }()

    @Test("the export for each recovery reason carries no planted credential or capability", arguments: planted.map(\.reason))
    func exportCarriesNoSecret(reason: String) async throws {
        let contents = try #require(Self.planted.first { $0.reason == reason }?.contents)
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let files = StoreFiles(base: base)
        try files.writeProfiles(contents)
        // Positive evidence: the secrets were in the file the store read.
        #expect(!Self.leaks(contents).isEmpty)

        let store = ProfileStore(paths: files.paths)
        try await store.load()
        let export = base.appendingPathComponent("diagnostic.json")
        try await store.exportDiagnostic(to: export)
        let text = try String(contentsOf: export, encoding: .utf8)

        #expect(text.contains("\"reason\":\"\(reason)\""))
        #expect(Self.leaks(text) == [])
    }

    @Test("control: the scan flags every form in a planted report")
    func scanFlagsEveryForm() {
        for form in Self.forms {
            #expect(Self.leaks("{\"reason\":\"x\",\"note\":\"\(form)\"}").contains(form))
        }
    }
}
