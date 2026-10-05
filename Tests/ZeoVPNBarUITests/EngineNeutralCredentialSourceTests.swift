import Foundation
import Testing
@testable import ZeoVPNBarUI

@Suite("Engine neutral credential source")
struct EngineNeutralCredentialSourceTests {
    private static let exception = "OpenConnectEditorSlots.certificatePassphrase"
    private static func violations(_ source: String, allowsCertificateSlot: Bool) -> [String] {
        var checked = source
        if allowsCertificateSlot { checked = checked.replacingOccurrences(of: exception, with: "AllowedCertificateSlot") }
        return ["OpenConnect", "openConnect", "AnyConnect", "GlobalProtect"].filter { checked.contains($0) }
    }

    @Test("shared credential views stay engine neutral; the sole slot exception is explicit and bounded")
    func sharedCredentialBoundary() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Sources/ZeoVPNBar")
        for path in ["Views/ProfileDetailView.swift", "Credentials/SecretEntry.swift"] {
            let source = try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8)
            let allowed = path == "Credentials/SecretEntry.swift"
            #expect(Self.violations(source, allowsCertificateSlot: allowed).isEmpty)
            let planted = source + "\nText(\"OpenConnect sign in\")\n"
            #expect(Self.violations(planted, allowsCertificateSlot: allowed) == ["OpenConnect"])
            if allowed {
                #expect(source.components(separatedBy: Self.exception).count == 2)
                #expect(Self.violations(source, allowsCertificateSlot: false) == ["OpenConnect"])
                #expect(source.contains("A2 exception"))
            }
        }
    }
}
