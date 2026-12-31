import Testing
import VPNCore

@Suite struct PEMTextTests {
    private func isWhole(_ text: String, _ labels: [String]) -> Bool {
        Array(text.utf8).withUnsafeBytes { PEMText.isWhole($0, labels: labels) }
    }

    private func block(_ label: String, _ body: String = "QUJD") -> String {
        "-----BEGIN \(label)-----\n\(body)\n-----END \(label)-----\n"
    }

    @Test func wholeBlocksAreAccepted() {
        #expect(isWhole(block("CERTIFICATE") + block("CERTIFICATE"), PEMText.certificateLabels))
        for label in PEMText.privateKeyLabels { #expect(isWhole(block(label), PEMText.privateKeyLabels)) }
    }

    @Test func anOldEncryptedKeyMayHaveItsTwoHeaders() {
        let headers = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\n"
        #expect(isWhole(block("RSA PRIVATE KEY", headers + "QUJD"), PEMText.privateKeyLabels))
        #expect(!isWhole(block("PRIVATE KEY", headers + "QUJD"), PEMText.privateKeyLabels))
        #expect(!isWhole(block("CERTIFICATE", headers + "QUJD"), PEMText.certificateLabels))
    }

    @Test(arguments: [
        "Proc-Type: 4,ENCRYPTED\nQUJD", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\nQUJD",
        "DEK-Info: AES-256-CBC,00FF\n\nQUJD", "Proc-Type: 4,ENCRYPTED\nDEK-Info: </key>,00\n\nQUJD",
        "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\n", "QUJD\nProc-Type: 4,ENCRYPTED", "QUJD\n\nQUJD", "",
        "</key>", "QUJD QUJD", String(repeating: "A", count: 77),
    ])
    func otherLinesAreRefused(body: String) {
        #expect(!isWhole(block("RSA PRIVATE KEY", body), PEMText.privateKeyLabels))
    }

    @Test(arguments: ["", "\n", "QUJD\n", "-----BEGIN CERTIFICATE-----\nQUJD\n", "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----"])
    func brokenTextIsRefused(text: String) { #expect(!isWhole(text, PEMText.certificateLabels)) }
}
