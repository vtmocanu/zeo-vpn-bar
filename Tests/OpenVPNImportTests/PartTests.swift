import Foundation
import Testing
import VPNCore
@testable import OpenVPNImport

@Suite struct PartTests {
    private func parts(certificate: String = "client.crt", key: String = "client.key", ca: String = "ca.crt") throws -> String {
        let keys = try ImportKeys.shared.get()
        return try file(blocks: ["ca": keys[ca], "cert": keys[certificate], "key": keys[key]])
    }

    @Test func aWholeFileGivesSettingsAndTheKeyApart() throws {
        let keys = try ImportKeys.shared.get()
        let result = try OpenVPNFile(SecretBytes(copying: Array(parts().utf8))).finish()
        #expect(result.certificateName == "Example client")
        #expect(try #require(result.certificateExpires) > .now)
        #expect(!result.clientKeyNeedsPassphrase)
        #expect(!String(describing: result.settings).contains("PRIVATE KEY"))
        let own = try #require(result.settings.clientCertificate)
        #expect(own.filter { !$0.isWhitespace } == keys["client.crt"].filter { !$0.isWhitespace })
        switch result.clientKey {
        case .none: Issue.record("no key")
        case .some(let key): #expect(key.withUnsafeBytes { $0.elementsEqual(keys["client.key"].utf8) })
        }
    }

    @Test func textAroundACertificateIsDropped() throws {
        let keys = try ImportKeys.shared.get()
        let found = try settings(file(blocks: [
            "ca": "Certificate:\n    Data: text\n" + keys["ca.crt"] + "more text\n", "cert": keys["client.crt"], "key": keys["client.key"],
        ]))
        guard case .authority(let text, _, _) = found.trust else { Issue.record("other trust"); return }
        #expect(!text.contains("text"))
    }

    @Test(arguments: [("client.crt", "client-rsa.key"), ("ec.crt", "ec.key")])
    func olderKeyFormsBelongToTheirCertificate(certificate: String, key: String) throws {
        #expect(reasons(try parts(certificate: certificate, key: key)).isEmpty)
    }

    @Test(arguments: [("client.crt", "ca.key"), ("client.crt", "ec.key"), ("ec.crt", "client.key")])
    func aForeignKeyIsRefused(certificate: String, key: String) throws {
        #expect(reasons(try parts(certificate: certificate, key: key)) == [.keyDoesNotMatch])
    }

    @Test(arguments: ["client-locked.key", "client-old-locked.key"])
    func anEncryptedKeyAsksForItsPassphrase(key: String) throws {
        let result = try OpenVPNFile(SecretBytes(copying: Array(parts(key: key).utf8))).finish()
        #expect(result.clientKeyNeedsPassphrase)
    }

    @Test func aWeakCertificateIsRefusedWithItsReason() throws {
        #expect(reasons(try parts(certificate: "short.crt", key: "short.key")) == [.certificateKeyTooShort])
        #expect(reasons(try parts(certificate: "sha1.crt", key: "sha1.key")) == [.certificateSignatureTooOld])
        #expect(reasons(try parts(ca: "short.crt")) == [.certificateKeyTooShort])
        // Nobody checks the signature of a certificate that signed itself.
        #expect(reasons(try parts(ca: "old-root.crt")).isEmpty)
    }

    @Test func brokenPartsAreRefused() throws {
        let keys = try ImportKeys.shared.get()
        let broken = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
        #expect(reasons(try file(blocks: ["ca": broken, "cert": keys["client.crt"], "key": keys["client.key"]])) == [.invalidCertificate])
        #expect(reasons(try file(blocks: ["ca": keys["ca.crt"], "cert": keys["client.crt"], "key": "no key\n"])) == [.invalidKey])
        #expect(reasons(try file(blocks: [
            "ca": String(repeating: keys["ca.crt"], count: 9), "cert": keys["client.crt"], "key": keys["client.key"],
        ])) == [.tooManyCertificates])
        #expect(reasons(try file(blocks: [
            "ca": String(repeating: "x\n", count: 17_000), "cert": keys["client.crt"], "key": keys["client.key"],
        ])).contains { $0 == .certificatesTooLarge || $0 == .tooManyLines })
    }

    // MARK: Control keys

    @Test func controlKeysAreRead() throws {
        func block(_ name: String, _ text: String = ImportKeys.staticKey) -> String { "<\(name)>\n\(text)</\(name)>" }
        #expect(try settings(file(block("tls-crypt"))).controlKeyKind == .tlsCrypt)
        #expect(try settings(file(block("tls-auth"), "key-direction 1")).controlKeyKind == .tlsAuth(direction: 1))
        #expect(try settings(file("# comment", block("tls-auth"))).controlKeyKind == .tlsAuth(direction: nil))
        #expect(reasons(try file(block("tls-auth"), block("tls-crypt"))).contains(.repeated))
        let short = ImportKeys.staticKey.split(separator: "\n").enumerated().filter { $0.offset != 1 }.map { $0.element + "\n" }.joined()
        #expect(reasons(try file(block("tls-crypt", short))) == [.invalidKey])
    }

    // MARK: Other files

    @Test func aNamedFileIsAskedForAndNeverOpened() throws {
        let keys = try ImportKeys.shared.get()
        var draft = try OpenVPNFile(SecretBytes(copying: Array(file("ca /etc/example/ca.crt", without: ["ca"]).utf8)))
        let missing = try #require(draft.missingParts.first)
        #expect(draft.missingParts == [.init(option: "ca", line: 5, fileName: "ca.crt")])
        #expect(throws: OpenVPNRefusal.self) { try draft.add(SecretBytes(copying: Array("x".utf8)), for: missing) }
        #expect(draft.missingParts.count == 1)
        try draft.add(SecretBytes(copying: Array(keys["ca.crt"].utf8)), for: missing)
        #expect(draft.missingParts.isEmpty)
        _ = try draft.finish()
        #expect(reasons(try file("ca ca.crt", without: ["ca"])) == [.missing])
    }

    // MARK: Damaged files

    /// Any damage gives settings or a refusal, never a crash.
    @Test func aDamagedFileNeverCrashes() throws {
        let whole = Array(try parts().utf8)
        var random = SystemRandomNumberGenerator()
        for _ in 0..<400 {
            var bytes = whole
            for _ in 0..<Int.random(in: 1...8, using: &random) {
                let place = Int.random(in: 0..<bytes.count, using: &random)
                switch Int.random(in: 0...2, using: &random) {
                case 0: bytes[place] = UInt8.random(in: 0...255, using: &random)
                case 1: bytes.remove(at: place)
                default: bytes.removeSubrange(place..<min(bytes.count, place + 200))
                }
            }
            _ = refusals(bytes)
        }
    }

    @Test(arguments: [[], [0x30], [0x30, 0x80], [0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF], [0x30, 0x83, 0xFF, 0xFF, 0xFF, 0x02], [0x30, 0x02, 0x02, 0x05]] as [[UInt8]])
    func aBrokenKeyStructureTellsNothing(bytes: [UInt8]) {
        bytes.withUnsafeBytes { #expect(KeyMatch.matches(privateKey: $0, publicKey: $0) == nil) }
    }
}
