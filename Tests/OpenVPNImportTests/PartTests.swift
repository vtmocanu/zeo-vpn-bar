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
        let (name, expires, isLocked) = (result.certificate?.name, result.certificate?.expires, result.clientKeyNeedsPassphrase)
        #expect(name == "Example client")
        #expect(try #require(expires) > .now)
        #expect(!isLocked)
        #expect(!String(describing: result.settings).contains("PRIVATE KEY"))
        let own = try #require(result.settings.clientCertificate)
        #expect(own.filter { !$0.isWhitespace } == keys["client.crt"].filter { !$0.isWhitespace })
        switch result.clientKey {
        case .none: Issue.record("no key")
        case .some(let key): #expect(key.withUnsafeBytes { $0.elementsEqual(keys["client.key"].utf8) })
        }
    }

    // MARK: PKCS#12

    /// What the app takes out of such a file: PEM text, the own certificate
    /// first.
    private func opened(_ names: String...) throws -> SecretBytes {
        let keys = try ImportKeys.shared.get()
        return SecretBytes(copying: Array(names.map { keys[$0] }.joined().utf8))
    }

    private func withPKCS12(_ blocks: [String: String] = [:], _ contents: borrowing SecretBytes) throws -> OpenVPNSettings {
        var whole = try OpenVPNFile(SecretBytes(copying: Array(file("pkcs12 /tmp/client.p12", blocks: blocks).utf8)))
        let part = try #require(whole.missingParts.first)
        let count = whole.missingParts.count
        #expect(count == 1 && part.isPKCS12 && part.fileName == "client.p12")
        try whole.add(contents, for: part)
        let result = try whole.finish()
        let hasKey = result.clientKey != nil
        #expect(hasKey)
        return result.settings
    }

    @Test(arguments: [false, true])
    func aPKCS12FileGivesCertificateKeyAndAuthority(ownAuthority: Bool) throws {
        let keys = try ImportKeys.shared.get()
        // With an authority in the file itself, that one counts.
        let settings = try withPKCS12(ownAuthority ? ["ca": keys["old-root.crt"]] : [:], opened("client.crt", "ca.crt", "client-rsa.key"))
        #expect(try #require(settings.clientCertificate).filter { !$0.isWhitespace } == keys["client.crt"].filter { !$0.isWhitespace })
        guard case .authority(let text, _, _) = settings.trust else { Issue.record("other trust"); return }
        #expect(settings.notes.contains(.authorityFromPKCS12(["Example ca"])) == !ownAuthority)
        #expect(text.filter { !$0.isWhitespace } == keys[ownAuthority ? "old-root.crt" : "ca.crt"].filter { !$0.isWhitespace })
    }

    @Test func aPKCS12FileThatDoesNotFitIsRefused() throws {
        func reasons(_ names: [String]) throws -> [OpenVPNRefusal.Reason] {
            let keys = try ImportKeys.shared.get()
            do { _ = try withPKCS12([:], SecretBytes(copying: Array(names.map { keys[$0] }.joined().utf8))) } catch let error as OpenVPNRefusals {
                return error.refusals.map(\.reason)
            } catch let error as OpenVPNRefusal { return [error.reason] }
            return []
        }
        #expect(try reasons(["client.crt", "client.key"]) == [.missing])
        #expect(try reasons(["client.crt", "ca.crt", "ec.key"]) == [.keyDoesNotMatch])
        #expect(try reasons(["client.crt", "short.crt", "client.key"]) == [.certificateKeyTooShort])
        #expect(try reasons(["client.crt", "ca.crt"]) == [.invalidKey])
        #expect(try reasons(["client.key"]) == [.invalidCertificate])
        // An intermediate that the file's own authority does not have.
        // One with the same name as its issuer can be signed by another key.
        for other in ["sha1.crt", "next-ca.crt"] {
            #expect(throws: OpenVPNRefusals([OpenVPNRefusal(.intermediateCertificates, option: "pkcs12", line: 5)])) {
                try withPKCS12(["ca": ImportKeys.shared.get()["ca.crt"]], opened("client.crt", "ca.crt", other, "client.key"))
            }
        }
    }

    @Test func onlyItsOwnKeyMakesACertificateSelfSigned() throws {
        let keys = try ImportKeys.shared.get()
        func isSelfSigned(_ name: String) throws -> Bool {
            let body = keys[name].split(separator: "\n").filter { !$0.hasPrefix("-") }.joined()
            let data = try #require(Data(base64Encoded: body))
            return try #require(ImportedCertificate(data)).isSelfSigned
        }
        for name in ["ca.crt", "old-root.crt", "ec.crt"] { #expect(try isSelfSigned(name)) }
        for name in ["client.crt", "next-ca.crt"] { #expect(try !isSelfSigned(name)) }
    }

    @Test func pkcs12IsAFileOfItsOwnAndTheOnlyOne() throws {
        let keys = try ImportKeys.shared.get()
        #expect(reasons(try file("pkcs12 a.p12")) == [.certificateTwice])
        #expect(reasons(try file(blocks: ["ca": keys["ca.crt"], "pkcs12": "QUJD\n"])).contains(.onlyAsFile))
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
        let isLocked = result.clientKeyNeedsPassphrase
        #expect(isLocked)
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
            "ca": String(repeating: String(repeating: "x", count: 60) + "\n", count: 600), "cert": keys["client.crt"], "key": keys["client.key"],
        ])) == [.certificatesTooLarge])
    }

    @Test func aCutKeyIsRefused() throws {
        let keys = try ImportKeys.shared.get()
        for name in ["client.key", "client-rsa.key", "client-locked.key"] {
            var lines = keys[name].split(separator: "\n").map(String.init)
            lines.remove(at: 5)
            #expect(reasons(try file(blocks: [
                "ca": keys["ca.crt"], "cert": keys["client.crt"], "key": lines.joined(separator: "\n") + "\n",
            ])) == [.invalidKey])
        }
    }

    @Test(arguments: [("QUJD", true), ("QUI=", true), ("QQ==", true), ("QQ=", false), ("QUJD=", false), ("QUJDQ", false), ("Q===", false), ("QQ==QUJD", false)])
    func base64IsStrict(text: String, isValid: Bool) {
        Array(text.utf8).withUnsafeBytes { bytes in
            let decoded = BlockScanner.decode(bytes[...]) != nil
            #expect(decoded == isValid)
        }
    }

    // MARK: Control keys

    @Test(arguments: [(290, true), (289, false), (1_024, true), (1_025, false)])
    func aWrappedKeyHasItsOwnLength(wrapped: Int, isValid: Bool) throws {
        func block(claimed: Int) -> String {
            var bytes = [UInt8](repeating: 7, count: 256 + wrapped - 2)
            bytes += [UInt8(claimed >> 8), UInt8(claimed & 0xFF)]
            let label = "OpenVPN tls-crypt-v2 client key"
            let body = Data(bytes).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            return "<tls-crypt-v2>\n-----BEGIN \(label)-----\n\(body)\n-----END \(label)-----\n</tls-crypt-v2>"
        }
        #expect(reasons(try file(block(claimed: wrapped))) == (isValid ? [] : [.invalidKey]))
        #expect(reasons(try file(block(claimed: wrapped + 1))) == [.invalidKey])
    }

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

    /// Two files can be read at the same time for one part.
    @Test func aPartIsTakenOnce() throws {
        let keys = try ImportKeys.shared.get()
        let whole = try file(blocks: ["ca": keys["ca.crt"], "cert": keys["client.crt"]])
        var draft = try OpenVPNFile(SecretBytes(copying: Array((whole + "key client.key\ntls-crypt shared.key\n").utf8)))
        let part = try #require(draft.missingParts.first)
        #expect(draft.missingParts.map(\.option) == ["key", "tls-crypt"])
        // A locked key that is refused leaves no trace.
        let broken = keys["client-locked.key"].replacing("\nMII", with: "\nMIA")
        #expect(broken != keys["client-locked.key"])
        #expect(throws: OpenVPNRefusal.self) { try draft.add(SecretBytes(copying: Array(broken.utf8)), for: part) }
        try draft.add(SecretBytes(copying: Array(keys["client.key"].utf8)), for: part)
        for late in ["client-locked.key", "client.key"] {
            #expect(throws: OpenVPNRefusal.self) { try draft.add(SecretBytes(copying: Array(keys[late].utf8)), for: part) }
        }
        let shared = try #require(draft.missingParts.first)
        try draft.add(SecretBytes(copying: Array(ImportKeys.staticKey.utf8)), for: shared)
        let result = try draft.finish()
        let isLocked = result.clientKeyNeedsPassphrase
        #expect(!isLocked)
    }

    // MARK: Damaged files

    /// Any damage gives settings or a refusal, never a crash.
    @Test func aDamagedFileNeverCrashes() throws {
        let whole = Array(try parts().utf8)
        // The same damage in every run.
        var random = FixedNumbers()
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
    func aBrokenKeyStructureIsNoKey(bytes: [UInt8]) {
        bytes.withUnsafeBytes { #expect(KeyShape($0) == nil) }
    }
}
