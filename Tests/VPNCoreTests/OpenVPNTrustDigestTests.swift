import CryptoKit
import Foundation
import Testing
@testable import VPNCore

@Suite struct OpenVPNTrustDigestTests {
    private static func block(_ body: String) -> String {
        "-----BEGIN CERTIFICATE-----\n\(body)\n-----END CERTIFICATE-----\n"
    }

    private static let first = block("QUJD"), second = block("REVG")
    private static let print = Array(repeating: "AB", count: 32).joined(separator: ":")
    private static let other = Array(repeating: "01", count: 32).joined(separator: ":")

    private func digest(_ trust: OpenVPN.ServerTrust) throws -> OpenVPNTrustDigest {
        try #require(OpenVPNTrustDigest(trust))
    }

    /// Written out by hand: a change of the form ends approvals that exist.
    @Test func theByteFormIsFixed() throws {
        func part(_ text: String) -> [UInt8] { [0, 0, 0, UInt8(text.utf8.count)] + Array(text.utf8) }
        let expected = Array("openvpn-trust-1:".utf8) + part("authority") + part("2") + part("ABC") + part("DEF")
            + part("extended-key-usage") + part("name-prefix") + part("vpn")
        let trust = OpenVPN.ServerTrust.authority(Self.second + Self.first, mark: .extendedKeyUsage, name: .namePrefix("vpn"))
        #expect(OpenVPNTrustDigest.byteForm(trust).map(Array.init) == expected)
        let hex = SHA256.hash(data: Data(expected)).map { String(format: "%02x", $0) }.joined()
        #expect(try digest(trust).rawValue == "openvpn-trust-1:" + hex)
    }

    @Test func anAbsentCheckIsStated() throws {
        let form = try #require(OpenVPNTrustDigest.byteForm(.fingerprints([Self.print], mark: nil)))
        #expect(Array(form.suffix(20)) == [0, 0, 0, 4] + Array("none".utf8) + [0, 0, 0, 4] + Array("none".utf8) + [0, 0, 0, 0])
    }

    @Test func everyDifferenceInTheCheckGivesAnotherDigest() throws {
        let trusts: [OpenVPN.ServerTrust] = [
            .authority(Self.first, mark: .extendedKeyUsage, name: nil),
            .authority(Self.second, mark: .extendedKeyUsage, name: nil),
            .authority(Self.first + Self.second, mark: .extendedKeyUsage, name: nil),
            .authority(Self.first, mark: .netscape, name: nil),
            .authority(Self.first, mark: .both, name: nil),
            .authority(Self.first, mark: .extendedKeyUsage, name: .name("vpn")),
            .authority(Self.first, mark: .extendedKeyUsage, name: .name("vpn2")),
            .authority(Self.first, mark: .extendedKeyUsage, name: .namePrefix("vpn")),
            .authority(Self.first, mark: .extendedKeyUsage, name: .subject("vpn")),
            .fingerprints([Self.print], mark: nil),
            .fingerprints([Self.other], mark: nil),
            .fingerprints([Self.print, Self.other], mark: nil),
            .fingerprints([Self.print], mark: .extendedKeyUsage),
        ]
        #expect(Set(try trusts.map(digest)).count == trusts.count)
    }

    @Test func orderRepetitionLineBreaksAndLetterCaseDoNotCount() throws {
        #expect(try digest(.authority(Self.first + Self.second, mark: .both, name: nil))
            == digest(.authority(Self.second + Self.first + Self.second, mark: .both, name: nil)))
        #expect(try digest(.authority(Self.block("QUJDREVG"), mark: .both, name: nil))
            == digest(.authority(Self.block("QUJD\nREVG"), mark: .both, name: nil)))
        #expect(try digest(.fingerprints([Self.print, Self.other], mark: nil))
            == digest(.fingerprints([Self.other, Self.print.lowercased()], mark: nil)))
    }

    @Test func aDamagedValueGivesNoDigest() {
        #expect(OpenVPNTrustDigest(.authority("text", mark: .both, name: nil)) == nil)
        #expect(OpenVPNTrustDigest(.authority(Self.block("QUJDR"), mark: .both, name: nil)) == nil)
        #expect(OpenVPNTrustDigest(.fingerprints([], mark: nil)) == nil)
        #expect(OpenVPNTrustDigest(.fingerprints([Self.print, "AB"], mark: nil)) == nil)
    }

    @Test func onlyTheCanonicalTextIsRead() throws {
        let value = try digest(.fingerprints([Self.print], mark: nil))
        #expect(OpenVPNTrustDigest(rawValue: value.rawValue) == value)
        let digits = String(value.rawValue.dropFirst(OpenVPNTrustDigest.prefix.count))
        for text in ["", digits, "openvpn-trust-2:" + digits, OpenVPNTrustDigest.prefix + String(repeating: "A", count: 64),
                     value.rawValue + "0", String(value.rawValue.dropLast()), value.rawValue + "\n"] {
            #expect(OpenVPNTrustDigest(rawValue: text) == nil)
        }
    }
}
