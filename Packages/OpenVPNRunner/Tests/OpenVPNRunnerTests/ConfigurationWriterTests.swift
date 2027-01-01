import Testing
import VPNCore
@testable import OpenVPNRunnerCore

/// A block with the given label and three meaningless bytes.
private func block(_ label: String, _ body: String = "QUJD") -> String {
    "-----BEGIN \(label)-----\n\(body)\n-----END \(label)-----\n"
}

private let certificate = block("CERTIFICATE")
private let privateKey = block("PRIVATE KEY")

private func start(
    trust: OpenVPN.ServerTrust = .authority(certificate, mark: .extendedKeyUsage, name: nil)
) throws -> OpenVPNStart {
    OpenVPNStart(address: try #require(IPAddressLiteral(rawValue: "192.0.2.1")), port: 1194, transport: .udp, trust: trust)
}

private func text(_ value: borrowing SecretBytes) -> String {
    value.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
}

@Suite struct ConfigurationWriterTests {
    @Test func aSmallProfileHasOnlyTheOptionsItNeeds() throws {
        let lines = try ConfigurationWriter.publicLines(start()).filter { !$0.hasPrefix("pull-filter") }
        #expect(lines == [
            "client", "dev tun", "nobind", "remote 192.0.2.1 1194 udp", "auth SHA1",
            "tls-version-min 1.2", "<ca>\n\(certificate)</ca>", "remote-cert-tls server", "ping-restart 0",
        ])
    }

    /// What makes the library send a code only once.
    @Test func aCodeAlwaysMakesTheLibraryForgetThePassword() throws {
        var start = try start()
        start.username = "user.a"
        start.password = SecretBytes(copying: Array("password".utf8))
        var lines = try ConfigurationWriter.publicLines(start)
        #expect(lines.contains("auth-user-pass") && !lines.contains("auth-nocache"))
        start.code = SecretBytes(copying: Array("123456".utf8))
        lines = try ConfigurationWriter.publicLines(start)
        #expect(lines.contains("auth-nocache"))
        var refusals = 0
        start.password = nil
        do { _ = try ConfigurationWriter.publicLines(start) } catch { refusals += 1 }
        start.password = SecretBytes(copying: [])
        do { _ = try ConfigurationWriter.publicLines(start) } catch { refusals += 1 }
        #expect(refusals == 2)
        // The answer to a question stands in for it, but not beside it.
        start.password = nil
        start.question = SecretBytes(copying: Array("CRV1:R:s:dXNlci5h:Code".utf8))
        lines = try ConfigurationWriter.publicLines(start)
        #expect(lines.contains("auth-nocache"))
        start.password = SecretBytes(copying: Array("password".utf8))
        do { _ = try ConfigurationWriter.publicLines(start) } catch { refusals += 1 }
        start.password = nil
        start.code = nil
        do { _ = try ConfigurationWriter.publicLines(start) } catch { refusals += 1 }
        #expect(refusals == 4)
    }

    /// The settings file is no proof that the import has checked them.
    @Test func timesAndRoutesHaveTheLimitsOfTheImport() throws {
        let times: [(OpenVPN.Timing, Bool)] = [
            (.init(ping: 0), false), (.init(ping: 1), true), (.init(ping: 3_600), true), (.init(ping: 3_601), false),
            (.init(pingRestart: 86_400), true), (.init(pingRestart: 86_401), false),
            (.init(renegotiate: 604_800), true), (.init(renegotiate: 604_801), false),
        ]
        for (timing, works) in times {
            var value = try start()
            value.timing = timing
            let lines = try? ConfigurationWriter.publicLines(value)
            #expect((lines != nil) == works, "\(timing)")
        }
        for (route, works) in [("198.0.0.0/8", true), ("0.0.0.0/7", false), ("2001::/16", true), ("2000::/15", false)] {
            for isExcluded in [false, true] {
                var value = try start()
                let prefix = try #require(IPPrefix(rawValue: route))
                if isExcluded { value.excludedRoutes = [prefix] } else { value.routes = [prefix] }
                let lines = try? ConfigurationWriter.publicLines(value)
                #expect((lines != nil) == works, "\(route)")
            }
        }
    }

    @Test func certificateAndKeysAreWrittenAsBlocks() throws {
        var value = try start()
        value.clientCertificate = certificate
        value.clientKey = SecretBytes(copying: Array(privateKey.utf8))
        value.controlKeyKind = .tlsAuth(direction: 1)
        value.controlKey = SecretBytes(copying: Array(block("OpenVPN Static key V1", String(repeating: "a5", count: 16)).utf8))
        let written = text(try ConfigurationWriter.write(value))
        #expect(written.contains("<cert>\n\(certificate)</cert>\n<key>\n\(privateKey)</key>\n<tls-auth>\n"))
        #expect(written.hasSuffix("</tls-auth>\nkey-direction 1\n"))
    }

    @Test(arguments: [
        "x\"\nup /bin/sh", "a\\b", "line\nbreak", "", String(repeating: "a", count: 257), "a\u{2028}b", "a\u{85}b",
    ])
    func aServerNameCannotEndItsLine(name: String) throws {
        let value = try start(trust: .authority(certificate, mark: .netscape, name: .name(name)))
        #expect(throws: OpenVPNConfigurationError.serverName) { try ConfigurationWriter.publicLines(value) }
    }

    @Test(arguments: [
        "", "\n", "up /bin/sh\n", "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nQUJD\n</ca>\nup x\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\nup x\n",
        "-----BEGIN CERTIFICATE-----\nQUJD\n", "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----\r\n",
        block("PRIVATE KEY"),
    ])
    func aCertificateCannotHoldAnythingElse(authority: String) throws {
        let value = try start(trust: .authority(authority, mark: .extendedKeyUsage, name: nil))
        #expect(throws: OpenVPNConfigurationError.certificate) { try ConfigurationWriter.publicLines(value) }
    }

    @Test func aKeyThatIsNoKeyIsRefused() throws {
        var value = try start()
        value.clientCertificate = certificate
        value.clientKey = SecretBytes(copying: Array("</key>\nup /bin/sh\n<key>\n".utf8))
        #expect(throws: OpenVPNConfigurationError.key) { _ = try ConfigurationWriter.write(value) }
    }

    @Test func aCertificateWithoutItsKeyIsRefused() throws {
        var value = try start()
        value.clientCertificate = certificate
        #expect(throws: OpenVPNConfigurationError.key) { _ = try ConfigurationWriter.write(value) }
    }

    @Test(arguments: ["", "AA", String(repeating: "AA:", count: 32), "AA:\nup x"])
    func aFingerprintHasOneForm(value: String) throws {
        let value = try start(trust: .fingerprints([value], mark: nil))
        #expect(throws: OpenVPNConfigurationError.fingerprint) { try ConfigurationWriter.publicLines(value) }
    }

    @Test func theServerMarkStaysBesideAFingerprint() throws {
        let value = Array(repeating: "AB", count: 32).joined(separator: ":")
        let lines = try ConfigurationWriter.publicLines(start(trust: .fingerprints([value], mark: .both)))
        #expect(lines.contains("peer-fingerprint \(value)"))
        #expect(lines.contains("remote-cert-tls server\nns-cert-type server"))
    }

    @Test(arguments: [(.packet, "mssfix 1400"), (.withOuterHeaders, "mssfix 1400 mtu"), (.segmentOnly, "mssfix 1400 fixed")]
        as [(OpenVPN.SegmentLimit.Measure, String)])
    func aSegmentLimitKeepsItsMeasure(measure: OpenVPN.SegmentLimit.Measure, line: String) throws {
        var value = try start()
        value.mssfix = OpenVPN.SegmentLimit(size: 1_400, measure: measure)
        #expect(try ConfigurationWriter.publicLines(value).contains(line))
    }

    @Test func aCipherIsNamedOnlyWhenTheProfileHasOne() throws {
        var value = try start()
        #expect(try !ConfigurationWriter.publicLines(value).contains { $0.hasPrefix("cipher ") })
        value.cipher = .aes256GCM
        #expect(try ConfigurationWriter.publicLines(value).contains("cipher AES-256-GCM"))
    }

    @Test func cbcNeedsTheUsersYes() throws {
        var value = try start()
        value.cipher = .aes128CBC
        #expect(throws: OpenVPNConfigurationError.cipherNotAllowed) { try ConfigurationWriter.publicLines(value) }
        value.allowsCBC = true
        #expect(try ConfigurationWriter.publicLines(value).contains("cipher AES-128-CBC"))
    }

    @Test func aServerOverIPv6IsRefused() throws {
        var value = try start()
        value.address = try #require(IPAddressLiteral(rawValue: "2001:db8::1"))
        #expect(throws: OpenVPNConfigurationError.serverAddress) { try ConfigurationWriter.publicLines(value) }
    }

    @Test func thePushLimitsFollowTheProfile() {
        let strict = ConfigurationWriter.pushLimits(allowsCBC: false, allowsCompression: false)
        #expect(!strict.contains { $0.contains("CBC") })
        #expect(strict.contains("pull-filter reject \"comp-lzo\""))
        // The token is another option with the same beginning, so its rule comes first.
        let token = strict.firstIndex(of: "pull-filter accept \"auth-token\"")
        let digest = strict.firstIndex(of: "pull-filter reject \"auth\"")
        #expect(token != nil && digest != nil && token! < digest!)
        let old = ConfigurationWriter.pushLimits(allowsCBC: true, allowsCompression: true)
        #expect(old.contains("pull-filter accept \"cipher AES-128-CBC\""))
        #expect(!old.contains { $0.contains("comp") })
    }

    @Test(arguments: [(UInt8(0), "0.0.0.0"), (8, "255.0.0.0"), (30, "255.255.255.252"), (32, "255.255.255.255")])
    func netmasks(length: UInt8, mask: String) { #expect(ConfigurationWriter.ipv4Netmask(length) == mask) }
}
