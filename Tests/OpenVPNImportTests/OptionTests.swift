import Testing
import VPNCore
@testable import OpenVPNImport

@Suite struct OptionTests {
    // MARK: Refused

    @Test(arguments: OptionReader.neverAllowed.sorted())
    func whatCouldRunOrOpenSomethingIsRefused(option: String) throws {
        #expect(reasons(try file("\(option) /tmp/example")) == [.notAllowed])
        #expect(reasons(try file("--\(option) x")) == [.notAllowed])
        #expect(reasons(try file("setenv opt \(option) x")) == [.notAllowed])
        #expect(reasons(try file("<\(option)>", "x", "</\(option)>")) == [.notAllowed])
    }

    @Test(arguments: ["management-hold", "http-proxy-option AGENT x"])
    func theirRelativesAreRefused(line: String) throws { #expect(reasons(try file(line)) == [.notAllowed]) }

    @Test func anUnknownOptionShowsItsLineAndAKnownNameOnly() throws {
        let found = refusals(try file("new-option secret-value"))
        #expect(found == [OpenVPNRefusal(.unknownOption, line: 5)])
        #expect(!String(describing: found).contains("secret-value"))
        #expect(refusals(try file("topology subnet")) == [OpenVPNRefusal(.unknownOption, option: "topology", line: 5)])
    }

    @Test func anUnknownOptionMarkedAsOptionalIsLeftOut() throws {
        #expect(try settings(file("setenv opt new-option x")).notes.contains(.unknownLeftOut(line: 5)))
        #expect(try settings(file("setenv opt tls-version-min 1.3")).requiresTLS13)
    }

    @Test(arguments: OptionReader.strictChecks.sorted())
    func aStricterCheckIsNeverDropped(option: String) throws {
        #expect(reasons(try file("\(option) x")) == [.checkNotSupported])
        #expect(reasons(try file("setenv opt \(option) x")) == [.checkNotSupported])
    }

    @Test func aRepeatedOptionMayNotContradict() throws {
        #expect(reasons(try file("auth SHA256", "auth SHA256")).isEmpty)
        #expect(reasons(try file("auth SHA256", "auth SHA512")) == [.repeated])
    }

    @Test(arguments: ["client", "dev", "remote", "ca"])
    func whatIsNeededIsNamed(option: String) throws {
        let found = refusals(try file(without: [option]))
        #expect(found.map(\.reason) == [.missing])
        #expect(found.first?.option == option)
    }

    @Test func onlyTheFirstFaultsAreListed() throws {
        let text = String(repeating: "new-option\n", count: 30)
        #expect(refusals(text).count == OpenVPNRefusals.maximum)
    }

    @Test(arguments: [
        ("dev tap", .unsupportedValue), ("cipher BF-CBC", .weakCipher), ("cipher none", .weakCipher), ("auth MD5", .weakDigest),
        ("auth none", .weakDigest), ("tls-version-min 0.9", .unsupportedValue), ("reneg-sec x", .unsupportedValue),
        ("tun-mtu 99999", .unsupportedValue), ("mssfix 10", .unsupportedValue), ("keepalive 10", .wrongArguments),
        ("remote 2001:db8::1", .ipv6Server), ("proto udp6", .ipv6Server), ("remote a 0", .unsupportedValue),
        ("remote a 70000", .unsupportedValue), ("route 192.0.2.1 255.255.255.0", .unsupportedValue),
        ("route 192.0.2.0 255.0.255.0", .unsupportedValue), ("route 192.0.2.0 255.255.255.0 198.51.100.1", .unsupportedValue),
        ("dhcp-option WINS 192.0.2.1", .unsupportedValue), ("dhcp-option DNS x", .unsupportedValue),
        ("verify-x509-name 'a\"b' name", .unsupportedValue), ("verify-x509-name \"a\tb\" name", .unsupportedValue),
        ("mssfix 1400 x", .unsupportedValue), ("static-challenge Code 1", .missing),
    ] as [(String, OpenVPNRefusal.Reason)])
    func aValueThatCannotBeUsedIsRefused(line: String, reason: OpenVPNRefusal.Reason) throws {
        #expect(reasons(try file(line, without: line.hasPrefix("dev ") ? ["dev"] : [])).contains(reason))
    }

    // MARK: Servers

    @Test func serversTakeTheCommonPortAndProtocol() throws {
        let found = try settings(file("remote a.example.com", "remote b.example.com 443 tcp", "port 1195", "proto tcp", "remote-random"))
        #expect(found.servers.map { "\($0.endpoint.host) \($0.endpoint.port)" } == [
            "vpn.example.com 1194", "a.example.com 1195", "b.example.com 443",
        ])
        #expect(found.servers.map(\.transport) == [.udp, .tcp, .tcp])
        #expect(found.shufflesServers)
    }

    @Test func connectionBlocksHaveTheirOwnPortAndProtocol() throws {
        let blocks = ["<connection>", "remote a.example.com", "port 443", "proto tcp", "</connection>",
                      "<connection>", "remote b.example.com", "</connection>"].joined(separator: "\n")
        let found = try settings(file(blocks, without: ["remote"]))
        #expect(found.servers.map(\.endpoint.port) == [443, 1_194])
        #expect(found.servers.map(\.transport) == [.tcp, .udp])
        #expect(reasons(try file(blocks)) == [.serversTwice])
        #expect(reasons(try file("<connection>", "remote a", "auth SHA256", "</connection>", without: ["remote"])) == [.notInsideConnection])
        #expect(reasons(try file("<connection>", "port 1", "</connection>", without: ["remote"])).contains(.missing))
    }

    @Test func thereAreAtMostSixteenServers() throws {
        let lines = (1...17).map { "remote s\($0).example.com" }
        #expect(reasons(try file(lines.dropLast().joined(separator: "\n"), without: ["remote"])).isEmpty)
        #expect(reasons(try file(lines.joined(separator: "\n"), without: ["remote"])) == [.tooManyServers])
    }

    @Test func oneHostWithBothProtocolsIsOneEndpoint() throws {
        let found = try settings(file("remote vpn.example.com 1194 tcp"))
        #expect(found.servers.count == 2)
        #expect(found.endpoints.count == 1)
    }

    // MARK: Encryption

    @Test(arguments: [
        ([], nil, .never), (["cipher AES-128-GCM"], .aes128GCM, .never), (["cipher aes-256-cbc"], .aes256CBC, .required),
        (["cipher AES-256-CBC", "data-ciphers AES-128-GCM:AES-256-CBC"], .aes256CBC, .fallback),
        (["cipher AES-256-CBC", "ncp-ciphers AES-256-GCM"], .aes256CBC, .fallback),
        (["cipher AES-256-GCM", "data-ciphers AES-128-GCM"], .aes256GCM, .never),
        (["cipher AES-128-CBC", "data-ciphers AES-256-CBC"], .aes128CBC, .required),
        (["data-ciphers AES-256-GCM", "data-ciphers-fallback AES-256-CBC"], .aes256CBC, .fallback),
        (["data-ciphers AES-256-CBC"], nil, .required),
        (["cipher AES-256-GCM", "data-ciphers AES-128-CBC"], .aes256GCM, .required),
        (["data-ciphers AES-128-CBC", "data-ciphers-fallback AES-256-GCM"], .aes256GCM, .required),
        (["data-ciphers BF-CBC:AES-256-GCM"], nil, .never),
    ] as [([String], OpenVPN.Cipher?, OpenVPNSettings.CBCUse)])
    func theCipherIsChosen(lines: [String], cipher: OpenVPN.Cipher?, use: OpenVPNSettings.CBCUse) throws {
        let found = try settings(file(lines.joined(separator: "\n")))
        #expect(found.cipher == cipher)
        #expect(found.cbc == use)
    }

    @Test(arguments: [
        ("data-ciphers BF-CBC:AES-256-GCM", "data-ciphers"), ("ncp-ciphers AES-256-GCM:BF-CBC", "data-ciphers"),
        ("data-ciphers DEFAULT:BF-CBC", "data-ciphers"), ("data-ciphers DEFAULT:?BF-CBC:AES-256-CBC", nil),
        ("data-ciphers AES-256-GCM:?AES-128-GCM", nil),
        ("tls-version-min 1.0", "tls-version-min"), ("tls-version-min 1.1 or-highest", "tls-version-min"),
        ("tls-version-min 1.2", nil), ("tls-version-min 1.3", nil),
    ] as [(String, String?)])
    func aStricterChoiceThanTheFilesIsTold(line: String, option: String?) throws {
        let notes = try settings(file(line)).notes
        for name in ["data-ciphers", "tls-version-min"] { #expect(notes.contains(.notApplied(name)) == (name == option), "\(name)") }
    }

    @Test(arguments: [
        ("comp-lzo", .lzo), ("comp-lzo no", .lzoFrameOnly), ("compress", .frameOnly), ("compress stub-v2", .stubV2),
        ("compress lz4-v2", .lz4v2),
    ] as [(String, OpenVPN.Compression)])
    func compressionIsRead(line: String, expected: OpenVPN.Compression) throws {
        #expect(try settings(file(line)).compression == expected)
    }

    @Test(arguments: [("mssfix 1400", .packet), ("mssfix 1400 mtu", .withOuterHeaders)] as [(String, OpenVPN.SegmentLimit.Measure)])
    func theSegmentLimitKeepsItsMeasure(line: String, measure: OpenVPN.SegmentLimit.Measure) throws {
        #expect(try settings(file(line)).mssfix == OpenVPN.SegmentLimit(size: 1_400, measure: measure))
    }

    // MARK: Who the server is

    @Test func theServerMarkIsDemandedWhenTheFileIsSilent() throws {
        let found = try settings(file(without: ["remote-cert-tls"]))
        #expect(found.notes.contains(.serverMarkDemanded))
        guard case .authority(let text, .extendedKeyUsage, nil) = found.trust else { Issue.record("other trust"); return }
        #expect(Array(text.utf8).withUnsafeBytes { PEMText.isWhole($0, labels: PEMText.certificateLabels) })
    }

    @Test func bothServerMarksStay() throws {
        guard case .authority(_, let mark, _) = try settings(file("ns-cert-type server")).trust else { Issue.record("other trust"); return }
        #expect(mark == .both)
    }

    @Test func fingerprintsReplaceTheAuthority() throws {
        let value = Array(repeating: "ab", count: 32).joined(separator: ":")
        #expect(try settings(file("peer-fingerprint \(value)", without: ["ca"])).trust == .fingerprints([value.uppercased()], mark: .extendedKeyUsage))
        #expect(try settings(file("<peer-fingerprint>", value, value, "</peer-fingerprint>", without: ["ca"])).trust
            == .fingerprints([value.uppercased()], mark: .extendedKeyUsage))
        #expect(reasons(try file("peer-fingerprint \(value)")) == [.authorityAndFingerprint])
        #expect(reasons(try file("peer-fingerprint ab:cd", without: ["ca"])).contains(.unsupportedValue))
    }

    // MARK: Sign-in

    @Test func aPasswordInTheFileIsNeitherKeptNorShown() throws {
        let found = try settings(file("<auth-user-pass>", "name-in-file", "password-in-file", "</auth-user-pass>"))
        #expect(found.asksForPassword)
        #expect(found.notes.contains(.passwordFileIgnored))
        #expect(!String(describing: found).contains("in-file"))
    }

    @Test func oneWayToSignInIsNeeded() throws {
        #expect(reasons(try file(without: ["cert", "key"])) == [.noSignIn])
        #expect(try settings(file("auth-user-pass", without: ["cert", "key"])).asksForPassword)
        #expect(reasons(try file(without: ["cert"])) == [.missing])
        #expect(reasons(try file(without: ["key"])) == [.missing])
    }

    @Test func aChallengeKeepsItsQuestion() throws {
        let found = try settings(file("auth-user-pass", "static-challenge \"Your code\" 1"))
        #expect(found.challenge == .init(question: "Your code", showsAnswer: true))
    }

    // MARK: Networks

    @Test func routesAndNamesAreRead() throws {
        let found = try settings(file(
            "route 192.0.2.0 255.255.255.0", "route 198.51.100.7", "route 203.0.113.0 255.255.255.0 net_gateway",
            "route-ipv6 2001:db8:1::/48", "dhcp-option DNS 192.0.2.53", "dhcp-option DNS 192.0.2.53", "dhcp-option DOMAIN Example.com"))
        #expect(found.routes.map(\.rawValue) == ["192.0.2.0/24", "198.51.100.7/32", "2001:db8:1::/48"])
        #expect(found.excludedRoutes.map(\.rawValue) == ["203.0.113.0/24"])
        #expect(found.dnsServers.map(\.rawValue) == ["192.0.2.53"])
        #expect(found.dnsDomains.map(\.rawValue) == ["example.com"])
    }

    @Test func aWideExceptionHasANoteOfItsOwn() throws {
        let found = try settings(file("route 0.0.0.0 128.0.0.0 net_gateway"))
        #expect(found.excludedRoutes.isEmpty)
        #expect(found.notes.contains(.notApplied("net_gateway")) && !found.notes.contains(.notApplied("route")))
        #expect(reasons(try file("route 0.0.0.0 0.0.0.0 198.51.100.1")) == [.unsupportedValue])
    }

    @Test(arguments: ["redirect-gateway def1", "route 0.0.0.0 0.0.0.0", "route 0.0.0.0 128.0.0.0", "route-ipv6 ::/0", "block-outside-dns"])
    func theWishForAllTrafficIsOnlyNoted(line: String) throws {
        let found = try settings(file(line))
        #expect(found.routes.isEmpty)
        #expect(found.notes.contains(.notApplied(String(line.prefix { $0 != " " }))) || found.notes.contains(.notApplied("route")))
    }

    @Test func thereAreAtMostSixtyFourRoutes() throws {
        let lines = (0..<65).map { "route 192.0.2.\($0)" }
        #expect(reasons(try file(lines.dropLast().joined(separator: "\n"))).isEmpty)
        #expect(reasons(try file(lines.joined(separator: "\n"))) == [.tooManyRoutes])
    }
}
