import Foundation
import Testing
import VPNCore
import OpenVPNRecordCoding
@testable import ProfileStore

@Suite struct OpenVPNRecordFileTests {
    private static let certificate = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"

    private func record(_ change: (inout OpenVPNSettings) throws -> Void = { _ in }) throws -> OpenVPNRecord {
        var settings = OpenVPNSettings(
            servers: [.init(endpoint: try VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: .udp)],
            trust: .authority(Self.certificate, mark: .extendedKeyUsage, name: nil))
        settings.asksForPassword = true
        try change(&settings)
        return OpenVPNRecord(importID: OpenVPNImportID(), settings: settings, clientKeyNeedsPassphrase: false)
    }

    private func expectSame(_ record: OpenVPNRecord) throws {
        #expect(try OpenVPNRecordCoding.decode(OpenVPNRecordCoding.encode(record)) == .ready(record))
    }

    /// Text in the place of a certificate could be a key. It is refused before
    /// any file is made, also not one that a crash would leave behind.
    @Test(arguments: [true, false])
    func whatIsNoCertificateNeverReachesTheDisk(isAuthority: Bool) async throws {
        let label = ["PRIVATE", "KEY"].joined(separator: " ")
        let key = "-----BEGIN \(label)-----\nQUJD\n-----END \(label)-----\n"
        let files = StoreFiles(base: Fixtures.makeBase())
        let store = ProfileStore(paths: files.paths, migrators: [], writer: AtomicFileWriter { phase in
            Issue.record("reached the writer: \(phase)")
        })
        try await store.load()
        let record = try record {
            if isAuthority { $0.trust = .authority(key, mark: .extendedKeyUsage, name: nil) } else { $0.clientCertificate = key }
        }
        await #expect(throws: ProfileStoreError.writeVerificationFailed) {
            try await store.saveOpenVPNRecord(record, for: ProfileID())
        }
        #expect(!FileManager.default.fileExists(atPath: files.paths.openVPNDirectory.path))
    }

    @Test func aSmallRecordComesBack() throws { try expectSame(record()) }

    @Test func aFullRecordComesBack() throws {
        try expectSame(record {
            $0.servers.append(.init(endpoint: try VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: .tcp))
            $0.shufflesServers = true
            $0.trust = .authority(Self.certificate, mark: .both, name: .namePrefix("Example \u{E9}"))
            $0.clientCertificate = Self.certificate
            $0.controlKeyKind = .tlsAuth(direction: 1)
            $0.username = VPNUsername(rawValue: "user.a")
            $0.forgetsPassword = true
            $0.challenge = .init(question: "Your \"code\"", showsAnswer: true)
            ($0.cipher, $0.cbc, $0.digest) = (.aes256CBC, .fallback, .sha512)
            $0.requiresTLS13 = true
            $0.compression = .lz4v2
            $0.timing = .init(ping: 10, pingRestart: 60, renegotiate: 0)
            $0.tunnelMTU = 1_400
            $0.mssfix = .init(size: 1_300, measure: .withOuterHeaders)
            $0.routes = [try #require(IPPrefix(rawValue: "192.0.2.0/24"))]
            $0.excludedRoutes = [try #require(IPPrefix(rawValue: "198.51.100.0/24"))]
            $0.dnsServers = [try #require(IPAddressLiteral(rawValue: "192.0.2.53"))]
            $0.dnsDomains = [try #require(DNSDomain(rawValue: "example.com"))]
        })
    }

    @Test(arguments: [nil, .extendedKeyUsage, .netscape] as [OpenVPN.ServerMark?])
    func fingerprintsComeBack(mark: OpenVPN.ServerMark?) throws {
        let value = Array(repeating: "AB", count: 32).joined(separator: ":")
        try expectSame(record { $0.trust = .fingerprints([value], mark: mark) })
    }

    @Test(arguments: [OpenVPN.ControlKeyKind.tlsAuth(direction: nil), .tlsCrypt, .tlsCryptV2])
    func controlKeysComeBack(kind: OpenVPN.ControlKeyKind) throws { try expectSame(record { $0.controlKeyKind = kind }) }

    /// A server that negotiates may need AES-CBC, whatever the file names for
    /// one that does not.
    @Test(arguments: [nil, .aes256GCM, .aes256CBC] as [OpenVPN.Cipher?])
    func theYesForCBCComesBackWithAnyCipher(cipher: OpenVPN.Cipher?) throws {
        try expectSame(record { ($0.cipher, $0.cbc) = (cipher, .required) })
    }

    /// Each change makes the file one that Zeo did not write.
    @Test(arguments: [
        (#""port":1194"#, #""port":0"#), (#""host":"vpn"#, #""host":"-vpn"#), (#""transport":"udp""#, #""transport":"icmp""#),
        (#""cipher":"AES-256-GCM""#, #""cipher":"AES-256-CBC""#), (#""digest":"SHA1""#, #""digest":"MD5""#),
        (#""schemaVersion":1"#, #""schemaVersion":1,"new":1"#), (#""schemaVersion":1"#, #""schemaVersion":1,"schemaVersion":1"#),
        (#""schemaVersion":1"#, #""schemaVersion":0"#), ("QUJD", "</ca>"), (#""mark":"remote-cert-tls server""#, #""mark":"none""#),
        (#""asksForPassword":true"#, #""asksForPassword":false"#), (#""routes":[]"#, #""routes":["x"]"#),
        (#""schemaVersion":1"#, #""schemaVersion":1,"tunnelMTU":1"#), (#""schemaVersion":1"#, #""schemaVersion":1,"mssfix":1400"#),
        (#""schemaVersion":1"#, #""schemaVersion":1,"username":"a\nb""#),
    ])
    func aChangedFileIsUnreadable(old: String, new: String) throws {
        let text = String(decoding: try OpenVPNRecordCoding.encode(record { $0.cipher = .aes256GCM }), as: UTF8.self)
        let changed = text.replacing(old, with: new)
        #expect(changed != text)
        #expect(OpenVPNRecordCoding.decode(Data(changed.utf8)) == .unreadable)
    }

    @Test func aNewerFileIsToldApart() {
        #expect(OpenVPNRecordCoding.decode(Data(#"{"schemaVersion":2,"new":true}"#.utf8)) == .newerVersion)
    }

    @Test func aLinkInPlaceOfTheFileIsNotFollowed() async throws {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: base))
        try await store.load()
        let id = ProfileID()
        try await store.saveOpenVPNRecord(record(), for: id)
        let file = ProfileStorePaths(baseDirectory: base).openVPNFile(id)
        let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
        #expect(attributes[.posixPermissions] as? Int == 0o600)
        let other = base.appending(path: "other")
        try FileManager.default.moveItem(at: file, to: other)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: other)
        #expect(try await store.openVPNRecord(for: id) == .unreadable)
    }
}
