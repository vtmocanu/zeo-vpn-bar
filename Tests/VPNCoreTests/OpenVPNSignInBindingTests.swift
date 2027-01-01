import Foundation
import Testing
import VPNCore

/// A saved password or passphrase of an OpenVPN profile goes only to servers
/// that are recognised as they were when it was saved, with the same encryption.
@Suite("The binding of an OpenVPN sign-in")
struct OpenVPNSignInBindingTests {
    private static let authority = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    private static let otherAuthority = "-----BEGIN CERTIFICATE-----\nREVG\n-----END CERTIFICATE-----\n"

    private static func server(_ host: String, port: Int = 1_194, _ transport: OpenVPN.Transport = .udp) -> OpenVPNSettings.Server {
        .init(endpoint: try! VPNEndpoint(host: host, port: port), transport: transport)
    }

    private static func settings() -> OpenVPNSettings {
        var settings = OpenVPNSettings(
            servers: [server("a.example.com"), server("b.example.com")],
            trust: .authority(authority, mark: .extendedKeyUsage, name: .name("vpn.example.com")))
        settings.controlKeyKind = .tlsAuth(direction: 1)
        return settings
    }

    private static func binding(_ change: (inout OpenVPNSettings) -> Void) -> CredentialBinding {
        var changed = settings()
        change(&changed)
        return CredentialBinding(openVPNSignIn: changed)
    }

    enum Other: CaseIterable {
        case host, port, transport, oneServerMore, authority, mark, name, noName, kindOfName, fingerprints
        case cipher, cbc, digest, tls, compression, noControlKey, controlKeyKind, controlKeyDirection, username
    }

    @Test(arguments: Other.allCases)
    func anythingThatDecidesWhoGetsItAsksAgain(other: Other) {
        let changed = Self.binding { settings in
            switch other {
            case .host: settings.servers[0] = Self.server("c.example.com")
            case .port: settings.servers[0] = Self.server("a.example.com", port: 443)
            case .transport: settings.servers[0] = Self.server("a.example.com", .tcp)
            case .oneServerMore: settings.servers.append(Self.server("c.example.com"))
            case .authority: settings.trust = .authority(Self.otherAuthority, mark: .extendedKeyUsage, name: .name("vpn.example.com"))
            case .mark: settings.trust = .authority(Self.authority, mark: .netscape, name: .name("vpn.example.com"))
            case .name: settings.trust = .authority(Self.authority, mark: .extendedKeyUsage, name: .name("other.example.com"))
            case .noName: settings.trust = .authority(Self.authority, mark: .extendedKeyUsage, name: nil)
            case .kindOfName: settings.trust = .authority(Self.authority, mark: .extendedKeyUsage, name: .namePrefix("vpn.example.com"))
            case .fingerprints:
                settings.trust = .fingerprints([Array(repeating: "AB", count: 32).joined(separator: ":")], mark: .extendedKeyUsage)
            case .cipher: settings.cipher = .aes128GCM
            case .cbc: (settings.cipher, settings.cbc) = (.aes256CBC, .required)
            case .digest: settings.digest = .sha256
            case .tls: settings.requiresTLS13 = true
            case .compression: settings.compression = .lzo
            case .noControlKey: settings.controlKeyKind = nil
            case .controlKeyKind: settings.controlKeyKind = .tlsCrypt
            case .username: settings.username = VPNUsername(rawValue: "user.b")
            case .controlKeyDirection: settings.controlKeyKind = .tlsAuth(direction: nil)
            }
        }
        #expect(changed != Self.binding { _ in })
    }

    /// Without a password the client key is all that the user has.
    @Test(arguments: [nil, .tlsCrypt, .tlsAuth(direction: nil)] as [OpenVPN.ControlKeyKind?])
    func anotherControlKeyLeavesTheKeysUnused(kind: OpenVPN.ControlKeyKind?) {
        let id = OpenVPNImportID()
        var changed = Self.settings()
        changed.controlKeyKind = kind
        let bindings = [Self.settings(), changed].map {
            CredentialBinding(openVPN: OpenVPNRecord(importID: id, settings: $0, clientKeyNeedsPassphrase: false))
        }
        #expect(bindings[0] != bindings[1])
    }

    @Test func whatDoesNotDecideItKeepsTheSavedValue() {
        let changed = Self.binding { settings in
            settings.servers.reverse()
            settings.shufflesServers = true
            settings.clientCertificate = Self.otherAuthority
            settings.forgetsPassword = true
            settings.timing.ping = 10
            settings.tunnelMTU = 1_400
        }
        #expect(changed == Self.binding { _ in })
    }

    /// A new import of the same file keeps the password. The keys belong to one
    /// import only.
    @Test func aNewImportKeepsThePasswordButNotTheKeys() {
        let records = (0..<2).map { _ in
            OpenVPNRecord(importID: OpenVPNImportID(), settings: Self.settings(), clientKeyNeedsPassphrase: false)
        }
        #expect(CredentialBinding(openVPNSignIn: records[0].settings) == CredentialBinding(openVPNSignIn: records[1].settings))
        #expect(CredentialBinding(openVPN: records[0]) != CredentialBinding(openVPN: records[1]))
        #expect(CredentialBinding(openVPN: records[0]) != CredentialBinding(openVPNSignIn: records[0].settings))
    }
}
