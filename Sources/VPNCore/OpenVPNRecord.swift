import CryptoKit
import Foundation

/// The random name of one import. The settings and the keys of a profile
/// belong together only if they carry the same one.
public struct OpenVPNImportID: RawRepresentable, Hashable, Sendable {
    public let rawValue: String

    public init() { rawValue = UUID().uuidString.lowercased() }

    public init?(rawValue: String) {
        guard let uuid = UUID(uuidString: rawValue), uuid.uuidString.lowercased() == rawValue else { return nil }
        self.rawValue = rawValue
    }
}

/// The keys of an import that are kept in the Keychain.
public enum OpenVPNKey: String, CaseIterable, Sendable {
    case client = "client-key", control = "control-key"

    private static let prefix = "openvpn."

    public func slot(_ importID: OpenVPNImportID) -> CredentialSlotID {
        guard let slot = CredentialSlotID(rawValue: "\(Self.prefix)\(importID.rawValue).\(rawValue)") else {
            preconditionFailure("A UUID and a fixed name always make a valid slot")
        }
        return slot
    }

    /// Whether a slot holds a key of any import.
    public static func isKey(_ slot: CredentialSlotID) -> Bool {
        allCases.contains { key in
            slot.rawValue.hasPrefix(prefix) && slot.rawValue.hasSuffix(".\(key.rawValue)")
                && OpenVPNImportID(rawValue: String(slot.rawValue.dropFirst(prefix.count).dropLast(key.rawValue.count + 1))) != nil
        }
    }
}

/// What is stored about an imported profile beside the shared profile file.
public struct OpenVPNRecord: Equatable, Sendable {
    public let importID: OpenVPNImportID
    /// Without its notes, which are only for the import.
    public let settings: OpenVPNSettings
    public let clientKeyNeedsPassphrase: Bool

    public init(importID: OpenVPNImportID, settings: OpenVPNSettings, clientKeyNeedsPassphrase: Bool) {
        self.importID = importID
        var settings = settings
        settings.notes = []
        self.settings = settings
        self.clientKeyNeedsPassphrase = clientKeyNeedsPassphrase
    }

    /// The keys that must be there for a complete profile.
    public var keys: [OpenVPNKey] {
        (settings.clientCertificate == nil ? [] : [.client]) + (settings.controlKeyKind == nil ? [] : [.control])
    }
}

/// What the user's certificate says about itself, from its public part. The
/// name is untrusted text, to be cleaned before it is shown.
public struct ImportedCertificateSummary: Equatable, Sendable {
    public let name: String?
    public let expires: Date?

    public init(name: String?, expires: Date?) {
        self.name = name
        self.expires = expires
    }
}

/// The result of an import: public settings, and the secrets apart from them.
public struct ImportedOpenVPN: ~Copyable, Sendable {
    public let settings: OpenVPNSettings
    /// Nil without a certificate of the user.
    public let certificate: ImportedCertificateSummary?
    public let clientKey: SecretBytes?
    /// The private key is encrypted, so its passphrase is asked for.
    public let clientKeyNeedsPassphrase: Bool
    public let controlKey: SecretBytes?

    public init(
        settings: OpenVPNSettings, certificate: ImportedCertificateSummary?, clientKey: consuming SecretBytes?,
        clientKeyNeedsPassphrase: Bool, controlKey: consuming SecretBytes?
    ) {
        self.settings = settings
        self.certificate = certificate
        self.clientKey = clientKey
        self.clientKeyNeedsPassphrase = clientKeyNeedsPassphrase
        self.controlKey = controlKey
    }
}

extension CredentialBinding {
    /// The keys of an import are used only with the import they came with, its
    /// servers, the way to recognise them, and the encryption it asks for. So a
    /// settings file that another program made weaker leaves the keys unused.
    public init(openVPN record: OpenVPNRecord) {
        self.init(label: "openvpn-key-binding-1", lists: [[record.importID.rawValue]] + Self.lists(record.settings))
    }

    /// A remembered password or passphrase is used only for the same user name
    /// and the same servers, recognised in the same way and with the same encryption, also of the
    /// control channel, which carries the password. A new import of
    /// the same file keeps it, so the import has no part in it.
    public init(openVPNSignIn settings: OpenVPNSettings) {
        self.init(label: "openvpn-sign-in-binding-1", lists: Self.lists(settings) + [[settings.username?.rawValue ?? ""]])
    }

    private static func lists(_ settings: OpenVPNSettings) -> [[String]] {
        let control: [String] = switch settings.controlKeyKind {
        case .tlsAuth(let direction)?: ["tls-auth", direction.map { "\($0)" } ?? ""]
        case .tlsCrypt?: ["tls-crypt"]
        case .tlsCryptV2?: ["tls-crypt-v2"]
        case nil: []
        }
        let trust: [String] = switch settings.trust {
        case .authority(let text, let mark, let name):
            ["authority", text, mark.rawValue] + (name.map(parts) ?? [])
        case .fingerprints(let values, let mark): ["fingerprints", mark?.rawValue ?? ""] + values
        }
        return [
            settings.servers.map { "\($0.endpoint.port) \($0.transport.rawValue) \($0.endpoint.host)" }.sorted(),
            trust,
            [
                settings.cipher?.rawValue ?? "", settings.cbc.rawValue, settings.digest.rawValue,
                settings.requiresTLS13 ? "tls-1.3" : "", settings.compression?.rawValue ?? "",
            ],
            control,
        ]
    }

    private static func parts(_ check: OpenVPN.NameCheck) -> [String] {
        switch check {
        case .subject(let text): ["subject", text]
        case .name(let text): ["name", text]
        case .namePrefix(let text): ["name-prefix", text]
        }
    }
}
