import Foundation
import OpenVPNRecordCoding
import VPNCore

/// What the app sends to a runner that has greeted it, once: the settings of
/// one import, its keys and what the user signs in with. The numeric address is not in it: the runner has
/// that from the helper alone, with the host, port and transport. It refuses a
/// message whose one server has others.
public struct OpenVPNStartMessage: ~Copyable, Sendable {
    /// Both keys together, as at the import.
    static let maximumKeyBytes = 32 * 1_024
    /// Password, code and passphrase, each. Servers take much less.
    public static let maximumEntryBytes = 1_024

    /// With exactly one server, the one that this start uses.
    public let record: OpenVPNRecord
    public let clientKey: SecretBytes?
    public let controlKey: SecretBytes?
    public let password: SecretBytes?
    /// The answer to the question that the file announces.
    public let code: SecretBytes?
    public let keyPassphrase: SecretBytes?

    /// `server` is the one whose address the helper got. Throws `notSendable`
    /// when the parts do not belong together, or are not exactly those that the
    /// settings ask for.
    public init(
        _ record: OpenVPNRecord, server: OpenVPNSettings.Server, clientKey: consuming SecretBytes?, controlKey: consuming SecretBytes?,
        password: consuming SecretBytes? = nil, code: consuming SecretBytes? = nil, keyPassphrase: consuming SecretBytes? = nil
    ) throws(OpenVPNChannelError) {
        guard record.settings.servers.contains(server) else { throw .notSendable }
        var settings = record.settings
        settings.servers = [server]
        try self.init(
            OpenVPNRecord(importID: record.importID, settings: settings, clientKeyNeedsPassphrase: record.clientKeyNeedsPassphrase),
            clientKey: clientKey, controlKey: controlKey, password: password, code: code, keyPassphrase: keyPassphrase)
    }

    /// Whether these are the settings that the helper started this runner for:
    /// the one server and which servers are accepted. The DNS that the user
    /// approves is bound to both, so the runner refuses any other settings.
    public borrowing func isFor(_ server: VPNEndpoint, transport: OpenVPN.Transport, trustDigest: OpenVPNTrustDigest) -> Bool {
        record.settings.servers == [.init(endpoint: server, transport: transport)]
            && OpenVPNTrustDigest(record.settings.trust) == trustDigest
    }

    init(
        _ record: OpenVPNRecord, clientKey: consuming SecretBytes?, controlKey: consuming SecretBytes?,
        password: consuming SecretBytes?, code: consuming SecretBytes?, keyPassphrase: consuming SecretBytes?
    ) throws(OpenVPNChannelError) {
        let settings = record.settings
        let sizes = (clientKey.byteCount(), controlKey.byteCount())
        let entries = (password.byteCount(), code.byteCount(), keyPassphrase.byteCount())
        guard settings.servers.count == 1, settings.asksForPassword == (entries.0 > 0), (settings.challenge != nil) == (entries.1 > 0),
              record.clientKeyNeedsPassphrase == (entries.2 > 0), !settings.asksForPassword || settings.username != nil,
              settings.challenge == nil || settings.asksForPassword, max(entries.0, entries.1, entries.2) <= Self.maximumEntryBytes,
              (settings.clientCertificate != nil) == (sizes.0 > 0), (settings.controlKeyKind != nil) == (sizes.1 > 0),
              sizes.0 + sizes.1 <= Self.maximumKeyBytes
        else { throw .notSendable }
        self.record = record
        self.clientKey = clientKey
        self.controlKey = controlKey
        self.password = password
        self.code = code
        self.keyPassphrase = keyPassphrase
    }
}

/// The lengths of the parts, which follow in this order.
struct OpenVPNStartHeader: Equatable {
    static let byteCount = 28

    let record: Int
    let clientKey: Int
    let controlKey: Int
    let password: Int
    let code: Int
    let keyPassphrase: Int

    init(record: Int, clientKey: Int, controlKey: Int, password: Int = 0, code: Int = 0, keyPassphrase: Int = 0) {
        (self.record, self.clientKey, self.controlKey) = (record, clientKey, controlKey)
        (self.password, self.code, self.keyPassphrase) = (password, code, keyPassphrase)
    }

    /// Checks every length and their sum before anything is reserved for them.
    init(_ bytes: [UInt8]) throws(OpenVPNChannelError) {
        guard bytes.count == Self.byteCount else { throw .malformed }
        let words = stride(from: 0, to: Self.byteCount, by: 4).map { start in
            bytes[start..<start + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        }
        guard words[0] == OpenVPNChannel.version else { throw .otherVersion }
        self.init(record: Int(words[1]), clientKey: Int(words[2]), controlKey: Int(words[3]),
            password: Int(words[4]), code: Int(words[5]), keyPassphrase: Int(words[6]))
        guard (1...OpenVPNRecordCoding.maximumBytes).contains(record), clientKey <= OpenVPNStartMessage.maximumKeyBytes,
              controlKey <= OpenVPNStartMessage.maximumKeyBytes - clientKey,
              max(password, code, keyPassphrase) <= OpenVPNStartMessage.maximumEntryBytes else { throw .tooLarge }
    }

    var bytes: [UInt8] {
        OpenVPNChannel.version.bytes + [record, clientKey, controlKey, password, code, keyPassphrase].flatMap { UInt32($0).bytes }
    }
}

extension Optional where Wrapped == SecretBytes {
    /// 0 without a secret.
    borrowing func byteCount() -> Int {
        switch self {
        case .none: 0
        case .some(let secret): secret.count
        }
    }
}
