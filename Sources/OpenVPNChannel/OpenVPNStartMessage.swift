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
    /// Password, code and passphrase, each: what the app's fields take.
    static let maximumEntryBytes = 4_096

    /// With exactly one server, the one that this start uses.
    public let record: OpenVPNRecord
    public let clientKey: SecretBytes?
    public let controlKey: SecretBytes?
    public let password: SecretBytes?
    /// The answer to the question that the file announces, or to `question`.
    public let code: SecretBytes?
    public let keyPassphrase: SecretBytes?
    /// The cookie of an ``OpenVPNQuestion`` that an earlier runner of this
    /// attempt brought. It takes the place of the password.
    public let question: SecretBytes?
    /// Whether the helper applies the routes that the server sends. Without them
    /// an exclusion that cannot be read takes nothing out of the VPN.
    public let usesServerRoutes: Bool

    /// `server` is the one whose address the helper got. Throws `notSendable`
    /// when the parts do not belong together, or are not exactly those that the
    /// settings ask for.
    public init(
        _ record: OpenVPNRecord, server: OpenVPNSettings.Server, clientKey: consuming SecretBytes?, controlKey: consuming SecretBytes?,
        password: consuming SecretBytes? = nil, code: consuming SecretBytes? = nil, keyPassphrase: consuming SecretBytes? = nil,
        question: consuming SecretBytes? = nil, usesServerRoutes: Bool = true
    ) throws(OpenVPNChannelError) {
        guard record.settings.servers.contains(server) else { throw .notSendable }
        var settings = record.settings
        settings.servers = [server]
        try self.init(
            OpenVPNRecord(importID: record.importID, settings: settings, clientKeyNeedsPassphrase: record.clientKeyNeedsPassphrase),
            clientKey: clientKey, controlKey: controlKey, password: password, code: code, keyPassphrase: keyPassphrase,
            question: question, usesServerRoutes: usesServerRoutes)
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
        password: consuming SecretBytes?, code: consuming SecretBytes?, keyPassphrase: consuming SecretBytes?,
        question: consuming SecretBytes?, usesServerRoutes: Bool
    ) throws(OpenVPNChannelError) {
        let settings = record.settings
        let sizes = (clientKey.byteCount(), controlKey.byteCount())
        let entries = (password.byteCount(), code.byteCount(), keyPassphrase.byteCount())
        let cookie = question.byteCount()
        let isAnswer = cookie > 0
        guard settings.servers.count == 1, (settings.asksForPassword && !isAnswer) == (entries.0 > 0),
              (settings.challenge != nil || isAnswer) == (entries.1 > 0),
              record.clientKeyNeedsPassphrase == (entries.2 > 0), !settings.asksForPassword || settings.username != nil,
              settings.asksForPassword || (settings.challenge == nil && !isAnswer),
              max(entries.0, entries.1, entries.2) <= Self.maximumEntryBytes, cookie <= OpenVPNQuestion.maximumBytes,
              (settings.clientCertificate != nil) == (sizes.0 > 0), (settings.controlKeyKind != nil) == (sizes.1 > 0),
              sizes.0 + sizes.1 <= Self.maximumKeyBytes
        else { throw .notSendable }
        self.record = record
        self.clientKey = clientKey
        self.controlKey = controlKey
        self.password = password
        self.code = code
        self.keyPassphrase = keyPassphrase
        self.question = question
        self.usesServerRoutes = usesServerRoutes
    }
}

/// The lengths of the parts, which follow in this order, and one yes or no.
struct OpenVPNStartHeader: Equatable {
    static let byteCount = 36

    let record: Int
    let clientKey: Int
    let controlKey: Int
    let password: Int
    let code: Int
    let keyPassphrase: Int
    let question: Int
    let usesServerRoutes: Bool

    init(
        record: Int, clientKey: Int, controlKey: Int, password: Int = 0, code: Int = 0, keyPassphrase: Int = 0, question: Int = 0,
        usesServerRoutes: Bool = true
    ) {
        (self.record, self.clientKey, self.controlKey) = (record, clientKey, controlKey)
        (self.password, self.code, self.keyPassphrase, self.question) = (password, code, keyPassphrase, question)
        self.usesServerRoutes = usesServerRoutes
    }

    /// Checks every length and their sum before anything is reserved for them.
    init(_ bytes: [UInt8]) throws(OpenVPNChannelError) {
        guard bytes.count == Self.byteCount else { throw .malformed }
        let words = stride(from: 0, to: Self.byteCount, by: 4).map { start in
            bytes[start..<start + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        }
        guard words[0] == OpenVPNChannel.version else { throw .otherVersion }
        guard words[8] <= 1 else { throw .malformed }
        self.init(record: Int(words[1]), clientKey: Int(words[2]), controlKey: Int(words[3]),
            password: Int(words[4]), code: Int(words[5]), keyPassphrase: Int(words[6]), question: Int(words[7]), usesServerRoutes: words[8] == 1)
        guard (1...OpenVPNRecordCoding.maximumBytes).contains(record), clientKey <= OpenVPNStartMessage.maximumKeyBytes,
              controlKey <= OpenVPNStartMessage.maximumKeyBytes - clientKey,
              max(password, code, keyPassphrase) <= OpenVPNStartMessage.maximumEntryBytes,
              question <= OpenVPNQuestion.maximumBytes else { throw .tooLarge }
    }

    var bytes: [UInt8] {
        OpenVPNChannel.version.bytes + [record, clientKey, controlKey, password, code, keyPassphrase, question, usesServerRoutes ? 1 : 0].flatMap { UInt32($0).bytes }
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
