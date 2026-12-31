import CryptoKit
import Foundation

/// Which servers an OpenVPN profile accepts, as one value: SHA-256 over a fixed
/// byte form of its ``OpenVPN/ServerTrust``.
///
/// It stands where OpenConnect has a ``ServerPin``, but it is not a pin. An
/// authority can stand for more than one server key. The other settings, such
/// as ciphers and the shared TLS key, do not name a server and are not in it.
///
/// The app and the runner compute it with this one function. The byte form
/// never changes: another form gets another version in ``prefix``.
public struct OpenVPNTrustDigest: RawRepresentable, Hashable, Sendable {
    public static let prefix = "openvpn-trust-1:"

    /// The prefix and 64 lowercase hex digits.
    public let rawValue: String

    public init?(rawValue: String) {
        guard rawValue.utf8.starts(with: Self.prefix.utf8) else { return nil }
        let digits = rawValue.utf8.dropFirst(Self.prefix.utf8.count)
        guard digits.count == 64,
              digits.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
        else { return nil }
        self.rawValue = rawValue
    }

    /// Nil when a certificate or a fingerprint is not in the form that the
    /// import writes.
    public init?(_ trust: OpenVPN.ServerTrust) {
        guard let form = Self.byteForm(trust) else { return nil }
        rawValue = Self.prefix + SHA256.hash(data: form).map { String(format: "%02x", $0) }.joined()
    }

    /// The prefix, then parts. Each part is its length in four bytes, highest
    /// first, and its bytes. In this order: the kind, the number of values and
    /// each value once in byte order, the server mark, the kind of the name
    /// check, and the name. A check that is absent is the part "none", and its
    /// name an empty part.
    static func byteForm(_ trust: OpenVPN.ServerTrust) -> Data? {
        let kind: String, values: [Data]?, mark: OpenVPN.ServerMark?, name: (kind: String, text: String)
        switch trust {
        case .authority(let text, let demanded, let check):
            (kind, values, mark) = ("authority", certificates(text), demanded)
            name = switch check {
            case nil: ("none", "")
            case .subject(let text)?: ("subject", text)
            case .name(let text)?: ("name", text)
            case .namePrefix(let text)?: ("name-prefix", text)
            }
        case .fingerprints(let texts, let demanded):
            let found = texts.compactMap(fingerprint)
            (kind, values, mark) = ("fingerprints", found.count == texts.count ? found : nil, demanded)
            name = ("none", "")
        }
        guard let values, !values.isEmpty else { return nil }
        let markText = switch mark {
        case nil: "none"
        case .extendedKeyUsage?: "extended-key-usage"
        case .netscape?: "netscape"
        case .both?: "both"
        }
        let sorted = Set(values).sorted { $0.lexicographicallyPrecedes($1) }
        var form = Data(prefix.utf8)
        for part in [Data(kind.utf8), Data(String(sorted.count).utf8)] + sorted + [markText, name.kind, name.text].map({ Data($0.utf8) }) {
            let count = UInt32(part.count)
            form.append(contentsOf: [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: count >> $0) })
            form.append(part)
        }
        return form
    }

    /// The contents of each block, so that line breaks make no difference.
    private static func certificates(_ text: String) -> [Data]? {
        guard Array(text.utf8).withUnsafeBytes({ PEMText.isWhole($0, labels: PEMText.certificateLabels) }) else { return nil }
        var found: [Data] = []
        var body = ""
        for line in text.split(separator: "\n") {
            if line.hasPrefix("-----BEGIN") {
                body = ""
            } else if line.hasPrefix("-----END") {
                guard let contents = Data(base64Encoded: body), !contents.isEmpty else { return nil }
                found.append(contents)
            } else {
                body += line
            }
        }
        return found
    }

    private static func fingerprint(_ text: String) -> Data? {
        let pairs = text.split(separator: ":", omittingEmptySubsequences: false)
        guard pairs.count == 32, pairs.allSatisfy({ $0.utf8.count == 2 && $0.utf8.allSatisfy(PEMText.isHexDigit) }) else { return nil }
        return Data(pairs.compactMap { UInt8($0, radix: 16) })
    }
}
