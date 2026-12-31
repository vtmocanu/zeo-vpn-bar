import CryptoKit
import Foundation

/// What a remembered credential was saved for: the servers of a profile and
/// their pins. A credential is used again only for the same set of both.
///
/// The profile's name, user name, group and the order of servers and pins are
/// not part of it, so changing those asks for nothing again.
public struct CredentialBinding: Equatable, Sendable {
    /// SHA-256 over a fixed label and the sorted servers and pins.
    public let fingerprint: Data

    public init(profile: VPNProfile) {
        let pins: [ServerPin] = switch profile.backendExtension {
        case .openConnect(let settings)?: settings.serverPins
        case nil: []
        }
        self.init(label: "credential-binding-1", lists: [
            // A port has no space and a host cannot contain one.
            profile.endpoints.map { "\($0.port) \($0.host)" }.sorted(),
            pins.map(\.rawValue).sorted(),
        ])
    }

    /// `label` names the kind of binding, so two kinds never match.
    init(label: String, lists: [[String]]) {
        // Each value has its length in front, and each list its count, so two
        // different sets never give the same bytes.
        var bytes: [UInt8] = []
        func append(_ count: Int) { withUnsafeBytes(of: UInt32(count).bigEndian) { bytes += $0 } }
        func append(_ list: [String]) {
            append(list.count)
            for text in list {
                append(text.utf8.count)
                bytes += text.utf8
            }
        }
        append([label])
        lists.forEach(append)
        fingerprint = Data(SHA256.hash(data: bytes))
    }
}
