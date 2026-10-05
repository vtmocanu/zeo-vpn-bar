import Foundation
import PrivilegedIPC

public enum SyntheticCertificateMode: String, Codable, Sendable {
    case reconnect, wrongPassphrase, helperCrash
}

package struct LaneCertificateOutcome {
    package let reason: EngineExitReason
    package init(reason: EngineExitReason) { self.reason = reason }
    package var body: Data { Data(("certificate-outcome:" + reason.rawValue).utf8) }
    package static func decode(_ body: Data) throws -> Self {
        let text = String(decoding: body, as: UTF8.self)
        let prefix = "certificate-outcome:"
        guard text.hasPrefix(prefix), let reason = EngineExitReason(rawValue: String(text.dropFirst(prefix.count))) else {
            throw LaneMessageError.unknownKind
        }
        return Self(reason: reason)
    }
}
