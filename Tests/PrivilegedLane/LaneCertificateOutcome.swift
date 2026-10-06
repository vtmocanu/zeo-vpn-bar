#if DEBUG
import Foundation
import PrivilegedIPC
import PrivilegedLaneProtocol

struct LaneCertificateOutcome {
    let reason: EngineExitReason
    init(reason: EngineExitReason) { self.reason = reason }
    var body: Data { Data(("certificate-outcome:" + reason.rawValue).utf8) }
    static func decode(_ body: Data) throws -> Self {
        let text = String(decoding: body, as: UTF8.self)
        let prefix = "certificate-outcome:"
        guard text.hasPrefix(prefix), let reason = EngineExitReason(rawValue: String(text.dropFirst(prefix.count))) else {
            throw LaneMessageError.unknownKind
        }
        return Self(reason: reason)
    }
}
#endif
