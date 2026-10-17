import Foundation

/// Diagnostic context only, never authority to mutate or clean up a resource.
public enum NetworkSpikeWorkerStage: String, Codable, Sendable {
    case dispatch, baseline, caseSetup, caseOperation, caseCleanup
    case tunnelOpen, tunnelConfigure, routeAdd, descriptorDuplicate, responderStart
    case detachClose, detachObserve
}

public enum NetworkSpikeWorkerErrorID: String, Codable, Sendable {
    case unexpected, protocolViolation, worker, baseline, interrupted, identity
    case tunnelBusy, tunnelName, tunnelSystem, posix
    case channelTruncated, channelIO, channelInvalid, encoding, decoding
}

public struct NetworkSpikeWorkerFailure: Error, Codable, Equatable, Sendable {
    public let stage: NetworkSpikeWorkerStage
    public let errorID: NetworkSpikeWorkerErrorID
    public let errnoCode: Int32?

    public init(stage: NetworkSpikeWorkerStage, errorID: NetworkSpikeWorkerErrorID, errnoCode: Int32? = nil) {
        self.stage = stage; self.errorID = errorID
        // Darwin errno values are small positive integers. Never forward an
        // arbitrary error domain/code or a stale ambient errno.
        self.errnoCode = errnoCode.flatMap { (1...106).contains($0) ? $0 : nil }
    }

    private enum CodingKeys: String, CodingKey { case stage, errorID, errnoCode }
    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let code = try values.decodeIfPresent(Int32.self, forKey: .errnoCode)
        guard code == nil || (1...106).contains(code!) else {
            throw DecodingError.dataCorruptedError(forKey: .errnoCode, in: values, debugDescription: "invalid errno")
        }
        self.init(stage: try values.decode(NetworkSpikeWorkerStage.self, forKey: .stage),
                  errorID: try values.decode(NetworkSpikeWorkerErrorID.self, forKey: .errorID), errnoCode: code)
    }
}
