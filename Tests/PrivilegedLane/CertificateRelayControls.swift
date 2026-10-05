#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
@testable import ZeoVPNHelperCore

func certificateRelayControls() throws {
    let temporary = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-certificate-relay-\(UUID())")
    try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false,
        attributes: [.posixPermissions: NSNumber(value: 0o700)])
    defer { try? FileManager.default.removeItem(at: temporary) }
    guard let canonical = realpath(temporary.path, nil) else { throw LaneFileFailure.open }
    let base = String(cString: canonical)
    free(canonical)
    let coordinator = LeaseCoordinator(root: base + "/store", expectedOwnerUID: getuid(),
        random: SystemCapabilityRandomSource(), fileSystem: POSIXLeaseFileSystem())
    let cases: [([String], Bool)] = [
        (["connected", "reconnecting", "reconnected", "disconnected"], true),
        (["certificate-outcome:sessionRejected", "certificateRejected"], true),
        (["reconnecting"], false), (["connected", "reconnected"], false),
        (["connected", "reconnecting", "reconnecting"], false),
        (["connected", "reconnecting", "reconnected", "reconnected"], false),
        (["certificateRejected"], false), (["certificate-outcome:invalid-reason"], false),
        (["certificate-outcome:sessionRejected", "certificate-outcome:engineExited"], false),
        (["connected", "certificate-outcome:sessionRejected"], false),
        (["certificate-outcome:sessionRejected", "certificateRejected", "connected"], false)
    ]
    for (codes, accepted) in cases {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        let relay = RootAgentRelay(descriptor: pair[0], router: HelperServiceFactory.makeRouter(sharing: coordinator))
        defer { relay.invalidate() }
        var bytes = Data()
        for code in codes { bytes.append(try LaneMessage(kind: .progress, body: Data(code.utf8)).encoded()) }
        // Queue the complete transcript before reading, so an early refusal
        // cannot race the control writer's later frames.
        guard bytes.withUnsafeBytes({ Darwin.write(pair[1], $0.baseAddress, $0.count) }) == bytes.count,
              shutdown(pair[1], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
        relay.start(lifetime: .seconds(15))
        if accepted {
            try relay.finish()
            guard relay.hasEnded, !relay.hasFailed else { throw LaneMessageError.ioFailure }
            if codes.first == "connected" {
                guard relay.hasReconnected, !relay.isReconnecting, relay.terminalProgress == .disconnected else { throw LaneMessageError.ioFailure }
            } else {
                guard relay.certificateExitReason == .sessionRejected, relay.terminalProgress == .certificateRejected else { throw LaneMessageError.ioFailure }
            }
        } else {
            do { try relay.finish(expectedAgentFailure: true); throw LaneChildError.waitFailed }
            catch LaneMessageError.ioFailure {}
            guard relay.hasFailed, relay.hasEnded else { throw LaneMessageError.ioFailure }
        }
    }
}
#endif
