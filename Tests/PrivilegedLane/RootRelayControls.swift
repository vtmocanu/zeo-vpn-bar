#if DEBUG
import Darwin
import Foundation
import HelperClient
import PrivilegedLaneProtocol
@testable import ZeoVPNHelperCore

func rootRelayControls() async throws {
    let temporary = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-root-relay-control-\(UUID())")
    try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false,
        attributes: [.posixPermissions: NSNumber(value: 0o700)])
    defer { try? FileManager.default.removeItem(at: temporary) }
    guard let canonical = realpath(temporary.path, nil) else { throw LaneFileFailure.open }
    let base = String(cString: canonical)
    free(canonical)
    let coordinator = LeaseCoordinator(root: base + "/store", expectedOwnerUID: getuid(),
        random: SystemCapabilityRandomSource(), fileSystem: POSIXLeaseFileSystem())
    for mode in 0...5 {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        let relay = RootAgentRelay(descriptor: pair[0], router: HelperServiceFactory.makeRouter(sharing: coordinator))
        defer { relay.invalidate() }
        relay.start(lifetime: .seconds(15))
        if mode == 1 {
            try LaneMessage(kind: .helperRequest, body: Data([0])).write(to: pair[1])
            do { try relay.finish(expectedAgentFailure: true); throw LaneChildError.waitFailed }
            catch LaneMessageError.ioFailure {}
            guard relay.hasFailed else { throw LaneMessageError.ioFailure }
        } else {
            let transport = LaneAgentTransport(descriptor: pair[1])
            let client = try PrivilegedHelperClient(transport: transport)
            try await client.negotiate()
            guard try await client.health().mode == .active else { throw LaneMessageError.ioFailure }
            try transport.progress(.connected)
            try transport.progress(mode >= 3 ? .failed : .disconnected)
            if mode == 2 || mode == 4 {
                var trailing: UInt8 = 1
                guard Darwin.write(pair[1], &trailing, 1) == 1 else { throw LaneMessageError.ioFailure }
            }
            guard shutdown(pair[1], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
            if mode == 2 || mode == 4 || mode == 5 {
                do { try relay.finish(expectedAgentFailure: mode != 5); throw LaneChildError.waitFailed }
                catch LaneMessageError.ioFailure {}
                guard relay.hasFailed else { throw LaneMessageError.ioFailure }
            } else {
                try relay.finish(expectedAgentFailure: mode == 3)
                guard relay.hasConnected, relay.hasEnded,
                      relay.terminalProgress == (mode == 3 ? .failed : .disconnected) else { throw LaneMessageError.ioFailure }
            }
        }
    }
    for mode in 0...3 {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        let relay = RootAgentRelay(descriptor: pair[0], router: HelperServiceFactory.makeRouter(sharing: coordinator), live: mode != 3)
        defer { relay.invalidate() }
        relay.start(lifetime: .seconds(15))
        let record = LiveSlotReport(slot: "A", connected: false, cookieLength: nil, cookieGrammar: false, forms: [], failure: "connect-timeout")
        let transport = LaneAgentTransport(descriptor: pair[1])
        if mode == 2 { try LaneMessage(kind: .setup, body: Data("{}".utf8)).write(to: pair[1]) }
        else {
            try transport.liveReport(record)
            if mode == 1 { try transport.liveReport(record) }
        }
        if mode == 0 {
            try transport.progress(.cancelled)
            guard shutdown(pair[1], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
            try relay.finish()
            guard relay.reports.count == 1, relay.reports.first?.slot == "A" else { throw LaneMessageError.ioFailure }
        } else {
            do { try relay.finish(); throw LaneChildError.waitFailed } catch LaneMessageError.ioFailure {}
            guard relay.hasFailed else { throw LaneMessageError.ioFailure }
        }
    }
}
#endif
