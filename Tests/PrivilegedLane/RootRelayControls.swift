#if DEBUG
import Darwin
import Foundation
import HelperClient
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNRuntime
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
    // Use the entry point's real reporter, including pre-runtime failures,
    // runtime causes, one/two live reports and hostile post-terminal frames.
    for mode in 0...6 {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        let transport = LaneAgentTransport(descriptor: pair[1])
        let slots = mode == 0 ? [] : mode == 2 ? ["A", "B"] : ["B"]
        let cause: RuntimeFailureCause? = mode == 0 || mode == 3 ? nil : mode == 2 ? .processExited(status: 77) : .sessionRejected
        let reports = slots.map { slot in
            LiveSlotReport(slot: slot, connected: false, cookieLength: nil,
                cookieGrammar: false, forms: [], failure: mode == 3 ? "connect-timeout" : "runtime-failed")
        }
        if mode == 6 { try transport.agentFailure(LiveTerminalFailure.io) }
        do {
            if mode == 0 { throw LiveTerminalFailure.io }
            try completeLiveJourney(reports: reports, succeeded: false, cause: cause, transport: transport)
            throw LaneChildError.waitFailed
        } catch {
            try reportLiveAgentFailure(error, transport: transport)
        }
        if mode == 4 { try transport.progress(.failed) }
        if mode == 5 { try transport.agentFailure(LiveTerminalFailure.io) }
        guard shutdown(pair[1], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
        let relay = RootAgentRelay(descriptor: pair[0], router: HelperServiceFactory.makeRouter(sharing: coordinator), live: true)
        defer { relay.invalidate() }
        relay.start(lifetime: .seconds(15))
        if mode >= 4 {
            do { try relay.finish(expectedAgentFailure: true); throw LaneChildError.waitFailed }
            catch LaneMessageError.ioFailure {}
            let expected = mode == 6 ? "unknownKind" : "trailingBytes"
            guard relay.stateLabel.contains("at-progress-LaneMessageError." + expected) else { throw LaneMessageError.ioFailure }
        } else {
            try relay.finish(expectedAgentFailure: true)
            let label = mode == 0 ? "LiveTerminalFailure.io" : "LiveJourneyFailure.incomplete"
            guard relay.hasEnded, relay.hasFailed, relay.terminalProgress == .failed,
                  relay.runtimeFailureCause == (mode == 0 || mode == 3 ? nil : mode == 2 ? "processExited" : "sessionRejected"),
                  relay.reports.map(\.slot) == slots,
                  relay.reports.allSatisfy({ $0.failure == (mode == 3 ? "connect-timeout" : "runtime-failed") }),
                  relay.stateLabel.contains("agent-" + label),
                  !relay.stateLabel.contains("protocol-failed"), !relay.stateLabel.contains("77") else { throw LaneMessageError.ioFailure }
        }
    }
    // Preserve exact frame order and control bytes, and exact JSON keys/values.
    // Only JSON key order is normalized; production encoding is unchanged.
    func canonicalReport(_ body: Data) throws -> Data {
        try JSONSerialization.data(withJSONObject: JSONSerialization.jsonObject(with: body), options: [.sortedKeys])
    }
    for slots in [["A"], ["B"], ["A", "B"]] {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        let transport = LaneAgentTransport(descriptor: pair[1])
        let reports = slots.map { LiveSlotReport(slot: $0, connected: true, cookieLength: 42, cookieGrammar: true, forms: [], failure: nil) }
        try transport.progress(.connected)
        try completeLiveJourney(reports: reports, succeeded: true, cause: nil, transport: transport)
        guard shutdown(pair[1], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
        let connected = try LaneMessage.read(from: pair[0])
        guard connected.kind == .progress, connected.body == Data("connected".utf8) else { throw LaneMessageError.ioFailure }
        for report in reports {
            let frame = try LaneMessage.read(from: pair[0])
            guard frame.kind == .setup,
                  try canonicalReport(frame.body) == canonicalReport(JSONEncoder().encode(report)) else { throw LaneMessageError.ioFailure }
        }
        let terminal = try LaneMessage.read(from: pair[0])
        guard terminal.kind == .progress, terminal.body == Data("disconnected".utf8) else { throw LaneMessageError.ioFailure }
        try LaneMessage.requireEnd(from: pair[0])
    }
    // Exercise the real --live-agent entry-point catch, with malformed setup
    // before any private config, terminal input, helper request or connection.
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw GuardFailure.buildProductMissing }
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
    defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
    try pair.forEach { try LaneMessage.configureSocket($0) }
    let pid = zeovpn_lane_spawn_desktop_live_agent(&path, getuid(), getgid(), pair[1])
    guard pid > 0 else { throw LaneMessageError.ioFailure }
    let child = LaneChild(pid: pid)
    defer { _ = try? child.killAndReap() }
    Darwin.close(pair[1]); pair[1] = -1
    try waitForAgentReady(descriptor: pair[0], lifetime: .seconds(15))
    try LaneMessage(kind: .setup, body: Data("{}".utf8)).write(to: pair[0])
    let relay = RootAgentRelay(descriptor: pair[0], router: HelperServiceFactory.makeRouter(sharing: coordinator), live: true)
    defer { relay.invalidate() }
    relay.start(lifetime: .seconds(15))
    try relay.finish(expectedAgentFailure: true)
    guard relay.hasEnded, relay.terminalProgress == .failed, relay.runtimeFailureCause == nil,
          relay.reports.isEmpty, relay.stateLabel.contains("agent-LaneMessageError.malformedHeader"),
          !relay.stateLabel.contains("protocol-failed") else { throw LaneMessageError.ioFailure }
    let deadline = ContinuousClock.now.advanced(by: .seconds(15))
    var outcome: LaneChildOutcome?
    while ContinuousClock.now < deadline {
        outcome = try child.poll()
        if outcome != nil { break }
        try await Task.sleep(for: .milliseconds(10))
    }
    guard outcome == LaneChildOutcome(forced: false, exitStatus: 70, signal: nil) else { throw LaneMessageError.ioFailure }
}
#endif
