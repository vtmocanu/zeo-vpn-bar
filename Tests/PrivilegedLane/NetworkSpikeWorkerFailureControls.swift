#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
@testable import ZeoVPNHelperCore

enum NetworkSpikeWorkerControlFailure: String, LaneReportableFailure {
    case stage, brokenChannelBound, childOutcome, outcomeRecord, privacy
}

/// Desktop-only fake operations and local sockets. No interface, route, store,
/// installed helper, or root worker is opened by these controls.
func networkSpikeWorkerFailureControls() throws {
    struct PrivateError: Error, CustomStringConvertible {
        var description: String { "sentinel-private-identity" }
    }
    // Exercise the production selector with synthetic occupancy, never a live interface.
    var visited: [Int] = []
    do {
        _ = try networkSpikeTunnelIntent { visited.append($0); return false }
        throw NetworkSpikeWorkerControlFailure.stage
    } catch let failure as NetworkSpikeWorkerFailure {
        guard failure == .init(stage: .tunnelSelect, errorID: .tunnelUnitsExhausted),
              visited == Array(768...895) else { throw NetworkSpikeWorkerControlFailure.stage }
    }
    for available in [768, 831, 895] {
        visited.removeAll()
        let intent = try networkSpikeTunnelIntent { visited.append($0); return $0 == available }
        guard intent.unit == UInt16(available), intent.index == 0, intent.kind == .tunnel,
              visited == Array(768...available) else { throw NetworkSpikeWorkerControlFailure.stage }
    }
    // Free units outside the window, including the old 256...383 one, are never chosen.
    visited.removeAll()
    do {
        _ = try networkSpikeTunnelIntent { visited.append($0); return !(768...895).contains($0) }
        throw NetworkSpikeWorkerControlFailure.stage
    } catch let failure as NetworkSpikeWorkerFailure {
        guard failure == .init(stage: .tunnelSelect, errorID: .tunnelUnitsExhausted),
              visited == Array(768...895) else { throw NetworkSpikeWorkerControlFailure.stage }
    }
    for stage in [NetworkSpikeWorkerStage.tunnelSelect, .tunnelOpen, .tunnelConfigure, .routeAdd, .descriptorDuplicate, .responderStart] {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
        try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 1) }
        do {
            try networkSpikeWorkerStage(.caseOperation) {
                try networkSpikeWorkerStage(stage) { throw TunnelInterfaceError.failed(errno: EACCES) }
            }
            throw RootNetworkSpikeFailure.worker
        } catch {
            networkSpikeSendWorkerFailure(error, stage: .dispatch, to: pair[1])
        }
        let message = try NetworkSpikeWorkerMessage.decode(LaneMessage.read(from: pair[0], deadline: .now.advanced(by: .seconds(1))))
        guard message == .failed(.init(stage: stage, errorID: .tunnelSystem, errnoCode: EACCES)) else { throw NetworkSpikeWorkerControlFailure.stage }

        // A failed diagnostic write is bounded and leaves the original error intact.
        Darwin.close(pair[0]); pair[0] = -1
        let started = ContinuousClock.now
        networkSpikeSendWorkerFailure(PrivateError(), stage: stage, to: pair[1])
        guard started.duration(to: .now) < .seconds(2) else { throw NetworkSpikeWorkerControlFailure.brokenChannelBound }
    }
    do {
        try networkSpikeWorkerStage(.routeAdd) { throw RootRunFailure.interrupted }
        throw RootNetworkSpikeFailure.worker
    } catch RootRunFailure.interrupted { /* Cancellation remains cooperative. */ }

    // Real native exits, never a root role. EOF is still a framing failure;
    // it does not fabricate a worker stage or establish an underlying cause.
    for (command, exitStatus, signalNumber) in [("exit 70", Int32(70), nil as Int32?), ("kill -TERM $$", nil as Int32?, Int32(SIGTERM))] {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
        try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 1) }
        let child = try networkSpikeControlShellChild(command, stdout: pair[1])
        defer { _ = try? child.stop(grace: .milliseconds(100)) }
        Darwin.close(pair[1]); pair[1] = -1
        do {
            _ = try LaneMessage.read(from: pair[0], deadline: .now.advanced(by: .seconds(1)))
            throw RootNetworkSpikeFailure.worker
        } catch LaneMessageError.truncated { /* No diagnostic was sent. */ }
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        guard let outcome = try child.poll(), outcome.exitStatus == exitStatus, outcome.signal == signalNumber, !outcome.forced else { throw NetworkSpikeWorkerControlFailure.childOutcome }
        let record = NetworkSpikeWorkerFailureRecord(caseID: .normalDetach, method: .routingSocket,
            failure: nil, parentError: .channelTruncated, exitStatus: outcome.exitStatus, signal: outcome.signal, forced: outcome.forced)
        let encoded = try JSONEncoder().encode(record)
        let fields = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
        guard fields["scope"] as? String == "workerFailure", fields["failure"] == nil,
              (fields["exitStatus"] as? Int32) == exitStatus, (fields["signal"] as? Int32) == signalNumber else { throw NetworkSpikeWorkerControlFailure.outcomeRecord }
    }
    let hidden = networkSpikeWorkerFailure(PrivateError(), stage: .caseOperation)
    guard hidden.errorID == .unexpected, hidden.errnoCode == nil,
          !String(decoding: try JSONEncoder().encode(hidden), as: UTF8.self).contains("sentinel") else { throw NetworkSpikeWorkerControlFailure.privacy }
}

/// A real `/bin/sh -c` child with `stdout` as its only extra descriptor and
/// default signal handling, for controls that need native exits.
func networkSpikeControlShellChild(_ command: String, stdout: Int32) throws -> LaneChild {
    var actions: posix_spawn_file_actions_t?
    guard posix_spawn_file_actions_init(&actions) == 0 else { throw RootNetworkSpikeFailure.worker }
    defer { posix_spawn_file_actions_destroy(&actions) }
    guard posix_spawn_file_actions_adddup2(&actions, stdout, STDOUT_FILENO) == 0 else { throw RootNetworkSpikeFailure.worker }
    var attributes: posix_spawnattr_t?
    guard posix_spawnattr_init(&attributes) == 0 else { throw RootNetworkSpikeFailure.worker }
    defer { posix_spawnattr_destroy(&attributes) }
    var mask = sigset_t(), defaults = sigset_t()
    sigemptyset(&mask); sigemptyset(&defaults); sigaddset(&defaults, SIGTERM)
    guard posix_spawnattr_setsigmask(&attributes, &mask) == 0,
          posix_spawnattr_setsigdefault(&attributes, &defaults) == 0,
          posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)) == 0 else { throw RootNetworkSpikeFailure.worker }
    var pid: pid_t = 0
    let arguments: [String] = ["/bin/sh", "-c", command]
    let strings = arguments.map { strdup($0) }
    defer { strings.forEach { free($0) } }
    var argv = strings + [nil], environment: [UnsafeMutablePointer<CChar>?] = [nil]
    guard posix_spawn(&pid, "/bin/sh", &actions, &attributes, &argv, &environment) == 0 else { throw RootNetworkSpikeFailure.worker }
    return LaneChild(pid: pid)
}
#endif
