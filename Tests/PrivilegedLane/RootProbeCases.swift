#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
@testable import ZeoVPNHelperCore

enum RootProbeFailure: String, Error { case childIdentity, observation, childExit, siblingGone }

func startOwnedProbe(
    uid: UInt32, survivor: Bool, files: RootLaneFiles, resources: RootResources,
    source: String, invokingUID: UInt32
) throws -> (LaneChild, Int32) {
    try resources.claim(uid)
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
    var transferred = false
    defer {
        Darwin.close(pair[1])
        if !transferred { Darwin.close(pair[0]) }
    }
    try pair.forEach { try LaneMessage.configureSocket($0) }
    let child = try launchReservedProbe(files: files, source: source, invokingUID: invokingUID,
        uid: uid, channel: pair[1], survivor: survivor)
    do { try resources.record(child, uid: uid) }
    catch { _ = try? child.killAndReap(); throw error }
    resources.record(descriptor: pair[0])
    transferred = true
    return (child, pair[0])
}

func verifyReservedChild(_ child: LaneChild, uid: UInt32) throws {
    guard try child.poll() == nil, let inspected = POSIXEngineProcesses().inspect(child.pid),
          inspected.realUID == uid, inspected.effectiveUID == uid else { throw RootProbeFailure.childIdentity }
}

func waitForReservedChild(_ child: LaneChild, uid: UInt32) throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(15))
    while ContinuousClock.now < deadline {
        guard try child.poll() == nil else { throw RootProbeFailure.childExit }
        if let inspected = POSIXEngineProcesses().inspect(child.pid), inspected.realUID == uid, inspected.effectiveUID == uid { return }
        Thread.sleep(forTimeInterval: 0.01)
    }
    throw RootProbeFailure.childIdentity
}

func rootIsolationCase(
    files: RootLaneFiles, resources: RootResources, source: String, invokingUID: UInt32
) throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    let firstUID = UInt32(EngineIdentityRange.first)
    let secondUID = firstUID + 1
    let (sibling, siblingFD) = try startOwnedProbe(uid: secondUID, survivor: true, files: files,
        resources: resources, source: source, invokingUID: invokingUID)
    try waitForFixedProgress(descriptor: siblingFD, code: "survivor-ready", lifetime: .seconds(15))
    try verifyReservedChild(sibling, uid: secondUID)
    let (probe, probeFD) = try startOwnedProbe(uid: firstUID, survivor: false, files: files,
        resources: resources, source: source, invokingUID: invokingUID)
    try waitForReservedChild(probe, uid: firstUID)
    try LaneMessage(kind: .setup, body: JSONSerialization.data(withJSONObject: ["sibling": sibling.pid])).write(to: probeFD)
    let message = try LaneMessage.read(from: probeFD, deadline: .now.advanced(by: .seconds(15)))
    guard message.kind == .progress else { throw RootProbeFailure.observation }
    let fields = try JSONSerialization.jsonObject(with: message.body) as? [String: Any]
    guard Set(fields?.keys.map { $0 } ?? []) == ["uid", "effectiveUID", "gid", "effectiveGID", "group", "groupCount",
        "processLimit", "coreLimit", "fileSizeLimit", "regainRootErrno", "forkErrno", "siblingSignalErrno"] else {
        throw RootProbeFailure.observation
    }
    let measured = try JSONDecoder().decode(IsolationObservation.self, from: message.body)
    guard measured.uid == firstUID, measured.effectiveUID == firstUID,
          measured.gid == firstUID, measured.effectiveGID == firstUID,
          measured.group == firstUID, measured.groupCount == 1,
          measured.processLimit == 1, measured.coreLimit == 0, measured.fileSizeLimit == 0,
          measured.regainRootErrno == EPERM, measured.forkErrno == EAGAIN,
          measured.siblingSignalErrno == EPERM else { throw RootProbeFailure.observation }
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    var exit: LaneChildOutcome?
    while ContinuousClock.now < deadline {
        exit = try probe.poll()
        if exit != nil { break }
        Thread.sleep(forTimeInterval: 0.01)
    }
    guard exit == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else { throw RootProbeFailure.childExit }
    try verifyReservedChild(sibling, uid: secondUID)
    try LaneMessage(kind: .stop).write(to: siblingFD)
    guard shutdown(siblingFD, SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
    let siblingDeadline = ContinuousClock.now.advanced(by: .seconds(5))
    var siblingExit: LaneChildOutcome?
    while ContinuousClock.now < siblingDeadline {
        siblingExit = try sibling.poll()
        if siblingExit != nil { break }
        Thread.sleep(forTimeInterval: 0.01)
    }
    guard siblingExit == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else { throw RootProbeFailure.siblingGone }
    resources.release(descriptor: probeFD)
    resources.release(descriptor: siblingFD)
    report("production-drop-probe", "pass", "ids-one-group-zero-core-file-limits-no-fork-no-sibling-signal")
    report("dedicated-user-fallback", "explained", "no-dedicated-user-path-in-production")
}

#endif
