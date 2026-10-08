#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

func runNetworkSpikeLookupClient() throws {
    guard getuid() >= 500, geteuid() == getuid(), CommandLine.arguments.count == 2 else { throw GuardFailure.desktopRequired }
    var uid: uid_t = 1, gid: gid_t = 1
    var parentPID: pid_t = 0
    var parentSize = socklen_t(MemoryLayout<pid_t>.size)
    guard getpeereid(3, &uid, &gid) == 0, uid == 0, gid == 0,
          getsockopt(3, SOL_LOCAL, LOCAL_PEERPID, &parentPID, &parentSize) == 0, parentPID == getppid(),
          let parent = POSIXEngineProcesses().inspect(getppid()), parent.realUID == 0, parent.effectiveUID == 0,
          let parentPath = parent.executablePath,
          URL(fileURLWithPath: parentPath).lastPathComponent == "ZeoVPNPrivilegedLane" else { throw GuardFailure.invokingIdentity }
    try RootInstalledProducts.validatePath(URL(fileURLWithPath: parentPath).deletingLastPathComponent().path)
    try LaneMessage.configureSocket(3)
    let setup = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(15)))
    guard setup.kind == .setup else { throw LaneMessageError.unknownKind }
    let request = try JSONDecoder().decode(NetworkSpikeLookupRequest.self, from: setup.body)
    let name = request.hostname + (request.name == .short ? "" : ".")
    let outcome: NetworkSpikeLookupOutcome
    guard request.method != .dscacheutil else { throw RootNetworkSpikeFailure.protocolViolation }
    do {
        let mode: Int32 = request.method == .getaddrinfo ? 0 : request.method == .multiResolver ? 1 : 2
        let code = name.withCString { zeovpn_lane_network_lookup($0, mode) }
        let outcomes: [NetworkSpikeLookupOutcome] = [.firstAnswer, .secondAnswer, .otherAnswer, .noSuchHost,
            .temporaryFailure, .serverFailure, .negativeAnswer, .noAnswer, .otherFailure]
        outcome = (0..<outcomes.count).contains(Int(code)) ? outcomes[Int(code)] : .otherFailure
    }
    try LaneMessage(kind: .progress, body: JSONEncoder().encode(NetworkSpikeLookupReply(outcome))).write(to: 3)
    _ = shutdown(3, SHUT_WR)
}

func rootNetworkSpikeLookup(request: NetworkSpikeLookupRequest, identity: InvokingIdentity,
                            capture: RootNetworkSpikeCapture?,
                            seconds: Int = 60, monitor: () throws -> Void = {}) throws -> (NetworkSpikeLookupOutcome, UInt32) {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw RootNetworkSpikeFailure.worker }
    let source = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw RootNetworkSpikeFailure.worker }
    defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
    try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 15) }
    let name = request.hostname + (request.name == .short ? "" : ".")
    let pid: pid_t
    if request.method == .dscacheutil {
        let executable = try LaneFiles.openExecutable("/usr/bin/dscacheutil", invokingUID: 0)
        Darwin.close(executable)
        pid = name.withCString { zeovpn_lane_spawn_desktop_dscacheutil($0, identity.uid, identity.gid, pair[1]) }
    } else {
        pid = source.withCString { zeovpn_lane_spawn_desktop_network_lookup($0, identity.uid, identity.gid, pair[1]) }
    }
    guard pid > 0 else { throw RootNetworkSpikeFailure.worker }
    let child = LaneChild(pid: pid)
    defer { _ = try? child.stop(grace: .seconds(1)) }
    Darwin.close(pair[1]); pair[1] = -1
    if request.method != .dscacheutil { try LaneMessage(kind: .setup, body: JSONEncoder().encode(request)).write(to: pair[0]) }
    var output = Data(), buffer = [UInt8](repeating: 0, count: 1024)
    let start = ContinuousClock.now, deadline = start.advanced(by: .seconds(seconds))
    var nextMonitor = start
    while ContinuousClock.now < deadline {
        try capture?.sample()
        if ContinuousClock.now >= nextMonitor {
            try monitor(); nextMonitor = ContinuousClock.now.advanced(by: .milliseconds(250))
        }
        var input = pollfd(fd: pair[0], events: Int16(POLLIN), revents: 0)
        let ready = poll(&input, 1, 50)
        if ready < 0 && errno == EINTR { continue }
        guard ready >= 0 else { throw RootNetworkSpikeFailure.worker }
        if ready > 0 && request.method == .dscacheutil {
            let count = Darwin.read(pair[0], &buffer, buffer.count)
            guard count >= 0 else { if errno == EINTR { continue }; throw RootNetworkSpikeFailure.worker }
            if count > 0 {
                guard output.count + count <= 8192 else { throw RootNetworkSpikeFailure.worker }
                output.append(contentsOf: buffer.prefix(count)); continue
            }
            while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
            guard let status = try child.poll() else { break }
            try monitor()
            let elapsed = start.duration(to: .now).components
            return (NetworkSpikeInterpretation.dscacheutil(output: output, success: status.exitStatus == 0),
                UInt32(max(0, min(600_000, elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))))
        }
        if ready > 0 {
            let frame = try LaneMessage.read(from: pair[0], deadline: .now.advanced(by: .seconds(2)))
            guard frame.kind == .progress else { throw RootNetworkSpikeFailure.protocolViolation }
            let reply = try JSONDecoder().decode(NetworkSpikeLookupReply.self, from: frame.body)
            guard request.method.lookupOutcomes.contains(reply.outcome) else { throw RootNetworkSpikeFailure.protocolViolation }
            try monitor()
            let elapsed = start.duration(to: .now).components
            return (reply.outcome, UInt32(max(0, min(600_000, elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))))
        }
        if request.method != .dscacheutil, try child.poll() != nil { throw RootNetworkSpikeFailure.worker }
    }
    let elapsed = start.duration(to: .now).components
    return (.deadline, UInt32(max(0, min(600_000, elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))))
}
#endif
