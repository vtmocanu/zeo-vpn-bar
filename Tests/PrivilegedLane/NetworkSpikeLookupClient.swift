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
    if request.method == .dscacheutil {
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/dscacheutil")
        process.arguments = ["-q", "host", "-a", "name", name]
        process.environment = [:]; process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe; process.standardError = FileHandle.nullDevice
        try process.run()
        try pipe.fileHandleForWriting.close()
        let read = pipe.fileHandleForReading.fileDescriptor
        guard fcntl(read, F_SETFL, O_NONBLOCK) == 0 else { process.terminate(); throw RootNetworkSpikeFailure.worker }
        var data = Data(), buffer = [UInt8](repeating: 0, count: 1024)
        while true {
            let count = Darwin.read(read, &buffer, buffer.count)
            if count > 0 {
                guard data.count + count <= 8192 else { process.terminate(); throw RootNetworkSpikeFailure.worker }
                data.append(contentsOf: buffer.prefix(count)); continue
            }
            if count == 0 { break }
            if errno == EINTR { continue }
            guard errno == EAGAIN || errno == EWOULDBLOCK else { throw RootNetworkSpikeFailure.worker }
            Thread.sleep(forTimeInterval: 0.01)
        }
        process.waitUntilExit()
        let text = String(decoding: data, as: UTF8.self)
        if process.terminationReason != .exit || process.terminationStatus != 0 { outcome = .otherFailure }
        else if text.contains("198.51.100.80") || text.contains("2001:db8::80") { outcome = .firstAnswer }
        else if text.contains("203.0.113.80") || text.contains("2001:db8::81") { outcome = .secondAnswer }
        else if data.isEmpty { outcome = .noAnswer }
        else { outcome = .otherAnswer }
    } else {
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
                            capture: RootNetworkSpikeCapture?, service: RootNetworkSpikeDNSService?,
                            seconds: Int = 60, monitor: () throws -> Void = {}) throws -> (NetworkSpikeLookupOutcome, UInt32) {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw RootNetworkSpikeFailure.worker }
    let source = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw RootNetworkSpikeFailure.worker }
    defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
    try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 15) }
    let pid = source.withCString { zeovpn_lane_spawn_desktop_network_lookup($0, identity.uid, identity.gid, pair[1]) }
    guard pid > 0 else { throw RootNetworkSpikeFailure.worker }
    let child = LaneChild(pid: pid)
    defer { _ = try? child.stop(grace: .seconds(1)) }
    Darwin.close(pair[1]); pair[1] = -1
    try LaneMessage(kind: .setup, body: JSONEncoder().encode(request)).write(to: pair[0])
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
        if ready > 0 {
            let frame = try LaneMessage.read(from: pair[0], deadline: .now.advanced(by: .seconds(2)))
            guard frame.kind == .progress else { throw RootNetworkSpikeFailure.protocolViolation }
            let reply = try JSONDecoder().decode(NetworkSpikeLookupReply.self, from: frame.body)
            guard request.method.lookupOutcomes.contains(reply.outcome) else { throw RootNetworkSpikeFailure.protocolViolation }
            try monitor()
            let elapsed = start.duration(to: .now).components
            return (reply.outcome, UInt32(max(0, min(600_000, elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))))
        }
        if try child.poll() != nil { throw RootNetworkSpikeFailure.worker }
    }
    let elapsed = start.duration(to: .now).components
    return (.deadline, UInt32(max(0, min(600_000, elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))))
}
#endif
