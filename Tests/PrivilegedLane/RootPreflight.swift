#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

enum RootPreflightFailure: String, Error {
    case identityRecord, reservedProcess, liveHelper, helperRegistered, helperJobLookup, processInspection, addressOverlap, unsafeParent, laneBusy
}

struct OwnedReservedProcess {
    let uid: UInt32
    let identity: EngineProcessIdentity
}

/// All checks precede construction of a coordinator, whose production startup
/// recovery can sweep the reserved range. Never treat a failed lookup as empty.
enum RootPreflight {
    static func reservedRange(
        lookup: (UInt32) -> IdentityRecordLookup,
        processes: (UInt32) throws -> [Int32],
        owned: [OwnedReservedProcess] = [],
        inspect: (Int32) -> InspectedProcess? = POSIXEngineProcesses().inspect
    ) throws {
        func matches(_ process: OwnedReservedProcess) -> Bool {
            guard let current = inspect(process.identity.processID) else { return false }
            return current.identity == process.identity && current.realUID == process.uid && current.effectiveUID == process.uid
        }
        guard owned.allSatisfy({ EngineIdentityRange.all.contains(Int($0.uid)) && matches($0) }) else {
            throw RootPreflightFailure.reservedProcess
        }
        for number in EngineIdentityRange.all {
            let uid = UInt32(number)
            guard lookup(uid) == .noRecord else { throw RootPreflightFailure.identityRecord }
            for pid in try processes(uid) {
                guard owned.contains(where: { $0.uid == uid && $0.identity.processID == pid && matches($0) }) else {
                    throw RootPreflightFailure.reservedProcess
                }
            }
        }
    }

    static func validateParent(_ info: stat) throws {
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == 0,
              info.st_mode & 0o022 == 0, info.st_mode & 0o001 != 0 else { throw RootPreflightFailure.unsafeParent }
    }

    static func verifyParent(includeLaneDirectory: Bool = true) throws {
        let components = RootLanePaths.ancestors + (includeLaneDirectory ? [RootLanePaths.directory] : [])
        for component in components {
            var info = stat()
            guard lstat(component, &info) == 0 else { throw RootPreflightFailure.unsafeParent }
            try validateParent(info)
            if component == RootLanePaths.directory {
                guard info.st_gid == 0, info.st_mode & 0o7777 == 0o755 else { throw RootPreflightFailure.unsafeParent }
            }
        }
    }

    static func noLiveHelper() throws {
        // Kernel process inventory, not a command-line pattern that can match
        // its own search. A process that cannot be inspected fails preflight.
        var capacity = 256
        var pids: [pid_t]
        while true {
            pids = [pid_t](repeating: 0, count: capacity)
            let count = pids.withUnsafeMutableBytes { proc_listallpids($0.baseAddress, Int32($0.count)) }
            guard count >= 0 else { throw RootPreflightFailure.processInspection }
            if count < capacity { pids = Array(pids.prefix(Int(count))); break }
            guard capacity < 1 << 20 else { throw RootPreflightFailure.processInspection }
            capacity *= 4
        }
        let system = POSIXEngineProcesses()
        for pid in pids where pid > 0 && pid != getpid() {
            switch try candidate(pid, inspect: system.inspect, presence: presence, name: executableName) {
            case nil: continue
            case .path(let path):
                if URL(fileURLWithPath: path).lastPathComponent == PeerCodeSigningRequirements.helperIdentifier {
                    throw RootPreflightFailure.liveHelper
                }
            case .name(let name):
                if nameCouldBeHelper(name) { throw RootPreflightFailure.liveHelper }
            }
        }
    }

    enum Presence { case gone, zombie, present, unknown }

    /// What could identify a process as the helper: its executable path, or,
    /// for an executable replaced or deleted while running (an app update),
    /// its exec-time name.
    enum Candidate: Equatable { case path(String), name(String) }

    /// The kernel process table's view, which unlike libproc still answers
    /// for a zombie. An empty successful lookup means no such process.
    static func presence(_ pid: pid_t) -> Presence {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&name, 4, &info, &size, nil, 0) == 0 else { return .unknown }
        if size == 0 { return .gone }
        guard size == MemoryLayout<kinfo_proc>.stride else { return .unknown }
        return Int32(info.kp_proc.p_stat) == SZOMB ? .zombie : .present
    }

    /// nil only for proven absence or a zombie. A process can exit between the
    /// separate libproc and sysctl reads, so an incomplete read is classified
    /// and retried; a present process that stays unreadable fails closed.
    static func candidate(
        _ pid: pid_t,
        inspect: (Int32) -> InspectedProcess?,
        presence: (pid_t) -> Presence,
        name: (pid_t) -> String?,
        attempts: Int = 3
    ) throws -> Candidate? {
        for attempt in 0..<attempts {
            let inspected = inspect(pid)
            if let path = inspected?.executablePath { return .path(path) }
            switch presence(pid) {
            case .gone, .zombie: return nil
            case .present: if inspected != nil, let current = name(pid) { return .name(current) }
            case .unknown: break
            }
            if attempt + 1 < attempts { Thread.sleep(forTimeInterval: 0.01) }
        }
        throw RootPreflightFailure.processInspection
    }

    /// The kernel's copy of the name the process was executed with, truncated
    /// to `pbi_name`'s capacity.
    static func executableName(_ pid: pid_t) -> String? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return withUnsafeBytes(of: info.pbi_name) { bytes in
            String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
        }
    }

    /// Fails closed: an empty name, or any truncation of the helper's name, counts.
    static func nameCouldBeHelper(_ name: String) -> Bool {
        name.isEmpty || PeerCodeSigningRequirements.helperIdentifier.hasPrefix(name)
    }

    /// A real unreaped child is a zombie and a reaped one is gone; scripted
    /// reads cover exits between the separate lookups.
    static func processStateControls() throws {
        var pid: pid_t = 0
        var arguments: [UnsafeMutablePointer<CChar>?] = [strdup("/usr/bin/true"), nil]
        defer { arguments.forEach { free($0) } }
        guard posix_spawn(&pid, "/usr/bin/true", nil, nil, &arguments, nil) == 0 else { throw LaneChildError.waitFailed }
        var reaped = false
        defer { if !reaped { var status: Int32 = 0; while waitpid(pid, &status, 0) == -1 && errno == EINTR {} } }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while presence(pid) != .zombie {
            guard ContinuousClock.now < deadline else { throw LaneChildError.waitFailed }
            Thread.sleep(forTimeInterval: 0.01)
        }
        let system = POSIXEngineProcesses()
        guard system.inspect(pid) == nil, Darwin.kill(pid, 0) == 0, presence(getpid()) == .present,
              try candidate(pid, inspect: system.inspect, presence: presence, name: executableName) == nil,
              try candidate(getpid(), inspect: system.inspect, presence: presence, name: executableName) != nil
        else { throw RootPreflightFailure.processInspection }
        var status: Int32 = 0
        while waitpid(pid, &status, 0) == -1 && errno == EINTR {}
        reaped = true
        guard presence(pid) == .gone else { throw RootPreflightFailure.processInspection }

        let identity = EngineProcessIdentity(processID: 7, startSeconds: 1, startMicroseconds: 2)
        let pathless = InspectedProcess(effectiveUID: 501, realUID: 501, identity: identity, executablePath: nil)
        let full = InspectedProcess(effectiveUID: 501, realUID: 501, identity: identity, executablePath: "/fixture/app")
        func run(_ reads: [InspectedProcess?], _ states: [Presence], name: String? = "app") throws -> Candidate? {
            var readIndex = 0, stateIndex = 0
            return try candidate(7, inspect: { _ in defer { readIndex += 1 }; return reads[min(readIndex, reads.count - 1)] },
                presence: { _ in defer { stateIndex += 1 }; return states[min(stateIndex, states.count - 1)] },
                name: { _ in name })
        }
        guard try run([pathless], [.gone]) == nil, try run([nil], [.gone]) == nil, try run([nil], [.zombie]) == nil,
              try run([nil, full], [.unknown]) == .path("/fixture/app"),
              try run([pathless], [.present]) == .name("app")
        else { throw RootPreflightFailure.processInspection }
        for (reads, states, name) in [([nil], [Presence.present], "app"), ([nil], [.unknown], "app"), ([pathless], [.present], nil)] as [([InspectedProcess?], [Presence], String?)] {
            do { _ = try run(reads, states, name: name); throw LaneChildError.waitFailed }
            catch RootPreflightFailure.processInspection {}
        }
    }

    static func requireUnregisteredHelper(status: Int32, exitedNormally: Bool) throws {
        guard exitedNormally else { throw RootPreflightFailure.helperJobLookup }
        if status == 0 { throw RootPreflightFailure.helperRegistered }
        // launchctl print's measured service-not-found status on this host.
        // Every other failure refuses, including permission/IPC errors.
        guard status == 113 else { throw RootPreflightFailure.helperJobLookup }
    }

    static func noRegisteredHelper() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["print", "system/" + PeerCodeSigningRequirements.helperIdentifier]
        process.environment = [:]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        // Foundation owns waitpid for Process; signal only through Process.
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while process.isRunning && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        if process.isRunning {
            process.terminate()
            process.waitUntilExit()
            throw RootPreflightFailure.helperJobLookup
        }
        process.waitUntilExit()
        try requireUnregisteredHelper(status: process.terminationStatus, exitedNormally: process.terminationReason == .exit)
    }

    static func check(ownedSurvivors: [OwnedReservedProcess] = []) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        try verifyParent()
        try noRegisteredHelper()
        let directory = POSIXEngineIdentityDirectory()
        let processes = POSIXEngineProcesses()
        try reservedRange(lookup: directory.lookup, processes: processes.processes(ownedBy:), owned: ownedSurvivors)
        try noLiveHelper()
        guard let addresses = POSIXInterfaceAddressTable().assignedAddresses(excluding: nil),
              !addresses.contains(IPAddressLiteral(rawValue: "192.0.2.10")!),
              !addresses.contains(IPAddressLiteral(rawValue: "2001:db8::10")!) else {
            throw RootPreflightFailure.addressOverlap
        }
    }

    static func selfTest() throws {
        // Read the actual host chain; no root directory creation or mutation.
        try verifyParent(includeLaneDirectory: false)
        var existing = stat()
        if lstat(RootLanePaths.directory, &existing) == 0 { try verifyParent() }
        else { guard errno == ENOENT else { throw RootPreflightFailure.unsafeParent } }
        try processStateControls()
        let helper = PeerCodeSigningRequirements.helperIdentifier
        guard nameCouldBeHelper(""), nameCouldBeHelper(helper), nameCouldBeHelper(String(helper.prefix(31))),
              !nameCouldBeHelper("codex"), !nameCouldBeHelper(helper + "x"),
              let own = executableName(getpid()), !own.isEmpty, "ZeoVPNPrivilegedLane".hasPrefix(own) else {
            throw RootPreflightFailure.processInspection
        }
        try requireUnregisteredHelper(status: 113, exitedNormally: true)
        do { try requireUnregisteredHelper(status: 0, exitedNormally: true); throw LaneChildError.waitFailed }
        catch RootPreflightFailure.helperRegistered {}
        for (status, normal) in [(Int32(13), true), (113, false)] {
            do { try requireUnregisteredHelper(status: status, exitedNormally: normal); throw LaneChildError.waitFailed }
            catch RootPreflightFailure.helperJobLookup {}
        }
        let uid = UInt32(EngineIdentityRange.first)
        let identity = EngineProcessIdentity(processID: 123, startSeconds: 1, startMicroseconds: 2)
        let owned = OwnedReservedProcess(uid: uid, identity: identity)
        let inspected = InspectedProcess(effectiveUID: uid, realUID: uid, identity: identity, executablePath: "/fixture/probe")
        try reservedRange(lookup: { _ in .noRecord }, processes: { $0 == uid ? [123] : [] }, owned: [owned], inspect: { $0 == 123 ? inspected : nil })
        do {
            try reservedRange(lookup: { _ in .noRecord }, processes: { $0 == uid ? [123, 124] : [] }, owned: [owned], inspect: { _ in inspected })
            throw LaneChildError.waitFailed
        } catch RootPreflightFailure.reservedProcess {}
        do {
            try reservedRange(lookup: { _ in .noRecord }, processes: { _ in [] }, owned: [owned], inspect: { _ in nil })
            throw LaneChildError.waitFailed
        } catch RootPreflightFailure.reservedProcess {}
        try reservedRange(lookup: { _ in .noRecord }, processes: { _ in [] })
        for lookup in [IdentityRecordLookup.recordExists, .lookupFailed] {
            do {
                try reservedRange(lookup: { $0 == UInt32(EngineIdentityRange.last) ? lookup : .noRecord }, processes: { _ in [] })
                throw LaneChildError.waitFailed
            } catch RootPreflightFailure.identityRecord {}
        }
        do {
            try reservedRange(lookup: { _ in .noRecord }, processes: { $0 == UInt32(EngineIdentityRange.last) ? [123] : [] })
            throw LaneChildError.waitFailed
        } catch RootPreflightFailure.reservedProcess {}
        do {
            try reservedRange(lookup: { _ in .noRecord }, processes: { _ in throw LaneChildError.waitFailed })
            throw RootPreflightFailure.reservedProcess
        } catch LaneChildError.waitFailed {}
        var info = stat()
        info.st_uid = 0
        info.st_mode = S_IFDIR | 0o755
        try validateParent(info)
        for badMode in [S_IFLNK | 0o755, S_IFDIR | 0o775, S_IFDIR | 0o757, S_IFDIR | 0o700] {
            info.st_mode = badMode
            do { try validateParent(info); throw LaneChildError.waitFailed }
            catch RootPreflightFailure.unsafeParent {}
        }
        info.st_mode = S_IFDIR | 0o755
        info.st_uid = 501
        do { try validateParent(info); throw LaneChildError.waitFailed }
        catch RootPreflightFailure.unsafeParent {}
    }
}

/// A persistent root-owned advisory lock avoids unlink/reopen races between
/// lane invocations. It contains no run state; closing the fd releases flock,
/// including on SIGKILL. No production helper lock or store is touched.
final class RootLaneLock {
    private let descriptor: Int32
    init() throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        try RootPreflight.verifyParent()
        let fd = Darwin.open(RootLanePaths.lock,
            O_RDWR | O_CREAT | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard fd >= 0 else { throw RootPreflightFailure.laneBusy }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == 0, info.st_nlink == 1, info.st_mode & 0o7777 == 0o600,
              flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            Darwin.close(fd)
            throw RootPreflightFailure.laneBusy
        }
        descriptor = fd
    }
    deinit { Darwin.close(descriptor) }
}
#endif
