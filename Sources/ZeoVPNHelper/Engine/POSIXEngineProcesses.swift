import Darwin
import EngineRunnerProtocol
import Foundation
import ZeoVPNHelperLaunch

/// Launches, reaps, lists and signals engine processes.
struct POSIXEngineProcesses: EngineProcessControl {
    func launchTunnel(_ launch: TunnelLaunch) throws -> Int32 {
        guard launch.hasDescriptorsOfItsKind else { throw TunnelInterfaceError.failed(errno: EINVAL) }
        let processID = launch.executablePath.withCString { path in
            launch.kind.identifier.withCString { name in
                EngineRunnerProtocolContract.tunnelModeArgument.withCString { mode in
                    var request = zeovpn_tunnel_launch(
                        executable_path: path,
                        argument_zero: name,
                        mode_argument: mode,
                        uid: launch.uid,
                        gid: launch.gid,
                        socket_descriptor: launch.socketDescriptor,
                        tunnel_descriptor: launch.tunnelDescriptor,
                        identity_descriptor: launch.identityDescriptor ?? -1,
                        channel_descriptor: launch.channelDescriptor ?? -1
                    )
                    return zeovpn_launch_tunnel(&request)
                }
            }
        }
        guard processID > 0 else { throw TunnelInterfaceError.failed(errno: errno) }
        return processID
    }

    func launchSweeper(uid: UInt32, gid: UInt32) throws -> Int32 {
        let processID = zeovpn_launch_sweeper(uid, gid)
        guard processID > 0 else { throw TunnelInterfaceError.failed(errno: errno) }
        return processID
    }

    func pollExit(_ processID: Int32) -> ChildExit? {
        var status: Int32 = 0
        while true {
            let result = waitpid(processID, &status, WNOHANG)
            if result == 0 { return nil }
            if result == processID { return Self.decode(status) }
            if errno == EINTR { continue }
            // Not our child any more: nothing to wait for.
            return .signaled(0)
        }
    }

    static func decode(_ status: Int32) -> ChildExit {
        let signal = status & 0x7F
        return signal == 0 ? .exited((status >> 8) & 0xFF) : .signaled(signal)
    }

    func killChild(_ processID: Int32) {
        _ = Darwin.kill(processID, SIGKILL)
    }

    func kill(_ processID: Int32) {
        _ = Darwin.kill(processID, SIGKILL)
    }

    /// The union of the effective-UID and real-UID listings, so a process
    /// that changed only one of them is still found.
    func processes(ownedBy uid: UInt32) throws -> [Int32] {
        let effective = try Self.list(PROC_UID_ONLY, uid)
        let real = try Self.list(PROC_RUID_ONLY, uid)
        return Array(Set(effective).union(real)).sorted()
    }

    private static func list(_ kind: Int32, _ uid: UInt32) throws -> [Int32] {
        var capacity = 256
        while true {
            var buffer = [Int32](repeating: 0, count: capacity)
            let bytes = buffer.withUnsafeMutableBytes {
                proc_listpids(UInt32(kind), uid, $0.baseAddress, Int32($0.count))
            }
            guard bytes >= 0 else { throw TunnelInterfaceError.failed(errno: errno) }
            let count = Int(bytes) / MemoryLayout<Int32>.size
            // A full buffer may have been truncated; ask again with more room.
            if count < capacity { return buffer.prefix(count).filter { $0 > 0 } }
            guard capacity < 1 << 20 else { throw TunnelInterfaceError.failed(errno: ENOMEM) }
            capacity *= 4
        }
    }

    func inspect(_ processID: Int32) -> InspectedProcess? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(processID, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(processID, &path, UInt32(path.count))
        let executable = length > 0
            ? String(decoding: path.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            : nil
        return InspectedProcess(
            effectiveUID: info.pbi_uid,
            realUID: info.pbi_ruid,
            identity: EngineProcessIdentity(
                processID: processID,
                startSeconds: Int64(info.pbi_start_tvsec),
                startMicroseconds: Int32(info.pbi_start_tvusec)
            ),
            executablePath: executable
        )
    }
}

/// User and group record lookups that report errors: `getpwuid_r` and
/// `getgrgid_r` return 0 with a nil result for "no record" and an error
/// number otherwise.
struct POSIXEngineIdentityDirectory: EngineIdentityDirectory {
    typealias Lookup = @Sendable (UInt32, UnsafeMutablePointer<CChar>, Int) -> (status: Int32, found: Bool)

    let userLookup: Lookup
    let groupLookup: Lookup

    init(userLookup: @escaping Lookup = Self.user, groupLookup: @escaping Lookup = Self.group) {
        self.userLookup = userLookup
        self.groupLookup = groupLookup
    }

    func lookup(_ identity: UInt32) -> IdentityRecordLookup {
        let user = Self.run(userLookup, identity)
        let group = Self.run(groupLookup, identity)
        if user == .lookupFailed || group == .lookupFailed { return .lookupFailed }
        if user == .recordExists || group == .recordExists { return .recordExists }
        return .noRecord
    }

    /// Grows the buffer on `ERANGE`, up to 1 MiB.
    private static func run(_ lookup: Lookup, _ identity: UInt32) -> IdentityRecordLookup {
        var capacity = 4_096
        while true {
            var buffer = [CChar](repeating: 0, count: capacity)
            let (status, found) = buffer.withUnsafeMutableBufferPointer { lookup(identity, $0.baseAddress!, $0.count) }
            switch status {
            case 0:
                return found ? .recordExists : .noRecord
            case ERANGE where capacity < 1 << 20:
                capacity *= 4
            default:
                return .lookupFailed
            }
        }
    }

    static let user: Lookup = { identity, buffer, capacity in
        var record = passwd()
        var result: UnsafeMutablePointer<passwd>?
        let status = getpwuid_r(identity, &record, buffer, capacity, &result)
        return (status, result != nil)
    }

    static let group: Lookup = { identity, buffer, capacity in
        var record = Darwin.group()
        var result: UnsafeMutablePointer<Darwin.group>?
        let status = getgrgid_r(identity, &record, buffer, capacity, &result)
        return (status, result != nil)
    }
}
