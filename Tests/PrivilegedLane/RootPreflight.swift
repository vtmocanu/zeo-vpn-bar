#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

enum RootPreflightFailure: Error {
    case identityRecord, reservedProcess, liveHelper, processInspection, addressOverlap, unsafeParent, laneBusy
}

/// All checks precede construction of a coordinator, whose production startup
/// recovery can sweep the reserved range. Never treat a failed lookup as empty.
enum RootPreflight {
    static func reservedRange(
        lookup: (UInt32) -> IdentityRecordLookup,
        processes: (UInt32) throws -> [Int32]
    ) throws {
        for number in EngineIdentityRange.all {
            let uid = UInt32(number)
            guard lookup(uid) == .noRecord else { throw RootPreflightFailure.identityRecord }
            guard try processes(uid).isEmpty else { throw RootPreflightFailure.reservedProcess }
        }
    }

    static func validateParent(_ info: stat) throws {
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == 0,
              info.st_mode & 0o022 == 0, info.st_mode & 0o001 != 0 else { throw RootPreflightFailure.unsafeParent }
    }

    static func verifyParent() throws {
        for component in ["/", "/private", "/private/var", "/private/var/run"] {
            var info = stat()
            guard lstat(component, &info) == 0 else { throw RootPreflightFailure.unsafeParent }
            try validateParent(info)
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
            guard let inspected = system.inspect(pid) else {
                // A PID that vanished is harmless; an extant unreadable one
                // could be the helper, so do not claim absence.
                if Darwin.kill(pid, 0) == -1 && errno == ESRCH { continue }
                throw RootPreflightFailure.processInspection
            }
            guard let path = inspected.executablePath else { throw RootPreflightFailure.processInspection }
            if URL(fileURLWithPath: path).lastPathComponent == PeerCodeSigningRequirements.helperIdentifier {
                throw RootPreflightFailure.liveHelper
            }
        }
    }

    static func check() throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        try verifyParent()
        let directory = POSIXEngineIdentityDirectory()
        let processes = POSIXEngineProcesses()
        try reservedRange(lookup: directory.lookup, processes: processes.processes(ownedBy:))
        try noLiveHelper()
        guard let addresses = POSIXInterfaceAddressTable().assignedAddresses(excluding: nil),
              !addresses.contains(IPAddressLiteral(rawValue: "192.0.2.10")!),
              !addresses.contains(IPAddressLiteral(rawValue: "2001:db8::10")!) else {
            throw RootPreflightFailure.addressOverlap
        }
    }

    static func selfTest() throws {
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
        let fd = Darwin.open("/private/var/run/io.github.vtmocanu.zeo-vpn-bar.m9.lock",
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
