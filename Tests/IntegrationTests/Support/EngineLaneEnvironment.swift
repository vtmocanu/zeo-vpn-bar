import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedLaneSupport
import RunnerTrust
import VPNCore
@testable import ZeoVPNHelperCore

/// Only the root interface creation/ioctl seam is replaced. The runner uses
/// the datagram descriptor for real OpenConnect traffic and framing.
final class LaneInterface: TunnelInterface, @unchecked Sendable {
    let name: TunnelInterfaceName
    private let lock = NSLock()
    private var descriptors: [Int32]
    private var appliedValue: (IPAddressLiteral?, IPAddressLiteral?, UInt16)?
    private var removed = false

    init(unit: Int) throws {
        name = TunnelInterfaceName(rawValue: "utun\(unit)")!
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0 else { throw POSIXError(.EIO) }
        descriptors = pair
        for descriptor in pair { _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC) }
    }

    deinit { close() }

    var applied: (IPAddressLiteral?, IPAddressLiteral?, UInt16)? { lock.withLock { appliedValue } }
    var isClosed: Bool { lock.withLock { descriptors.isEmpty } }
    var addressesRemoved: Bool { lock.withLock { removed } }

    func duplicateDescriptor() throws -> Int32 {
        try lock.withLock {
            guard let descriptor = descriptors.first else { throw POSIXError(.EBADF) }
            let duplicate = fcntl(descriptor, F_DUPFD_CLOEXEC, 6)
            guard duplicate >= 0 else { throw POSIXError(.EIO) }
            return duplicate
        }
    }

    func applyHostAddresses(ipv4: IPAddressLiteral?, ipv6: IPAddressLiteral?, mtu: UInt16) throws {
        lock.withLock { appliedValue = (ipv4, ipv6, mtu) }
    }
    func removeHostAddresses() { lock.withLock { removed = true } }
    func close() {
        lock.withLock {
            descriptors.forEach { _ = Darwin.close($0) }
            descriptors = []
        }
    }
}

final class LaneInterfaces: TunnelInterfaceProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [LaneInterface] = []
    var opened: [LaneInterface] { lock.withLock { values } }
    func openInterface(unit: Int) throws -> any TunnelInterface {
        let interface = try LaneInterface(unit: unit)
        lock.withLock { values.append(interface) }
        return interface
    }
}

struct LaneAddressTable: InterfaceAddressTable {
    func assignedAddresses(excluding interface: TunnelInterfaceName?) -> Set<IPAddressLiteral>? { [] }
}

struct LaneIdentityDirectory: EngineIdentityDirectory {
    func lookup(_ identity: UInt32) -> IdentityRecordLookup { .noRecord }
}

/// Real desktop-user children, kernel start identities and waitpid; virtual
/// reserved UIDs substitute for the root-only drop and enumeration. No signal
/// can target a PID this instance did not launch and identify.
final class LaneProcesses: EngineProcessControl, @unchecked Sendable {
    private struct Child {
        let uid: UInt32
        let identity: EngineProcessIdentity
    }
    private let lock = NSLock()
    private var children: [Int32: Child] = [:]
    private var completed: [Int32: ChildExit] = [:]
    private var launched: [Int32] = []
    private var unknownPolls: [Int32] = []
    private let system = POSIXEngineProcesses()
    private let verifier: RunnerVerifier
    private let arguments: ChildArgumentCapture

    init(verifier: RunnerVerifier, arguments: ChildArgumentCapture) {
        self.verifier = verifier
        self.arguments = arguments
    }
    var launchedPIDs: [Int32] { lock.withLock { launched } }
    var activeCount: Int { lock.withLock { children.count } }
    var unknownPIDPolls: [Int32] { lock.withLock { unknownPolls } }

    func launchTunnel(_ launch: TunnelLaunch) throws -> Int32 {
        let pid = launch.executablePath.withCString {
            zeovpn_lane_spawn_tunnel($0, launch.socketDescriptor, launch.tunnelDescriptor, launch.identityDescriptor ?? -1)
        }
        guard pid > 0 else { throw POSIXError(.EIO) }
        arguments.capture(pid, role: "tunnel")
        do {
            try verifier.verifyRunningProcess(pid)
            guard let inspected = system.inspect(pid) else { throw POSIXError(.ESRCH) }
            lock.withLock {
                children[pid] = Child(uid: launch.uid, identity: inspected.identity)
                launched.append(pid)
            }
            return pid
        } catch {
            _ = Darwin.kill(pid, SIGKILL)
            var status: Int32 = 0
            while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
            throw error
        }
    }

    func launchSweeper(uid: UInt32, gid: UInt32) throws -> Int32 {
        // Every W1 journey exercises only the production sweep fallback over
        // tracked virtual identities. Real sweep children and kill(-1) stay
        // in root case 3; a clean fallback must not quarantine the UID.
        throw POSIXError(.EPERM)
    }

    func pollExit(_ processID: Int32) -> ChildExit? {
        lock.withLock {
            if let exit = completed[processID] { return exit }
            guard children[processID] != nil else {
                unknownPolls.append(processID)
                return nil
            }
            let exit = system.pollExit(processID)
            if let exit {
                children.removeValue(forKey: processID)
                completed[processID] = exit
            }
            return exit
        }
    }

    func inspect(_ processID: Int32) -> InspectedProcess? {
        guard let tracked = lock.withLock({ children[processID] }),
              let current = system.inspect(processID), current.identity == tracked.identity else { return nil }
        return InspectedProcess(effectiveUID: tracked.uid, realUID: tracked.uid,
                                identity: current.identity, executablePath: current.executablePath)
    }
    func processes(ownedBy uid: UInt32) throws -> [Int32] {
        let ids = lock.withLock { children.filter { $0.value.uid == uid }.map(\.key) }
        return ids.filter { inspect($0) != nil }
    }
    func killChild(_ processID: Int32) {
        // Only this class reaps these children, under this same lock. A
        // tracked PID is therefore still an unreaped child and cannot reuse
        // its PID before the signal; no process-list guess is involved.
        lock.withLock { if children[processID] != nil { system.killChild(processID) } }
    }
    func kill(_ processID: Int32) { killChild(processID) }

    /// Failure-path cleanup reaps only this instance's own children.
    func cleanUp() {
        let ids = lock.withLock { Array(children.keys) }
        for id in ids {
            killChild(id)
            lock.withLock {
                guard children[id] != nil else { return }
                var status: Int32 = 0
                var result: Int32
                repeat { result = waitpid(id, &status, 0) } while result < 0 && errno == EINTR
                if result == id {
                    completed[id] = POSIXEngineProcesses.decode(status)
                    children.removeValue(forKey: id)
                }
            }
        }
    }
}
