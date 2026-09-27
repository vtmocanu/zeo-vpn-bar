import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import VPNCore

/// Seams that refuse everything, for a coordinator built without engine
/// support: every start ends with `runnerUntrusted` before anything is
/// reserved or created.
enum UnavailableEngineSeams: RunnerStaging, TunnelInterfaceProvider, InterfaceAddressTable, EngineIdentityDirectory,
    EngineProcessControl, TunnelChannelFactory {
    case refusing

    struct Unavailable: Error {}

    func stagedRunnerPath() throws -> String { throw Unavailable() }
    func verifyStagedRunner(at path: String) throws { throw Unavailable() }
    func releaseStagedRunner(at path: String) {}
    func isStagedRunnerPath(_ path: String) -> Bool { false }
    func removeUnreferencedGenerations() {}
    func openInterface(unit: Int) throws -> any TunnelInterface { throw TunnelInterfaceError.failed(errno: ENOTSUP) }
    func assignedAddresses(excluding interface: TunnelInterfaceName?) -> Set<IPAddressLiteral>? { nil }
    func lookup(_ identity: UInt32) -> IdentityRecordLookup { .lookupFailed }
    func launchTunnel(_ launch: TunnelLaunch) throws -> Int32 { throw Unavailable() }
    func launchSweeper(uid: UInt32, gid: UInt32) throws -> Int32 { throw Unavailable() }
    func pollExit(_ processID: Int32) -> ChildExit? { .signaled(SIGKILL) }
    func killChild(_ processID: Int32) {}
    func processes(ownedBy uid: UInt32) throws -> [Int32] { throw Unavailable() }
    func inspect(_ processID: Int32) -> InspectedProcess? { nil }
    func kill(_ processID: Int32) {}
    func makeChannel() throws -> (channel: any TunnelChannel, runnerDescriptor: Int32) { throw Unavailable() }
}

extension EngineEnvironment {
    static let unavailable = EngineEnvironment(
        staging: UnavailableEngineSeams.refusing,
        interfaces: UnavailableEngineSeams.refusing,
        addresses: UnavailableEngineSeams.refusing,
        directory: UnavailableEngineSeams.refusing,
        processes: UnavailableEngineSeams.refusing,
        channels: UnavailableEngineSeams.refusing,
        scheduler: ThreadEngineScheduler()
    )
}
