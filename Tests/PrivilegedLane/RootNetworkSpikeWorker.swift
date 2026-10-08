#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

/// Fixed-root child channel. The parent owns no worker tunnel descriptor.
/// All measurement operations will use mutate(), which waits for durable
/// parent permission and a durable applied acknowledgement before continuing.
final class RootNetworkSpikeWorkerChannel {
    let nonce: NetworkSpikeNonce
    private var sequence: UInt32 = 0
    init() throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        guard getgid() == 0, getegid() == 0, CommandLine.arguments.count == 2,
              zeovpn_lane_root_parent(3) == 0 else { throw GuardFailure.invokingIdentity }
        let installed = try RootInstalledProducts()
        guard let parent = POSIXEngineProcesses().inspect(getppid()), parent.realUID == 0, parent.effectiveUID == 0,
              parent.executablePath == installed.directory + "/ZeoVPNPrivilegedLane" else { throw GuardFailure.invokingIdentity }
        try LaneMessage.configureSocket(3, timeoutSeconds: 30)
        guard case .hello(let nonce) = try Self.read(deadline: .now.advanced(by: .seconds(15))) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        self.nonce = nonce
        try NetworkSpikeWorkerMessage.hello(nonce).frame().write(to: 3)
    }

    func mutate(_ resource: NetworkSpikeResource, operation: () throws -> NetworkSpikeResource) throws {
        guard sequence < NetworkSpikeManifest.maximumEntries else { throw RootNetworkSpikeFailure.protocolViolation }
        let next = sequence + 1
        try NetworkSpikeWorkerMessage.willMutate(sequence: next, resource: resource).frame().write(to: 3)
        guard try Self.read(deadline: .now.advanced(by: .seconds(15))) == .grant(sequence: next) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        let applied = try operation()
        guard resource.sameTarget(as: applied) else { throw RootNetworkSpikeFailure.protocolViolation }
        try NetworkSpikeWorkerMessage.applied(sequence: next, resource: applied).frame().write(to: 3)
        guard try Self.read(deadline: .now.advanced(by: .seconds(15))) == .acknowledged(sequence: next) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        sequence = next
    }

    static func read(deadline: ContinuousClock.Instant) throws -> NetworkSpikeWorkerMessage {
        try NetworkSpikeWorkerMessage.decode(LaneMessage.read(from: 3, deadline: deadline))
    }
}

func runRootNetworkSpikeWorker() throws {
    let channel = try RootNetworkSpikeWorkerChannel()
    let deadline = ContinuousClock.now.advanced(by: .seconds(600))
    while true {
        switch try RootNetworkSpikeWorkerChannel.read(deadline: deadline) {
        case .baselineRequest:
            let baseline = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
            try NetworkSpikeWorkerMessage.baseline(baseline).frame().write(to: 3)
        case .finish:
            try NetworkSpikeWorkerMessage.finished.frame().write(to: 3)
            guard shutdown(3, SHUT_WR) == 0 else { throw RootNetworkSpikeFailure.worker }
            return
        default: throw RootNetworkSpikeFailure.protocolViolation
        }
    }
}
#endif
