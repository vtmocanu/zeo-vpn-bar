#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

enum RootNetworkSpikeFeth {
    static func create(unit: UInt16, channel: RootNetworkSpikeWorkerChannel) throws -> (UInt32, NetworkSpikeInterfaceIdentity) {
        let intent = try NetworkSpikeInterfaceIdentity(kind: .fakeEthernet, unit: unit)
        var created: NetworkSpikeInterfaceIdentity?
        let sequence = try channel.mutate(.interface(intent)) {
            guard zeovpn_lane_feth_clone(UInt32(unit), 1, 0) == 0 else { throw RootNetworkSpikeFailure.worker }
            let index = if_nametoindex(intent.name)
            guard index != 0 else { throw RootNetworkSpikeFailure.worker }
            let identity = try NetworkSpikeInterfaceIdentity(kind: .fakeEthernet, unit: unit, index: index)
            created = identity; return .interface(identity)
        }
        return (sequence, try requireCreated(created))
    }

    private static func requireCreated(_ value: NetworkSpikeInterfaceIdentity?) throws -> NetworkSpikeInterfaceIdentity {
        guard let value else { throw RootNetworkSpikeFailure.worker }; return value
    }

    static func pair(first: NetworkSpikeInterfaceIdentity, second: NetworkSpikeInterfaceIdentity,
                     firstSequence: UInt32, secondSequence: UInt32, channel: RootNetworkSpikeWorkerChannel) throws {
        guard first.kind == .fakeEthernet, second.kind == .fakeEthernet, first.unit != second.unit,
              if_nametoindex(first.name) == first.index, if_nametoindex(second.name) == second.index else { throw RootNetworkSpikeFailure.worker }
        try NetworkSpikeWorkerMessage.pair(firstSequence: firstSequence, secondSequence: secondSequence, first: first, second: second).frame().write(to: 3)
        guard try RootNetworkSpikeWorkerChannel.read(deadline: .now.advanced(by: .seconds(15))) == .paired else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
    }

    /// Parent-owned synchronous tool: it is reaped before any cleanup can
    /// remove interfaces. A dead worker cannot leave an untracked mutator.
    static func performPair(first: NetworkSpikeInterfaceIdentity, second: NetworkSpikeInterfaceIdentity,
                            retain: (LaneChild) -> Void) throws {
        guard first.kind == .fakeEthernet, second.kind == .fakeEthernet, first.unit != second.unit else {
            throw RootNetworkSpikeFailure.worker
        }
            guard if_nametoindex(first.name) == first.index, if_nametoindex(second.name) == second.index else { throw RootNetworkSpikeFailure.worker }
            let pid = zeovpn_lane_spawn_feth_peer(UInt32(first.unit), first.index, UInt32(second.unit), second.index)
            guard pid > 0 else { throw RootNetworkSpikeFailure.worker }
            let process = LaneChild(pid: pid)
            retain(process)
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while try process.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
            let outcome = try process.stop(grace: .seconds(2))
            guard outcome.exitStatus == 0, !outcome.forced else { throw RootNetworkSpikeFailure.worker }
    }

    static func address(_ identity: NetworkSpikeInterfaceIdentity, sequence: UInt32, channel: RootNetworkSpikeWorkerChannel) throws -> Int32 {
        var outcome: Int32 = 0
        try channel.configure(sequence: sequence, resource: .interface(identity)) {
            guard identity.kind == .fakeEthernet, if_nametoindex(identity.name) == identity.index else { throw RootNetworkSpikeFailure.worker }
            if zeovpn_lane_feth_address(UInt32(identity.unit), identity.index) != 0 { outcome = errno }
        }
        // EEXIST may describe the exact kernel collision measurement, even
        // if the address was added. The case checks addresses and routes next.
        return outcome
    }

    static func observe(_ identity: NetworkSpikeInterfaceIdentity) -> NetworkSpikeResourceState {
        let current = if_nametoindex(identity.name)
        if current == 0 { return .absent }
        return identity.index != 0 && current == identity.index ? .matches : .changed
    }
    static func remove(_ identity: NetworkSpikeInterfaceIdentity) -> Bool {
        guard identity.kind == .fakeEthernet, observe(identity) == .matches else { return false }
        return zeovpn_lane_feth_clone(UInt32(identity.unit), 0, identity.index) == 0
    }
}
#endif
