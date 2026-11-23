#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// The loopback reject guard. Only this path writes guard target ids.
enum RootNetworkSpikeGuard {
    /// lo0's current index, read once and pinned into the identity; the native
    /// calls re-verify the name and index before every read and write.
    static func identity(_ prefix: NetworkSpikeGuardPrefix) throws -> NetworkSpikeGuardIdentity {
        try NetworkSpikeGuardIdentity(prefix: prefix, loopbackIndex: if_nametoindex("lo0"))
    }
    static func observe(_ identity: NetworkSpikeGuardIdentity) -> NetworkSpikeResourceState { observeDetailed(identity).0 }
    static func observeDetailed(_ identity: NetworkSpikeGuardIdentity) -> (NetworkSpikeResourceState, Int32) {
        let state = zeovpn_lane_spike_guard_state(identity.loopbackIndex, identity.prefix.nativeID)
        let code = errno
        switch state {
        case 0: return (.absent, 0); case 1: return (.matches, 0); case 2: return (.changed, 0)
        default: return (.unavailable, code)
        }
    }
    /// With `phase` (measurement 13), the staged writer reports a write that
    /// does not end accepted with its phase and native stage.
    static func add(_ identity: NetworkSpikeGuardIdentity, channel: RootNetworkSpikeWorkerChannel,
                    phase: NetworkSpikeCoexistencePhaseKind? = nil) throws -> UInt32 {
        if let phase {
            let (state, code) = observeDetailed(identity)
            guard state == .absent else { throw networkSpikePrecheckFailure(state: state, errnoCode: code, phase: phase, guardWrite: true) }
            return try channel.mutate(.guardRoute(identity)) {
                var stage: Int32 = 0
                let status = zeovpn_lane_spike_guard_write_detailed(identity.loopbackIndex, identity.prefix.nativeID, 1, &stage)
                let code = status == 0 ? 0 : errno
                try networkSpikeCoexistenceWrite(stage: stage, errnoCode: code, readback: observe(identity), phase: phase, guardWrite: true)
                return .guardRoute(identity)
            }
        }
        guard observe(identity) == .absent else { throw RootNetworkSpikeFailure.baseline }
        return try channel.mutate(.guardRoute(identity)) {
            let status = zeovpn_lane_spike_guard_write(identity.loopbackIndex, identity.prefix.nativeID, 1)
            let code = errno
            guard status == 0 else { throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO) }
            guard observe(identity) == .matches else { throw RootNetworkSpikeFailure.worker }
            return .guardRoute(identity)
        }
    }
    static func remove(_ identity: NetworkSpikeGuardIdentity) -> Bool {
        guard observe(identity) == .matches else { return false }
        return zeovpn_lane_spike_guard_write(identity.loopbackIndex, identity.prefix.nativeID, 0) == 0
    }
}
#endif
