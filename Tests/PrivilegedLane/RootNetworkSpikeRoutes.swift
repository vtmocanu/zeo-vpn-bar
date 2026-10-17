#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

enum RootNetworkSpikeRoutes {
    static func observe(_ identity: NetworkSpikeRouteIdentity) -> NetworkSpikeResourceState {
        switch zeovpn_lane_spike_route_state(identity.interface.name, identity.interface.index, identity.prefix.nativeID) {
        case 0: .absent; case 1: .matches; case 2: .changed; default: .unavailable
        }
    }
    static func add(_ identity: NetworkSpikeRouteIdentity, channel: RootNetworkSpikeWorkerChannel) throws -> UInt32 {
        guard observe(identity) == .absent else { throw RootNetworkSpikeFailure.baseline }
        return try channel.mutate(.route(identity)) {
            let status = zeovpn_lane_spike_route_write(identity.interface.name, identity.interface.index, identity.prefix.nativeID, 1)
            let code = errno
            guard status == 0 else { throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO) }
            guard observe(identity) == .matches else { throw RootNetworkSpikeFailure.worker }
            return .route(identity)
        }
    }
    static func remove(_ identity: NetworkSpikeRouteIdentity) -> Bool {
        guard observe(identity) == .matches else { return false }
        return zeovpn_lane_spike_route_write(identity.interface.name, identity.interface.index, identity.prefix.nativeID, 0) == 0
    }
}
#endif
