#if DEBUG
import Darwin
import PrivilegedLaneProtocol
import SystemConfiguration

/// Concrete verification is repeated immediately before each native delete.
/// Callers supply only resources from a trusted, validated root manifest.
final class RootNetworkSpikeCleanupAdapter {
    private let nonce: NetworkSpikeNonce
    private let store: SCDynamicStore
    init(nonce: NetworkSpikeNonce) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        guard let store = SCDynamicStoreCreate(nil, "network-spike-cleanup" as CFString, nil, nil) else {
            throw RootNetworkSpikeFailure.cleanup
        }
        self.nonce = nonce; self.store = store
    }
    private var unavailableCodes: [(NetworkSpikeResource, Int32)] = []
    func observe(_ resource: NetworkSpikeResource) -> NetworkSpikeResourceState {
        let (state, code): (NetworkSpikeResourceState, Int32)
        switch resource {
        case .store(let identity): (state, code) = (RootNetworkSpikeStore.observe(nonce: nonce, identity: identity, session: store), 0)
        case .route(let identity): (state, code) = RootNetworkSpikeRoutes.observeDetailed(identity)
        case .interface(let identity): (state, code) = RootNetworkSpikeFeth.observeDetailed(identity)
        case .guardRoute(let identity): (state, code) = RootNetworkSpikeGuard.observeDetailed(identity)
        }
        if state == .unavailable { unavailableCodes.append((resource, code)) }
        return state
    }
    /// Diagnostics only: the errno of this resource's latest unavailable observation.
    func unavailableErrno(_ resource: NetworkSpikeResource) -> Int32? {
        unavailableCodes.last(where: { $0.0 == resource }).map(\.1)
    }
    func remove(_ resource: NetworkSpikeResource) -> Bool {
        switch resource {
        case .store(let identity): RootNetworkSpikeStore.remove(nonce: nonce, identity: identity, session: store)
        case .route(let identity): RootNetworkSpikeRoutes.remove(identity)
        case .interface(let identity): RootNetworkSpikeFeth.remove(identity)
        case .guardRoute(let identity): RootNetworkSpikeGuard.remove(identity)
        }
    }
}
#endif
