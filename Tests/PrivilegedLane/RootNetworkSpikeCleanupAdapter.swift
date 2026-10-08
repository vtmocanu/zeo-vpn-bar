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
    func observe(_ resource: NetworkSpikeResource) -> NetworkSpikeResourceState {
        switch resource {
        case .store(let identity): RootNetworkSpikeStore.observe(nonce: nonce, identity: identity, session: store)
        case .route(let identity): RootNetworkSpikeRoutes.observe(identity)
        case .interface(let identity): RootNetworkSpikeFeth.observe(identity)
        }
    }
    func remove(_ resource: NetworkSpikeResource) -> Bool {
        switch resource {
        case .store(let identity): RootNetworkSpikeStore.remove(nonce: nonce, identity: identity, session: store)
        case .route(let identity): RootNetworkSpikeRoutes.remove(identity)
        case .interface(let identity): RootNetworkSpikeFeth.remove(identity)
        }
    }
}
#endif
