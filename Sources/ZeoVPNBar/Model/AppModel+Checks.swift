import LocalChecks
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// A tunnel without a break since its path was made.
struct UsableTunnel {
    let attempt: AttemptID
    let path: TunnelPath
}

/// Tells the checks which VPN's tunnel they may use (PRD #53).
extension AppModel {
    /// Call after every change of a runtime state or of connection details: a
    /// break that the engine repairs itself is only in the details.
    func readTunnels() {
        guard let checks else { return }
        let listed = Set(profiles.map(\.id))
        for id in listed { checks.use(tunnel(of: id), for: id) }
        for id in checks.profiles.subtracting(listed) {
            usableTunnels[id] = nil
            checks.use(.unavailable(.notConnected), for: id)
        }
    }

    /// Removes the checks of those profiles that do not exist. Does nothing
    /// while it is not known which profiles exist.
    func removeChecks(ofMissing profiles: Set<ProfileID>) async {
        guard storeStatus == .ready, catalogIsCurrent else { return }
        await checks?.removeChecks(of: profiles.subtracting(self.profiles.map(\.id)))
    }

#if ZEOVPN_ROUTE_SLICE
    /// Usable only with all of it: connected, not repairing, and the helper's
    /// report that this attempt's routes are there. A takeover that failed
    /// leaves the other routes in place; an address without one is skipped.
    private func tunnel(of id: ProfileID) -> TunnelState {
        let state = runtimeStates[id] ?? .disconnected
        let earlier = usableTunnels.removeValue(forKey: id)
        switch state {
        case .connected(let attempt), .connectedWithPersistenceWarning(let attempt, _):
            guard let details = ProfileStatusDisplay.current(connectionDetails[id], for: state), !details.isReconnecting,
                  let report = details.network, report.failure == nil || report.failure == .takeoverFailed,
                  let name = details.interfaceName, var path = TunnelPath(interfaceName: name.rawValue) else { return .unavailable(.notReady) }
            if let earlier, earlier.attempt == attempt, earlier.path.interfaceName == path.interfaceName,
               earlier.path.interfaceIndex == path.interfaceIndex { path = earlier.path }
            usableTunnels[id] = UsableTunnel(attempt: attempt, path: path)
            return .usable(path)
        case .connecting, .waitingForAuthentication, .waitingForCredentialAccess, .finalizingCredentials, .disconnecting:
            return .unavailable(.notReady)
        case .disconnected, .cleanupPending, .failed:
            return .unavailable(.notConnected)
        }
    }
#else
    private func tunnel(of id: ProfileID) -> TunnelState { .unavailable(.noRoutesInThisBuild) }
#endif
}
