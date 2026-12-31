import LocalChecks
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// A tunnel without a break since its path was made.
struct UsableTunnel {
    let attempt: AttemptID
    /// The number of breaks when it was made.
    let breaks: UInt64
    let path: TunnelPath
}

/// Tells the checks which VPN's tunnel they may use (PRD #53).
extension AppModel {
    /// Call after every change of a runtime state or of connection details: a
    /// break that the engine repairs itself is only in the details.
    func readTunnels() {
        guard let checks else { return }
        let listed = Set(profiles.map(\.id))
        for id in listed { checks.use(tunnel(of: id), for: id, breaks: tunnelBreaks[id] ?? 0) }
        // Also without a saved check: one that is tried out uses the tunnel, too.
        for id in checks.profiles.union(usableTunnels.keys).subtracting(listed) {
            usableTunnels[id] = nil
            checks.use(.unavailable(.notConnected), for: id)
        }
    }

    /// Removes the checks of those profiles that do not exist. One that only a
    /// newer version can use does exist, and that version needs its checks. Does
    /// nothing while it is not known which profiles exist, as without a profile
    /// file.
    func removeChecks(ofMissing profiles: Set<ProfileID>) async {
        guard storeStatus == .ready, catalogIsCurrent, let deleted = try? await profileStore.deletedProfileIDs(among: profiles) else { return }
        await checks?.removeChecks(of: deleted)
    }

    nonisolated static func isConnected(_ state: ProfileRuntimeState) -> Bool {
        switch state {
        case .connected, .connectedWithPersistenceWarning: return true
        default: return false
        }
    }

    /// The interface, if the details allow a use of the tunnel: it is not being
    /// repaired, and the helper reported that the attempt's routes are there. A
    /// takeover that failed leaves the other routes in place; an address
    /// without one is skipped.
    nonisolated static func usableInterface(_ details: RuntimeConnectionDetails) -> TunnelInterfaceName? {
#if ZEOVPN_ROUTE_SLICE
        guard details.attemptID != nil, !details.isReconnecting, let report = details.network,
              report.failure == nil || report.failure == .takeoverFailed else { return nil }
        return details.interfaceName
#else
        return nil
#endif
    }

    /// The ranges that a local network has instead of the VPN. Not one whose
    /// route the VPN kept, nor one whose local network is gone: no other program
    /// reaches a local device there.
    nonisolated static func localNetworks(in report: EngineNetworkReport?) -> Set<IPPrefix> {
        Set((report?.skipped ?? []).filter { [.localNetwork, .localNetworkUnreachable].contains($0.reason) }.map(\.prefix))
    }

#if ZEOVPN_ROUTE_SLICE
    /// Usable only while connected, with details of the same attempt that
    /// allow it.
    private func tunnel(of id: ProfileID) -> TunnelState {
        let state = runtimeStates[id] ?? .disconnected
        let earlier = usableTunnels.removeValue(forKey: id), breaks = tunnelBreaks[id] ?? 0
        switch state {
        case .connected(let attempt), .connectedWithPersistenceWarning(let attempt, _):
            guard let details = ProfileStatusDisplay.current(connectionDetails[id], for: state),
                  let name = Self.usableInterface(details), var path = tunnelPath(name) else { return .unavailable(.notReady) }
            path.localNetworks = Self.localNetworks(in: details.network)
            if let earlier, earlier.attempt == attempt, earlier.path.localNetworks == path.localNetworks,
               earlier.breaks == breaks, earlier.path.interfaceName == path.interfaceName,
               earlier.path.interfaceIndex == path.interfaceIndex { path = earlier.path }
            usableTunnels[id] = UsableTunnel(attempt: attempt, breaks: breaks, path: path)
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
