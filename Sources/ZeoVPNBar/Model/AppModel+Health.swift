import LocalChecks
import VPNCore
import VPNRuntime

/// Tells ``HealthMonitor`` which connections there are.
extension AppModel {
    func makeHealthMonitor() -> HealthMonitor {
        HealthMonitor(.init(
            look: Self.lookThroughTunnel,
            isOnline: dependencies.isOnline,
            reconnect: { [coordinator] in _ = await coordinator.reconnectFrozen(profileID: $0, attemptID: $1) },
            recovered: { [weak self] profileID, attemptID in
                self?.notifications.handle { $0.connectionRescued(profileID, attemptID, visible: $1) }
            },
            end: { [coordinator] in await coordinator.endFrozen(profileID: $0, attemptID: $1) }
        ))
    }

    /// Call for every change of a profile's state or connection details.
    func watchHealth(of profileID: ProfileID) {
        let state = runtimeStates[profileID] ?? .disconnected
        let details = ProfileStatusDisplay.current(connectionDetails[profileID], for: state)
        health.connectionChanged(
            profileID, state.isConnected ? details.flatMap(Self.healthSubject) : nil,
            isRepairing: details?.isReconnecting == true, requested: details.flatMap(Self.requestedReconnects))
    }

    nonisolated static func requestedReconnects(_ details: RuntimeConnectionDetails) -> HealthMonitor.Requested? {
        #if ZEOVPN_ROUTE_SLICE
        guard let attemptID = details.attemptID, let network = details.network else { return nil }
        return .init(attemptID: attemptID, count: network.requestedReconnects)
        #else
        return nil
        #endif
    }

    /// Only DNS servers that the VPN's names really use are asked, about a
    /// name that the helper says goes to them. Without any, there is no check.
    nonisolated static func healthSubject(_ details: RuntimeConnectionDetails) -> HealthMonitor.Subject? {
        #if ZEOVPN_ROUTE_SLICE
        guard let attemptID = details.attemptID, let interfaceName = details.interfaceName,
              let network = details.network, network.dns == .configured, let plan = network.dnsPlan,
              let domain = plan.firstMatchDomain
        else { return nil }
        let servers = plan.servers.filter { $0.family == .ipv4 }
        return servers.isEmpty ? nil : .init(attemptID: attemptID, interfaceName: interfaceName, servers: servers, domain: domain)
        #else
        // This build sends no traffic through a VPN.
        return nil
        #endif
    }

    nonisolated static let silentServers = "This VPN's DNS servers do not answer. Its names may not work."
    nonisolated static let cannotNoticeFreeze = "The app cannot notice if this VPN stops passing data, because it can ask none of its DNS servers"

    /// The warning about a connection whose DNS servers are silent. While the
    /// engine repairs it, that is what is shown.
    func healthWarning(for profileID: ProfileID) -> String? {
        guard let state = runtimeStates[profileID], let details = ProfileStatusDisplay.current(connectionDetails[profileID], for: state),
              !details.isReconnecting, health.degraded[profileID] == details.attemptID else { return nil }
        return Self.silentServers
    }

    /// For the connection's details: that it is not watched. Nothing before
    /// the helper has said what became of the VPN's DNS.
    nonisolated static func healthNote(_ details: RuntimeConnectionDetails) -> String? {
        #if ZEOVPN_ROUTE_SLICE
        guard details.interfaceName != nil, !details.isReconnecting, details.network != nil, healthSubject(details) == nil else { return nil }
        return cannotNoticeFreeze
        #else
        return nil
        #endif
    }

    /// Asks through the tunnel's own interface.
    static let lookThroughTunnel: @Sendable (HealthMonitor.Subject) async -> HealthMonitor.Reading? = { subject in
        guard let path = TunnelPath(interfaceName: subject.interfaceName.rawValue),
              let probe = TunnelProbe(path: path, servers: subject.servers, domain: subject.domain) else { return nil }
        let answer = await probe.ask()
        // The interface can be gone, or another one, since the question.
        guard answer != .notAsked, probe.isPresent else { return nil }
        let packets = probe.packets()
        return .init(isAnswered: answer == .answered, received: packets?.received, sent: packets?.sent)
    }
}
