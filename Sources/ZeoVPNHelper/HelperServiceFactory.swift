import Foundation

/// Builds the helper's shared services. Construction and startup
/// reconciliation live here, outside the live-listener condition, so CI
/// exercises the same wiring the daemon uses.
public enum HelperServiceFactory {
    /// The one production lease coordinator. Build it once, before the listener
    /// resumes, and share it across every connection.
    public static func makeLeaseCoordinator() -> LeaseCoordinator {
        LeaseCoordinator()
    }

    /// A per-connection router that uses the shared coordinator for lease and
    /// lifecycle operations, as its health source, and for its engine
    /// supervisor.
    public static func makeRouter(sharing coordinator: LeaseCoordinator, clientUID: UInt32? = nil) -> HelperRequestRouter {
        HelperRequestRouter(
            healthProvider: coordinator,
            coordinator: coordinator,
            engineSupervisor: coordinator.engineSupervisor,
            clientUID: clientUID
        )
    }
}
