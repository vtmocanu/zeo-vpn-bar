import Foundation
import PrivilegedIPC

/// Supplies the bounded health snapshot the helper reports after negotiation.
///
/// The value is compatibility metadata only. It never carries a self-asserted
/// identity: peer identity is established by the bilateral code-signing
/// requirement, not by any field in this payload.
public protocol HelperHealthProviding: Sendable {
    func currentHealth() -> HealthResult
}

/// The build string reported by `health`.
public enum HelperBuildMetadata {
    public static let buildVersionString = "0.0.1+foundation"

    public static var buildVersion: HelperBuildVersion {
        // The literal is a compile-time constant known to satisfy the grammar.
        HelperBuildVersion(rawValue: buildVersionString)!
    }
}

/// The default provider for a router built without a lease coordinator: active
/// mode, compiled-in build version, and no leases. The live helper reports
/// health from its shared `LeaseCoordinator` instead.
public struct FoundationHealthProvider: HelperHealthProviding {
    public init() {}

    public func currentHealth() -> HealthResult {
        // A zero lease count is always in range, so this construction is total.
        try! HealthResult(
            mode: .active,
            buildVersion: HelperBuildMetadata.buildVersion,
            activeLeaseCount: 0
        )
    }
}
