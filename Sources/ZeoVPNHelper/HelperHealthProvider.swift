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

/// The foundation build string reported by `health`. The foundation helper owns
/// no leases, so a freshly constructed router reports zero active leases and an
/// active mode.
public enum HelperBuildMetadata {
    public static let buildVersionString = "0.0.1+foundation"

    public static var buildVersion: HelperBuildVersion {
        // The literal is a compile-time constant known to satisfy the grammar.
        HelperBuildVersion(rawValue: buildVersionString)!
    }
}

/// The default provider for the foundation helper: active mode, compiled-in
/// build version, and no active leases (lease ownership arrives in M5).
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
