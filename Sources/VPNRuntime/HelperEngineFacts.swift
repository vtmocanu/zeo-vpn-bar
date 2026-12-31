import Foundation
import PrivilegedIPC

// What every engine session makes of the helper's answers.

extension EngineFailureReason {
    /// Why a call to the helper failed.
    public init(_ failure: HelperFailure, starting: Bool) {
        self = switch failure {
        case .unavailable: .helperStopped
        case .malformedResponse, .requestIDMismatch: .engineCrashed
        #if ZEOVPN_ROUTE_SLICE
        case .protocolError(.routeSliceBusy) where starting: .routeSliceBusy
        #endif
        case .protocolError: starting ? .launchFailed : .helperStopped
        }
    }

    /// Why the helper says that the engine ended.
    public init(_ reason: EngineExitReason?) {
        self = switch reason {
        case .none: .engineExited
        case .runnerUntrusted: .runnerUntrusted
        case .interfaceUnavailable: .interfaceUnavailable
        case .identityUnavailable: .identityUnavailable
        case .identityFileFailed: .identityFileFailed
        case .launchFailed: .launchFailed
        case .pinMismatch: .pinMismatch
        case .gatewayUnreachable: .gatewayUnreachable
        case .gatewayRouteUnusable: .gatewayRouteUnusable
        case .sessionRejected: .sessionRejected
        case .invalidMetadata: .invalidMetadata
        case .ipChangedOnReconnect: .ipChangedOnReconnect
        case .engineCrashed: .engineCrashed
        case .engineExited: .engineExited
        case .helperStopped: .helperStopped
        #if ZEOVPN_ROUTE_SLICE
        case .networkApplyFailed: .networkApplyFailed
        #endif
        }
    }
}

#if ZEOVPN_ROUTE_SLICE
/// The session's route facts, readable without the actor.
public final class NetworkSnapshotBox: Sendable {
    private let lock = NSLock()
    nonisolated(unsafe) private var value = EngineNetworkSnapshot()

    public init() {}

    public var snapshot: EngineNetworkSnapshot { lock.withLock { value } }

    public func markStartSent() { lock.withLock { value.engineStartSent = true } }

    /// Keeps the latest observed report; a status without one (applying not
    /// finished) never erases it.
    public func record(_ report: EngineNetworkReport?) {
        guard let report else { return }
        lock.withLock { value.report = report }
    }
}
#endif
