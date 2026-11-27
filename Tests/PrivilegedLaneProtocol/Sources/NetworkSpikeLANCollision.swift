import Foundation

/// Measurement 7b: one LAN prefix collision on the measurement 7 fixture
/// (a paired fake-Ethernet LAN holding 192.0.2.20, and a fixture tunnel), by
/// overlap and order. IPv4 only. It records observations; nothing here grades
/// kernel behaviour.
public struct NetworkSpikeLANCollisionPlan: Equatable, Sendable {
    /// Which resource exists before the collision.
    public enum Order: String, Codable, Sendable {
        /// The LAN address is assigned, then the tunnel route is added.
        case assignFirst
        /// The tunnel route is added, then the LAN address is assigned (measurement 7's order).
        case tunnelFirst
    }
    /// The tunnel route's prefix relative to the LAN prefix.
    public enum Overlap: String, Codable, Sendable {
        /// LAN 192.0.2.0/24, tunnel 192.0.2.0/24.
        case equal
        /// LAN 192.0.2.0/25, tunnel 192.0.2.0/24: the tunnel route covers the LAN.
        case covering
        /// LAN 192.0.2.0/24, tunnel 192.0.2.0/25: the tunnel route is more specific.
        case moreSpecific
    }
    public enum Step: Equatable, Sendable {
        case assignAddress
        case addRoute
        /// One sample, at the window's transition.
        case observe(NetworkSpikeVariant)
        /// One sample at each settle offset from the window's transition.
        case settle(NetworkSpikeVariant)
        /// Remove the owned tunnel route, when the add was applied.
        case withdrawRoute
        /// Measurement 7's final control: verified address removal and re-add.
        case reassignAddress
    }

    public let order: Order
    public let overlap: Overlap

    public init(order: Order, overlap: Overlap) { self.order = order; self.overlap = overlap }

    /// The cases in canonical order; `lan-prefix-7b` runs all of them.
    public static let cases: [NetworkSpikeCase] = [.lanEqualAssignFirst, .lanEqualTunnelFirst, .lanCoveringAssignFirst,
                                                   .lanCoveringTunnelFirst, .lanSpecificAssignFirst, .lanSpecificTunnelFirst]

    public init?(_ caseID: NetworkSpikeCase) {
        switch caseID {
        case .lanEqualAssignFirst: self.init(order: .assignFirst, overlap: .equal)
        case .lanEqualTunnelFirst: self.init(order: .tunnelFirst, overlap: .equal)
        case .lanCoveringAssignFirst: self.init(order: .assignFirst, overlap: .covering)
        case .lanCoveringTunnelFirst: self.init(order: .tunnelFirst, overlap: .covering)
        case .lanSpecificAssignFirst: self.init(order: .assignFirst, overlap: .moreSpecific)
        case .lanSpecificTunnelFirst: self.init(order: .tunnelFirst, overlap: .moreSpecific)
        default: return nil
        }
    }

    public var lanPrefixLength: UInt8 { overlap == .covering ? 25 : 24 }
    public var tunnelPrefix: NetworkSpikeRoutePrefix { overlap == .moreSpecific ? .lanLowerHalf : .lanNetwork }

    /// Settle offsets in milliseconds from a window's transition. Change this
    /// list (and rebuild) to sample another window; `validSchedule` bounds it.
    public static let settleMilliseconds: [UInt32] = [0, 1_000, 3_000, 10_000]
    public static let maximumSettleMilliseconds: UInt32 = 30_000
    public static let maximumSamples = 8

    /// Nonempty, strictly increasing, starting at or after 0 and ending by the maximum.
    public static func validSchedule(_ offsets: [UInt32]) -> Bool {
        guard !offsets.isEmpty, offsets.count <= maximumSamples, let last = offsets.last, last <= maximumSettleMilliseconds else { return false }
        return zip(offsets, offsets.dropFirst()).allSatisfy { $0 < $1 }
    }

    public var steps: [Step] {
        let first: Step = order == .assignFirst ? .assignAddress : .addRoute
        let second: Step = order == .assignFirst ? .addRoute : .assignAddress
        return [first, .observe(.beforeCollision), second, .settle(.afterCollision), .withdrawRoute, .settle(.afterWithdrawal),
                .reassignAddress, .observe(.afterReassign)]
    }

    /// Whether the LAN address is expected in a window: before the collision
    /// it is assigned only in the assign-first order.
    public func addressExpected(_ window: NetworkSpikeVariant) -> Bool {
        window != .beforeCollision || order == .assignFirst
    }
    /// Whether the window's transition made the tunnel route add.
    public func routeAddedAt(_ window: NetworkSpikeVariant) -> Bool {
        window == (order == .tunnelFirst ? .beforeCollision : .afterCollision)
    }

    public static func scoped(_ window: NetworkSpikeVariant) -> NetworkSpikeVariant? {
        switch window {
        case .beforeCollision: .beforeCollisionScoped
        case .afterCollision: .afterCollisionScoped
        case .afterWithdrawal: .afterWithdrawalScoped
        case .afterReassign: .afterReassignScoped
        default: nil
        }
    }

    /// Whether the key holds no tunnel row: it is empty, or every row in it
    /// was seen and none is on the tunnel. It settles a kernel-refused add (the
    /// supervisor's own read decides; the worker's claim never does) and
    /// confirms a withdrawal before it is acknowledged; a changed state alone
    /// could still be a mismatched row on the tunnel.
    public static func keyHoldsNoTunnelRow(state: NetworkSpikeResourceState, matching: UInt32, recorded: UInt32,
                                                rowIndexes: [UInt32], tunnelIndex: UInt32) -> Bool {
        switch state {
        case .absent: return true
        case .changed: return matching == recorded && Int(recorded) == rowIndexes.count && !rowIndexes.contains(tunnelIndex)
        default: return false
        }
    }
}
