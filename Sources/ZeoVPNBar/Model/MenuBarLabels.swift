import ProfileStore
import VPNCore
import VPNRuntime

/// How far a profile's connection is, as the menu bar icon shows it.
enum ConnectionPhase: Equatable, Sendable {
    /// Nothing to show: also while disconnecting, with cleanup still owed, and
    /// after a failure without a retry.
    case none
    case connecting
    /// The engine recovers the tunnel, or an automatic retry waits or runs.
    case reconnecting
    case up

    init(_ state: ProfileRuntimeState, details: RuntimeConnectionDetails?, reconnect: ReconnectStatus?) {
        // A waiting retry sits beside a failed state, so it is asked first.
        if reconnect?.shown(beside: state)?.tryNumber != nil {
            self = .reconnecting
            return
        }
        switch state {
        case .connected, .connectedWithPersistenceWarning:
            self = ProfileStatusDisplay.current(details, for: state)?.isReconnecting == true ? .reconnecting : .up
        case .connecting, .waitingForAuthentication, .waitingForCredentialAccess, .finalizingCredentials:
            self = .connecting
        case .disconnected, .disconnecting, .cleanupPending, .failed:
            self = .none
        }
    }
}

/// The labels beside the shield, in profile order.
struct MenuBarLabels: Equatable, Sendable {
    struct Profile: Equatable, Sendable {
        let id: ProfileID
        let name: String
        /// The label the user chose, normalized. No two profiles have the same.
        var stored: String?
        var phase: ConnectionPhase = .none
    }

    struct Label: Equatable, Sendable {
        let text: String
        /// Solid while the tunnel is up, dashed until then.
        let isSolid: Bool
    }

    static let capacity = 3
    static let none = MenuBarLabels([])

    let labels: [Label]
    /// The other profiles that are up or on their way, with or without a label.
    let overflow: Int

    var isEmpty: Bool { labels.isEmpty && overflow == 0 }

    init(_ profiles: [Profile], capacity: Int = capacity) {
        let texts = Self.effective(profiles)
        let active = profiles.filter { $0.phase != .none }
        labels = active
            .compactMap { profile in texts[profile.id].map { Label(text: $0, isSolid: profile.phase == .up) } }
            .prefix(capacity).map { $0 }
        overflow = active.count - labels.count
    }

    /// Every profile's label, whether it is connected or not, so a letter does
    /// not change when another profile connects. Chosen labels go first. The
    /// others get the first letter of their name, or its first two if that one
    /// is taken, or none if both are.
    static func effective(_ profiles: [Profile]) -> [ProfileID: String] {
        var taken = Set(profiles.compactMap(\.stored))
        var labels: [ProfileID: String] = [:]
        for profile in profiles {
            if let stored = profile.stored {
                labels[profile.id] = stored
            } else if let two = ProfileLabel.normalized(DisplayText.sanitize(profile.name)),
                      let free = [String(two.prefix(1)), two].first(where: { !taken.contains($0) }) {
                labels[profile.id] = free
                taken.insert(free)
            }
        }
        return labels
    }
}
