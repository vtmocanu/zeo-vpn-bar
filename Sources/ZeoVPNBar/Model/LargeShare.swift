import ProfileStore
import VPNCore
import VPNRuntime

/// The popover's block about a connected VPN with routes for a large share of
/// all public addresses. A smaller route of another VPN can still win for a
/// part of them, so the text does not say that this VPN carries them all.
struct LargeShareDisplay: Equatable, Identifiable, Sendable {
    let id: ProfileID
    /// The number in the text, which is what "Don't show again" keeps: the
    /// warning comes back when the number shown is clearly higher.
    let percent: Int
    let text: String

    /// `isComplete` is false when the helper skipped more routes than it
    /// listed, so that the share can be smaller.
    init(id: ProfileID, name: String?, percent: Int, isComplete: Bool) {
        self.id = id
        self.percent = percent
        text = (name ?? "This VPN") + " has routes for " + (isComplete ? "about" : "up to about") + " \(percent)% of all internet addresses."
    }
}

extension AppModel {
    /// The popover's blocks, without those the user turned off.
    var largeShares: [LargeShareDisplay] {
        let names = RouteOwnerNames.of(profiles)
        return profiles.compactMap { largeShare(of: $0.id, name: names[$0.id]) }.filter { share in
            guard let hidden = localPreferences?.dismissedShare(of: share.id) else { return true }
            return share.percent >= hidden + PublicShare.clearGrowth
        }
    }

    func hideLargeShare(_ share: LargeShareDisplay) async -> UIMessage? {
        await changeLocalPreferences { try await $0.setDismissedShare(share.percent, of: share.id) }
    }
}

#if ZEOVPN_ROUTE_SLICE
extension AppModel {
    /// Nil below the limit, and while it is not known: before the helper's
    /// report, and while a tunnel recovers. On the VPN's own page there is no
    /// name, and turning the warning off changes nothing there.
    func largeShare(of profileID: ProfileID, name: String? = nil) -> LargeShareDisplay? {
        guard let state = runtimeStates[profileID], state.isConnected,
              let details = ProfileStatusDisplay.current(connectionDetails[profileID], for: state), !details.isReconnecting,
              let metadata = details.metadata, let report = details.network,
              let share = RouteOverlap.VPN(id: profileID, metadata: metadata, report: report).publicShare,
              share.percent >= PublicShare.warningPercent else { return nil }
        return LargeShareDisplay(id: profileID, name: name, percent: share.percent, isComplete: share.isComplete)
    }
}
#else
extension AppModel {
    func largeShare(of profileID: ProfileID, name: String? = nil) -> LargeShareDisplay? { nil }
}
#endif
