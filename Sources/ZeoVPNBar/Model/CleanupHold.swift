import HelperClient
import VPNCore
import VPNRuntime

/// Why a paused helper probably accepts no new connections: the last
/// connection of these VPNs is not cleaned up yet.
///
/// A conclusion of the app, not something the helper reports. The helper says
/// "paused" also for a removal and for damaged records, so every text here
/// says "likely".
struct CleanupHold: Equatable, Sendable {
    let ids: [ProfileID]
    /// Safe to show, in the order of the list.
    let names: [String]

    /// The helper refuses Resume while such a cleanup is open, so looking
    /// again takes its place.
    static let actions: [HelperAction] = [.checkAgain, .removeHelper]
    /// When the status is read again. A cleanup that ends by itself tells
    /// nobody, so without these reads "paused" would stay on the page.
    static let rereads: [Duration] = [.seconds(1), .seconds(3), .seconds(10)]

    static let title = "Cleanup not finished"
    /// On the page of the VPN whose own cleanup is open, above the button.
    static let onPage = "Wait a few seconds. If nothing changes, choose Retry Cleanup."
    /// Follows `onPage` while Connect is not offered.
    static let thenConnect = "Once the cleanup has succeeded, you can try to connect again."
    /// The same for every other place, such as the popover and the command.
    static let own = "This VPN's last connection is not cleaned up yet. Wait a few seconds. If nothing changes, choose Retry Cleanup on this VPN's page. "
        + thenConnect

    /// For every other VPN and the Helper page.
    static func text(_ names: [String]) -> String {
        let list = names.joined(separator: ", ")
        return "The helper accepts no new connections now. The likely reason: the last connection of \(list) is not cleaned up yet. "
            + "Wait a few seconds. If nothing changes, retry the cleanup of \(list)."
    }
}

extension AppModel {
    /// Nil unless the helper is paused, no removal of this app explains that,
    /// and a listed VPN still has a cleanup that a retry can finish. After a
    /// permanent failure Resume stays the way on.
    var cleanupHold: CleanupHold? {
        guard helperStatus == .paused, !helperRemovalUnresolved else { return nil }
        let owing = profiles.filter { leaseReleaseCleanup($0.id)?.retryable == true }
        guard !owing.isEmpty else { return nil }
        return CleanupHold(ids: owing.map(\.id), names: owing.map { DisplayText.sanitize($0.displayName) })
    }

    /// What the window offers for the helper now.
    var offeredHelperActions: [HelperAction] { cleanupHold == nil ? helperStatus.actions : CleanupHold.actions }

    /// Reads the status a few more times while a cleanup holds the helper.
    /// It only reads: no connection and no cleanup is started here. One round
    /// runs at a time, and its own reads do not start another.
    func rereadWhileCleanupHolds() {
        guard !isStopped, helperCleanupCheck == nil, cleanupHold != nil else { return }
        let sleep = helperSleep
        helperCleanupCheck = Task { [weak self] in
            for delay in CleanupHold.rereads {
                try? await sleep(delay)
                guard !Task.isCancelled else { return }
                guard self?.cleanupHold != nil else { break }
                await self?.refreshHelperStatus(startingNewRead: true)
                guard !Task.isCancelled else { return }
            }
            self?.helperCleanupCheck = nil
        }
    }
}
