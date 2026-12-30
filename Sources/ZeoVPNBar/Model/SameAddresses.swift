import ProfileStore
import VPNCore
import VPNRuntime

/// The popover's block about connected VPNs that have routes for the same
/// addresses (PRD #93).
struct SameAddressesDisplay: Equatable, Sendable {
    /// What "Don't show again" turns off: this pair with these addresses.
    struct Pair: Equatable, Sendable {
        let first: ProfileID
        let second: ProfileID
        let digest: String
    }

    let text: String
    /// The profile that Details opens.
    let details: ProfileID
    /// Nil when the line cannot be turned off.
    let pair: Pair?
}

#if ZEOVPN_ROUTE_SLICE
extension SameAddressesDisplay {
    /// Nil without an overlap.
    init?(_ overlaps: [RouteOverlap], names: [ProfileID: String]) {
        guard let overlap = overlaps.first else { return nil }
        details = overlap.first
        guard overlaps.count == 1 else {
            text = "\(overlaps.count) pairs of connected VPNs have routes for some of the same addresses."
            pair = nil
            return
        }
        let (first, second) = (names.shown(overlap.first), names.shown(overlap.second))
        text = "\(first) and \(second) both have routes for some of the same addresses. "
            + Self.used(overlap, first: first, second: second)
        pair = overlap.digest.map { Pair(first: overlap.first, second: overlap.second, digest: $0) }
    }

    private static func used(_ overlap: RouteOverlap, first: String, second: String) -> String {
        let used = Set(overlap.parts.map(\.used))
        if used == [overlap.first] { return "Of your VPNs, \(first) is used for them." }
        if used == [overlap.second] { return "Of your VPNs, \(second) is used for them." }
        if used == [overlap.first, overlap.second] { return "Each is used for some of them." }
        // Not known, or a third VPN has a part.
        return "Open Details to see the addresses."
    }
}

/// The section on a profile's page about one other VPN.
struct SharedAddressesDisplay: Equatable, Identifiable, Sendable {
    static let maximumLines = 8

    let id: ProfileID
    let title: String
    let lines: [String]
    let notes: [String]

    init(_ overlap: RouteOverlap, on page: ProfileID, names: [ProfileID: String]) {
        id = overlap.first == page ? overlap.second : overlap.first
        title = "Same addresses as " + names.shown(id)
        var lines = overlap.parts.prefix(Self.maximumLines).map { part in
            part.prefix.rawValue + (part.used.map { ": " + names.shown($0) + " is used" } ?? "")
        }
        let left = overlap.parts.count - lines.count
        if left > 0 { lines.append("and \(left) more") }
        self.lines = lines
        notes = [
            overlap.isComplete ? nil : "The list may be incomplete.",
            overlap.parts.contains { $0.used == nil } ? "Which VPN is used is not known." : "Single addresses can differ.",
        ].compactMap(\.self)
    }
}

private extension [ProfileID: String] {
    func shown(_ id: ProfileID) -> String { self[id] ?? "another VPN" }
}

/// A reading that differs from what is shown, and waits to be confirmed.
struct OverlapReading {
    let overlaps: [RouteOverlap]
    let wait: Task<Void, Never>
}

extension AppModel {
    /// Call after every change of a runtime state or of connection details.
    ///
    /// The reports of two VPNs are of different moments, so around a change one
    /// can be older. A new reading therefore counts only when nothing changed
    /// it for a while. Only an end shows at once, and a name that may not hold
    /// any more goes at once.
    func readRouteOverlaps() {
        let vpns = profiles.compactMap(connectedVPN)
        let connected = Set(vpns.map(\.id))
        // A connected VPN without a report can have the smallest route.
        let allReported = vpns.allSatisfy { $0.routes != nil }
        let remaining = routeOverlaps.filter { connected.contains($0.first) && connected.contains($0.second) }.map { overlap in
            allReported && overlap.parts.allSatisfy { $0.used.map(connected.contains) ?? true } ? overlap : overlap.unnamed()
        }
        if remaining != routeOverlaps { routeOverlaps = remaining }

        // The helper does not read the routes back while a tunnel recovers.
        guard !vpns.contains(where: \.isReconnecting) else { return dropOverlapReading() }
        var overlaps = vpns.count < 2 ? [] : RouteOverlap.find(vpns.compactMap(\.routes))
        if !allReported { overlaps = overlaps.map { $0.unnamed() } }
        guard overlaps != routeOverlaps else { return dropOverlapReading() }
        guard !isStopped, overlapReading?.overlaps != overlaps else { return }
        dropOverlapReading()
        overlapReading = OverlapReading(overlaps: overlaps, wait: Task { [weak self, overlapSettle, overlaps] in
            guard (try? await overlapSettle()) != nil, !Task.isCancelled, let self else { return }
            overlapReading = nil
            routeOverlaps = overlaps
        })
    }

    private func dropOverlapReading() {
        overlapReading?.wait.cancel()
        overlapReading = nil
    }

    private struct ConnectedVPN {
        let id: ProfileID
        let isReconnecting: Bool
        /// Nil until the helper reported on this attempt's routes.
        let routes: RouteOverlap.VPN?
    }

    private func connectedVPN(_ profile: VPNProfile) -> ConnectedVPN? {
        let state = runtimeStates[profile.id] ?? .disconnected
        switch state {
        case .connected, .connectedWithPersistenceWarning: break
        default: return nil
        }
        let details = ProfileStatusDisplay.current(connectionDetails[profile.id], for: state)
        var routes: RouteOverlap.VPN?
        if let metadata = details?.metadata, let report = details?.network {
            routes = .init(id: profile.id, metadata: metadata, report: report)
        }
        return ConnectedVPN(id: profile.id, isReconnecting: details?.isReconnecting == true, routes: routes)
    }

    /// The popover's block, without the pairs the user turned off.
    var sameAddresses: SameAddressesDisplay? {
        SameAddressesDisplay(routeOverlaps.filter { overlap in
            overlap.digest == nil || localPreferences?.dismissedOverlap(overlap.first, overlap.second) != overlap.digest
        }, names: RouteOwnerNames.of(profiles))
    }

    /// The sections on the profile's page, also for the pairs turned off.
    func sharedAddresses(of profileID: ProfileID) -> [SharedAddressesDisplay] {
        let names = RouteOwnerNames.of(profiles)
        return routeOverlaps.filter { [$0.first, $0.second].contains(profileID) }
            .map { SharedAddressesDisplay($0, on: profileID, names: names) }
    }

    func hideSameAddresses(_ pair: SameAddressesDisplay.Pair) async -> UIMessage? {
        await changeLocalPreferences { try await $0.setDismissedOverlap(pair.digest, pair.first, pair.second) }
    }
}
#else
extension AppModel {
    func readRouteOverlaps() {}
    var sameAddresses: SameAddressesDisplay? { nil }
    func hideSameAddresses(_ pair: SameAddressesDisplay.Pair) async -> UIMessage? { nil }
}
#endif
