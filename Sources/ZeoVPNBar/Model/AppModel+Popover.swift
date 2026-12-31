import ProfileStore
import VPNCore
import VPNRuntime

/// What another surface asked the main window to show.
enum WindowRequest: Equatable, Sendable {
    case profile(ProfileID)
    case newProfile
    case checks
}

/// Everything the popover shows, as values.
struct PopoverDisplay: Equatable, Sendable {
    enum Content: Equatable, Sendable {
        case loading
        case storageNeedsAttention
        case empty
        /// There are profiles, and all are hidden and idle.
        case allHidden
        case rows([PopoverRowDisplay])
    }

    let header: String?
    let content: Content
    /// How many profiles the list leaves out.
    var hidden: String?
    /// The connected VPNs that have routes for the same addresses.
    var sameAddresses: SameAddressesDisplay?
    /// The connected VPNs that take a large share of all public addresses.
    var largeShares: [LargeShareDisplay] = []
    /// How many checks failed. It opens the Checks page.
    var failedChecks: String?
    /// How many profiles only a newer version can use.
    var newerProfiles: String?
    let pendingDeletions: String?
    let helper: String
    let version: String
    let canAddProfile: Bool
}

extension AppModel {
    var popoverRows: [PopoverRowDisplay] {
        profiles.map { profile in
            PopoverRowDisplay(
                id: profile.id,
                name: profile.displayName,
                state: runtimeStates[profile.id] ?? .disconnected,
                details: connectionDetails[profile.id],
                control: connectControl(for: profile),
                canRetryCleanup: profileEditingBlock == nil,
                warning: rowWarning(for: profile),
                reconnect: reconnect.statuses[profile.id],
                namesWait: namesWait(for: profile.id),
                connectionNotes: openVPNNotices(for: profile).map(\.text)
            )
        }
    }

    /// Everything the row warns about, one per line: first cleanup an ended
    /// attempt may still owe or, while connected, a local network with the same
    /// addresses, then silent DNS servers, then the client certificate,
    /// then a VPN that nothing goes through.
    func rowWarning(for profile: VPNProfile) -> String? {
        let warnings = [popoverWarning(for: profile.id), healthWarning(for: profile.id), certificateWarning(for: profile),
                        noRouteWarning(for: profile)].compactMap { $0 }
        return warnings.isEmpty ? nil : warnings.joined(separator: "\n")
    }

    nonisolated static let noRoute = "With its present settings this VPN gets no route at its next connection, so nothing would go through it. Add one under Routes and DNS in its settings."

    /// From the saved profile, so it speaks of the next connection: a running
    /// one keeps what it was connected with. Nil in a build that applies no routes
    /// or does not have the profile's engine.
    func noRouteWarning(for profile: VPNProfile) -> String? {
        #if ZEOVPN_ROUTE_SLICE
        (profile.backend == .openConnect || importsOpenVPN) && RouteOverlap.leavesNoRoute(profile.networkPolicyExtension) ? Self.noRoute : nil
        #else
        nil
        #endif
    }

    /// The profiles the popup leaves out now: switched off there, and idle. A
    /// row that has anything to say or to do is never left out.
    func hiddenProfiles(among rows: [PopoverRowDisplay]) -> Set<ProfileID> {
        guard let localPreferences else { return [] }
        return Set(rows.filter {
            $0.mark == .off && $0.phase == .none && localPreferences.isHiddenInPopup($0.id) && popoverWarning(for: $0.id) == nil
        }.map(\.id))
    }

    func setHiddenInPopup(_ value: Bool, for profileID: ProfileID) async -> UIMessage? {
        await changeLocalPreferences { try await $0.setHiddenInPopup(value, for: profileID) }
    }

    var menuBarIcon: MenuBarIconDisplay {
        let rows = popoverRows
        return MenuBarIconDisplay(
            storeStatus: storeStatus, rows: rows, hidden: hiddenProfiles(among: rows), storedLabels: storedMenuBarLabels,
            showsLetters: localPreferences?.isOn(.showMenuBarLetters) ?? AppPreference.showMenuBarLetters.defaultValue,
            failedChecks: checks?.failedChecks.count ?? 0
        )
    }

    var popoverDisplay: PopoverDisplay {
        let rows = popoverRows
        let hidden = hiddenProfiles(among: rows)
        let shown = rows.filter { !hidden.contains($0.id) }
        let content: PopoverDisplay.Content
        switch storeStatus {
        case .loading: content = .loading
        case .recovery, .unreadable: content = .storageNeedsAttention
        case .ready: content = rows.isEmpty ? .empty : shown.isEmpty ? .allHidden : .rows(shown)
        }
        let pending = storeStatus == .ready ? pendingDeletions.count : 0
        let newer = storeStatus == .ready ? newerProfiles.count : 0
        return PopoverDisplay(
            header: MenuBarIconDisplay(storeStatus: storeStatus, rows: rows, hidden: hidden).header,
            content: content,
            hidden: storeStatus == .ready && !hidden.isEmpty && !shown.isEmpty ? "\(hidden.count) hidden" : nil,
            sameAddresses: storeStatus == .ready ? sameAddresses : nil,
            largeShares: storeStatus == .ready ? largeShares : [],
            failedChecks: MenuBarIconDisplay.failedChecks(checks?.failedChecks.count ?? 0),
            newerProfiles: newer == 0 ? nil : newer == 1 ? "1 VPN needs a newer version of Zeo" : "\(newer) VPNs need a newer version of Zeo",
            pendingDeletions: pending == 0 ? nil : pending == 1 ? "1 deletion pending" : "\(pending) deletions pending",
            helper: helperStatus.title,
            version: AppVersion.current,
            canAddProfile: profileEditingBlock == nil
        )
    }

    /// Asks the main window to show something. A profile or the
    /// checks still waiting for an open editor are kept over a new-profile
    /// request, which that editor would refuse anyway.
    func requestWindow(_ request: WindowRequest) {
        if request == .newProfile, windowRequest != nil { return }
        windowRequest = request
    }

    /// Takes the pending window request, once, when the window can act on it.
    /// With an editor open, a request for a profile or the checks waits until it
    /// closes, and a new-profile request is dropped so the open draft is never
    /// replaced.
    func takeWindowRequest(editorIsOpen: Bool) -> WindowRequest? {
        switch windowRequest {
        case nil:
            return nil
        case .profile(let id)?:
            if editorIsOpen { return nil }
            windowRequest = nil
            return profiles.contains { $0.id == id } ? .profile(id) : nil
        case .newProfile?:
            windowRequest = nil
            return editorIsOpen || profileEditingBlock != nil ? nil : .newProfile
        case .checks?:
            return !editorIsOpen && takeChecksRequest() ? .checks : nil
        }
    }

    /// Takes the request only if it is for the checks, which are there in
    /// every state of the profiles.
    func takeChecksRequest() -> Bool {
        guard windowRequest == .checks else { return false }
        windowRequest = nil
        return checks != nil
    }
}
