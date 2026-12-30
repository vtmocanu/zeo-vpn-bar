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
        case rows([PopoverRowDisplay])
    }

    let header: String?
    let content: Content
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
                reconnect: reconnect.statuses[profile.id]
            )
        }
    }

    /// Everything the row warns about, one per line: cleanup an ended attempt
    /// may still owe first, then the client certificate.
    func rowWarning(for profile: VPNProfile) -> String? {
        let warnings = [popoverWarning(for: profile.id), certificateWarning(for: profile)].compactMap { $0 }
        return warnings.isEmpty ? nil : warnings.joined(separator: "\n")
    }

    var menuBarIcon: MenuBarIconDisplay {
        MenuBarIconDisplay(
            storeStatus: storeStatus, rows: popoverRows, storedLabels: storedMenuBarLabels,
            showsLetters: localPreferences?.isOn(.showMenuBarLetters) ?? AppPreference.showMenuBarLetters.defaultValue
        )
    }

    var popoverDisplay: PopoverDisplay {
        let rows = popoverRows
        let content: PopoverDisplay.Content
        switch storeStatus {
        case .loading: content = .loading
        case .recovery, .unreadable: content = .storageNeedsAttention
        case .ready: content = rows.isEmpty ? .empty : .rows(rows)
        }
        let pending = storeStatus == .ready ? pendingDeletions.count : 0
        return PopoverDisplay(
            header: MenuBarIconDisplay(storeStatus: storeStatus, rows: rows).header,
            content: content,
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
