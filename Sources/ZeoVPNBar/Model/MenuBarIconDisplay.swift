import VPNCore

/// What the menu bar icon and the popover header say about all profiles.
struct MenuBarIconDisplay: Equatable, Sendable {
    enum Kind: CaseIterable, Equatable, Sendable {
        case idle
        case connected
        case needsAttention
        case failed
    }

    let kind: Kind
    /// The counts under the popover's title; nil when there is nothing to count.
    let header: String?
    /// The checks whose last result is failed. The icon has a mark for them of
    /// its own: `kind` and `header` are about the profiles alone.
    let failedChecks: Int
    private let profilesSummary: String

    /// The status item's accessibility label.
    var summary: String { ([profilesSummary] + [Self.failedChecks(failedChecks)].compactMap(\.self)).joined(separator: "; ") }

    /// Nil when no check failed.
    static func failedChecks(_ count: Int) -> String? {
        count == 0 ? nil : count == 1 ? "1 check failed" : "\(count) checks failed"
    }

    /// The letters beside the shield; none when the user turned them off.
    let labels: MenuBarLabels

    /// `rows` are all profiles. The ones in `hidden` are idle and only the
    /// counts leave them out: a letter must not move to another profile.
    init(
        storeStatus: StoreStatus, rows: [PopoverRowDisplay], hidden: Set<ProfileID> = [],
        storedLabels: [ProfileID: String] = [:], showsLetters: Bool = true, failedChecks: Int = 0
    ) {
        self.failedChecks = failedChecks
        labels = storeStatus == .ready && showsLetters ? MenuBarLabels(rows.map {
            .init(id: $0.id, name: $0.name, stored: storedLabels[$0.id], phase: $0.phase)
        }) : .none
        let app = "Zeo VPN Bar: "
        switch storeStatus {
        case .loading:
            kind = .idle
            header = nil
            profilesSummary = app + "loading profiles"
            return
        case .recovery, .unreadable:
            kind = .needsAttention
            header = nil
            profilesSummary = app + "profile storage needs attention"
            return
        case .ready:
            break
        }
        guard !rows.isEmpty else {
            kind = .idle
            header = nil
            profilesSummary = app + "no profiles"
            return
        }
        let shown = rows.count - hidden.count
        guard shown > 0 else {
            kind = .idle
            header = nil
            profilesSummary = app + "nothing connected"
            return
        }
        func count(_ mark: ProfileStatusDisplay.Mark) -> Int { rows.count { $0.mark == mark } }
        let connected = count(.connected)
        let waiting = count(.needsUser)
        let failed = count(.failed)
        // A profile that needs the user is counted there only.
        let connecting = rows.count { $0.phase == .connecting && $0.mark != .needsUser }
        let reconnecting = rows.count { $0.phase == .reconnecting }

        // Attention outranks failed, and failed outranks connected.
        if waiting > 0 {
            kind = .needsAttention
        } else if failed > 0 {
            kind = .failed
        } else {
            kind = connected > 0 ? .connected : .idle
        }

        var parts = ["\(connected) of \(shown) connected"]
        if waiting > 0 { parts.append(waiting == 1 ? "1 needs you" : "\(waiting) need you") }
        header = parts.joined(separator: " · ")
        if failed > 0 { parts.append("\(failed) failed") }
        if connecting > 0 { parts.append("\(connecting) connecting") }
        if reconnecting > 0 { parts.append("\(reconnecting) reconnecting") }
        guard connected > 0 else {
            profilesSummary = app + parts.joined(separator: ", ")
            return
        }
        // Every name, also of those the icon only counts.
        let names = rows.filter { $0.mark == .connected }.map(\.name).joined(separator: ", ")
        parts[0] = "Zeo VPN Bar, \(connected) connected: \(names)"
        profilesSummary = parts.joined(separator: "; ")
    }
}
