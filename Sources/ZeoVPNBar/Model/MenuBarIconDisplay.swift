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
    /// The status item's accessibility label.
    let summary: String

    init(storeStatus: StoreStatus, rows: [PopoverRowDisplay]) {
        let app = "Zeo VPN Bar: "
        switch storeStatus {
        case .loading:
            kind = .idle
            header = nil
            summary = app + "loading profiles"
            return
        case .recovery, .unreadable:
            kind = .needsAttention
            header = nil
            summary = app + "profile storage needs attention"
            return
        case .ready:
            break
        }
        guard !rows.isEmpty else {
            kind = .idle
            header = nil
            summary = app + "no profiles"
            return
        }
        func count(_ mark: ProfileStatusDisplay.Mark) -> Int { rows.count { $0.mark == mark } }
        let connected = count(.connected)
        let waiting = count(.needsUser)
        let failed = count(.failed)
        let recovering = count(.recovering)

        // Attention outranks failed, and failed outranks connected.
        if waiting > 0 {
            kind = .needsAttention
        } else if failed > 0 {
            kind = .failed
        } else {
            kind = connected > 0 ? .connected : .idle
        }

        var parts = ["\(connected) of \(rows.count) connected"]
        if waiting > 0 { parts.append(waiting == 1 ? "1 needs you" : "\(waiting) need you") }
        header = parts.joined(separator: " · ")
        if failed > 0 { parts.append("\(failed) failed") }
        if recovering > 0 { parts.append("\(recovering) reconnecting") }
        summary = app + parts.joined(separator: ", ")
    }
}
