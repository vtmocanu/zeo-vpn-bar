import SwiftUI
import VPNCore

enum SidebarItem: Hashable {
    case profile(ProfileID)
    case newerProfile(ProfileID)
    case pendingDeletion(ProfileID)
    case helper
    case checks
    case settings

    /// The selection once both lists have been read. A deleted profile is
    /// followed to its pending deletion; without one, nothing is selected.
    static func settled(_ selection: SidebarItem?, profiles: [ProfileID], pending: [ProfileID]) -> SidebarItem? {
        switch selection {
        case .profile(let id)? where !profiles.contains(id), .newerProfile(let id)? where !profiles.contains(id):
            return pending.contains(id) ? .pendingDeletion(id) : nil
        case .pendingDeletion(let id)? where !pending.contains(id): return nil
        default: return selection
        }
    }

    /// What the list's own change of the selection means. The list clears it
    /// when a deleted profile's row goes away, which is before its pending
    /// deletion is known; `settled` decides that one.
    static func chosen(_ new: SidebarItem?, over current: SidebarItem?, profiles: [ProfileID]) -> SidebarItem? {
        guard new == nil else { return new }
        switch current {
        case .profile(let id)? where !profiles.contains(id), .newerProfile(let id)? where !profiles.contains(id): return current
        default: return nil
        }
    }
}

/// One profile in the sidebar: its mark, name and state, in the popover's words.
struct SidebarRowView: View {
    /// Sanitized for display.
    let name: String
    let status: ProfileStatusDisplay
    /// Without readable cleanup records, a listed profile may already be
    /// pending deletion.
    let mayBePendingDeletion: Bool
    @Environment(\.backgroundProminence) private var prominence

    /// On a selected row the system's own style, which adapts to its colour.
    private var note: AnyShapeStyle { prominence == .increased ? AnyShapeStyle(.secondary) : AnyShapeStyle(StatusColor.quiet) }

    var body: some View {
        HStack(spacing: 10) {
            StatusMarkView(mark: status.mark, color: prominence == .increased ? .primary : nil)
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: name)
                    .fontWeight(.medium)
                Text(verbatim: status.line)
                    .font(.caption)
                    .foregroundStyle(note)
                if mayBePendingDeletion {
                    Text("May be pending deletion")
                        .font(.caption)
                        .foregroundStyle(note)
                }
            }
            .lineLimit(2)
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: name))
        .accessibilityValue(Text(verbatim: mayBePendingDeletion ? status.line + ", may be pending deletion" : status.line))
    }
}
