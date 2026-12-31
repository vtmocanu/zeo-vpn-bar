import SwiftUI
import VPNCore

/// A question of the VPN server in the popover, in place of the list. The caller
/// gives it `.id(promptKey)`, so that emptying it makes new fields. The server's
/// text and fields come only from `GatewayChallengeFields`, as in the main window.
struct PopoverQuestionView: View {
    /// Sanitized for display.
    let name: String
    let form: GatewayChallengeDisplay
    let session: PromptSession
    /// Sends the answers. The error says why nothing was sent.
    let submit: (inout [GatewayAuthFieldName: String], [GatewayAuthFieldName: UInt8], inout ChallengeEntryError?) -> Void
    let cancel: () -> Void
    let back: () -> Void
    /// Told what Submit does once the prompt shows.
    var shown: (@escaping () -> Void) -> Void = { _ in }
    /// View-local; never stored in a model.
    @State private var entries: [GatewayAuthFieldName: String] = [:]
    @State private var selections: [GatewayAuthFieldName: UInt8] = [:]
    @State private var problem: String?
    @FocusState private var focus: GatewayAuthFieldName?
    /// The popover's window has the keyboard.
    @Environment(\.controlActiveState) private var activity

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            PopoverPromptHeader(name: name, line: "Signing in: the server asked for more", back: back)
            Divider()
            VStack(alignment: .leading, spacing: 14) {
                // Outside the part that scrolls, like the buttons: the server's
                // text must not move them out of sight.
                Label("Requested by the VPN server", systemImage: "network")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(StatusColor.quiet)
                CappedHeight(maximum: 300) {
                    ScrollView { fields }
                        .scrollBounceBehavior(.basedOnSize)
                }
                if let message = session.notice?.text ?? session.result.refusal?.text ?? problem {
                    Text(verbatim: message)
                        .font(.caption)
                        .foregroundStyle(StatusColor.bad)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Cancel connection", action: cancel)
                    // Return does not press it, as in the main window.
                    Button("Submit", action: send)
                        .buttonStyle(.borderedProminent)
                        .disabled(empty != nil || session.isSubmitting)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            Divider()
            Text("Fields and wording come from the server. Your answers are never saved, and closing the popover empties the fields.")
                .font(.caption)
                .foregroundStyle(StatusColor.quiet)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
        }
        .onAppear { shown(send) }
        // After a yield, as in the main window's prompt.
        .task {
            await Task.yield()
            if !Task.isCancelled, focus == nil { focus = empty }
        }
        // The window can be shown again with the same view.
        .onChange(of: activity) { _, now in
            if now == .key, focus == nil { focus = empty }
        }
        .onDisappear {
            ChallengeEntry.clear(&entries)
            selections.removeAll()
        }
    }

    private var empty: GatewayAuthFieldName? { GatewayChallengeView.emptyField(of: form, entries: entries) }

    private var fields: some View {
        VStack(alignment: .leading, spacing: 14) {
            GatewayChallengeFields(form: form, entries: $entries, selections: $selections, focus: $focus, labelsAbove: true)
        }
        .labelsHidden()
        .textFieldStyle(.roundedBorder)
        .controlSize(.large)
        // Room for the focus ring, which the scroll view would cut off.
        .padding(4)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func send() {
        var error: ChallengeEntryError?
        submit(&entries, selections, &error)
        problem = error?.text
    }
}
