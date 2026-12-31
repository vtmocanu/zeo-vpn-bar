import SwiftUI
import VPNCore

/// The names the user adds, below the routes on the Routes and DNS tab.
struct AddedNamesSection: View {
    static let meaning = "Names this VPN's DNS servers answer, beside the ones the VPN reports. "
        + "A name covers everything below it, so enter the narrowest name that works. This needs DNS servers that the VPN sends, or your own below."
    static let approval = "A name that this VPN's DNS approval does not have yet waits for a new approval. "
        + "Names already approved can still work. Removing a name needs no approval."
    static let unavailable = "This version of the app cannot add names. What is set here is kept, and has no effect."

    let editor: ProfileEditor

    var body: some View {
        EditorGroup(title: "Names") {
            Text(verbatim: Self.meaning)
                .fixedSize(horizontal: false, vertical: true)
            EditorNote(LeftOutRoutesDisplay.isAvailable ? Self.approval : Self.unavailable)
            AddedEntriesCard(entries: editor.addedNames.map(\.rawValue), kind: "name") { editor.removeAddedName(editor.addedNames[$0]) }
            if LeftOutRoutesDisplay.isAvailable {
                HStack {
                    TextField(text: Binding { editor.typedDomain } set: { editor.typedDomain = $0 }, prompt: Text(verbatim: "dev.example.com")) {
                        Text("Name to add")
                    }
                    .font(.body.monospaced())
                    .accessibilityLabel("Name to add")
                    .markedInvalid(editor.fieldErrors[.newName])
                    .onSubmit { editor.addTypedDomain() }
                    Button("Add") { editor.addTypedDomain() }
                        .accessibilityLabel("Add the name")
                }
                FieldErrorText(error: editor.fieldErrors[.newName])
            }
        }
    }
}

/// The DNS servers the user sets for this VPN, below the names.
struct OwnServersSection: View {
    static let meaning = "Up to 3 IPv4 addresses. They are used in place of all DNS servers this VPN sends, also when it sends none. "
        + "Empty means the VPN's own servers. Zeo never goes back to those by itself."
    static let route = "A route of this VPN must lead to every server here, or none of them is used. If one is missing, add it above."
    static let approval = "A change needs a new approval of this VPN's DNS. Until then this VPN answers no names at all."
    static let unavailable = "This version of the app cannot set DNS servers. What is set here is kept, and has no effect."

    let editor: ProfileEditor

    var body: some View {
        EditorGroup(title: "DNS servers") {
            Text(verbatim: Self.meaning)
                .fixedSize(horizontal: false, vertical: true)
            if LeftOutRoutesDisplay.isAvailable {
                EditorNote(Self.route)
                EditorNote(Self.approval)
            } else {
                EditorNote(Self.unavailable)
            }
            AddedEntriesCard(entries: editor.draft.dnsServers.map(\.rawValue), kind: "DNS server") { editor.removeServer(editor.draft.dnsServers[$0]) }
            if LeftOutRoutesDisplay.isAvailable {
                HStack {
                    TextField(text: Binding { editor.typedServer } set: { editor.typedServer = $0 }, prompt: Text(verbatim: "192.0.2.53")) {
                        Text("DNS server to add")
                    }
                    .font(.body.monospaced())
                    .accessibilityLabel("DNS server to add")
                    .markedInvalid(editor.fieldErrors[.newServer])
                    .onSubmit { editor.addTypedServer() }
                    Button("Add") { editor.addTypedServer() }
                        .accessibilityLabel("Add the DNS server")
                }
                FieldErrorText(error: editor.fieldErrors[.newServer])
            }
        }
    }
}

/// What the user added, one per line, each with Remove. Shows nothing for an
/// empty list. No entry may stand in it twice.
private struct AddedEntriesCard: View {
    let entries: [String]
    /// What one entry is, for VoiceOver: "Remove the name dev.example.com".
    let kind: String
    /// Gets the entry's place in `entries`.
    let remove: (Int) -> Void

    var body: some View {
        if !entries.isEmpty {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(Array(entries.enumerated()), id: \.element) { index, entry in
                    HStack {
                        Text(verbatim: DisplayText.sanitize(entry))
                            .font(.body.monospaced())
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Button("Remove") { remove(index) }
                            .accessibilityLabel(Text(verbatim: "Remove the \(kind) \(DisplayText.sanitize(entry))"))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    if index < entries.count - 1 { Divider() }
                }
            }
            .editorCard()
        }
    }
}
