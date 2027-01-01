import SwiftUI
import VPNCore

/// The names the user adds, below the routes on the Routes and DNS tab.
struct AddedNamesSection: View {
    static let meaning = "Names this VPN's DNS servers answer, beside the ones the VPN reports. "
        + "A name covers everything below it, so enter the narrowest name that works. This needs DNS servers that the VPN sends, or your own below."
    static let approval = "A name that this VPN's DNS approval does not have yet waits for a new approval, which this VPN's page asks for while it is connected. "
        + "Names already approved can still work. Removing a name needs no approval."
    static let unavailable = "This version of the app cannot add names. What is set here is kept, and has no effect."
    static let useGatewayNames = "Use the names this VPN reports"
    static let gatewayNamesOff = "Off: the names that this VPN reports are left out. Its DNS servers, or your own if you set them, still answer the names you add below. "
        + "If your approval has names that this VPN reports, the names you add need a new one, which this VPN's page asks for while it is connected. Until then this VPN answers no names. "
        + "The other names use your normal DNS or another VPN's, so internal ones may not be found."
    static let beside = "Names to look up through this VPN, beside the ones it reports."
    static let alone = "Only these names are looked up through this VPN."
    static let newNames = "If your DNS approval does not have the new names, this VPN's page asks you to approve them while it is connected."
    static let switchedOff = "Your DNS approval may not fit any more. Then this VPN answers no names until you approve on its page."
    static let noName = "You added no name, so this VPN answers none."

    @Bindable var editor: ProfileEditor

    var body: some View {
        let offered = editor.offeredNames
        EditorGroup(title: "Names", info: editor.usesGatewayNames ? [Self.meaning, Self.approval] : [Self.gatewayNamesOff]) {
            if editor.showsGatewaySwitch(isOn: editor.usesGatewayNames) {
                Toggle(Self.useGatewayNames, isOn: $editor.usesGatewayNames).toggleStyle(.switch)
            }
            if !LeftOutRoutesDisplay.isAvailable {
                EditorNote(Self.unavailable)
            } else if editor.usesGatewayNames {
                EditorNote(Self.beside)
            } else {
                EditorNote(editor.addedNames.isEmpty ? Self.noName : Self.alone)
            }
            if editor.leavesOutNamesNewly { EditorWarning(Self.switchedOff) } else if editor.hasNewNames { EditorWarning(Self.newNames) }
            AddedEntriesCard(entries: editor.namesBesideOffered(offered), text: \.rawValue, kind: "name") { editor.removeAddedName($0) }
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
            if let offered { OfferedNamesList(editor: editor, offered: offered) }
        }
    }
}

/// The names that the gateway sent and Zeo does not use, each with a tick.
struct OfferedNamesList: View {
    let editor: ProfileEditor
    let offered: OfferedNamesDisplay

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: OfferedNamesDisplay.title).font(.headline).accessibilityAddTraits(.isHeader)
                Spacer()
                Button("Select All") { editor.selectAllOffered() }
                    .disabled(offered.selectable.isEmpty)
                    .accessibilityHint("Ticks the names without a warning")
            }
            EditorNote(OfferedNamesDisplay.meaning)
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(offered.rows) { row in
                    Toggle(isOn: Binding { row.isChosen } set: { editor.setOffered($0, row.name) }) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: UnusedNamesDisplay.text(row.name))
                                .font(.body.monospaced())
                                .fixedSize(horizontal: false, vertical: true)
                            if let note = row.note { EditorNote(note) }
                            ForEach(row.warnings, id: \.self) { EditorWarning($0) }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .toggleStyle(.checkbox)
                    .disabled(!row.canChange)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    if row.id != offered.rows.last?.id { Divider() }
                }
            }
            .editorCard()
            if offered.isCut { EditorNote(UnusedNamesDisplay.more) }
            EditorNote(OfferedNamesDisplay.counts)
        }
        .padding(.top, 8)
    }
}

/// The DNS servers the user sets for this VPN, below the names.
struct OwnServersSection: View {
    static let meaning = "Up to 3 IPv4 addresses. They are used in place of all DNS servers this VPN sends, also when it sends none. "
        + "Empty means the VPN's own servers. Zeo never goes back to those by itself."
    static let route = "A route of this VPN must lead to every server here, or none of them is used. A missing route can be added above; "
        + "a server that your normal network or another VPN uses, too, may still not work."
    static let approval = "If the servers differ from the ones in this VPN's DNS approval, it needs a new one, which this VPN's page asks for while it is connected. Until then this VPN answers no names at all."
    static let short = "Up to 3 IPv4 addresses, used in place of all that this VPN sends."
    static let changed = "You changed the servers. If your DNS approval does not fit them, this VPN answers no names until you approve on its page."
    static let unavailable = "This version of the app cannot set DNS servers. What is set here is kept, and has no effect."

    let editor: ProfileEditor

    var body: some View {
        EditorGroup(title: "DNS servers", info: [Self.meaning, Self.route, Self.approval]) {
            EditorNote(LeftOutRoutesDisplay.isAvailable ? Self.short : Self.unavailable)
            if editor.hasChangedServers { EditorWarning(Self.changed) }
            AddedEntriesCard(entries: editor.draft.dnsServers, text: \.rawValue, kind: "DNS server") { editor.removeServer($0) }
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
private struct AddedEntriesCard<Entry: Hashable>: View {
    let entries: [Entry]
    let text: KeyPath<Entry, String>
    /// What one entry is, for VoiceOver: "Remove the name dev.example.com".
    let kind: String
    let remove: (Entry) -> Void

    var body: some View {
        if !entries.isEmpty {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(entries, id: \.self) { entry in
                    let shown = DisplayText.sanitize(entry[keyPath: text])
                    HStack {
                        Text(verbatim: shown)
                            .font(.body.monospaced())
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Button("Remove") { remove(entry) }
                            .accessibilityLabel(Text(verbatim: "Remove the \(kind) \(shown)"))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    if entry != entries.last { Divider() }
                }
            }
            .editorCard()
        }
    }
}
