import SwiftUI
import VPNCore

/// The names the user adds, below the routes on the Routes and DNS tab.
struct AddedNamesSection: View {
    static let meaning = "Names this VPN's DNS servers answer, beside the ones the VPN reports. "
        + "A name covers everything below it, so enter the narrowest name that works. This needs a VPN that sends DNS servers."
    static let approval = "A new name needs a new approval of this VPN's DNS. "
        + "Until then only the new name waits, and the VPN's other names keep working. Removing a name needs no approval."
    static let unavailable = "This version of the app cannot add names. What is set here is kept, and has no effect."

    let editor: ProfileEditor

    var body: some View {
        EditorGroup(title: "Names") {
            Text(verbatim: Self.meaning)
                .fixedSize(horizontal: false, vertical: true)
            EditorNote(LeftOutRoutesDisplay.isAvailable ? Self.approval : Self.unavailable)
            let names = editor.addedNames
            if !names.isEmpty {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(names, id: \.rawValue) { name in
                        HStack {
                            Text(verbatim: DisplayText.sanitize(name.rawValue))
                                .font(.body.monospaced())
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Button("Remove") { editor.removeAddedName(name) }
                                .accessibilityLabel(Text(verbatim: "Remove the name \(DisplayText.sanitize(name.rawValue))"))
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        if name != names.last { Divider() }
                    }
                }
                .editorCard()
            }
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
