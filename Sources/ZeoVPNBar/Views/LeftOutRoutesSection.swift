import SwiftUI
import VPNCore

/// The Routes tab: one switch per route the VPN reported.
struct LeftOutRoutesSection: View {
    let editor: ProfileEditor

    var body: some View {
        let display = editor.routesDisplay
        EditorGroup(title: "Routes") {
            Text(verbatim: LeftOutRoutesDisplay.meaning)
                .fixedSize(horizontal: false, vertical: true)
            EditorNote(display.source)
            if !display.rows.isEmpty {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(display.rows) { row in
                        Toggle(isOn: Binding { row.isOn } set: { editor.setCarried($0, row.route) }) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: row.route.rawValue).font(.body.monospaced())
                                if let note = row.note { EditorNote(note) }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .toggleStyle(.switch)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        if row.id != display.rows.last?.id { Divider() }
                    }
                }
                .editorCard()
            }
            FieldErrorText(error: editor.fieldErrors[.leftOutRoutes])
            ForEach(display.warnings, id: \.self) { warning in
                Label { Text(verbatim: warning) } icon: { Image(systemName: "exclamationmark.triangle") }
                    .foregroundStyle(StatusColor.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if editor.routesNeedNewConnection { EditorNote("Disconnect and connect again to apply changes.") }
        }
    }
}
