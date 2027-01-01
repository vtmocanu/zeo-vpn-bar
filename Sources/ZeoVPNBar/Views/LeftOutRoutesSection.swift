import SwiftUI
import VPNCore

/// The routes on the Routes and DNS tab: one switch per route the VPN reported, and the routes the
/// user adds.
struct LeftOutRoutesSection: View {
    @Bindable var editor: ProfileEditor

    var body: some View {
        let display = editor.routesDisplay
        EditorGroup(title: "Routes", info: display.routesInfo) {
            if editor.showsGatewaySwitch(isOn: editor.usesGatewayRoutes) {
                Toggle(LeftOutRoutesDisplay.useGatewayRoutes, isOn: $editor.usesGatewayRoutes).toggleStyle(.switch)
            }
            EditorNote(display.source)
            if !display.rows.isEmpty {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(display.rows) { row in
                        Toggle(isOn: Binding { row.isOn } set: { editor.setCarried($0, row.route) }) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: row.route.rawValue).font(.body.monospaced())
                                if let meaning = row.offMeaning { EditorNote(meaning) }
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
            if let allOff = display.allOff { warning(allOff) }
            FieldErrorText(error: editor.fieldErrors[.leftOutRoutes])
            addedRoutes(display)
            ForEach(display.warnings, id: \.self) { warning($0) }
            if LeftOutRoutesDisplay.isAvailable {
                VStack(alignment: .leading, spacing: 2) {
                    Toggle(LeftOutRoutesDisplay.everything, isOn: .constant(false))
                        .toggleStyle(.checkbox)
                        .disabled(true)
                        .accessibilityHint(Text(verbatim: LeftOutRoutesDisplay.everythingPlanned))
                    EditorNote(LeftOutRoutesDisplay.everythingPlanned)
                }
                .padding(.top, 8)
            }
        }
    }

    private func warning(_ text: String) -> some View {
        Label { Text(verbatim: text) } icon: { Image(systemName: "exclamationmark.triangle") }
            .foregroundStyle(StatusColor.warning)
            .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private func addedRoutes(_ display: LeftOutRoutesDisplay) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text("Added by you").font(.headline).accessibilityAddTraits(.isHeader)
            InfoButton(subject: "Added by you", paragraphs: LeftOutRoutesDisplay.addedInfo)
        }
        .padding(.top, 8)
        EditorNote(display.addedMeaning)
        if !display.added.isEmpty {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(display.added) { row in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: row.route.rawValue).font(.body.monospaced())
                            if let note = row.note { EditorNote(note) }
                            if let hint = LocalNetworkHint(route: row.route, leftOut: editor.draft.leftOutRoutes, networks: editor.attachedNetworks) {
                                Text(verbatim: hint.text)
                                    .font(.caption)
                                    .foregroundStyle(StatusColor.warning)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        Button("Remove") { editor.removeAddedRoute(row.route) }
                            .accessibilityLabel(Text(verbatim: "Remove the route \(row.route.rawValue)"))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    if row.id != display.added.last?.id { Divider() }
                }
            }
            .editorCard()
        }
        if LeftOutRoutesDisplay.isAvailable {
            HStack {
                TextField(text: Binding { editor.typedRoute } set: { editor.typedRoute = $0 }, prompt: Text(verbatim: "198.51.100.0/24")) {
                    Text("Route to add")
                }
                .font(.body.monospaced())
                .accessibilityLabel("Route to add")
                .markedInvalid(editor.fieldErrors[.newRoute])
                .onSubmit { editor.addTypedRoute() }
                Button("Add") { editor.addTypedRoute() }
                    .accessibilityLabel("Add the route")
            }
            FieldErrorText(error: editor.fieldErrors[.newRoute])
        }
    }
}
