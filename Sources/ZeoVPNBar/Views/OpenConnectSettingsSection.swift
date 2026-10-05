import SwiftUI
import VPNCore

/// The backend-selected settings seam. Other engines add their own section.
struct OpenConnectSettingsSection: View {
    @Bindable var editor: ProfileEditor

    private var settings: OpenConnectDraft { editor.draft.openConnect ?? OpenConnectDraft() }

    var body: some View {
        Section("OpenConnect settings") {
            if editor.draft.openConnect == nil {
                Text("Connection settings are incomplete. Configure and save this profile before connecting.")
                Button("Configure OpenConnect") { editor.configureOpenConnect() }
            } else {
                Picker("Protocol", selection: binding(\.engineProtocol)) {
                    Text("AnyConnect compatible").tag(OpenConnectProtocol.anyConnect)
                    Text("GlobalProtect").tag(OpenConnectProtocol.globalProtect)
                }
                if settings.engineProtocol == .globalProtect || settings.gpEntry != nil {
                    Picker("GlobalProtect entry", selection: binding(\.gpEntry)) {
                        Text("Choose an entry").tag(Optional<GlobalProtectEntry>.none)
                        Text("Gateway").tag(Optional(GlobalProtectEntry.gateway))
                        Text("Portal").tag(Optional(GlobalProtectEntry.portal))
                    }
                    error(.gpEntry)
                    if settings.gpEntry == .portal {
                        Text(verbatim: Self.portalHint)
                            .font(.caption)
                    }
                }
                TextField("Username (optional)", text: binding(\.username))
                error(.username)
                if settings.engineProtocol == .anyConnect || !settings.authGroup.isEmpty {
                    TextField("AnyConnect authentication group (optional)", text: binding(\.authGroup))
                    error(.authGroup)
                }
                ForEach(settings.serverPins.indices, id: \.self) { index in
                    HStack {
                        TextField("Full server public-key pin", text: pinBinding(index))
                        Button("Remove Pin") {
                            guard editor.draft.openConnect?.serverPins.indices.contains(index) == true else { return }
                            editor.draft.openConnect?.serverPins.remove(at: index)
                        }
                    }
                    error(.serverPin(index))
                }
                Button("Add Pin") { editor.draft.openConnect?.serverPins.append("") }
                    .disabled(settings.serverPins.count >= OpenConnectSettings.maximumServerPins)
                error(.serverPinCount)
                Text("Use full pin-sha256: values. Prefixes and truncated pins are refused.")
                    .font(.caption)
                if settings.engineProtocol == .globalProtect, settings.clientIdentityID != nil {
                    Text("GlobalProtect cannot use the selected AnyConnect client certificate.")
                    Button("Remove Certificate") { Task { await editor.removeDraftIdentity() } }
                    error(.clientIdentity)
                }
                if !editor.fieldErrors.isEmpty {
                    Text("Fix the marked fields and try Save again.")
                        .font(.caption)
                }
            }
        }
        .disabled(editor.saving || editor.importing)
    }

    static let portalHint = "List every gateway the portal may hand over as an endpoint. A gateway whose host is not listed as an endpoint is refused."

    private func binding<Value>(_ keyPath: WritableKeyPath<OpenConnectDraft, Value>) -> Binding<Value> {
        Binding(get: { settings[keyPath: keyPath] }, set: { value in
            guard var draft = editor.draft.openConnect else { return }
            draft[keyPath: keyPath] = value
            editor.draft.openConnect = draft
        })
    }

    private func pinBinding(_ index: Int) -> Binding<String> {
        Binding(get: { settings.serverPins.indices.contains(index) ? settings.serverPins[index] : "" }, set: { value in
            guard editor.draft.openConnect?.serverPins.indices.contains(index) == true else { return }
            editor.draft.openConnect?.serverPins[index] = value
        })
    }

    @ViewBuilder private func error(_ field: ProfileField) -> some View {
        if let error = editor.fieldErrors[field] {
            Text(verbatim: error.text).foregroundStyle(.red).font(.caption)
        }
    }
}
