import SwiftUI
import VPNCore

extension OpenConnectProtocol {
    var editorTitle: String {
        switch self {
        case .anyConnect: "AnyConnect compatible"
        case .globalProtect: "GlobalProtect"
        }
    }
}

/// The backend-selected settings seam on the General tab: the protocol and
/// the GlobalProtect entry. Other engines add their own section.
struct OpenConnectSettingsSection: View {
    @Bindable var editor: ProfileEditor

    var body: some View {
        if let settings = editor.draft.openConnect {
            VStack(alignment: .leading, spacing: 22) {
                Picker("Protocol", selection: editor.openConnectBinding(\.engineProtocol)) {
                    ForEach([OpenConnectProtocol.anyConnect, .globalProtect], id: \.self) { item in
                        Text(verbatim: item.editorTitle).tag(item)
                    }
                }
                .fixedSize()
                .disabled(editor.typeIsLocked)
                if editor.pendingCertificateFile != nil {
                    EditorNote("Import or cancel the chosen certificate file before changing the type.")
                }
                if settings.engineProtocol == .globalProtect {
                    entry(settings)
                } else if settings.gpEntry != nil {
                    VStack(alignment: .leading, spacing: 6) {
                        EditorNote("The GlobalProtect entry chosen earlier does not apply to AnyConnect.")
                        error(.gpEntry)
                        Button("Clear GlobalProtect Entry") {
                            editor.edit(.gpEntry) { $0.openConnect?.gpEntry = nil }
                        }
                    }
                }
            }
            .disabled(editor.saving || editor.importing)
        }
    }

    private func entry(_ settings: OpenConnectDraft) -> some View {
        EditorGroup(title: "Connect to") {
            Picker("GlobalProtect entry", selection: editor.openConnectBinding(\.gpEntry, marking: .gpEntry)) {
                Text("Gateway").tag(Optional(GlobalProtectEntry.gateway))
                Text("Portal").tag(Optional(GlobalProtectEntry.portal))
            }
            .pickerStyle(.radioGroup)
            .horizontalRadioGroupLayout()
            .labelsHidden()
            switch settings.gpEntry {
            case .gateway: EditorNote("You know the gateway address.")
            case .portal: Text(verbatim: Self.portalHint).font(.caption).fixedSize(horizontal: false, vertical: true)
            case nil: EmptyView()
            }
            error(.gpEntry)
        }
    }

    static let portalHint = "The portal picks a gateway. List every gateway the portal may hand over as a server below. A gateway whose host is not listed is refused."

    private func error(_ field: ProfileField) -> FieldErrorText { FieldErrorText(error: editor.fieldErrors[field]) }
}

/// The username, below the servers on the General tab.
struct OpenConnectUsernameSection: View {
    @Bindable var editor: ProfileEditor

    var body: some View {
        if editor.draft.openConnect != nil {
            EditorGroup(title: "Username (optional)") {
                TextField("Username (optional)", text: editor.openConnectBinding(\.username, marking: .username))
                    .markedInvalid(editor.fieldErrors[.username])
                    .frame(maxWidth: 320)
                error(.username)
                EditorNote("The password is asked when you connect, where you can choose to keep it in the Keychain.")
            }
            .disabled(editor.saving || editor.importing)
        }
    }

    private func error(_ field: ProfileField) -> FieldErrorText { FieldErrorText(error: editor.fieldErrors[field]) }
}

/// The Sign-in and trust tab: authentication group, client certificate, pins.
struct OpenConnectTrustSection<Certificate: View>: View {
    @Bindable var editor: ProfileEditor
    /// The AnyConnect client certificate's section.
    @ViewBuilder let certificate: Certificate

    var body: some View {
        if let settings = editor.draft.openConnect {
            VStack(alignment: .leading, spacing: 24) {
                if settings.engineProtocol == .anyConnect || !settings.authGroup.isEmpty {
                    EditorGroup(title: "How you sign in") {
                        Text("Authentication group (optional)")
                        TextField("AnyConnect authentication group (optional)",
                                  text: editor.openConnectBinding(\.authGroup, marking: .authGroup))
                            .markedInvalid(editor.fieldErrors[.authGroup])
                            .frame(maxWidth: 320)
                        error(.authGroup)
                    }
                    .disabled(editor.saving || editor.importing)
                }
                if settings.engineProtocol == .anyConnect {
                    certificate
                } else if settings.clientIdentityID != nil {
                    EditorGroup(title: "Client certificate") {
                        Text("GlobalProtect cannot use the selected AnyConnect client certificate.")
                        Button("Remove Certificate") { Task { await editor.removeDraftIdentity() } }
                        error(.clientIdentity)
                    }
                    .disabled(editor.saving || editor.importing)
                }
                pins(settings)
                    .disabled(editor.saving || editor.importing)
            }
        } else {
            EditorNote("Configure OpenConnect to set the sign-in and trust settings.")
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func pins(_ settings: OpenConnectDraft) -> some View {
        EditorGroup(title: "Server identity", note: "Up to \(OpenConnectSettings.maximumServerPins) pins") {
            Text(verbatim: "Zeo connects only to a server whose public key matches one of these pins. " + editor.pinSource.hint)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(settings.serverPins.indices, id: \.self) { index in
                HStack(spacing: 8) {
                    TextField("Full server public-key pin", text: pin(index))
                        .markedInvalid(editor.fieldErrors[.serverPin(index)])
                        .fontDesign(.monospaced)
                        .accessibilityLabel(Text(verbatim: "Server pin \(index + 1)"))
                    Button { editor.removePin(at: index) } label: { Image(systemName: "xmark").frame(width: 18, height: 22) }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(Text(verbatim: "Remove pin \(index + 1)"))
                        .help(Text(verbatim: "Remove pin \(index + 1)"))
                }
                error(.serverPin(index))
            }
            Button { editor.addPin() } label: { Label("Add pin", systemImage: "plus") }
                .buttonStyle(.borderless)
                .disabled(settings.serverPins.count >= OpenConnectSettings.maximumServerPins)
            error(.serverPinCount)
            EditorNote("Use full pin-sha256: values. Prefixes and truncated pins are refused.")
        }
    }

    private func pin(_ index: Int) -> Binding<String> {
        Binding(get: {
            guard let pins = editor.draft.openConnect?.serverPins, pins.indices.contains(index) else { return "" }
            return pins[index]
        }, set: { value in
            guard editor.draft.openConnect?.serverPins.indices.contains(index) == true else { return }
            editor.edit(.serverPin(index)) { $0.openConnect?.serverPins[index] = value }
        })
    }

    private func error(_ field: ProfileField) -> FieldErrorText { FieldErrorText(error: editor.fieldErrors[field]) }
}

/// The footer notice for a profile without OpenConnect settings.
struct OpenConnectIncompleteNotice: View {
    let editor: ProfileEditor
    let onConfigure: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Connection settings are incomplete. Configure and save this profile before connecting.")
            EditorNote("Needs attention: " + ProfileEditorTab.signInAndTrust.title)
            Button("Configure OpenConnect") {
                editor.configureOpenConnect()
                onConfigure()
            }
            .disabled(editor.saving || editor.importing)
        }
    }
}

extension ProfileEditor.PinSource {
    var hint: String {
        switch self {
        case .look: "Leave the pin empty and Zeo looks at the server when you save, then asks whether to trust its key."
        case .typed(.pinEntered): "Get the pin from your VPN administrator."
        case .typed(.severalServers): "With more than one server, enter the pins yourself. Get them from your VPN administrator."
        case .typed(.portal): "For a portal, enter the pins yourself. Get them from your VPN administrator."
        case .typed(.hadPins): "This profile already had a pin, so enter the new one yourself. Get it from your VPN administrator."
        }
    }
}

extension ProfileEditor {
    /// Edits one OpenConnect setting, marking `field` if it became invalid.
    func openConnectBinding<Value>(
        _ keyPath: WritableKeyPath<OpenConnectDraft, Value>, marking field: ProfileField? = nil
    ) -> Binding<Value> {
        Binding(get: { (self.draft.openConnect ?? OpenConnectDraft())[keyPath: keyPath] }, set: { value in
            guard self.draft.openConnect != nil else { return }
            self.edit(field) { $0.openConnect?[keyPath: keyPath] = value }
        })
    }
}
