import SwiftUI
import VPNCore

extension ProfileEditor: Identifiable {}

/// Create or edit a profile. Errors show next to their field and the draft is
/// kept until a save succeeds.
struct ProfileEditorView: View {
    @Bindable var editor: ProfileEditor
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $editor.draft.displayName)
                fieldError(.displayName)
                Picker("Engine", selection: $editor.draft.backend) {
                    ForEach(VPNBackend.allCases, id: \.self) { backend in
                        Text(verbatim: UIText.backend(backend)).tag(backend)
                    }
                }
                .disabled(editor.mode != .create)
            }
            Section("Endpoints, in the order they are tried") {
                ForEach(editor.draft.endpoints.indices, id: \.self) { index in
                    HStack {
                        TextField("Host", text: $editor.draft.endpoints[index].host)
                        TextField("Port", text: $editor.draft.endpoints[index].port)
                            .frame(width: 80)
                        Button("Remove") { editor.removeEndpoint(at: index) }
                    }
                    fieldError(.host(index))
                    fieldError(.port(index))
                    fieldError(.duplicate(index))
                }
                Button("Add Endpoint") { editor.addEndpoint() }
                fieldError(.endpointCount)
            }
            if editor.appliesOnNextConnect {
                Text("A connection is in progress. Changes apply the next time it connects.")
                    .foregroundStyle(.secondary)
            }
            if let message = editor.formMessage {
                Text(verbatim: message.text)
                    .foregroundStyle(.red)
            }
            HStack {
                Button("Cancel", role: .cancel) { dismiss() }
                Button("Save") {
                    Task {
                        if await editor.save() { dismiss() }
                    }
                }
                .disabled(editor.saving)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .frame(minWidth: 460)
    }

    @ViewBuilder
    private func fieldError(_ field: ProfileField) -> some View {
        if let error = editor.fieldErrors[field] {
            Text(verbatim: error.text)
                .foregroundStyle(.red)
                .font(.caption)
        }
    }
}
