import Darwin
import VPNCore
import ProfileStore

/// The one place a typed secret crosses from a view's `String` into
/// ``VPNCore/SecretBytes``. A secure field binds a view-local string, never a
/// model property; the view hands it here and the string is emptied. Zeroing is
/// best-effort only: text controls and `String` may keep copies outside the
/// app's control (PRD "Secret handling limits").
enum SecretEntry {
    /// Upper bound on a typed secret, in UTF-8 bytes.
    static let maximumBytes = 4096

    static func maximumBytes(for slot: CredentialSlotDescriptor) -> Int {
        // A2 exception: frozen descriptors have no per-slot byte limit.
        // Keep the certificate's store contract until generic limits exist.
        slot.id == OpenConnectEditorSlots.certificatePassphrase ? ClientIdentityContract.maximumPassphraseBytes : maximumBytes
    }

    /// Moves the typed text into a secret and empties the entry. An entry
    /// over ``maximumBytes`` is refused: nil is returned and the entry is left
    /// for the user to shorten.
    static func take(_ entry: inout String, maximumBytes: Int = SecretEntry.maximumBytes) -> SecretBytes? {
        guard fits(entry, maximumBytes: maximumBytes) else { return nil }
        var bytes = Array(entry.utf8)
        let secret = SecretBytes(copying: bytes)
        bytes.withUnsafeMutableBytes { buffer in
            if let base = buffer.baseAddress { _ = memset_s(base, buffer.count, 0, buffer.count) }
        }
        entry = ""
        return secret
    }

    /// Takes the filled entries of one submission, all or none: with one over
    /// its slot's limit nothing is taken, and the slots to shorten are named.
    static func takeAll(
        _ entries: inout [CredentialSlotID: String],
        for slots: [CredentialSlotDescriptor],
        remember: Set<CredentialSlotID>
    ) -> (answers: [CredentialAnswer], tooLong: Set<CredentialSlotID>) {
        let filled = slots.filter { entries[$0.id]?.isEmpty == false }
        let tooLong = filled.filter { !fits(entries[$0.id, default: ""], maximumBytes: maximumBytes(for: $0)) }
        guard tooLong.isEmpty else { return ([], Set(tooLong.map(\.id))) }
        var answers: [CredentialAnswer] = []
        for slot in filled {
            guard let secret = take(&entries[slot.id, default: ""], maximumBytes: maximumBytes(for: slot)) else { continue }
            answers.append(CredentialAnswer(slotID: slot.id, secret: SecretHandoff(secret),
                                            remember: slot.persistencePolicy == .allowed && remember.contains(slot.id)))
        }
        return (answers, [])
    }

    static func fits(_ entry: String, maximumBytes: Int) -> Bool {
        entry.utf8.count <= maximumBytes
    }

    /// Empties the entry without taking it (dismiss, cancel, disappear).
    static func clear(_ entry: inout String) {
        entry = ""
    }
}

/// Carries one secret from the main actor into the task that submits it. A
/// move-only value cannot be consumed when captured by an escaping closure, so
/// it travels in this box. It is taken once, by the submitting task only.
final class SecretHandoff: @unchecked Sendable {
    private var secret: SecretBytes?

    init(_ secret: consuming SecretBytes) {
        self.secret = .some(secret)
    }

    func take() -> SecretBytes? {
        secret.take()
    }
}

enum ChallengeEntryError: Equatable, Sendable {
    case incomplete
    case tooLong
    case invalidSelection
    case invalidResponse

    var text: String {
        switch self {
        case .incomplete: return "Complete every sign-in field."
        case .tooLong: return "Each sign-in answer must fit within 1,024 UTF-8 bytes."
        case .invalidSelection: return "Choose an option from the sign-in form."
        case .invalidResponse: return "The sign-in answers could not be submitted."
        }
    }
}

/// Used only with view-local control entries, never an observable model.
enum ChallengeEntry {
    static func take(
        form: GatewayChallengeDisplay,
        entries: inout [GatewayAuthFieldName: String],
        selections: [GatewayAuthFieldName: UInt8],
        error failure: inout ChallengeEntryError?
    ) -> ChallengeResponse? {
        failure = nil
        for field in form.fields {
            switch field.kind {
            case .text, .password:
                guard let entry = entries[field.name], !entry.isEmpty else { failure = .incomplete; return nil }
                guard SecretEntry.fits(entry, maximumBytes: ChallengeResponse.maximumAnswerBytes) else {
                    failure = .tooLong
                    return nil
                }
            case .select(let options):
                let selected = selections[field.name] ?? options.first?.index ?? 0
                guard options.contains(where: { $0.index == selected }) else { failure = .invalidSelection; return nil }
            }
        }
        var response = ChallengeResponse(promptID: form.promptID)
        do {
            for field in form.fields {
                switch field.kind {
                case .text, .password:
                    guard let secret = SecretEntry.take(&entries[field.name, default: ""],
                                                       maximumBytes: ChallengeResponse.maximumAnswerBytes) else {
                        clear(&entries)
                        failure = .invalidResponse
                        return nil
                    }
                    try response.setText(secret, for: field.name)
                case .select(let options):
                    try response.setSelection(selections[field.name] ?? options.first?.index ?? 0, for: field.name)
                }
            }
        } catch {
            clear(&entries)
            failure = .invalidResponse
            return nil
        }
        clear(&entries)
        return response
    }

    static func clear(_ entries: inout [GatewayAuthFieldName: String]) {
        for name in Array(entries.keys) { SecretEntry.clear(&entries[name, default: ""]) }
        entries.removeAll()
    }
}
