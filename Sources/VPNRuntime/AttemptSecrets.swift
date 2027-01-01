import Darwin
import VPNCore

/// Holds one move-only secret so it can live in a dictionary. The secret is
/// wiped by ``VPNCore/SecretBytes`` when the cell is released.
private final class SecretCell {
    let secret: SecretBytes

    init(_ secret: consuming SecretBytes) {
        self.secret = secret
    }
}

/// The per-attempt secret box inside a ``ProfileRuntime``. Secrets never enter
/// state, events, errors, or cleanup summaries. The box is emptied when the
/// engine start returns, or on attempt end when no start is in flight (an end
/// during `start` leaves the wipe to the post-start step). A start that never
/// returns therefore keeps the box resident until it does.
final class AttemptSecrets: @unchecked Sendable {
    private var cells: [CredentialSlotID: SecretCell] = [:]

    var slots: Set<CredentialSlotID> { Set(cells.keys) }

    func contains(_ slot: CredentialSlotID) -> Bool {
        cells[slot] != nil
    }

    func store(_ secret: consuming SecretBytes, for slot: CredentialSlotID) {
        cells[slot] = SecretCell(secret)
    }

    func withSecret<R>(_ slot: CredentialSlotID, _ body: (borrowing SecretBytes) throws -> R) rethrows -> R? {
        guard let cell = cells[slot] else { return nil }
        return try body(cell.secret)
    }

    /// Drops every secret; each buffer is wiped best-effort on release.
    func wipe() {
        cells.removeAll()
    }

    /// The one staging duplicate: `CredentialStore.stageCandidate` consumes its
    /// secret and has no borrowing variant, so remembering a submitted value
    /// needs a second owned copy. The intermediate array is wiped best-effort;
    /// Swift may still make copies outside application control (PRD "Secret
    /// handling limits").
    static func stagingDuplicate(of secret: borrowing SecretBytes) -> SecretBytes {
        var staging = secret.withUnsafeBytes { [UInt8]($0) }
        defer {
            staging.withUnsafeMutableBytes { buffer in
                if let base = buffer.baseAddress { memset_s(base, buffer.count, 0, buffer.count) }
            }
        }
        return SecretBytes(copying: staging)
    }
}

/// The borrowed view an engine session receives at start. It cannot be stored
/// because it is move-only and only ever lent; secrets are reachable only inside
/// a scoped borrow.
public struct AttemptCredentials: ~Copyable, @unchecked Sendable {
    /// Not public: an engine gets at the secrets only through a borrow.
    let box: AttemptSecrets
    /// What the user was asked for, and what every saved value was saved for.
    /// An engine that reads settings again must not send a value to others.
    public let binding: CredentialBinding
    /// The OpenVPN import that the user was asked for.
    public let importID: OpenVPNImportID?

    init(box: AttemptSecrets, binding: CredentialBinding, importID: OpenVPNImportID? = nil) {
        self.box = box
        self.binding = binding
        self.importID = importID
    }

    /// Drops every value, for an engine that has taken its own copies and still
    /// waits for something else before its start returns.
    public func release() { box.wipe() }

    /// The slots that hold a value for this attempt.
    public var slots: Set<CredentialSlotID> { box.slots }

    /// Borrows one slot's secret for the duration of `body`, or returns nil when
    /// the attempt holds no value for it.
    public func withSecret<R>(
        _ slot: CredentialSlotID,
        _ body: (borrowing SecretBytes) throws -> R
    ) rethrows -> R? {
        try box.withSecret(slot, body)
    }
}
