import Darwin
import VPNCore

/// The one place a typed secret crosses from a view's `String` into
/// ``VPNCore/SecretBytes``. A secure field binds a view-local string, never a
/// model property; the view hands it here and the string is emptied. Zeroing is
/// best-effort only: text controls and `String` may keep copies outside the
/// app's control (PRD "Secret handling limits").
enum SecretEntry {
    /// Upper bound on a typed secret, in UTF-8 bytes.
    static let maximumBytes = 4096

    /// Moves the typed text into a secret and empties the entry. An entry
    /// over ``maximumBytes`` is refused: nil is returned and the entry is left
    /// for the user to shorten.
    static func take(_ entry: inout String) -> SecretBytes? {
        guard entry.utf8.count <= maximumBytes else { return nil }
        var bytes = Array(entry.utf8)
        let secret = SecretBytes(copying: bytes)
        bytes.withUnsafeMutableBytes { buffer in
            if let base = buffer.baseAddress { _ = memset_s(base, buffer.count, 0, buffer.count) }
        }
        entry = ""
        return secret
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
