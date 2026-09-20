import Foundation
import VPNCore

/// The stable identity of one remembered credential.
///
/// A remembered value is a single `kSecClassGenericPassword` item keyed by the
/// constant service ``VPNCore/CredentialContract/keychainService`` plus an
/// opaque profile UUID and a validated credential-slot ID. The identity is a
/// UUID and a slot ID, never a display name, so renaming a profile does not
/// change Keychain identity (PRD "Credential lifecycle").
public struct CredentialItemKey: Hashable, Sendable {
    public let profileID: ProfileID
    public let slotID: CredentialSlotID

    public init(profileID: ProfileID, slotID: CredentialSlotID) {
        self.profileID = profileID
        self.slotID = slotID
    }

    /// The `kSecAttrAccount` value: `"<profile-uuid>:<slot-id>"`.
    ///
    /// The delimiter is unambiguous because a canonical lowercase UUID contains
    /// only `[0-9a-f-]` and a `CredentialSlotID` matches `[a-z][a-z0-9._-]{0,63}`;
    /// neither can contain a colon, so the two components never collide.
    public var account: String {
        "\(profileID.rawValue):\(slotID.rawValue)"
    }
}
