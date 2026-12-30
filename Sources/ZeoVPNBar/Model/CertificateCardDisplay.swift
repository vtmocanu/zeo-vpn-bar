import Foundation
import ProfileStore

/// The editor's certificate card, as values.
struct CertificateCardDisplay: Equatable, Sendable {
    /// What the editor knows about the details of the selected certificate.
    enum Details: Equatable, Sendable {
        /// None were stored with the copy.
        case missing
        case known(ClientIdentityDetails)
        /// Read in this editor, but not stored with the copy.
        case notSaved(ClientIdentityDetails)
        case unreadable
    }

    static let notAvailable = "Details not available"
    static let unreadable = "The details of this file cannot be read."
    static let noExpiry = "Expiry date not available"
    static let notSavedNote = "The details could not be saved. They are shown only until you close this editor."

    /// Nil while no certificate is selected.
    let title: String?
    let status: String
    let expiry: String?
    let warns: Bool
    let note: String?
    let offersDetails: Bool

    /// `details` is nil while no certificate is selected.
    init(status: CertificateStatus, details: Details?, canReadDetails: Bool, now: Date, calendar: Calendar) {
        self.status = status.text
        let known: ClientIdentityDetails? = switch details {
        case .known(let value)?, .notSaved(let value)?: value
        case .missing?, .unreadable?, nil: nil
        }
        let expiry = ClientIdentityExpiry(known, now: now, calendar: calendar)
        warns = expiry.warns
        title = details == nil ? nil : known?.name.map(DisplayText.sanitize) ?? "Client certificate"
        self.expiry = switch details {
        case nil: nil
        case .missing?: Self.notAvailable
        case .unreadable?: Self.unreadable
        case .known?, .notSaved?: expiry.text(in: calendar.timeZone) ?? Self.noExpiry
        }
        note = if case .notSaved? = details { Self.notSavedNote } else { nil }
        offersDetails = if case .chosen = status { false } else { details == .missing && canReadDetails }
    }
}
