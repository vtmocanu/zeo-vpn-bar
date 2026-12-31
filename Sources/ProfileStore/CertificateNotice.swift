import VPNCore

/// What the user is told about one client certificate before it expires.
public struct CertificateNotice: Hashable, Sendable {
    /// In the order they come. The raw value is what the file holds.
    public enum Stage: String, CaseIterable, Comparable, Sendable {
        case soon
        case withinWeek

        public static func < (one: Self, other: Self) -> Bool { one == .soon && other == .withinWeek }
    }

    public let certificate: ClientIdentityID
    public let stage: Stage

    public init(certificate: ClientIdentityID, stage: Stage) {
        self.certificate = certificate
        self.stage = stage
    }

    /// Whether someone who was told this needs no `other` any more.
    public func covers(_ other: CertificateNotice) -> Bool {
        certificate == other.certificate && stage >= other.stage
    }
}

extension OpenVPNRecord {
    /// Names the client certificate of this import. Another import counts as
    /// another certificate, as with one that is chosen for OpenConnect.
    public var clientCertificateID: ClientIdentityID? {
        settings.clientCertificate == nil ? nil : ClientIdentityID(rawValue: importID.rawValue)
    }
}
