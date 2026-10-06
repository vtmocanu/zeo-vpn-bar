import Foundation

public enum SyntheticCertificateMode: String, Codable, Sendable {
    case reconnect, wrongPassphrase, helperCrash
}
