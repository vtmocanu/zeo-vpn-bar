import Foundation
import OpenConnectEngine
import VPNCore

/// The invented answer to a look at a server's key. It opens no connection.
enum DemoServerKey {
    /// The digest of no real key, and not the pin that the examples start with.
    static let pin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "DEMO", count: 10) + "DEM=")

    static func look(at endpoint: VPNEndpoint) async -> Result<ServerKeyReport, ServerKeyLookFailure> {
        guard (try? await Task.sleep(for: .milliseconds(700))) != nil else { return .failure(.cancelled) }
        guard let pin else { return .failure(.unusableCertificate) }
        return .success(ServerKeyReport(
            endpoint: endpoint, pin: pin, subject: "*.example.com", issuer: "Example Certificate Authority (invented)",
            notBefore: Date(timeIntervalSinceNow: -30 * 86_400), notAfter: Date(timeIntervalSinceNow: 335 * 86_400), opinion: .trusted
        ))
    }
}
