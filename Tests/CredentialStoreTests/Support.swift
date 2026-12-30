import Foundation
import Testing
import VPNCore
@testable import CredentialStore

// Neutral example identities and slots only — no real hosts, orgs, or secrets.
enum Fixtures {
    static let profileA = "11111111-1111-4111-8111-111111111111"
    static let profileB = "22222222-2222-4222-8222-222222222222"
    static let attempt1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    static let attempt2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

    static func profileID(_ raw: String = profileA) throws -> ProfileID {
        try #require(ProfileID(rawValue: raw))
    }

    static func attemptID(_ raw: String = attempt1) throws -> AttemptID {
        try #require(AttemptID(rawValue: raw))
    }

    static func slotID(_ raw: String = "login-password") throws -> CredentialSlotID {
        try #require(CredentialSlotID(rawValue: raw))
    }

    static func descriptor(
        slot: String = "login-password",
        kind: CredentialSlotKind = .password,
        persistence: CredentialPersistencePolicy = .allowed,
        label: String = "Login password"
    ) throws -> CredentialSlotDescriptor {
        try CredentialSlotDescriptor(
            id: #require(CredentialSlotID(rawValue: slot)),
            kind: kind,
            persistencePolicy: persistence,
            label: label
        )
    }

    /// The binding of a profile with these servers and pins.
    static func binding(
        servers: [(host: String, port: Int)] = [("vpn.example.com", 443)], pins: [Character] = ["A"],
        name: String = "Profile A", user: String? = nil
    ) throws -> CredentialBinding {
        let settings = try OpenConnectSettings(
            engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
            username: user.map { try #require(VPNUsername(rawValue: $0)) },
            serverPins: pins.map { try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: $0, count: 43) + "=")) },
            clientIdentityID: nil)
        return CredentialBinding(profile: try VPNProfile(
            displayName: name, backend: .openConnect,
            endpoints: servers.map { try VPNEndpoint(host: $0.host, port: $0.port) },
            backendExtension: .openConnect(settings)))
    }

    static func key(profile: String = profileA, slot: String = "login-password") throws -> CredentialItemKey {
        CredentialItemKey(profileID: try profileID(profile), slotID: try slotID(slot))
    }
}

/// Builds a secret from readable ASCII. Not a real credential.
func secret(_ text: String) -> SecretBytes {
    SecretBytes(copying: Array(text.utf8))
}

/// A recognizable secret so leak scans over errors and diagnostics are provably
/// non-vacuous. The bytes are not a real credential.
enum SentinelSecret {
    static let text = "SENTINEL-SECRET-9f3a1c-do-not-leak"
    static var bytes: [UInt8] { Array(text.utf8) }
    static func make() -> SecretBytes { SecretBytes(copying: bytes) }
}

/// Reads a saved secret's bytes, or nil for absent/waiting. Use only where a
/// value is expected; call `loadSecret` directly to distinguish absent vs waiting.
func readBytes(
    _ store: CredentialStore,
    profile: ProfileID,
    slot: CredentialSlotID,
    binding: CredentialBinding? = nil
) async throws -> [UInt8]? {
    let outcome = try await store.loadSecret(profileID: profile, slotID: slot, binding: binding ?? Fixtures.binding())
    switch consume outcome {
    case .found(let found):
        return found.withUnsafeBytes { Array($0) }
    case .absent:
        return nil
    case .savedForOtherServer:
        return nil
    case .savedWithoutServer:
        return nil
    case .waitingForCredentialAccess:
        return nil
    }
}

// MARK: Leak scanning

/// True when the sentinel secret's text appears in `haystack`. Used to prove a
/// scan is non-vacuous (positive control) and then that a value is absent.
func containsSentinel(_ haystack: String) -> Bool {
    haystack.contains(SentinelSecret.text)
}

/// A deep textual dump of a value: its description plus a bounded recursive walk
/// of its reflected children, so a secret hiding in an associated value or stored
/// property would surface.
func deepDump(_ value: Any, depth: Int = 0) -> String {
    var out = String(describing: value)
    guard depth < 6 else { return out }
    for child in Mirror(reflecting: value).children {
        out += "|"
        if let label = child.label { out += label + ":" }
        out += deepDump(child.value, depth: depth + 1)
    }
    return out
}

// The OSStatus value the fake reports for injected failures; a diagnostic code,
// not a credential (mirrors errSecAuthFailed).
let injectedFailureStatus: Int32 = -25293
