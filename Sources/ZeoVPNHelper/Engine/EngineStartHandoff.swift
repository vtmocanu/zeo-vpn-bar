import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import VPNCore

/// Holds one engine's start request, with its cookie, passphrase and PKCS#12,
/// from the `starting` reply until `client.p12` is written and `tunnelStart`
/// is sent, or until teardown. Dropping the request wipes its secrets.
///
/// A small dedicated container so the secret root is stored in exactly one
/// place the move-only gate lists.
final class EngineStartHandoff: @unchecked Sendable {
    private let lock = NSLock()
    private var request: EngineStartRequest?

    init(_ request: consuming EngineStartRequest) {
        self.request = .some(request)
    }

    /// For an engine whose runner gets no secret from the helper.
    init() { request = nil }

    /// Whether the request is still held. Exists for tests.
    var isHeld: Bool {
        lock.withLock {
            switch request {
            case .some: true
            case .none: false
            }
        }
    }

    /// Whether the held request carries a client identity. `false` once
    /// dropped.
    var hasClientIdentity: Bool {
        lock.withLock {
            switch request {
            case .some(let held):
                held.withClientIdentity { _ in true } ?? false
            case .none:
                false
            }
        }
    }

    /// Passes the PKCS#12 bytes to `body`. Nil when the request is gone or
    /// has no client identity.
    func withPKCS12Bytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R? {
        lock.lock()
        defer { lock.unlock() }
        switch request {
        case .some(let held):
            return try held.withClientIdentity { identity in try identity.withPKCS12Bytes(body) }
        case .none:
            return nil
        }
    }

    /// The `tunnelStart` command, built from wiped copies of the cookie and
    /// passphrase. Nil when the request is already gone.
    func makeTunnelStart() throws -> TunnelRunnerCommand? {
        lock.lock()
        defer { lock.unlock() }
        switch request {
        case .some(let held):
            var cookie = try SecretBytesBuilder(capacity: EngineWireLimits.cookieMaximumBytes)
            try held.withCookieBytes { try cookie.append(contentsOf: $0) }
            var passphrase = try SecretBytesBuilder(capacity: EngineWireLimits.certificatePassphraseMaximumBytes)
            let hasIdentity = try held.withClientIdentity { identity in
                try identity.withPassphraseBytes { try passphrase.append(contentsOf: $0) }
                return true
            } ?? false
            let passphraseBytes: SecretBytes? = hasIdentity ? .some(passphrase.finish()) : nil
            let command = try TunnelStartCommand(
                engineProtocol: held.engineProtocol,
                connectURL: held.connectURL,
                gatewayAddress: held.gatewayAddress,
                serverPin: held.serverPin,
                cookie: cookie.finish(),
                certificatePassphrase: passphraseBytes
            )
            return .tunnelStart(command)
        case .none:
            return nil
        }
    }

    /// Drops, and so wipes, the request.
    func drop() {
        lock.withLock { request = nil }
    }
}
