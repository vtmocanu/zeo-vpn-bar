import Foundation
import VPNCore

/// Transfers one frame between a dedicated I/O worker and an async caller.
/// The single consumer takes ownership; discarded frames wipe on release.
final class AuthFrameHandoff: @unchecked Sendable {
    private let lock = NSLock()
    private var frame: SecretBytes?

    init(_ frame: consuming SecretBytes) { self.frame = consume frame }

    func take() -> SecretBytes? {
        lock.lock()
        defer { lock.unlock() }
        return frame.take()
    }
}
