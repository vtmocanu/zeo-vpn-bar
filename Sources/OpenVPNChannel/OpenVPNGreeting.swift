import Darwin
import Foundation
import PrivilegedIPC
import VPNCore

/// The first and only thing that a runner says on the channel. The helper gives
/// the number to the runner that it has checked and started, and to the app in
/// its answer. So a greeting with it comes from that runner.
public struct OpenVPNGreeting: Sendable {
    public static let numberBytes = EngineWireLimits.openVPNNumberBytes
    static let byteCount = 4 + 16 + 16 + numberBytes

    private let bytes: [UInt8]

    /// Nil when the number has another length.
    public init?(lease: LeaseID, attempt: AttemptID, number: [UInt8]) {
        guard number.count == Self.numberBytes, let lease = UUID(uuidString: lease.rawValue),
              let attempt = UUID(uuidString: attempt.rawValue) else { return nil }
        bytes = OpenVPNChannel.version.bytes + withUnsafeBytes(of: lease.uuid) { Array($0) }
            + withUnsafeBytes(of: attempt.uuid) { Array($0) } + number
    }

    func write(_ body: (UnsafeRawBufferPointer) throws -> Void) rethrows { try bytes.withUnsafeBytes(body) }

    /// Takes the same time wherever the first difference is.
    func matches(_ received: [UInt8]) -> Bool {
        received.count == bytes.count && timingsafe_bcmp(received, bytes, bytes.count) == 0
    }
}

extension UInt32 {
    var bytes: [UInt8] { withUnsafeBytes(of: bigEndian) { Array($0) } }
}
