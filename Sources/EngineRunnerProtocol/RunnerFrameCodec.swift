import Foundation
import VPNCore

/// Encodes and decodes runner frame bodies (the JSON without the length
/// prefix, at most 65,536 bytes). Secret members are written and parsed in
/// place as SecretChunks, never through a `String` or a growable buffer.
///
/// M1 stub: every call throws ``RunnerProtocolError/malformedFrame``.
public enum RunnerFrameCodec {
    public static func encode(_ request: borrowing AuthRunnerRequest) throws -> SecretBytes {
        throw RunnerProtocolError.malformedFrame
    }

    public static func decodeAuthRequest(_ frame: UnsafeRawBufferPointer) throws -> AuthRunnerRequest {
        throw RunnerProtocolError.malformedFrame
    }

    public static func encode(_ event: borrowing AuthRunnerEvent) throws -> SecretBytes {
        throw RunnerProtocolError.malformedFrame
    }

    public static func decodeAuthEvent(_ frame: UnsafeRawBufferPointer) throws -> AuthRunnerEvent {
        throw RunnerProtocolError.malformedFrame
    }

    public static func encode(_ command: borrowing TunnelRunnerCommand) throws -> SecretBytes {
        throw RunnerProtocolError.malformedFrame
    }

    public static func decodeTunnelCommand(_ frame: UnsafeRawBufferPointer) throws -> TunnelRunnerCommand {
        throw RunnerProtocolError.malformedFrame
    }

    public static func encode(_ event: TunnelRunnerEvent) throws -> SecretBytes {
        throw RunnerProtocolError.malformedFrame
    }

    public static func decodeTunnelEvent(_ frame: UnsafeRawBufferPointer) throws -> TunnelRunnerEvent {
        throw RunnerProtocolError.malformedFrame
    }
}
