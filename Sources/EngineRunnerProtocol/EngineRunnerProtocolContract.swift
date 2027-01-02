import Foundation

/// The frozen constants of the runner protocol: the length-prefixed JSON
/// frames exchanged between the app and the auth runner, and between the
/// helper and the tunnel runner.
///
/// A frame is a 4-byte unsigned big-endian length N followed by N bytes of
/// strict JSON `{"body":{…},"frameVersion":4,"type":"<token>"}`, with the same
/// parser limits as the XPC envelope and exact key sets everywhere. N is
/// checked against the stream's cap before any allocation.
public enum EngineRunnerProtocolContract {
    /// 2: tunnel metadata `overflow` names the kinds dropped instead of one
    /// Boolean. 3: it has the search names that are not used.
    /// 4: it says for each family whether the server offered to carry all
    /// traffic. Only this version is accepted, so a runner and helper from
    /// different builds never exchange frames.
    public static let frameVersion: UInt16 = 4
    public static let lengthPrefixBytes = 4
    /// Absolute ceiling; every stream cap is lower.
    public static let maximumFrameBytes = 65_536
    public static let envelopeKeys = ["body", "frameVersion", "type"]
    public static let maximumFormFrameBytes = 32_768
    public static let maximumFormFrameNodes = 512
    /// Counted by the runner over every form round, autofilled or not.
    public static let maximumFormRoundsPerAttempt = 16
    /// Exceeding it ends the attempt with `engineCrashed`.
    public static let maximumFramesPerAuthAttempt = 1_024
    /// Diagnostic lines kept by the app and the helper.
    public static let diagnosticRetainedLines = 16
    /// Sender obligation: the runner throttles its own diagnostics to this
    /// rate and drops the excess before writing. Receivers also drop
    /// diagnostics above it.
    public static let diagnosticFramesPerSecond = 8
    public static let diagnosticBurst = 16
    /// Hard budget per receiving stream over all frame types, charged when the
    /// length prefix is read; exceeding it is a protocol violation.
    public static let streamFramesPerSecond = 32
    public static let streamFrameBurst = 64
    /// The one addition to the frozen tunnel stream: an OpenVPN runner may send
    /// `metadata` after `up` without a `reconnecting`, when only the offer of
    /// all traffic differs from what it sent last. The helper takes this many
    /// at once and then one a second; above that both offers count as unclear
    /// until the next update that it takes, or the next reconnect. Only a server
    /// that changes its offer this often sees that, and unclear is no offer.
    public static let offerUpdatesPerSecond = 1
    public static let offerUpdateBurst = 4
    /// A further `reconnecting` inside any window is a protocol violation.
    public static let maximumReconnectCyclesPerWindow = 16
    public static let reconnectWindowSeconds = 600
    /// Secret chunking: canonical unpadded base64url, every chunk but the last
    /// exactly this many characters.
    public static let secretChunkCharacters = 4_096
    public static let secretChunkBytes = 3_072
    /// The descriptor numbers the launch shim moves inherited descriptors to.
    public static let socketDescriptor: Int32 = 3
    public static let tunnelDescriptor: Int32 = 4
    public static let identityDescriptor: Int32 = 5
    /// The OpenVPN runner's end of its channel to the app.
    public static let channelDescriptor: Int32 = 6
    public static let executableName = "io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
    public static let authModeArgument = "auth"
    public static let tunnelModeArgument = "tunnel"
}
