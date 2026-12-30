/// The fixed limits and version of the app control channel (PRD #8, #14,
/// #17, #19). The channel is same-user only. It reads status, logs and one
/// profile's settings that are not secret, connects and disconnects, creates
/// and renames profiles (the operations that change saved data), installs and removes the helper (the operations that
/// change system-wide state, through the app's own gated actions), and quits
/// the app as its menu does (which any same-user process can already do);
/// every value a peer sends is bounded before it is parsed.
public enum ControlContract {
    /// The only protocol version this build speaks. A frame with any other
    /// version is refused with ``ControlErrorCode/unsupportedVersion``.
    public static let version = 1

    /// How long the app waits for its own fresh helper read before it
    /// answers `status --refresh` with `timedOut` (never its earlier
    /// reading). The read is the app's ordinary one: a registration lookup
    /// and, when registered, an XPC negotiate and health exchange that carry
    /// no deadline of their own, and a helper launchd starts on demand
    /// answers later than a running one. So this is well above the plain
    /// request deadline, and the tool waits longer still.
    public static let freshStatusAnswerSeconds = 20

    /// The largest request frame body, in bytes, refused before it is
    /// parsed. Most requests are a few dozen bytes; a profile creation is the
    /// largest. This cap and the create field ceilings below are independent
    /// and both apply: a request can pass every field ceiling and still be
    /// too large.
    public static let maximumRequestBytes = 64 * 1024
    /// Profile creation transport ceilings. They only bound memory and are
    /// looser than the profile rules, which the app applies after
    /// normalization, so every rule violation still comes back as a field
    /// error rather than a malformed request.
    public static let maximumSpecFieldBytes = 1024
    public static let maximumSpecEndpoints = 32
    public static let maximumSpecPins = 8

    /// The largest response frame body, in bytes.
    public static let maximumResponseBytes = 1024 * 1024

    /// The most connections the app serves at once. Further connections get
    /// a ``ControlErrorCode/busy`` frame and are closed.
    public static let maximumConnections = 4

    /// How long the app waits for a connection's request frame.
    public static let requestReadTimeoutSeconds = 5

    /// How long one response frame may take to write before the app drops
    /// the connection (a reader that stopped reading).
    public static let responseWriteTimeoutSeconds = 5

    /// The most follow frames queued for one connection. When the reader
    /// falls behind, the oldest frames are dropped and the next delivered
    /// frame says how many were dropped.
    public static let maximumQueuedFollowFrames = 64

    /// The most profiles a status or logs answer may announce: the profile
    /// catalog's own limit, so a client never accumulates an unbounded
    /// answer. A test pins it to the catalog's constant.
    public static let maximumProfiles = 128

    /// How long a follow frame may take to arrive once its first byte has.
    public static let followFrameSeconds = 10

    /// The most bytes a profile selector (an ID or a display name) may hold.
    public static let maximumSelectorBytes = 256

    /// The directory under the per-user Darwin directory that holds the
    /// control socket.
    public static let directoryName = "io.github.vtmocanu.zeo-vpn-bar"

    /// Whether `text` is an attempt token as the app sends it: a UUID in its
    /// canonical lowercase form (8-4-4-4-12 hexadecimal digits). Tokens are
    /// opaque; this only bounds what a request may carry.
    public static func isAttemptToken(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard bytes.count == 36 else { return false }
        for (index, byte) in bytes.enumerated() {
            if [8, 13, 18, 23].contains(index) {
                guard byte == UInt8(ascii: "-") else { return false }
            } else {
                guard (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
                    || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(byte) else { return false }
            }
        }
        return true
    }

    /// The control socket's file name.
    public static let socketName = "control.sock"

    /// The lock file whose exclusive lock marks the process serving the
    /// endpoint.
    public static let lockName = "control.lock"
}
