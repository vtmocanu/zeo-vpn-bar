/// Deadlines for the phases the runtime bounds. Waiting for the user or for
/// Keychain access is never bounded (PRD "Wait for Keychain access").
///
/// Timeouts fail closed: any value below ``minimum`` (one second), including
/// zero or a negative value, clamps to ``minimum`` rather than meaning "no
/// timeout".
public struct RuntimeTimeouts: Equatable, Sendable {
    public static let minimum: Duration = .seconds(1)
    public static let `default` = RuntimeTimeouts(connect: .seconds(60), disconnect: .seconds(15))

    public let connect: Duration
    public let disconnect: Duration

    public init(connect: Duration, disconnect: Duration) {
        self.connect = max(connect, Self.minimum)
        self.disconnect = max(disconnect, Self.minimum)
    }
}
