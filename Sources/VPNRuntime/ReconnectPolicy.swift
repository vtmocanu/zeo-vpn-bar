import VPNCore

/// Decides whether an ended attempt is followed by an automatic one. Pure: it
/// takes no clock and starts nothing.
public enum ReconnectPolicy {
    /// The delay before each try of a sequence. Its count is the try limit.
    public static let delays: [Duration] = [.seconds(2), .seconds(5), .seconds(15), .seconds(30), .seconds(60)]
    public static var maximumTries: Int { delays.count }
    /// A connection that stayed up this long starts the count again.
    public static let stableConnection: Duration = .seconds(10 * 60)

    public static let hourlyWindow: Duration = .seconds(60 * 60)
    public static let maximumTriesPerHour = 10
    /// Automatic attempts that may have used the password. An attempt can
    /// send more than one sign-in request, and the app cannot count those.
    public static let maximumSignInAttemptsPerHour = 2

    public enum StopReason: Equatable, Sendable {
        case causeNotEligible(RuntimeFailureCause)
        case cleanupUnconfirmed
        case triesUsed
        case hourlyLimit(HourlyLimit)
    }

    public enum HourlyLimit: Equatable, Sendable {
        case tries
        case signInAttempts
    }

    public enum Decision: Equatable, Sendable {
        /// Start try `number` (from 1) after `delay`.
        case retry(number: Int, delay: Duration)
        case stop(StopReason)
        /// Automatic reconnect does not apply: nothing dropped.
        case none
    }

    /// - Parameters:
    ///   - triesUsed: tries of the sequence the attempt belongs to, or nil
    ///     when it belongs to none.
    ///   - limit: the hourly limit a try would meet when it is due, given
    ///     its delay.
    public static func decide(
        report: AttemptEndReport,
        triesUsed: Int?,
        limit: (_ delay: Duration) -> HourlyLimit?
    ) -> Decision {
        guard let cause = report.cause, cause != .userCancelled else { return .none }
        guard triesUsed != nil || report.reachedConnected else { return .none }
        guard isEligible(cause) else { return .stop(.causeNotEligible(cause)) }
        guard report.cleanup == .confirmed else { return .stop(.cleanupUnconfirmed) }

        let wasStable = report.connectedFor.map { $0 >= stableConnection } ?? false
        let used = wasStable ? 0 : triesUsed ?? 0
        guard used < maximumTries else { return .stop(.triesUsed) }
        let delay = delays[used]
        if let reached = limit(delay) { return .stop(.hourlyLimit(reached)) }
        return .retry(number: used + 1, delay: delay)
    }

    /// Only classified transport and address-change failures. There is no
    /// default case, so a new cause must be classified here before it builds.
    public static func isEligible(_ cause: RuntimeFailureCause) -> Bool {
        switch cause {
        case .gatewayUnreachable, .nameNotAnswered, .serverNotAnswering, .serverLost, .gatewayRouteUnusable, .stoppedPassingData, .ipChangedOnReconnect,
             .networkSettingsChanged:
            return true
        case .userCancelled, .authenticationRejected, .helperDenied, .timedOut, .processExited, .cleanupFailed,
             .credentialStoreFailure, .pinMismatch, .samlRequired, .unsupportedForm, .runnerUntrusted,
             .interfaceUnavailable, .identityUnavailable, .identityFileFailed, .certificatePassphrase, .launchFailed, .engineCrashed,
             .engineExited, .helperStopped, .invalidMetadata, .sessionRejected, .invalidAuthResult,
             .importUnusable, .keychainLocked, .keyPassphrase, .helperTooOld, .serverCertificate, .clientCertificate, .noCommonCipher,
             .serverTooOld, .serverCompression, .handshakeFailed, .serverEnded, .exclusionUnreadable:
            return false
        // Lost or refused routes, or another connection in the way: trying
        // again by itself could repeat it or fight over the routes.
        case .networkApplyFailed, .routeSliceBusy:
            return false
        }
    }

    /// Whether a try that ended this way before `authenticated` never sent the
    /// password. During sign-in these causes are returned only when no
    /// candidate reached a certificate decision, which comes first. The client
    /// certificate is opened before any sign-in, too. A server that was lost may
    /// have got the password, so that try counts as a sign-in.
    static func endedBeforePassword(_ cause: RuntimeFailureCause?) -> Bool {
        [.gatewayUnreachable, .nameNotAnswered, .serverNotAnswering, .gatewayRouteUnusable, .certificatePassphrase].contains(cause)
    }
}

/// The automatic tries one profile started in the last hour. Kept outside the
/// retry sequence, so cancelling one neither resets nor inflates the counts.
public struct ReconnectTryLedger: Sendable {
    private struct Entry: Sendable {
        let attemptID: AttemptID
        let start: ContinuousClock.Instant
        var authenticated = false
        var countsAsSignIn = true
    }

    private var entries: [Entry] = []

    public init() {}

    /// Every try counts as a sign-in attempt until its end proves otherwise.
    public mutating func recordStart(_ attemptID: AttemptID, at now: ContinuousClock.Instant) {
        entries.removeAll { !Self.isRecent($0, at: now) }
        entries.append(Entry(attemptID: attemptID, start: now))
    }

    /// The runtime refused the try, so no attempt existed.
    public mutating func removeRefused(_ attemptID: AttemptID) {
        entries.removeAll { $0.attemptID == attemptID }
    }

    public mutating func markAuthenticated(_ attemptID: AttemptID) {
        guard let index = entries.firstIndex(where: { $0.attemptID == attemptID }) else { return }
        entries[index].authenticated = true
    }

    /// Gives the sign-in charge back when the end proves that no password
    /// was sent. Without such a report the charge stays for the hour.
    public mutating func settle(_ report: AttemptEndReport) {
        guard let index = entries.firstIndex(where: { $0.attemptID == report.attemptID }) else { return }
        if !entries[index].authenticated, !report.reachedConnected,
           ReconnectPolicy.endedBeforePassword(report.cause) {
            entries[index].countsAsSignIn = false
        }
    }

    /// The limit a try started at `instant` would meet, if any.
    public func limit(at instant: ContinuousClock.Instant) -> ReconnectPolicy.HourlyLimit? {
        let recent = entries.filter { Self.isRecent($0, at: instant) }
        if recent.count(where: \.countsAsSignIn) >= ReconnectPolicy.maximumSignInAttemptsPerHour {
            return .signInAttempts
        }
        return recent.count >= ReconnectPolicy.maximumTriesPerHour ? .tries : nil
    }

    private static func isRecent(_ entry: Entry, at now: ContinuousClock.Instant) -> Bool {
        entry.start.duration(to: now) < ReconnectPolicy.hourlyWindow
    }
}
