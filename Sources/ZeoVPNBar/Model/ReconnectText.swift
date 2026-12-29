import VPNRuntime

/// The one wording of automatic reconnect, for the app and the command line.
enum ReconnectText {
    static func status(_ status: ReconnectStatus, at now: ContinuousClock.Instant) -> String {
        switch status {
        case .waiting(let number, let next):
            let seconds = seconds(until: next, from: now)
            return progress(number) + (seconds > 0 ? ", in \(seconds) s" : "")
        case .trying(let number): return progress(number)
        case .stopped(let reason): return stopped(reason)
        }
    }

    /// Whole seconds, rounded up; 0 once the time has passed.
    static func seconds(until next: ContinuousClock.Instant, from now: ContinuousClock.Instant) -> Int {
        let left = now.duration(to: next)
        guard left > .zero else { return 0 }
        let (seconds, fraction) = left.components
        return Int(seconds) + (fraction > 0 ? 1 : 0)
    }

    static func progress(_ number: Int) -> String {
        "Reconnecting, try \(number) of \(ReconnectPolicy.maximumTries)"
    }

    /// The reason beside a state line that already names the failure.
    static func note(_ reason: ReconnectStop) -> String {
        if case .policy(.causeNotEligible) = reason { return "Not reconnecting automatically after this failure" }
        return stopped(reason)
    }

    static func stopped(_ reason: ReconnectStop) -> String {
        switch reason {
        case .policy(.triesUsed):
            return "Gave up after \(ReconnectPolicy.maximumTries) tries"
        case .policy(.hourlyLimit(.tries)):
            return "Stopped reconnecting: \(ReconnectPolicy.maximumTriesPerHour) automatic tries within an hour"
        case .policy(.hourlyLimit(.signInAttempts)):
            return "Stopped reconnecting: \(ReconnectPolicy.maximumSignInAttemptsPerHour) automatic sign-in attempts within an hour"
        case .policy(.cleanupUnconfirmed):
            return "Not reconnecting: cleanup of the last connection is not confirmed"
        case .policy(.causeNotEligible(let cause)):
            return "Not reconnecting: " + RuntimeText.failure(cause)
        case .needsUser:
            return "Stopped reconnecting: the sign-in needs you"
        case .connectUnavailable(let control):
            return "Stopped reconnecting: " + unavailable(control)
        case .refused:
            return "Stopped reconnecting: the new connection could not start"
        }
    }

    private static func unavailable(_ control: ConnectControl) -> String {
        switch control {
        case .notInstalled(let backend): return UIText.backend(backend) + " engine not installed"
        case .unavailable(let reason): return reason.text
        case .connect, .disconnect, .cancel: return "the profile already has an attempt"
        }
    }
}
