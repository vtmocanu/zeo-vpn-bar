import Testing
import VPNCore
import VPNRuntime

private let eligible: [RuntimeFailureCause] = [
    .gatewayUnreachable, .nameNotAnswered, .serverNotAnswering, .serverLost, .gatewayRouteUnusable, .stoppedPassingData, .ipChangedOnReconnect,
    .networkSettingsChanged,
]

private let ineligible: [RuntimeFailureCause] = [
    .authenticationRejected, .helperDenied(.leaseIntentNotRecorded), .helperDenied(.helper(.unavailable)),
    .timedOut(.connecting), .timedOut(.disconnecting), .processExited(status: nil), .processExited(status: 1),
    .cleanupFailed, .credentialStoreFailure(status: -1), .pinMismatch, .samlRequired, .unsupportedForm,
    .runnerUntrusted, .interfaceUnavailable, .identityUnavailable, .identityFileFailed, .certificatePassphrase, .launchFailed,
    .engineCrashed, .engineExited, .helperStopped, .invalidMetadata, .sessionRejected, .invalidAuthResult,
    .importUnusable, .keychainLocked, .keyPassphrase, .helperTooOld, .serverCertificate, .clientCertificate, .noCommonCipher, .serverTooOld, .serverCompression,
    .handshakeFailed, .serverEnded,
    .exclusionUnreadable(range: "a.example.com"),
]

private func report(
    _ cause: RuntimeFailureCause?, connectedFor: Duration? = .seconds(1), cleanup: AttemptEndReport.Cleanup = .confirmed,
    id: AttemptID = AttemptID()
) -> AttemptEndReport {
    AttemptEndReport(attemptID: id, cause: cause, connectedFor: connectedFor, cleanup: cleanup)
}

private func decide(
    _ report: AttemptEndReport, triesUsed: Int? = nil,
    limit: ReconnectPolicy.HourlyLimit? = nil
) -> ReconnectPolicy.Decision {
    ReconnectPolicy.decide(report: report, triesUsed: triesUsed, limit: { _ in limit })
}

@Test(arguments: eligible)
func anEstablishedConnectionThatEndsWithAnEligibleCauseIsRetried(cause: RuntimeFailureCause) {
    #expect(decide(report(cause)) == .retry(number: 1, delay: .seconds(2)))
}

@Test(arguments: [RuntimeFailureCause.networkApplyFailed, .routeSliceBusy])
func aRouteFailureOrAnIncompatibleConnectionStops(cause: RuntimeFailureCause) {
    #expect(decide(report(cause)) == .stop(.causeNotEligible(cause)))
    #expect(decide(report(cause, connectedFor: nil), triesUsed: 1) == .stop(.causeNotEligible(cause)))
}

/// The server may have ended it on purpose, and both may need a person.
@Test(arguments: [RuntimeFailureCause.serverEnded, .handshakeFailed])
func anEndByTheServerIsNotFollowedByAnAutomaticTry(cause: RuntimeFailureCause) {
    #expect(!ReconnectPolicy.isEligible(cause))
    #expect(decide(report(cause)) == .stop(.causeNotEligible(cause)))
}

@Test(arguments: ineligible)
func everyOtherCauseStops(cause: RuntimeFailureCause) {
    #expect(decide(report(cause)) == .stop(.causeNotEligible(cause)))
    #expect(decide(report(cause, connectedFor: nil), triesUsed: 1) == .stop(.causeNotEligible(cause)))
}

@Test
func anEndTheUserAskedForIsNeverRetriedAndHasNoReason() {
    for cause in [nil, RuntimeFailureCause.userCancelled] {
        #expect(decide(report(cause)) == .none)
        #expect(decide(report(cause), triesUsed: 2) == .none)
    }
}

@Test
func anAttemptThatNeverConnectedStartsNoSequenceButATryContinuesOne() {
    let end = report(.gatewayUnreachable, connectedFor: nil)
    #expect(decide(end) == .none)
    #expect(decide(end, triesUsed: 1) == .retry(number: 2, delay: .seconds(5)))
}

@Test
func anUnconfirmedCleanupStops() {
    #expect(decide(report(.gatewayUnreachable, cleanup: .unconfirmed)) == .stop(.cleanupUnconfirmed))
}

@Test
func theScheduleIsFiveTriesThenStops() {
    let end = report(.gatewayUnreachable, connectedFor: nil)
    let decisions = (0...5).map { decide(end, triesUsed: $0) }
    #expect(decisions == [
        .retry(number: 1, delay: .seconds(2)), .retry(number: 2, delay: .seconds(5)),
        .retry(number: 3, delay: .seconds(15)), .retry(number: 4, delay: .seconds(30)),
        .retry(number: 5, delay: .seconds(60)), .stop(.triesUsed),
    ])
}

@Test
func onlyTenMinutesOfConnectionResetTheCount() {
    let short = report(.gatewayUnreachable, connectedFor: .seconds(599))
    #expect(decide(short, triesUsed: 4) == .retry(number: 5, delay: .seconds(60)))
    #expect(decide(short, triesUsed: 5) == .stop(.triesUsed))
    let stable = report(.gatewayUnreachable, connectedFor: .seconds(600))
    #expect(decide(stable, triesUsed: 5) == .retry(number: 1, delay: .seconds(2)))
}

@Test
func anHourlyLimitStopsAndIsAskedForTheDueTime() {
    var asked: [Duration] = []
    let decision = ReconnectPolicy.decide(
        report: report(.gatewayUnreachable), triesUsed: 2,
        limit: { asked.append($0); return .tries }
    )
    #expect(decision == .stop(.hourlyLimit(.tries)))
    #expect(asked == [.seconds(15)])
}

// MARK: Hourly counts

private let start = ContinuousClock.now

/// Records tries that each ended without reaching a server.
private func ledger(unreachableTries count: Int) -> ReconnectTryLedger {
    var ledger = ReconnectTryLedger()
    for _ in 0..<count {
        let id = AttemptID()
        ledger.recordStart(id, at: start)
        ledger.settle(report(.gatewayUnreachable, connectedFor: nil, id: id))
    }
    return ledger
}

@Test
func tenTriesInARollingHourAreTheLimit() {
    #expect(ledger(unreachableTries: 9).limit(at: start) == nil)
    let full = ledger(unreachableTries: 10)
    #expect(full.limit(at: start.advanced(by: .seconds(3_599))) == .tries)
    #expect(full.limit(at: start.advanced(by: .seconds(3_600))) == nil)
}

@Test
func twoSignInAttemptsInARollingHourAreTheLimit() {
    var ledger = ReconnectTryLedger()
    ledger.recordStart(AttemptID(), at: start)
    #expect(ledger.limit(at: start) == nil)
    ledger.recordStart(AttemptID(), at: start.advanced(by: .seconds(60)))
    #expect(ledger.limit(at: start.advanced(by: .seconds(3_599))) == .signInAttempts)
    #expect(ledger.limit(at: start.advanced(by: .seconds(3_600))) == nil)
}

/// It may have got the password.
@Test func aTryWhoseServerWasLostCountsAsASignIn() {
    var ledger = ReconnectTryLedger()
    for _ in 0..<2 {
        let id = AttemptID()
        ledger.recordStart(id, at: start)
        ledger.settle(report(.serverLost, connectedFor: nil, id: id))
    }
    #expect(ledger.limit(at: start) == .signInAttempts)
}

@Test(arguments: [RuntimeFailureCause.gatewayUnreachable, .nameNotAnswered, .serverNotAnswering, .gatewayRouteUnusable, .certificatePassphrase])
func anEndBeforeThePasswordIsRefundedOnlyBeforeAuthenticated(cause: RuntimeFailureCause) {
    func limitAfterTwo(_ end: (inout ReconnectTryLedger, AttemptID) -> Void) -> ReconnectPolicy.HourlyLimit? {
        var ledger = ReconnectTryLedger()
        for _ in 0..<2 {
            let id = AttemptID()
            ledger.recordStart(id, at: start)
            end(&ledger, id)
        }
        return ledger.limit(at: start)
    }
    #expect(limitAfterTwo { $0.settle(report(cause, connectedFor: nil, id: $1)) } == nil)
    #expect(limitAfterTwo {
        $0.markAuthenticated($1)
        $0.settle(report(cause, connectedFor: nil, id: $1))
    } == .signInAttempts)
    #expect(limitAfterTwo { $0.settle(report(cause, id: $1)) } == .signInAttempts)
}

@Test
func anUnclearOrMissingEndStaysCountedAndARefusedTryIsNot() {
    var ledger = ReconnectTryLedger()
    let exited = AttemptID()
    ledger.recordStart(exited, at: start)
    ledger.settle(report(.engineExited, connectedFor: nil, id: exited))
    let refused = AttemptID()
    ledger.recordStart(refused, at: start)
    ledger.removeRefused(refused)
    #expect(ledger.limit(at: start) == nil)
    ledger.recordStart(AttemptID(), at: start)
    #expect(ledger.limit(at: start) == .signInAttempts)
}
