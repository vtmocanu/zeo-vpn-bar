#if DEBUG
import Foundation

enum AXObservationStage: String {
    case windows, productionText = "production-text", controlText = "control-text"
    case controlSafety = "control-safety", developmentApp = "development-app"
}

struct AXStageFailure: Error {
    let stage: AXObservationStage
    let cause: AXObservationFailure?
}

func withAXStage<T>(_ stage: AXObservationStage, _ body: () throws -> T) throws -> T {
    do { return try body() }
    catch { throw AXStageFailure(stage: stage, cause: error as? AXObservationFailure) }
}

func axFailureReason(_ error: any Error) -> String {
    if let failure = error as? AXStageFailure {
        return failure.stage.rawValue + ":" + (failure.cause.map { "AXObservationFailure." + $0.rawValue } ?? "unexpected-error")
    }
    if let failure = error as? AXObservationFailure { return "AXObservationFailure." + failure.rawValue }
    return "unexpected-error"
}

func axFixtureWindowIndices(_ titles: [String?]) -> (production: Int, control: Int)? {
    let production = titles.indices.filter { titles[$0] == AXFixtures.productionTitle }
    let control = titles.indices.filter { titles[$0] == AXFixtures.controlTitle }
    guard production.count == 1, control.count == 1 else { return nil }
    return (production[0], control[0])
}

/// Each invocation starts a fresh budget. Only transient missing/unavailable
/// observations are retried; unsafe text, limits and identity errors escape.
func awaitAXObservation<T>(timeout: Duration = .seconds(30), timeoutFailure: AXObservationFailure,
                          now: () -> ContinuousClock.Instant = { .now },
                          pause: () -> Void = { Thread.sleep(forTimeInterval: 0.1) },
                          attempt: () throws -> T?) throws -> T {
    let deadline = now().advanced(by: timeout)
    while now() < deadline {
        do { if let value = try attempt() { return value } }
        catch AXObservationFailure.missingExpectedText {}
        catch AXObservationFailure.unavailable {}
        pause()
    }
    throw timeoutFailure
}

func axObservationControls() throws {
    let production = AXFixtures.productionTitle, control = AXFixtures.controlTitle
    guard let windows = axFixtureWindowIndices([nil, control, "other", production]),
          windows.production == 3, windows.control == 1 else { throw AXObservationFailure.unavailable }
    for titles: [String?] in [[], [production], [control], [production, production, control], [production, control, control]] {
        guard axFixtureWindowIndices(titles) == nil else { throw AXObservationFailure.unavailable }
    }
    struct Hidden: Error, CustomStringConvertible {
        var description: String { "sentinel-AX-string" }
    }
    let stages: [(AXObservationStage, String)] = [(.windows, "windows"), (.productionText, "production-text"),
        (.controlText, "control-text"), (.controlSafety, "control-safety"), (.developmentApp, "development-app")]
    let causes: [(AXObservationFailure, String)] = [(.missingExpectedText, "missingExpectedText"), (.unsafeText, "unsafeText"),
        (.unavailable, "unavailable"), (.limit, "limit"), (.untrusted, "untrusted"), (.identity, "identity")]
    for (stage, name) in stages {
        for (cause, label) in causes {
            do {
                try withAXStage(stage) { throw cause }
                throw AXObservationFailure.unavailable
            } catch let failure as AXStageFailure {
                guard axFailureReason(failure) == name + ":AXObservationFailure." + label else { throw AXObservationFailure.unavailable }
            }
        }
        do {
            try withAXStage(stage) { throw Hidden() }
            throw AXObservationFailure.unavailable
        } catch let failure as AXStageFailure {
            guard axFailureReason(failure) == name + ":unexpected-error" else { throw AXObservationFailure.unavailable }
        }
    }
    guard axFailureReason(Hidden()) == "unexpected-error" else { throw AXObservationFailure.unavailable }
    var time = ContinuousClock.now
    let start = time
    // Window readiness consumes most of its budget; both text phases must
    // still get a complete independent budget rather than inherit its deadline.
    for _ in 0..<3 {
        let began = time
        let value: Int = try awaitAXObservation(timeout: .seconds(3), timeoutFailure: .missingExpectedText,
            now: { time }, pause: { time = time.advanced(by: .seconds(1)) }) {
                time < began.advanced(by: .seconds(2)) ? nil : 7
            }
        guard value == 7, time == began.advanced(by: .seconds(2)) else { throw AXObservationFailure.unavailable }
    }
    guard time == start.advanced(by: .seconds(6)) else { throw AXObservationFailure.unavailable }
    let defaultStart = time
    var defaultAttempts = 0
    do {
        let _: Int = try awaitAXObservation(timeoutFailure: .unavailable, now: { time },
            pause: { time = time.advanced(by: .seconds(10)) }) { defaultAttempts += 1; return nil }
        throw AXObservationFailure.identity
    } catch let failure as AXObservationFailure {
        guard failure == .unavailable, defaultAttempts == 3, time == defaultStart.advanced(by: .seconds(30)) else {
            throw AXObservationFailure.identity
        }
    }
    for timeoutFailure in [AXObservationFailure.unavailable, .missingExpectedText] {
        let began = time
        var attempts = 0
        do {
            let _: Int = try awaitAXObservation(timeout: .seconds(3), timeoutFailure: timeoutFailure,
                now: { time }, pause: { time = time.advanced(by: .seconds(1)) }) { attempts += 1; return nil }
            throw AXObservationFailure.identity
        } catch let failure as AXObservationFailure {
            guard failure == timeoutFailure, attempts == 3, time == began.advanced(by: .seconds(3)) else { throw AXObservationFailure.identity }
        }
    }
    for transient in [AXObservationFailure.unavailable, .missingExpectedText] {
        var attempts = 0
        let value: Int = try awaitAXObservation(timeoutFailure: .missingExpectedText, now: { time }, pause: {}) {
            attempts += 1
            if attempts == 1 { throw transient }
            return 7
        }
        guard value == 7, attempts == 2 else { throw AXObservationFailure.identity }
    }
    for fatal in [AXObservationFailure.unsafeText, .limit, .identity, .untrusted] {
        var pauses = 0
        do {
            let _: Int = try awaitAXObservation(timeoutFailure: .missingExpectedText, now: { time },
                pause: { pauses += 1; time = time.advanced(by: .seconds(31)) }) { throw fatal }
            throw AXObservationFailure.unavailable
        } catch let failure as AXObservationFailure {
            guard failure == fatal, pauses == 0 else { throw AXObservationFailure.unavailable }
        }
    }
}
#endif
