#if DEBUG
import Foundation

enum AXObservationStage: String {
    case windows, productionText = "production-text", controlText = "control-text"
    case controlSafety = "control-safety", developmentApp = "development-app"
    case editorTabs = "editor-tabs"
}

struct AXStageFailure: Error {
    let stage: AXObservationStage
    let cause: AXObservationFailure?
    let missingRequired: AXMissingRequiredValues?
    let readFailure: AXReadFailure?
    let unobservedRead: AXUnobservedProductionRead?
    init(stage: AXObservationStage, cause: AXObservationFailure?, missingRequired: AXMissingRequiredValues? = nil,
         readFailure: AXReadFailure? = nil, unobservedRead: AXUnobservedProductionRead? = nil) {
        self.stage = stage; self.cause = cause; self.missingRequired = missingRequired
        self.readFailure = readFailure
        self.unobservedRead = unobservedRead
    }
}

/// Only fixture indices survive a failed observation, never observed AX text.
struct AXMissingRequiredValues: Error {
    let indices: [Int]
    let elements: Int
    let strings: Int
    init(observed: [String], elements: Int) throws {
        guard (1...4096).contains(elements), observed.count <= 32_768 else { throw AXObservationFailure.limit }
        self.elements = elements; strings = observed.count
        indices = AXFixtures.requiredValues.indices.filter { index in
            !observed.contains(where: { $0.contains(AXFixtures.requiredValues[index]) })
        }
    }
}

func withAXStage<T>(_ stage: AXObservationStage, _ body: () throws -> T) throws -> T {
    do { return try body() }
    catch let unobserved as AXUnobservedProductionRead {
        throw AXStageFailure(stage: stage, cause: .missingExpectedText, unobservedRead: unobserved)
    }
    catch let failure as AXReadFailure {
        throw AXStageFailure(stage: stage, cause: .unavailable, readFailure: failure)
    }
    catch let missing as AXMissingRequiredValues {
        throw AXStageFailure(stage: stage, cause: .missingExpectedText, missingRequired: missing)
    }
    catch { throw AXStageFailure(stage: stage, cause: error as? AXObservationFailure) }
}

func axFailureReason(_ error: any Error) -> String {
    if let failure = error as? AXStageFailure {
        let label = failure.stage.rawValue + ":" + (failure.cause.map { "AXObservationFailure." + $0.rawValue } ?? "unexpected-error")
        if let missing = failure.missingRequired {
            return label + ":last-snapshot-missing-required-indices-" + missing.indices.map(String.init).joined(separator: "-")
                + ":elements-" + String(missing.elements) + ":strings-" + String(missing.strings)
        }
        if failure.stage == .productionText && failure.cause == .missingExpectedText {
            return label + ":required-indices-unobserved" + (failure.unobservedRead.map { ":" + $0.label }
                ?? failure.readFailure.map { ":" + $0.label } ?? "")
        }
        return label + (failure.readFailure.map { ":" + $0.label } ?? "")
    }
    if let failure = error as? AXObservationFailure { return "AXObservationFailure." + failure.rawValue }
    return "unexpected-error"
}

/// Preserve the last completed snapshot's missing indices across transient AX
/// read failures. Safety errors escape immediately, without index diagnostics.
func awaitAXProductionText<T>(timeout: Duration = .seconds(30),
                             now: () -> ContinuousClock.Instant = { .now },
                             pause: () -> Void = { Thread.sleep(forTimeInterval: 0.1) },
                             read: () throws -> T, strings: (T) -> [String], elements: (T) -> Int) throws -> T {
    var lastMissing: AXMissingRequiredValues?
    var readHistory = AXReadHistory()
    do {
        return try awaitAXObservation(timeout: timeout, timeoutFailure: .missingExpectedText, now: now, pause: pause) {
            let snapshot: T
            do { snapshot = try read() }
            catch let attempt as AXFailedReadAttempt {
                try readHistory.record(attempt)
                throw AXObservationFailure.unavailable
            }
            catch let failure as AXReadFailure {
                try readHistory.record(failure)
                throw AXObservationFailure.unavailable
            }
            let values = strings(snapshot)
            do { try AXTextPolicy.requireProduction(values) }
            catch AXObservationFailure.missingExpectedText {
                lastMissing = try AXMissingRequiredValues(observed: values, elements: elements(snapshot))
                throw AXObservationFailure.missingExpectedText
            }
            return snapshot
        }
    } catch AXObservationFailure.missingExpectedText {
        if let lastMissing { throw lastMissing }
        if let lastReadFailure = readHistory.last {
            throw AXUnobservedProductionRead(lastFailure: lastReadFailure, failedReads: readHistory.count,
                sameReportedSite: readHistory.sameReportedSite, sites: readHistory.sites)
        }
        throw AXObservationFailure.missingExpectedText
    }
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
        catch is AXReadFailure {}
        pause()
    }
    throw timeoutFailure
}

func axObservationControls() throws {
    try axDocumentedAttributeControls()
    try axMissingRequiredControls()
    try axReadFailureControls()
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
        (.controlText, "control-text"), (.controlSafety, "control-safety"), (.developmentApp, "development-app"),
        (.editorTabs, "editor-tabs")]
    let causes: [(AXObservationFailure, String)] = [(.missingExpectedText, "missingExpectedText"), (.unsafeText, "unsafeText"),
        (.unavailable, "unavailable"), (.limit, "limit"), (.untrusted, "untrusted"), (.identity, "identity")]
    for (stage, name) in stages {
        for (cause, label) in causes {
            do {
                try withAXStage(stage) { throw cause }
                throw AXObservationFailure.unavailable
            } catch let failure as AXStageFailure {
                let suffix = stage == .productionText && cause == .missingExpectedText ? ":required-indices-unobserved" : ""
                guard axFailureReason(failure) == name + ":AXObservationFailure." + label + suffix else { throw AXObservationFailure.unavailable }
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

func axMissingRequiredControls() throws {
    let required = AXFixtures.requiredValues
    guard required.count == 24, try AXMissingRequiredValues(observed: required, elements: 3).indices.isEmpty else {
        throw AXObservationFailure.identity
    }
    for count in [-1, 0, 4097] {
        do { _ = try AXMissingRequiredValues(observed: required, elements: count); throw AXObservationFailure.identity }
        catch AXObservationFailure.limit {}
    }
    do {
        _ = try AXMissingRequiredValues(observed: Array(repeating: "", count: 32_769), elements: 3)
        throw AXObservationFailure.identity
    } catch AXObservationFailure.limit {}
    let prefix = "production-text:AXObservationFailure.missingExpectedText:last-snapshot-missing-required-indices-"
    let selections = required.indices.map { [$0] } + [[0, 7, 14], Array(required.indices)]
    for removed in selections {
        var time = ContinuousClock.now
        var reads = 0
        let values = required.enumerated().filter { !removed.contains($0.offset) }.map(\.element)
        do {
            let _: [String] = try withAXStage(.productionText) {
                try awaitAXProductionText(timeout: .seconds(3), now: { time },
                    pause: { time = time.advanced(by: .seconds(1)) }, read: {
                        reads += 1
                        // A later unavailable read must not erase the completed
                        // snapshot's missing indices or invent unobserved ones.
                        if reads > 1 { throw AXObservationFailure.unavailable }
                        return values
                    }, strings: { $0 }, elements: { _ in 3 })
            }
            throw AXObservationFailure.identity
        } catch let failure as AXStageFailure {
            guard failure.cause == .missingExpectedText, failure.missingRequired?.indices == removed,
                  axFailureReason(failure) == prefix + removed.map(String.init).joined(separator: "-")
                    + ":elements-3:strings-" + String(values.count), reads == 3 else {
                throw AXObservationFailure.identity
            }
        }
    }
    var time = ContinuousClock.now
    var reads = 0
    do {
        let _: [String] = try withAXStage(.productionText) {
            try awaitAXProductionText(timeout: .seconds(3), now: { time },
                pause: { time = time.advanced(by: .seconds(1)) }, read: { () throws -> [String] in
                    throw AXObservationFailure.unavailable
                }, strings: { $0 }, elements: { _ in 3 })
        }
        throw AXObservationFailure.identity
    } catch let failure as AXStageFailure {
        guard failure.missingRequired == nil,
              axFailureReason(failure) == "production-text:AXObservationFailure.missingExpectedText:required-indices-unobserved" else {
            throw AXObservationFailure.identity
        }
    }
    // The latest completed snapshot replaces, rather than unions, earlier
    // missing sets. No single snapshot with omissions may be accepted.
    do {
        let _: [String] = try withAXStage(.productionText) {
            try awaitAXProductionText(timeout: .seconds(3), now: { time },
                pause: { time = time.advanced(by: .seconds(1)) }, read: {
                    reads += 1
                    return required.enumerated().filter { $0.offset != (reads == 1 ? 0 : 14) }.map(\.element)
                }, strings: { $0 }, elements: { _ in 3 })
        }
        throw AXObservationFailure.identity
    } catch let failure as AXStageFailure {
        guard failure.missingRequired?.indices == [14],
              axFailureReason(failure) == prefix + "14:elements-3:strings-" + String(required.count - 1) else { throw AXObservationFailure.identity }
    }
    let successful: [String] = try awaitAXProductionText(now: { time }, pause: {}, read: { required }, strings: { $0 }, elements: { _ in 3 })
    guard successful == required else { throw AXObservationFailure.identity }
    var unsafePauses = 0
    do {
        let _: [String] = try withAXStage(.productionText) {
            try awaitAXProductionText(now: { time }, pause: { unsafePauses += 1; time = time.advanced(by: .seconds(31)) },
                read: { required + [AXFixtures.rawMessage] }, strings: { $0 }, elements: { _ in 3 })
        }
        throw AXObservationFailure.identity
    } catch let failure as AXStageFailure {
        guard failure.cause == .unsafeText, failure.missingRequired == nil, unsafePauses == 0,
              axFailureReason(failure) == "production-text:AXObservationFailure.unsafeText" else { throw AXObservationFailure.identity }
    }
}
#endif
