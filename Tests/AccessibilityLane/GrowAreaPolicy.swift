#if DEBUG
import ApplicationServices
import Foundation

/// Enabled only for fixture-window snapshot roots. SDK AXAttributeConstants.h
/// documents AXGrowArea as an element reference, not text; it is not traversed.
final class AXGrowAreaSkips {
    private(set) var count = 0
    func tolerate(operation: AXReadOperation, code: AXError, attribute: String, depth: Int) throws -> Bool {
        guard operation == .attributeValue, code == .failure, attribute == kAXGrowAreaAttribute, depth == 0 else { return false }
        guard count < 32_768 else { throw AXObservationFailure.limit }
        count += 1
        return true
    }
    var label: String { "tolerated-AXGrowArea-failure-" + String(count) }
    func report(_ emit: (String, String, String) -> Void = axReport) {
        emit("accessibility-coverage", "observed", label)
    }
}

func axGrowAreaPolicyControls() throws {
    let root = AXUIElementCreateSystemWide()
    var operations = AXReadOperations()
    operations.setTimeout = { _, _ in .success }
    operations.names = { _, output in output.pointee = [kAXGrowAreaAttribute, kAXTitleAttribute] as CFArray; return .success }
    operations.value = { _, name, output in
        if name as String == kAXGrowAreaAttribute { return .failure }
        if name as String == kAXTitleAttribute { output.pointee = "synthetic-title" as CFString; return .success }
        return .noValue
    }
    let skips = AXGrowAreaSkips()
    let snapshot = try AXSnapshot.measuredRead(root, operations: operations, skips: skips)
    guard snapshot.strings == ["synthetic-title"], skips.count == 1,
          skips.label == "tolerated-AXGrowArea-failure-1" else { throw AXObservationFailure.identity }
    var reported = ""
    skips.report { caseID, status, reason in reported = caseID + ":" + status + ":" + reason }
    guard reported == "accessibility-coverage:observed:tolerated-AXGrowArea-failure-1" else { throw AXObservationFailure.identity }
    // An independent text failure still rejects the snapshot after the skip.
    var fatal = operations
    fatal.value = { _, name, _ in name as String == kAXChildrenAttribute ? .noValue : .failure }
    do { _ = try AXSnapshot.measuredRead(root, operations: fatal, skips: skips); throw AXObservationFailure.identity }
    catch is AXFailedReadAttempt {
        guard skips.count == 2, skips.label == "tolerated-AXGrowArea-failure-2" else { throw AXObservationFailure.identity }
        skips.report { _, _, reason in reported = reason }
        guard reported == "tolerated-AXGrowArea-failure-2" else { throw AXObservationFailure.identity }
    }
    let controls: [(AXReadOperation, AXError, String, Int)] = [
        (.setTimeout, .failure, kAXGrowAreaAttribute, 0), (.attributeNames, .failure, kAXGrowAreaAttribute, 0),
        (.attributeValue, .cannotComplete, kAXGrowAreaAttribute, 0), (.attributeValue, .illegalArgument, kAXGrowAreaAttribute, 0),
        (.attributeValue, .notImplemented, kAXGrowAreaAttribute, 0), (.attributeValue, .failure, "AXGrowAreas", 0),
        (.attributeValue, .failure, "axGrowArea", 0), (.attributeValue, .failure, "AXGrowArea ", 0),
        (.attributeValue, .failure, kAXGrowAreaAttribute, 1), (.attributeValue, .failure, kAXTitleAttribute, 0),
    ]
    for (operation, code, name, depth) in controls {
        let counter = AXGrowAreaSkips()
        guard try !counter.tolerate(operation: operation, code: code, attribute: name, depth: depth), counter.count == 0 else {
            throw AXObservationFailure.identity
        }
        do { _ = try AXReadFailure.check(code, operation: operation, attribute: name, depth: depth); throw AXObservationFailure.identity }
        catch is AXReadFailure {}
    }
    for code in [AXError.invalidUIElement, .invalidUIElementObserver, .actionUnsupported, .notificationUnsupported,
                 .notificationAlreadyRegistered, .notificationNotRegistered, .apiDisabled, .parameterizedAttributeUnsupported, .notEnoughPrecision] {
        let counter = AXGrowAreaSkips()
        guard try !counter.tolerate(operation: .attributeValue, code: code, attribute: kAXGrowAreaAttribute, depth: 0) else {
            throw AXObservationFailure.identity
        }
        do { _ = try AXReadFailure.check(code, operation: .attributeValue, attribute: kAXGrowAreaAttribute, depth: 0); throw AXObservationFailure.identity }
        catch is AXReadFailure {}
    }
    for code in [AXError.noValue, .attributeUnsupported] {
        let counter = AXGrowAreaSkips()
        guard try !counter.tolerate(operation: .attributeValue, code: code, attribute: kAXGrowAreaAttribute, depth: 0),
              try !AXReadFailure.check(code, operation: .attributeValue, attribute: kAXGrowAreaAttribute, depth: 0), counter.count == 0 else {
            throw AXObservationFailure.identity
        }
    }
    // Diagnostic probing keeps its strict error policy and does not add skips.
    let probe = AXSnapshot.probeFailureSites(root, operations: operations)
    guard probe.entries.contains("attribute-value:AXError-failure:attribute-AXGrowArea"), skips.count == 2 else {
        throw AXObservationFailure.identity
    }
}
#endif
