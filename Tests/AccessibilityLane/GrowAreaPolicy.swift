#if DEBUG
import ApplicationServices
import Foundation

/// The two approved window levels: fixture root or development-app child.
/// SDK AXAttributeConstants.h documents AXGrowArea as an untraversed element reference.
enum AXGrowAreaScope { case fixtureWindow, developmentWindow }
final class AXGrowAreaSkips {
    private(set) var count = 0
    private(set) var textualContextCount = 0
    private let scope: AXGrowAreaScope
    init(scope: AXGrowAreaScope = .fixtureWindow) { self.scope = scope }
    func tolerate(operation: AXReadOperation, code: AXError, attribute: String, depth: Int) throws -> Bool {
        if operation == .attributeValue, code == .failure, attribute == "AXTextualContext", (0...64).contains(depth) {
            guard textualContextCount < 32_768 else { throw AXObservationFailure.limit }
            textualContextCount += 1
            return true
        }
        let allowedDepth = scope == .fixtureWindow ? 0 : 1
        guard operation == .attributeValue, code == .failure, attribute == kAXGrowAreaAttribute, depth == allowedDepth else { return false }
        guard count < 32_768 else { throw AXObservationFailure.limit }
        count += 1
        return true
    }
    var label: String {
        (scope == .fixtureWindow ? "tolerated-AXGrowArea-failure-" : "tolerated-development-AXGrowArea-failure-") + String(count)
    }
    func report(_ emit: (String, String, String) -> Void = axReport) {
        emit("accessibility-coverage", "observed", label)
        emit("accessibility-coverage", "observed", textualContextLabel)
    }
    var textualContextLabel: String {
        (scope == .fixtureWindow ? "tolerated-AXTextualContext-failure-" : "tolerated-development-AXTextualContext-failure-")
            + String(textualContextCount)
    }
}

func axGrowAreaPolicyControls() throws {
    try axDevelopmentGrowAreaControls()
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
    skips.report { caseID, status, reason in if reason.contains("AXGrowArea") { reported = caseID + ":" + status + ":" + reason } }
    guard reported == "accessibility-coverage:observed:tolerated-AXGrowArea-failure-1" else { throw AXObservationFailure.identity }
    // An independent text failure still rejects the snapshot after the skip.
    var fatal = operations
    fatal.value = { _, name, _ in name as String == kAXChildrenAttribute ? .noValue : .failure }
    do { _ = try AXSnapshot.measuredRead(root, operations: fatal, skips: skips); throw AXObservationFailure.identity }
    catch is AXFailedReadAttempt {
        guard skips.count == 2, skips.label == "tolerated-AXGrowArea-failure-2" else { throw AXObservationFailure.identity }
        skips.report { _, _, reason in if reason.contains("AXGrowArea") { reported = reason } }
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

func axDevelopmentGrowAreaControls() throws {
    let root = AXUIElementCreateSystemWide(), window = AXUIElementCreateApplication(getpid())
    var operations = AXReadOperations()
    operations.setTimeout = { _, _ in .success }
    operations.names = { element, output in
        output.pointee = (CFEqual(element, root) ? [] : [kAXGrowAreaAttribute, kAXTitleAttribute]) as CFArray
        return .success
    }
    operations.value = { element, name, output in
        if CFEqual(element, root), name as String == kAXChildrenAttribute { output.pointee = [window] as CFArray; return .success }
        if name as String == kAXGrowAreaAttribute { return .failure }
        if name as String == kAXTitleAttribute { output.pointee = "synthetic-window-title" as CFString; return .success }
        return .noValue
    }
    let counter = AXGrowAreaSkips(scope: .developmentWindow)
    guard counter.label == "tolerated-development-AXGrowArea-failure-0" else { throw AXObservationFailure.identity }
    let snapshot = try AXSnapshot.read(root, operations: operations, skips: counter)
    var report = ""
    counter.report { _, _, reason in if reason.contains("AXGrowArea") { report = reason } }
    guard snapshot.elements == 2, snapshot.strings == ["synthetic-window-title"], counter.count == 1,
          report == "tolerated-development-AXGrowArea-failure-1" else { throw AXObservationFailure.identity }
    for depth in [0, 2] {
        let denied = AXGrowAreaSkips(scope: .developmentWindow)
        guard try !denied.tolerate(operation: .attributeValue, code: .failure, attribute: kAXGrowAreaAttribute, depth: depth),
              denied.count == 0 else { throw AXObservationFailure.identity }
        do {
            _ = try AXSnapshot.attribute(window, kAXGrowAreaAttribute, depth: depth, operations: operations, skips: denied)
            throw AXObservationFailure.identity
        } catch is AXReadFailure {}
    }
}
#endif
