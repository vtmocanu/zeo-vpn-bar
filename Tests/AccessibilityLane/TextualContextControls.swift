#if DEBUG
import Accessibility
import ApplicationServices
import Foundation

func axTextualContextControls() throws {
    typealias Context = AttributeScopes.AccessibilityAttributes.TextualContextAttribute
    guard Context.name == "AXTextualContext",
          [Context.TextualContext.plain, .console, .fileSystem, .messaging, .narrative, .sourceCode, .spreadsheet, .wordProcessing]
            .map(\.rawValue) == ["plain", "console", "fileSystem", "messaging", "narrative", "sourceCode", "spreadsheet", "wordProcessing"] else {
        throw AXObservationFailure.identity
    }
    for scope in [AXGrowAreaScope.fixtureWindow, .developmentWindow] {
        let skips = AXGrowAreaSkips(scope: scope)
        for depth in [0, 1, 2, 64] {
            guard try skips.tolerate(operation: .attributeValue, code: .failure, attribute: Context.name, depth: depth) else {
                throw AXObservationFailure.identity
            }
        }
        let prefix = scope == .fixtureWindow ? "tolerated-AXTextualContext-failure-" : "tolerated-development-AXTextualContext-failure-"
        var records: [String] = []
        skips.report { _, _, reason in records.append(reason) }
        guard skips.count == 0, skips.textualContextCount == 4, records.contains(prefix + "4") else { throw AXObservationFailure.identity }
        for name in ["AXTextualContexts", "axTextualContext", "AXTextualContext ", kAXTitleAttribute, kAXValueAttribute, kAXChildrenAttribute, kAXTitleUIElementAttribute] {
            guard try !skips.tolerate(operation: .attributeValue, code: .failure, attribute: name, depth: 2) else {
                throw AXObservationFailure.identity
            }
        }
        for operation in [AXReadOperation.setTimeout, .attributeNames] {
            guard try !skips.tolerate(operation: operation, code: .failure, attribute: Context.name, depth: 2) else { throw AXObservationFailure.identity }
        }
        for code in [AXError.cannotComplete, .illegalArgument, .notImplemented, .noValue, .attributeUnsupported, .success] {
            guard try !skips.tolerate(operation: .attributeValue, code: code, attribute: Context.name, depth: 2) else { throw AXObservationFailure.identity }
        }
    }
    let root = AXUIElementCreateSystemWide(), child = AXUIElementCreateApplication(getpid()), leaf = AXUIElementCreateApplication(getpid() + 1)
    var operations = AXReadOperations()
    operations.setTimeout = { _, _ in .success }
    operations.names = { element, output in output.pointee = (CFEqual(element, leaf) ? [Context.name, "AXOtherMetadata"] : []) as CFArray; return .success }
    operations.value = { element, name, output in
        if name as String == kAXChildrenAttribute {
            if CFEqual(element, root) { output.pointee = [child] as CFArray; return .success }
            if CFEqual(element, child) { output.pointee = [leaf] as CFArray; return .success }
            return .noValue
        }
        if name as String == kAXTitleUIElementAttribute { return .noValue }
        return .failure
    }
    let probe = AXSnapshot.probeFailureSites(root, operations: operations)
    guard probe.complete, probe.entries.contains("attribute-value:AXError-failure:attribute-AXTextualContext"),
          probe.entries.contains("attribute-value:AXError-failure:attribute-AXOtherMetadata") else { throw AXObservationFailure.identity }
    let skips = AXGrowAreaSkips()
    do { _ = try AXSnapshot.measuredRead(root, operations: operations, skips: skips); throw AXObservationFailure.identity }
    catch is AXFailedReadAttempt {
        guard skips.textualContextCount == 1, skips.textualContextLabel == "tolerated-AXTextualContext-failure-1" else { throw AXObservationFailure.identity }
    }
    let chain = (0..<67).map { AXUIElementCreateApplication(getpid() + Int32($0) + 10) }
    var chainOperations = AXReadOperations()
    var visited = 0
    chainOperations.setTimeout = { _, _ in .success }
    chainOperations.names = { _, output in visited += 1; output.pointee = [] as CFArray; return .success }
    chainOperations.value = { element, name, output in
        if name as String == kAXChildrenAttribute, let index = chain.firstIndex(where: { CFEqual($0, element) }), index + 1 < chain.count {
            output.pointee = [chain[index + 1]] as CFArray
            return .success
        }
        return .noValue
    }
    let bounded = AXSnapshot.probeFailureSites(chain[0], operations: chainOperations)
    guard !bounded.complete, visited == 65 else { throw AXObservationFailure.identity }
}
#endif
